//! Proof-backed validation keeps a small stump instead of the UTXO table.
//! The block peer and proof service each receive only public block requests.
//! The server cannot choose a new base, supply hashes for another height,
//! or substitute a different leaf without invalidating its proof.
use super::*;
use proof_node::{Evidence, State};
use serde::{Deserialize, Serialize};
use std::{fs, path::PathBuf, time::Instant};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    generation: [u8; 16],
    window: [u32; 4],
    state_hex: String,
}
fn cursor(history: &History, at: &Anchor) -> Result<PathBuf> {
    Ok(history.dir.join(format!("proof-{}.json", at.digest()?)))
}
fn resume(history: &History, watch: &Watch) -> Result<(State, bool)> {
    let base = match &history.checkpoint {
        None => State::genesis(),
        Some(cp) => State::from_checkpoint(cp, &history.chain).map_err(|_| Error::NeedStump)?,
    };
    if watch.after.height < base.height()
        || watch.after.digest()? != history.hash(watch.after.height)?
    {
        return Err(Error::Fork);
    }
    if watch.after.height == base.height() {
        return Ok((base, false));
    }
    let checkpoint = cursor(history, &watch.after)?;
    if !checkpoint.try_exists()? {
        return Err(Error::Stale);
    }
    let saved: Cursor = files::json(&checkpoint, 16 * 1024)?;
    if saved.generation != watch.generation {
        return Err(Error::Stale);
    }
    if saved.window != watch.window {
        // No full coin table exists from which to recover older payments.
        // A larger gap window needs a fresh pass over the covered blocks.
        return Ok((base, true));
    }
    let bytes = hex::decode(saved.state_hex).map_err(|_| Error::Proof)?;
    let state =
        State::resume_local(&bytes, &history.chain, base.origin()).map_err(|_| Error::Proof)?;
    if state.height() != watch.after.height || state.tip() != watch.after.digest()? {
        return Err(Error::Stale);
    }
    Ok((state, false))
}
fn commit(
    root: &Path,
    watch: &mut Watch,
    status: &mut Status,
    history: &History,
    state: &State,
    batch: Batch,
) -> Result<()> {
    if batch.end.height != state.height() || batch.end.digest()? != state.tip() {
        return Err(Error::Proof);
    }
    let prev = cursor(history, &watch.after)?;
    let next = cursor(history, &batch.end)?;
    // Store by block hash *before* advancing watch.json. A crash cannot leave
    // a durable wallet cursor pointing at a state that was not yet written.
    files::save(
        &next,
        &Cursor {
            generation: watch.generation,
            window: watch.window,
            state_hex: hex::encode(state.save_local().map_err(|_| Error::Proof)?),
        },
    )?;
    publish_progress(root, watch, status, batch)?;
    if next != prev {
        let _ = fs::remove_file(prev);
    }
    Ok(())
}
pub(crate) fn proofs(
    root: &Path,
    watch: &mut Watch,
    status: &mut Status,
    history: &mut History,
    cfg: &Settings,
    router: &mut Router,
    gate: &Gate,
) -> Result<()> {
    check_environment(root, gate)?;
    let proof_api = Provider::parse(cfg.accumulator.as_deref().ok_or(Error::Config)?)?;
    let mut bitcoin = connect(router, Role::Block, &cfg.block_peer)?;
    let sync = headers(root, status, history, &mut bitcoin, gate)?;
    if sync.reorg.is_some() {
        // Proof cursors are anchored to a single accepted checkpoint. Until
        // accumulator state can be rebuilt and the wallet replayed across a
        // selected branch, stop before resuming or advancing that state.
        return Err(Error::Fork);
    }
    let tip = sync.tip;
    let (mut state, mut replace) = resume(history, watch)?;
    if state.height() > tip {
        return Err(Error::Fork);
    }
    let start = Instant::now();
    let mut first = true;
    while first || state.height() < tip && start.elapsed().as_secs() < 420 {
        first = false;
        check_environment(root, gate)?;
        let mut matches = Matcher::new(watch, replace);
        let last = state.height().saturating_add(31).min(tip);
        let mut pending = std::collections::VecDeque::new();
        while state.height() < last {
            gate.check()?;
            let h = state.height() + 1;
            let id = history.hash(h)?;
            if pending.is_empty() {
                pending = fetch(&mut bitcoin, history, h, last)?;
            }
            let block = Block::parse(&pending.pop_front().ok_or(Error::Proof)?)?;
            if block.hash() != id {
                return Err(Error::Proof);
            }
            let bytes = proof_api.block_proof(router, &id.to_string())?;
            let evidence = Evidence::parse(&bytes).map_err(|_| Error::Proof)?;
            state = state
                .advance(&history.chain, &block, &evidence)
                .map_err(|e| match e {
                    proof_node::Error::Consensus(
                        consensus::ConsensusError::UnsupportedValidation,
                    ) => Error::Unsupported,
                    _ => Error::Proof,
                })?;
            matches.block(&block, h)?;
            if start.elapsed().as_secs() >= 420 {
                break;
            }
        }
        let batch = outcome(watch, history, state.height(), tip, matches.events, replace)?;
        commit(root, watch, status, history, &state, batch)?;
        replace = false;
    }
    Ok(())
}

/// Archive-backed proof scan. Blocks, headers, and evidence are all checked
/// locally; the friend endpoint supplies bytes only and cannot change the
/// selected checkpoint, cursor origin, or assurance mode.
pub(super) fn friend_scan(
    root: &Path,
    watch: &mut Watch,
    status: &mut Status,
    history: &mut History,
    tip: u32,
    gate: &Gate,
    fetch: &mut impl FnMut(harbor_control::archive::Asset, u64, u32) -> Result<(u64, Vec<u8>)>,
) -> Result<()> {
    check_environment(root, gate)?;
    let (mut state, mut replace) = resume(history, watch)?;
    if state.height() > tip {
        return Err(Error::Fork);
    }
    status.tip = tip;
    let start = Instant::now();
    let mut first = true;
    while first || state.height() < tip && start.elapsed().as_secs() < 420 {
        first = false;
        check_environment(root, gate)?;
        let mut matches = Matcher::new(watch, replace);
        let last = state.height().saturating_add(32).min(tip);
        while state.height() < last {
            gate.check()?;
            let height = state.height() + 1;
            let expected_hash = history.hash(height)?;
            let block_bytes = super::fetch_asset(fetch, Asset::Block(height), gate)?;
            let block = Block::parse(&block_bytes)?;
            if block.hash() != expected_hash {
                return Err(Error::Fork);
            }
            let evidence_bytes = super::fetch_asset(fetch, Asset::Proof(height), gate)?;
            let evidence = Evidence::parse(&evidence_bytes).map_err(|_| Error::Proof)?;
            state = state
                .advance(&history.chain, &block, &evidence)
                .map_err(|e| match e {
                    proof_node::Error::Consensus(
                        consensus::ConsensusError::UnsupportedValidation,
                    ) => Error::Unsupported,
                    _ => Error::Proof,
                })?;
            matches.block(&block, height)?;
            if start.elapsed().as_secs() >= 420 {
                break;
            }
        }
        let batch = outcome(watch, history, state.height(), tip, matches.events, replace)?;
        commit(root, watch, status, history, &state, batch)?;
        replace = false;
    }
    Ok(())
}

#[cfg(all(test, feature = "testnet4"))]
mod tests {
    use super::*;
    use crate::{consume, prepare};
    use proof_node::bridge::Bridge;
    use wallet_state::{Creation, Session, ledger::GAP};

    #[test]
    fn real_prefix_is_restartable_and_rewinds_only_for_discovery() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let mut wallet=Session::create(root,Creation::Software{
            words:"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            passphrase:""
        },"test fixture only").unwrap();
        wallet.edit(|b| b.reset(Source::Accumulator, None)).unwrap();
        prepare(&wallet).unwrap();
        let mut watch = wallet.watch().unwrap();
        let mut history = History::load(root, &watch).unwrap();
        let mut bridge = Bridge::default();
        let (mut state, replace) = resume(&history, &watch).unwrap();
        assert!(!replace);
        let mut matches = Matcher::new(&watch, replace);
        let mut first = None;
        for height in 1..=8 {
            let path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(format!("../../fixtures/testnet4/block-{height}.bin"));
            let block = Block::parse(&fs::read(path).unwrap()).unwrap();
            history.extend(&[block.header]).unwrap();
            let proof = bridge.process(&history.chain, &block).unwrap();
            state = state.advance(&history.chain, &block, &proof).unwrap();
            matches.block(&block, height).unwrap();
            if height == 1 {
                first = Some((block, proof));
            }
        }
        let mut status = Status::default();
        let batch = outcome(&watch, &history, 8, 8, matches.events, replace).unwrap();
        commit(root, &mut watch, &mut status, &history, &state, batch).unwrap();
        assert_eq!(consume(&mut wallet).unwrap(), 1);
        assert_eq!(consume(&mut wallet).unwrap(), 0);
        assert!(!wallet.book().current(time())); // historical fixture is stale
        let history = History::load(root, &watch).unwrap();
        let (resumed, replay) = resume(&history, &watch).unwrap();
        assert!(!replay);
        assert_eq!(resumed.stump_bytes().unwrap(), state.stump_bytes().unwrap());
        let file = cursor(&history, &watch.after).unwrap();
        let mut saved: Cursor = files::json(&file, 16 * 1024).unwrap();
        saved.generation[0] ^= 1;
        files::save(&file, &saved).unwrap();
        assert!(matches!(resume(&history, &watch), Err(Error::Stale)));
        saved.generation[0] ^= 1;
        let original = saved.state_hex.clone();
        saved.state_hex.truncate(12);
        files::save(&file, &saved).unwrap();
        assert!(matches!(resume(&history, &watch), Err(Error::Proof)));
        saved.state_hex = original;
        files::save(&file, &saved).unwrap();
        let forged = outcome(&watch, &history, 1, 8, vec![], true).unwrap();
        assert!(wallet.book().applied(wallet.account(), &forged).is_err());
        wallet.edit(|b| b.next_receive()).unwrap();
        assert!(!resume(&history, &wallet.watch().unwrap()).unwrap().1);
        wallet
            .edit(|b| {
                for _ in 1..GAP {
                    b.next_receive()?;
                }
                Ok(())
            })
            .unwrap();
        prepare(&wallet).unwrap();
        watch = wallet.watch().unwrap();
        let (base, replay) = resume(&history, &watch).unwrap();
        assert!(replay);
        assert_eq!(base.height(), 0);
        let (b, proof) = first.unwrap();
        let next = base.advance(&history.chain, &b, &proof).unwrap();
        let rewind = outcome(&watch, &history, 1, 8, vec![], true).unwrap();
        let mut fabricated = rewind.clone();
        fabricated.caught_up = true;
        fabricated.reported_tip = 1;
        assert!(
            wallet
                .book()
                .applied(wallet.account(), &fabricated)
                .is_err()
        );
        commit(root, &mut watch, &mut status, &history, &next, rewind).unwrap();
        assert!(!file.exists());
        assert_eq!(consume(&mut wallet).unwrap(), 1);
        assert_eq!(wallet.book().at.height, 1);
        assert!(!wallet.book().current(time()));
        let (reloaded, replay) = resume(&history, &watch).unwrap();
        assert_eq!(reloaded.height(), 1);
        assert!(!replay);
    }
}

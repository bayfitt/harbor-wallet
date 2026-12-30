//! Append-only validated headers. On restart only durable full 80-byte
//! records are replayed. Every record is checked again under the selected network rules.
use super::db;
use crate::{Error, Result, files, time};
use chain::{
    Hash256,
    headers::{BlockHeader, HeaderChain},
};
use std::{
    fs::File,
    io::{BufReader, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};
use wallet_state::{Anchor, Watch};

pub(super) const MAX_HEADERS_BYTES: u64 = 200 * 1024 * 1024;
const REORG_HEADERS: &str = "headers.reorg.part";
const REORG_STATE: &str = "pruned.reorg.part";
const REORG_MARKER: &str = "reorg.commit";
const REORG_WALLET_REPLAY: &str = "reorg-replay.json";

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct ReorgReplay {
    pub version: u8,
    pub start: Anchor,
    pub old_tip: Anchor,
    pub old_sequence: u64,
    pub first_end: Anchor,
    pub target: Anchor,
    pub generation: [u8; 16],
    pub window: [u32; 4],
}

#[derive(serde::Serialize, serde::Deserialize)]
struct ReorgCommit {
    version: u8,
    tip: Anchor,
    state_required: bool,
}

fn last_header_hash(path: &Path) -> Result<Option<Hash256>> {
    if !path.try_exists()? {
        return Ok(None);
    }
    let mut file = File::open(path)?;
    let size = file.metadata()?.len();
    if !size.is_multiple_of(80) {
        return Err(Error::Fork);
    }
    if size == 0 {
        return Ok(None);
    }
    file.seek(SeekFrom::End(-80))?;
    let mut raw = [0; 80];
    file.read_exact(&mut raw)?;
    Ok(Some(BlockHeader::parse(&raw)?.hash()))
}

/// Complete a crash-interrupted header/state replacement before opening the
/// canonical history. The marker is written only after both replacement files
/// are durable; every rename can therefore be repeated after process restart.
fn recover_reorg(dir: &Path, base_height: u32) -> Result<()> {
    let marker_path = dir.join(REORG_MARKER);
    let header_stage = dir.join(REORG_HEADERS);
    let header_path = dir.join("headers.bin");
    let state_stage = dir.join(REORG_STATE);
    let state_path = dir.join("pruned.redb");
    if !marker_path.try_exists()? {
        if dir.join("reorg.commit.part").try_exists()? {
            std::fs::remove_file(dir.join("reorg.commit.part"))?;
        }
        if header_stage.try_exists()? {
            std::fs::remove_file(&header_stage)?;
        }
        return Ok(());
    }
    let bytes = files::read(&marker_path, 4096)?;
    let commit: ReorgCommit = serde_json::from_slice(&bytes).map_err(|_| Error::Database)?;
    if commit.version != 1 || commit.tip.height <= base_height {
        return Err(Error::Database);
    }
    let expected_hash = commit.tip.digest()?;
    if header_stage.try_exists()? {
        if last_header_hash(&header_stage)? != Some(expected_hash) {
            return Err(Error::Fork);
        }
        std::fs::rename(&header_stage, &header_path)?;
    } else if last_header_hash(&header_path)? != Some(expected_hash) {
        return Err(Error::Fork);
    }
    if commit.state_required {
        if state_stage.try_exists()? {
            if db::state_anchor(&state_stage)? != commit.tip {
                return Err(Error::Fork);
            }
            std::fs::rename(&state_stage, &state_path)?;
        } else if !state_path.try_exists()? || db::state_anchor(&state_path)? != commit.tip {
            return Err(Error::Fork);
        }
    }
    File::open(dir)?.sync_all()?;
    std::fs::remove_file(marker_path)?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

pub struct History {
    pub chain: HeaderChain,
    pub checkpoint: Option<bootstrap::Checkpoint>,
    pub dir: PathBuf,
    persisted_base: u32,
    persisted_bytes: u64,
    persistence_poisoned: bool,
}
impl History {
    pub fn load(root: &Path, plan: &Watch) -> Result<Self> {
        let checkpoint = if let Some(t) = &plan.trust {
            let file = root.join(format!("{}.hbr", hex::encode(t.accepted_id)));
            let bytes = files::read(&file, bootstrap::MAX_FILE)?;
            let cp = bootstrap::reopen(
                &bytes,
                &bootstrap::parse_public(&t.key)?,
                t.accepted_id,
                time(),
            )?;
            if cp.tip() != t.base.digest()? || cp.height() != t.base.height {
                return Err(Error::Stale);
            }
            Some(cp)
        } else {
            None
        };
        // A membership proof includes an input's birth block. Even with a
        // trusted stump, fetch the small public history for birth hashes and
        // sequence-lock MTP. Never accept a peer's claimed timestamp.
        let proofs = plan.source == wallet_state::Source::Accumulator;
        let mut chain = if proofs {
            HeaderChain::active()?
        } else if let Some(cp) = &checkpoint {
            cp.chain().clone()
        } else {
            HeaderChain::active()?
        };
        let dir = root.join(harbor_net::CHAIN_DIR).join(
            checkpoint
                .as_ref()
                .map(|c| hex::encode(c.id()))
                .unwrap_or_else(|| "genesis".into()),
        );
        let dir = if proofs {
            dir.join("accumulator-v1")
        } else {
            dir
        };
        std::fs::create_dir_all(&dir)?;
        let checkpoint_base = checkpoint.as_ref().map_or(0, |cp| cp.height());
        // The header file starts after the trusted checkpoint for normal
        // replay, but accumulator mode stores genesis through the tip to
        // validate birth-height and sequence-lock context after restart.
        let persisted_base = if proofs {
            chain.base_height()
        } else {
            checkpoint_base
        };
        recover_reorg(&dir, checkpoint_base)?;
        let path = dir.join("headers.bin");
        let mut persisted_bytes = 0;
        if path.try_exists()? {
            let file = File::options().read(true).write(true).open(&path)?;
            let size = file.metadata()?.len();
            if size > MAX_HEADERS_BYTES {
                return Err(Error::Budget);
            }
            // A process can stop partway through an 80-byte record. Discard
            // only that incomplete tail and make the repair durable before
            // replaying the complete records.
            persisted_bytes = size - size % 80;
            if persisted_bytes != size {
                file.set_len(persisted_bytes)?;
                file.sync_data()?;
            }
            let mut r = BufReader::new(file);
            let now = time();
            let mut raw = [0u8; 80];
            for _ in 0..persisted_bytes / 80 {
                r.read_exact(&mut raw)?;
                chain.append(BlockHeader::parse(&raw)?, now)?;
            }
        }
        let filling_headers = proofs
            && chain.tip().height < plan.after.height
            && checkpoint.as_ref().is_some_and(|c| {
                c.height() == plan.after.height && c.tip().to_string() == plan.after.hash
            });
        if !filling_headers
            && chain
                .at_height(plan.after.height)
                .is_none_or(|e| e.hash.to_string() != plan.after.hash)
        {
            let replay_path = dir.join(REORG_WALLET_REPLAY);
            if !replay_path.try_exists()? {
                return Err(Error::Fork);
            }
            let replay: ReorgReplay = files::json(&replay_path, 4096)?;
            if replay.version != 1
                || replay.old_tip != plan.after
                || replay.generation != plan.generation
                || replay.window != plan.window
                || replay.start.height >= replay.first_end.height
                || replay.first_end.height > replay.target.height
                || chain
                    .at_height(replay.start.height)
                    .is_none_or(|entry| entry.hash.to_string() != replay.start.hash)
                || chain
                    .at_height(replay.first_end.height)
                    .is_none_or(|entry| entry.hash.to_string() != replay.first_end.hash)
                || chain
                    .at_height(replay.target.height)
                    .is_none_or(|entry| entry.hash.to_string() != replay.target.hash)
            {
                return Err(Error::Fork);
            }
        }
        Ok(Self {
            chain,
            dir,
            checkpoint,
            persisted_base,
            persisted_bytes,
            persistence_poisoned: false,
        })
    }
    pub fn height(&self) -> u32 {
        self.chain.tip().height
    }
    pub fn hash(&self, height: u32) -> Result<Hash256> {
        Ok(self.chain.at_height(height).ok_or(Error::Fork)?.hash)
    }
    pub fn anchor(&self, height: u32) -> Result<Anchor> {
        Ok(Anchor {
            height,
            hash: self.hash(height)?.to_string(),
        })
    }
    pub fn extend(&mut self, headers: &[BlockHeader]) -> Result<()> {
        if headers.is_empty() || headers.len() > 2016 {
            return Err(Error::Limit);
        }
        if self.persistence_poisoned {
            return Err(Error::Stale);
        }

        // Validate the entire batch away from live state. An invalid suffix
        // must not leave a valid prefix visible to this process when nothing
        // has been written to disk.
        let mut candidate = self.chain.clone();
        let mut bytes = Vec::with_capacity(80 * headers.len());
        let now = time();
        for block in headers {
            candidate.append(*block, now)?;
            bytes.extend(block.serialize());
        }
        let path = self.dir.join("headers.bin");
        let file_existed = path.try_exists()?;
        let mut file = File::options()
            .create(true)
            .read(true)
            .append(true)
            .open(&path)?;

        let original_len = file.metadata()?.len();
        if original_len != self.persisted_bytes || !original_len.is_multiple_of(80) {
            // Another writer or an earlier uncertain write changed the file.
            // Do not try to append from a state whose durable predecessor is
            // no longer known.
            self.persistence_poisoned = true;
            return Err(Error::Stale);
        }
        let new_len = original_len
            .checked_add(u64::try_from(bytes.len()).map_err(|_| Error::Budget)?)
            .ok_or(Error::Budget)?;
        if new_len > MAX_HEADERS_BYTES {
            return Err(Error::Budget);
        }

        let result = file.write_all(&bytes).and_then(|()| file.sync_all());
        let result = if result.is_ok() && !file_existed {
            // sync_all on a newly created file does not necessarily make its
            // directory entry durable. Do that before publishing the chain.
            File::open(&self.dir).and_then(|dir| dir.sync_all())
        } else {
            result
        };
        if let Err(error) = result {
            // write_all may have appended a prefix, and sync_all may fail
            // after all bytes were written. Restore the exact prior length;
            // if even that cannot be synced, reject every later operation on
            // this instance until it is reopened and the file is revalidated.
            if file
                .set_len(original_len)
                .and_then(|()| file.sync_all())
                .is_err()
            {
                self.persistence_poisoned = true;
            }
            return Err(Error::Io(error));
        }

        // The durable file is now the authority. Publish the candidate chain
        // only after the whole append has been synced successfully.
        self.chain = candidate;
        self.persisted_bytes = new_len;
        Ok(())
    }

    /// Durably replace a selected higher-work branch together with the
    /// completely rebuilt UTXO database. Startup recovery can finish both
    /// renames together if the process stops during the commit.
    pub(super) fn replace_with_state(
        &mut self,
        candidate: HeaderChain,
        state_stage: &Path,
    ) -> Result<bool> {
        self.replace_branch(candidate, Some(state_stage))
    }

    fn replace_branch(
        &mut self,
        candidate: HeaderChain,
        state_stage: Option<&Path>,
    ) -> Result<bool> {
        if self.persistence_poisoned {
            return Err(Error::Stale);
        }
        if candidate.network() != self.chain.network()
            || candidate.trust() != self.chain.trust()
            || candidate.base_height() != self.chain.base_height()
            || candidate.tip().chainwork <= self.chain.tip().chainwork
        {
            return Ok(false);
        }
        let checkpoint_base = self
            .checkpoint
            .as_ref()
            .map_or(0, |checkpoint| checkpoint.height());
        // Keep the selected checkpoint as the reorg floor while writing from
        // the actual on-disk history base. Accumulator mode stores genesis
        // through the tip; checkpoint-backed Blocks/Filters history stores
        // only headers after the checkpoint tip.
        let persisted_base = self.persisted_base;
        if candidate.tip().height <= checkpoint_base
            || self
                .chain
                .at_height(checkpoint_base)
                .map(|entry| entry.hash)
                != candidate.at_height(checkpoint_base).map(|entry| entry.hash)
        {
            return Err(Error::Fork);
        }
        for height in self.chain.base_height()..=checkpoint_base {
            if self.chain.at_height(height).map(|entry| entry.hash)
                != candidate.at_height(height).map(|entry| entry.hash)
            {
                return Err(Error::Fork);
            }
        }
        let target = Anchor {
            height: candidate.tip().height,
            hash: candidate.tip().hash.to_string(),
        };
        let state_required = if let Some(stage) = state_stage {
            if stage != self.dir.join(REORG_STATE) || db::state_anchor(stage)? != target {
                return Err(Error::Fork);
            }
            true
        } else {
            false
        };

        let header_path = self.dir.join("headers.bin");
        let header_stage = self.dir.join(REORG_HEADERS);
        if header_stage.try_exists()? || self.dir.join(REORG_MARKER).try_exists()? {
            return Err(Error::Stale);
        }
        let current_len = if header_path.try_exists()? {
            File::open(&header_path)?.metadata()?.len()
        } else {
            0
        };
        if current_len != self.persisted_bytes || !current_len.is_multiple_of(80) {
            self.persistence_poisoned = true;
            return Err(Error::Stale);
        }
        let new_len = u64::from(candidate.tip().height - persisted_base)
            .checked_mul(80)
            .ok_or(Error::Budget)?;
        if new_len > MAX_HEADERS_BYTES {
            return Err(Error::Budget);
        }
        let mut file = File::options()
            .create_new(true)
            .write(true)
            .open(&header_stage)?;
        for entry in candidate
            .iter()
            .filter(|entry| entry.height > persisted_base)
        {
            file.write_all(&entry.header.serialize())?;
        }
        file.sync_all()?;
        drop(file);
        if last_header_hash(&header_stage)? != Some(target.digest()?) {
            let _ = std::fs::remove_file(&header_stage);
            return Err(Error::Fork);
        }

        if state_required {
            File::open(state_stage.ok_or(Error::Fork)?)?.sync_all()?;
        }
        let marker = ReorgCommit {
            version: 1,
            tip: target.clone(),
            state_required,
        };
        let marker_temp = self.dir.join("reorg.commit.part");
        let marker_bytes = serde_json::to_vec(&marker).map_err(|_| Error::Database)?;
        let mut marker_file = File::options()
            .create_new(true)
            .write(true)
            .open(&marker_temp)?;
        marker_file.write_all(&marker_bytes)?;
        marker_file.sync_all()?;
        drop(marker_file);
        std::fs::rename(&marker_temp, self.dir.join(REORG_MARKER))?;
        File::open(&self.dir)?.sync_all()?;

        // Once the durable marker exists, a failed rename is completed by
        // `recover_reorg` on the next open. Do not publish the in-memory chain
        // unless both canonical files and the directory entry are durable.
        if let Err(error) = recover_reorg(&self.dir, checkpoint_base) {
            self.persistence_poisoned = true;
            return Err(error);
        }
        self.chain = candidate;
        self.persisted_bytes = new_len;
        Ok(true)
    }
}

#[cfg(all(test, feature = "testnet4"))]
mod tests {
    use super::*;
    use wallet_state::{Anchor, Source};

    fn watch() -> Watch {
        Watch {
            recipient: [0; 32],
            recipient_version: 1,
            recipient_xwing: None,
            generation: [0; 16],
            window: [0; 4],
            scripts: Default::default(),
            existing: Default::default(),
            bip352_known: Default::default(),
            after: Anchor::genesis(),
            source: Source::Blocks,
            trust: None,
            birthday: 0,
            sequence: 0,
            bip352_scan: None,
        }
    }

    fn public_header_one() -> BlockHeader {
        BlockHeader::parse(
            &hex::decode(
                "0000002043f08bdab050e35b567c864b91f47f50ae725ae2de53bcfbbaf284da000000005c78b286f0d46ba2b8b104b6f7aec904fa0e93259e5637aaaac87d59b89d9c6160d63866ffff001da680f8ad",
            )
            .unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn valid_prefix_and_invalid_suffix_leave_live_and_reopened_history_unchanged() {
        let root = tempfile::tempdir().unwrap();
        let mut history = History::load(root.path(), &watch()).unwrap();
        let genesis_hash = history.chain.tip().hash;
        let valid = public_header_one();
        let invalid_suffix = BlockHeader::parse(&[0; 80]).unwrap();

        assert!(history.extend(&[valid, invalid_suffix]).is_err());
        assert_eq!(history.height(), 0);
        assert_eq!(history.chain.tip().hash, genesis_hash);
        assert!(!history.dir.join("headers.bin").exists());

        // Retrying just the valid prefix must still extend from genesis. If
        // the failed batch had changed the live chain, this append would fail
        // as a duplicate or would persist a gap that cannot be replayed.
        history.extend(&[valid]).unwrap();
        assert_eq!(history.height(), 1);
        assert_eq!(history.hash(1).unwrap(), valid.hash());
        drop(history);

        let reopened = History::load(root.path(), &watch()).unwrap();
        assert_eq!(reopened.height(), 1);
        assert_eq!(reopened.hash(0).unwrap(), genesis_hash);
        assert_eq!(reopened.hash(1).unwrap(), valid.hash());
    }

    #[test]
    fn persistence_open_failure_does_not_publish_candidate_chain() {
        let root = tempfile::tempdir().unwrap();
        let mut history = History::load(root.path(), &watch()).unwrap();
        let genesis_hash = history.chain.tip().hash;
        let path = history.dir.join("headers.bin");
        std::fs::create_dir(&path).unwrap();

        assert!(history.extend(&[public_header_one()]).is_err());
        assert_eq!(history.height(), 0);
        assert_eq!(history.chain.tip().hash, genesis_hash);

        std::fs::remove_dir(path).unwrap();
        let reopened = History::load(root.path(), &watch()).unwrap();
        assert_eq!(reopened.height(), 0);
        assert_eq!(reopened.chain.tip().hash, genesis_hash);
    }

    #[test]
    fn successful_append_reopens_at_the_synced_tip_and_repairs_partial_tail() {
        let root = tempfile::tempdir().unwrap();
        let mut history = History::load(root.path(), &watch()).unwrap();
        let header = public_header_one();
        history.extend(&[header]).unwrap();
        assert_eq!(history.height(), 1);
        assert_eq!(history.hash(1).unwrap(), header.hash());

        let path = history.dir.join("headers.bin");
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(&[0xaa, 0xbb, 0xcc])
            .unwrap();
        let reopened = History::load(root.path(), &watch()).unwrap();
        assert_eq!(reopened.height(), 1);
        assert_eq!(reopened.hash(1).unwrap(), header.hash());
        assert_eq!(std::fs::metadata(path).unwrap().len(), 80);
    }
}

#[cfg(all(test, feature = "regtest"))]
mod reorg_tests {
    use super::*;
    use chain::{Network, headers::HeaderChain};
    use k256::ecdsa::SigningKey;
    use wallet_state::Source;

    fn watch() -> Watch {
        Watch {
            recipient: [0; 32],
            recipient_version: 1,
            recipient_xwing: None,
            generation: [0; 16],
            window: [0; 4],
            scripts: Default::default(),
            existing: Default::default(),
            bip352_known: Default::default(),
            after: Anchor::genesis(),
            source: wallet_state::Source::Blocks,
            trust: None,
            birthday: 0,
            sequence: 0,
            bip352_scan: None,
        }
    }

    fn mine(chain: &HeaderChain, marker: u8) -> BlockHeader {
        let network = Network::Regtest;
        let mut bytes = chain.tip().header.serialize();
        bytes[..4].copy_from_slice(&4i32.to_le_bytes());
        bytes[4..36].copy_from_slice(&chain.tip().hash.0);
        bytes[36..68].fill(marker);
        let time = chain.tip().header.time.saturating_add(600);
        bytes[68..72].copy_from_slice(&time.to_le_bytes());
        bytes[72..76].copy_from_slice(&network.params().pow_limit_bits.to_le_bytes());
        bytes[76..80].fill(0);
        let mut header = BlockHeader::parse(&bytes).unwrap();
        while !header.has_valid_proof_of_work_for(network) {
            header.nonce = header.nonce.wrapping_add(1);
            if header.nonce == 0 {
                bytes[36] = bytes[36].wrapping_add(1);
                header = BlockHeader::parse(&bytes).unwrap();
            }
        }
        header
    }

    fn mine_suffix(chain: &mut HeaderChain, count: u32, marker: u8) -> Vec<BlockHeader> {
        let mut headers = Vec::with_capacity(count as usize);
        for offset in 0..count {
            let header = mine(chain, marker.wrapping_add(offset as u8));
            chain.append(header, u64::from(header.time) + 7200).unwrap();
            headers.push(header);
        }
        headers
    }

    #[test]
    fn selected_reorg_headers_and_state_anchor_reopen_at_the_new_branch_tip() {
        let root = tempfile::tempdir().unwrap();
        let mut history = History::load(root.path(), &watch()).unwrap();
        let mut old_builder = history.chain.clone();
        let old_suffix = mine_suffix(&mut old_builder, 6, 1);
        history.extend(&old_suffix).unwrap();
        let old_tip = history.chain.tip().hash;
        let common = history.hash(3).unwrap();
        let plan = Watch {
            after: Anchor {
                height: history.height(),
                hash: old_tip.to_string(),
            },
            ..watch()
        };

        let mut new_builder = history
            .chain
            .fork_from_common_ancestor(3, &[], time() + 7200)
            .unwrap();
        let new_suffix = mine_suffix(&mut new_builder, 4, 90);
        let candidate = history
            .chain
            .fork_from_common_ancestor(3, &new_suffix, time() + 7200)
            .unwrap();
        let new_tip = candidate.tip().hash;
        assert!(candidate.tip().chainwork > history.chain.tip().chainwork);
        assert_ne!(old_tip, new_tip);

        let replay = ReorgReplay {
            version: 1,
            start: Anchor {
                height: 3,
                hash: common.to_string(),
            },
            old_tip: plan.after.clone(),
            old_sequence: plan.sequence,
            first_end: Anchor {
                height: 7,
                hash: new_tip.to_string(),
            },
            target: Anchor {
                height: 7,
                hash: new_tip.to_string(),
            },
            generation: plan.generation,
            window: plan.window,
        };
        files::save(&history.dir.join(REORG_WALLET_REPLAY), &replay).unwrap();
        let staged_state = db::test_rebuild_state_at(&history, &candidate).unwrap();
        assert!(
            history
                .replace_with_state(candidate, &staged_state)
                .unwrap()
        );
        assert_eq!(history.hash(3).unwrap(), common);
        assert_eq!(history.height(), 7);
        drop(history);

        let reopened = History::load(root.path(), &plan).unwrap();
        assert_eq!(reopened.height(), 7);
        assert_eq!(reopened.chain.tip().hash, new_tip);
        assert_ne!(reopened.chain.tip().hash, old_tip);
        assert_eq!(
            db::state_anchor(&reopened.dir.join("pruned.redb")).unwrap(),
            Anchor {
                height: 7,
                hash: new_tip.to_string(),
            }
        );
    }

    #[test]
    fn candidate_cannot_reorg_before_the_accepted_checkpoint_tip() {
        let root = tempfile::tempdir().unwrap();
        let signer = SigningKey::from_slice(&[42; 32]).unwrap();
        let mut checkpoint_chain = HeaderChain::for_network(Network::Regtest).unwrap();
        mine_suffix(&mut checkpoint_chain, 5, 10);
        let issued = time();
        let bytes = bootstrap::issue(
            &signer,
            &checkpoint_chain,
            &bootstrap::Commitments::default(),
            issued,
        )
        .unwrap();
        let checkpoint = bootstrap::verify(&bytes, signer.verifying_key(), issued, None).unwrap();
        let checkpoint_tip = Anchor {
            height: checkpoint.height(),
            hash: checkpoint.tip().to_string(),
        };
        let trust = wallet_state::Track {
            key: bootstrap::public(signer.verifying_key()),
            base: checkpoint_tip.clone(),
            accepted_id: checkpoint.id(),
            includes_coins: false,
        };
        std::fs::write(
            root.path()
                .join(format!("{}.hbr", hex::encode(checkpoint.id()))),
            bytes,
        )
        .unwrap();
        let mut plan = watch();
        plan.trust = Some(trust);
        plan.after = checkpoint_tip;
        let mut history = History::load(root.path(), &plan).unwrap();

        let mut old_builder = history.chain.clone();
        let old_suffix = mine_suffix(&mut old_builder, 3, 40);
        history.extend(&old_suffix).unwrap();
        let accepted_tip = history.chain.tip().hash;
        let mut new_builder = history
            .chain
            .fork_from_common_ancestor(4, &[], time() + 7200)
            .unwrap();
        let new_suffix = mine_suffix(&mut new_builder, 5, 80);
        let candidate = history
            .chain
            .fork_from_common_ancestor(4, &new_suffix, time() + 7200)
            .unwrap();
        assert!(candidate.tip().chainwork > history.chain.tip().chainwork);

        assert!(matches!(
            history.replace_branch(candidate, None),
            Err(Error::Fork)
        ));
        assert_eq!(history.chain.tip().hash, accepted_tip);
        drop(history);

        let reopened = History::load(root.path(), &plan).unwrap();
        assert_eq!(reopened.chain.tip().hash, accepted_tip);
    }

    #[test]
    fn accumulator_checkpoint_reorg_reopens_full_header_history() {
        let root = tempfile::tempdir().unwrap();
        let signer = SigningKey::from_slice(&[43; 32]).unwrap();
        let mut checkpoint_chain = HeaderChain::for_network(Network::Regtest).unwrap();
        let checkpoint_headers = mine_suffix(&mut checkpoint_chain, 5, 11);
        let issued = time();
        let bytes = bootstrap::issue(
            &signer,
            &checkpoint_chain,
            &bootstrap::Commitments::default(),
            issued,
        )
        .unwrap();
        let checkpoint = bootstrap::verify(&bytes, signer.verifying_key(), issued, None).unwrap();
        let checkpoint_tip = Anchor {
            height: checkpoint.height(),
            hash: checkpoint.tip().to_string(),
        };
        let trust = wallet_state::Track {
            key: bootstrap::public(signer.verifying_key()),
            base: checkpoint_tip.clone(),
            accepted_id: checkpoint.id(),
            includes_coins: false,
        };
        std::fs::write(
            root.path()
                .join(format!("{}.hbr", hex::encode(checkpoint.id()))),
            bytes,
        )
        .unwrap();
        let mut plan = watch();
        plan.source = Source::Accumulator;
        plan.trust = Some(trust);
        plan.after = checkpoint_tip.clone();

        let mut history = History::load(root.path(), &plan).unwrap();
        history.extend(&checkpoint_headers).unwrap();
        assert_eq!(
            history.anchor(checkpoint_tip.height).unwrap(),
            checkpoint_tip
        );

        let mut old_builder = history.chain.clone();
        let old_suffix = mine_suffix(&mut old_builder, 3, 41);
        history.extend(&old_suffix).unwrap();
        let old_tip = history.chain.tip().hash;
        let mut new_builder = history
            .chain
            .fork_from_common_ancestor(checkpoint.height(), &[], time() + 7200)
            .unwrap();
        let new_suffix = mine_suffix(&mut new_builder, 4, 81);
        let candidate = history
            .chain
            .fork_from_common_ancestor(checkpoint.height(), &new_suffix, time() + 7200)
            .unwrap();
        assert!(candidate.tip().chainwork > history.chain.tip().chainwork);
        assert_ne!(candidate.tip().hash, old_tip);
        let new_tip = candidate.tip().hash;

        assert!(history.replace_branch(candidate, None).unwrap());
        drop(history);

        let reopened = History::load(root.path(), &plan).unwrap();
        assert_eq!(reopened.height(), checkpoint.height() + 4);
        assert_eq!(reopened.chain.tip().hash, new_tip);
        assert_eq!(
            reopened.hash(checkpoint.height()).unwrap(),
            checkpoint.tip()
        );
    }

    #[test]
    fn blocks_checkpoint_reorg_reopens_only_post_checkpoint_headers() {
        let root = tempfile::tempdir().unwrap();
        let signer = SigningKey::from_slice(&[47; 32]).unwrap();
        let mut checkpoint_chain = HeaderChain::for_network(Network::Regtest).unwrap();
        // Move past the first retarget boundary so the trusted context starts
        // above genesis and a checkpoint-base mix-up is observable on reload.
        let _checkpoint_headers = mine_suffix(&mut checkpoint_chain, 2030, 17);
        let issued = time();
        let bytes = bootstrap::issue(
            &signer,
            &checkpoint_chain,
            &bootstrap::Commitments::default(),
            issued,
        )
        .unwrap();
        let checkpoint = bootstrap::verify(&bytes, signer.verifying_key(), issued, None).unwrap();
        let checkpoint_tip = Anchor {
            height: checkpoint.height(),
            hash: checkpoint.tip().to_string(),
        };
        let trust = wallet_state::Track {
            key: bootstrap::public(signer.verifying_key()),
            base: checkpoint_tip.clone(),
            accepted_id: checkpoint.id(),
            includes_coins: false,
        };
        std::fs::write(
            root.path()
                .join(format!("{}.hbr", hex::encode(checkpoint.id()))),
            bytes,
        )
        .unwrap();
        let mut plan = watch();
        plan.source = Source::Blocks;
        plan.trust = Some(trust);
        plan.after = checkpoint_tip.clone();

        let mut history = History::load(root.path(), &plan).unwrap();
        assert!(history.chain.base_height() > 0);
        assert_eq!(history.height(), checkpoint.height());

        let mut old_builder = history.chain.clone();
        let old_suffix = mine_suffix(&mut old_builder, 3, 43);
        history.extend(&old_suffix).unwrap();
        let old_tip = history.chain.tip().hash;
        let mut new_builder = history
            .chain
            .fork_from_common_ancestor(checkpoint.height(), &[], time() + 7200)
            .unwrap();
        let new_suffix = mine_suffix(&mut new_builder, 4, 83);
        let candidate = history
            .chain
            .fork_from_common_ancestor(checkpoint.height(), &new_suffix, time() + 7200)
            .unwrap();
        assert!(candidate.tip().chainwork > history.chain.tip().chainwork);
        assert_ne!(candidate.tip().hash, old_tip);
        let new_tip = candidate.tip().hash;

        assert!(history.replace_branch(candidate, None).unwrap());
        drop(history);

        let reopened = History::load(root.path(), &plan).unwrap();
        assert_eq!(reopened.height(), checkpoint.height() + 4);
        assert_eq!(reopened.chain.tip().hash, new_tip);
        assert_eq!(
            reopened.hash(checkpoint.height()).unwrap(),
            checkpoint.tip()
        );
    }
}

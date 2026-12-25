//! Pruned on-device state. Raw blocks are dropped after validation. A single
//! write transaction covers all spends, creations and the anchored block tip.
use super::{Error, Result, history::History};
use bootstrap::coins::{Coin, Encoder};
use chain::{OutPoint, UtxoLookup};
use consensus::{ConsensusContext, validate_block};
use redb::{Database, ReadOnlyTable, ReadableDatabase, ReadableTable, TableDefinition};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{BufReader, Read, Write},
    path::{Path, PathBuf},
};
use wallet_policy::{PEAK_BUDGET, RESERVE, STEADY_BUDGET};
use wallet_state::{Anchor, Delta, Observation, Session, Watch, files};
const COINS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new(harbor_net::scoped!("", ".coins.v1"));
const META: TableDefinition<&str, &[u8]> =
    TableDefinition::new(harbor_net::scoped!("", ".meta.v1"));
const REBUILD_DB: &str = "pruned.reorg.part";
const CHECKPOINT_DB: &str = "pruned.checkpoint.redb";
const BIP352_REPLAY_DB: &str = "pruned.bip352-replay.part";
fn db<T, E>(r: std::result::Result<T, E>) -> Result<T> {
    r.map_err(|_| Error::Database)
}

fn size(root: &Path, depth: u8) -> Result<u64> {
    if depth == 0 {
        return Err(Error::Budget);
    }
    let mut used = 0u64;
    for entry in fs::read_dir(root)? {
        let e = entry?;
        let kind = e.file_type()?;
        let bytes = if kind.is_dir() {
            size(&e.path(), depth - 1)?
        } else if kind.is_file() {
            e.metadata()?.len()
        } else {
            0
        };
        used = used.checked_add(bytes).ok_or(Error::Budget)?;
    }
    Ok(used)
}
pub fn used(root: &Path) -> Result<u64> {
    size(root, 12)
}
pub(super) fn budget(root: &Path, additional: u64, peak: bool) -> Result<()> {
    let stat = rustix::fs::statvfs(root).map_err(|_| Error::Budget)?;
    let free = stat.f_bavail.saturating_mul(stat.f_frsize);
    let cap = if peak { PEAK_BUDGET } else { STEADY_BUDGET };
    if used(root)?.saturating_add(additional) > cap || free.saturating_sub(additional) < RESERVE {
        return Err(Error::Budget);
    }
    Ok(())
}
fn key(op: &OutPoint) -> [u8; 36] {
    let mut bytes = [0u8; 36];
    bytes[..32].copy_from_slice(op.txid.0.as_wire_bytes());
    bytes[32..].copy_from_slice(&op.vout.to_be_bytes());
    bytes
}
struct Snapshot(ReadOnlyTable<&'static [u8], &'static [u8]>);
impl Snapshot {
    fn read(&self, op: &OutPoint) -> chain::Result<Option<Coin>> {
        let tag = key(op);
        let item = self
            .0
            .get(tag.as_slice())
            .map_err(|_| chain::Error::InvalidData("coin read failed"))?;
        item.map(|v| {
            Coin::parse(&tag, v.value()).map_err(|_| chain::Error::InvalidData("bad coin record"))
        })
        .transpose()
    }
}
impl UtxoLookup for Snapshot {
    fn get_coin(&self, op: &OutPoint) -> chain::Result<Option<chain::Coin>> {
        Ok(self.read(op)?.map(|c| chain::Coin {
            value_sats: c.output.value_sats,
            script_pubkey: c.output.script_pubkey,
            creation_height: c.height,
            is_coinbase: c.coinbase,
        }))
    }
    fn get_previous_mtp(&self, op: &OutPoint) -> chain::Result<Option<u32>> {
        Ok(self.read(op)?.map(|c| c.previous_mtp))
    }
}
fn set_anchor(tx: &redb::WriteTransaction, anchor: &Anchor) -> Result<()> {
    let bytes = serde_json::to_vec(anchor).map_err(|_| Error::Database)?;
    let mut table = db(tx.open_table(META))?;
    db(table.insert("tip", bytes.as_slice()))?;
    Ok(())
}
fn new_db(path: &Path) -> Result<Database> {
    let mut builder = Database::builder();
    builder.set_cache_size(16 * 1024 * 1024);
    db(builder.create(path))
}
fn read_anchor(inner: &Database) -> Result<Anchor> {
    let read = db(inner.begin_read())?;
    let meta = db(read.open_table(META))?;
    let value = db(meta.get("tip"))?.ok_or(Error::Database)?;
    serde_json::from_slice(value.value()).map_err(|_| Error::Database)
}
pub(super) fn state_anchor(path: &Path) -> Result<Anchor> {
    let inner = db(Database::open(path))?;
    read_anchor(&inner)
}
fn rebuild_base(history: &History) -> Result<Anchor> {
    history
        .checkpoint
        .as_ref()
        .map(|checkpoint| history.anchor(checkpoint.height()))
        .unwrap_or_else(|| Ok(Anchor::genesis()))
}

pub struct State {
    inner: Database,
    root: PathBuf,
    path: PathBuf,
    anchor: Anchor,
    rebuilding: bool,
}
impl State {
    pub fn open(root: &Path, history: &History) -> Result<Self> {
        let path = history.dir.join("pruned.redb");
        let state = Self::open_path(root, history, &history.chain, &path, false, true)?;
        state.ensure_checkpoint_base(history)?;
        Ok(state)
    }

    /// Open or create a resumable branch-state database without changing the
    /// canonical `pruned.redb`. A reorg build starts from genesis or the
    /// durable checkpoint snapshot and commits each validated block into this
    /// staging file. If the process stops, a later pass can continue only when
    /// the staged anchor is still on the newly validated candidate chain.
    pub(super) fn open_rebuild(
        root: &Path,
        history: &History,
        candidate: &chain::headers::HeaderChain,
    ) -> Result<Self> {
        let stage = history.dir.join(REBUILD_DB);
        if stage.try_exists()? {
            match Self::open_path(root, history, candidate, &stage, true, false) {
                Ok(state) if state.anchor.height >= rebuild_base(history)?.height => {
                    return Ok(state);
                }
                Ok(state) => drop(state),
                Err(_) => {}
            }
            fs::remove_file(&stage)?;
        }

        let base = rebuild_base(history)?;
        if history.checkpoint.is_some() {
            let snapshot = history.dir.join(CHECKPOINT_DB);
            if !snapshot.try_exists()? {
                let canonical = history.dir.join("pruned.redb");
                if canonical.try_exists()? && state_anchor(&canonical)? == base {
                    Self::copy_checkpoint_base(root, &history.dir, &canonical, &snapshot)?;
                } else {
                    return Err(Error::NeedCoins);
                }
            }
            let checkpoint_state =
                Self::open_checkpoint_base(root, history, candidate)?.ok_or(Error::NeedCoins)?;
            drop(checkpoint_state);
            Self::copy_checkpoint_base(root, &history.dir, &snapshot, &stage)?;
        } else {
            budget(root, 8 * 1024 * 1024, false)?;
            let inner = new_db(&stage)?;
            let tx = db(inner.begin_write())?;
            db(tx.open_table(COINS))?;
            set_anchor(&tx, &base)?;
            db(tx.commit())?;
            drop(inner);
        }

        let state = Self::open_path(root, history, candidate, &stage, true, false)?;
        if state.anchor.height < base.height
            || candidate
                .at_height(state.anchor.height)
                .is_none_or(|entry| entry.hash.to_string() != state.anchor.hash)
        {
            return Err(Error::Fork);
        }
        Ok(state)
    }

    /// Open an isolated, resumable UTXO state for historical BIP352 scanning.
    /// It never aliases the live wallet chainstate or the reorg staging file.
    /// The trusted checkpoint (when present) is usable only when it predates
    /// the requested first block; a later checkpoint cannot reconstruct the
    /// sender prevouts needed for an earlier scan.
    pub(super) fn open_bip352_replay(
        root: &Path,
        history: &History,
        headers: &chain::headers::HeaderChain,
        first_height: u32,
    ) -> Result<Self> {
        if first_height == 0 {
            return Err(Error::NeedCoins);
        }
        let base = rebuild_base(history)?;
        if base.height >= first_height {
            return Err(Error::NeedCoins);
        }

        let stage = history.dir.join(BIP352_REPLAY_DB);
        if stage.try_exists()? {
            match Self::open_path(root, history, headers, &stage, true, false) {
                Ok(state) if state.anchor.height >= base.height => {
                    return Ok(state);
                }
                Ok(state) => drop(state),
                Err(_) => {}
            }
            fs::remove_file(&stage)?;
        }

        if history.checkpoint.is_some() {
            let snapshot = history.dir.join(CHECKPOINT_DB);
            if !snapshot.try_exists()? {
                let canonical = history.dir.join("pruned.redb");
                if canonical.try_exists()? && state_anchor(&canonical)? == base {
                    Self::copy_checkpoint_base(root, &history.dir, &canonical, &snapshot)?;
                } else {
                    return Err(Error::NeedCoins);
                }
            }
            let checkpoint_state =
                Self::open_checkpoint_base(root, history, headers)?.ok_or(Error::NeedCoins)?;
            drop(checkpoint_state);
            Self::copy_checkpoint_base(root, &history.dir, &snapshot, &stage)?;
        } else {
            let _ = Self::open_path(root, history, headers, &stage, true, true)?;
        }

        let state = Self::open_path(root, history, headers, &stage, true, false)?;
        if state.anchor != base {
            return Err(Error::Database);
        }
        Ok(state)
    }

    pub(super) fn discard_bip352_replay(history: &History) -> Result<()> {
        let stage = history.dir.join(BIP352_REPLAY_DB);
        if stage.try_exists()? {
            fs::remove_file(stage)?;
            File::open(&history.dir)?.sync_all()?;
        }
        Ok(())
    }

    pub(super) fn open_checkpoint_base(
        root: &Path,
        history: &History,
        headers: &chain::headers::HeaderChain,
    ) -> Result<Option<Self>> {
        if history.checkpoint.is_none() {
            return Ok(None);
        }
        let snapshot = history.dir.join(CHECKPOINT_DB);
        if !snapshot.try_exists()? {
            return Err(Error::NeedCoins);
        }
        let state = Self::open_path(root, history, headers, &snapshot, false, false)?;
        if state.anchor != rebuild_base(history)? {
            return Err(Error::Database);
        }
        Ok(Some(state))
    }

    pub(super) fn discard_rebuild(history: &History) -> Result<()> {
        let stage = history.dir.join(REBUILD_DB);
        if stage.try_exists()? {
            fs::remove_file(stage)?;
            File::open(&history.dir)?.sync_all()?;
        }
        Ok(())
    }

    fn open_path(
        root: &Path,
        history: &History,
        headers: &chain::headers::HeaderChain,
        path: &Path,
        rebuilding: bool,
        allow_genesis: bool,
    ) -> Result<Self> {
        let fresh = !path.try_exists()?;
        if fresh && !allow_genesis {
            return Err(Error::NeedCoins);
        }
        if fresh && history.checkpoint.is_some() {
            return Err(Error::NeedCoins);
        }
        if fresh {
            budget(root, 8 * 1024 * 1024, false)?;
        }
        let inner = new_db(path)?;
        if fresh {
            let tx = db(inner.begin_write())?;
            db(tx.open_table(COINS))?;
            let base = rebuild_base(history)?;
            if base != Anchor::genesis() {
                return Err(Error::NeedCoins);
            }
            set_anchor(&tx, &base)?;
            db(tx.commit())?;
        }
        let anchor = read_anchor(&inner)?;
        if headers
            .at_height(anchor.height)
            .is_none_or(|entry| entry.hash.to_string() != anchor.hash)
        {
            return Err(Error::Fork);
        }
        Ok(Self {
            inner,
            root: root.into(),
            path: path.into(),
            anchor,
            rebuilding,
        })
    }

    fn ensure_checkpoint_base(&self, history: &History) -> Result<()> {
        let Some(checkpoint) = &history.checkpoint else {
            return Ok(());
        };
        let base = history.anchor(checkpoint.height())?;
        if self.anchor != base {
            return Ok(());
        }
        let snapshot = history.dir.join(CHECKPOINT_DB);
        if snapshot.try_exists()? {
            return if state_anchor(&snapshot)? == base {
                Ok(())
            } else {
                Err(Error::Database)
            };
        }
        Self::copy_checkpoint_base(&self.root, &history.dir, &self.path, &snapshot)
    }

    fn copy_checkpoint_base(
        root: &Path,
        dir: &Path,
        source: &Path,
        destination: &Path,
    ) -> Result<()> {
        let bytes = File::open(source)?.metadata()?.len();
        budget(root, bytes.saturating_add(8 * 1024 * 1024), true)?;
        let temporary = dir.join("pruned.checkpoint.part");
        if temporary.try_exists()? {
            fs::remove_file(&temporary)?;
        }
        File::open(source)?.sync_all()?;
        fs::copy(source, &temporary)?;
        File::open(&temporary)?.sync_all()?;
        fs::rename(&temporary, destination)?;
        File::open(dir)?.sync_all()?;
        Ok(())
    }
    pub fn at(&self) -> &Anchor {
        &self.anchor
    }
    pub fn apply(&mut self, history: &History, block: &chain::Block) -> Result<()> {
        self.apply_on_chain(&history.chain, block)
    }

    /// Extract receiver-independent BIP352 tweak data while this state still
    /// represents the block's pre-state. The helper independently validates
    /// the block against the active header chain and UTXO snapshot; callers
    /// must run it before `apply` removes spent prevouts.
    pub fn silent_payment_tweaks(
        &self,
        headers: &chain::headers::HeaderChain,
        block: &chain::Block,
        height: u32,
    ) -> Result<Vec<wallet_state::private_worker::VerifiedSilentPaymentTweak>> {
        let read = db(self.inner.begin_read())?;
        let snapshot = Snapshot(db(read.open_table(COINS))?);
        wallet_state::private_worker::tweaks_for_validated_block(block, height, headers, &snapshot)
            .map_err(Into::into)
    }

    pub(super) fn apply_on_chain(
        &mut self,
        headers: &chain::headers::HeaderChain,
        block: &chain::Block,
    ) -> Result<()> {
        let height = self.anchor.height.checked_add(1).ok_or(Error::Limit)?;
        let next = Anchor {
            height,
            hash: headers
                .at_height(height)
                .ok_or(Error::Fork)?
                .hash
                .to_string(),
        };
        if next.hash != block.hash().to_string()
            || self.anchor.digest()? != block.header.previous_block
        {
            return Err(Error::Fork);
        }
        let read = db(self.inner.begin_read())?;
        let snapshot = Snapshot(db(read.open_table(COINS))?);
        let context = ConsensusContext::from_validated_header_chain(block, height, headers)
            .map_err(|_| Error::Proof)?;
        let parent_mtp = context.parent_mtp();
        let delta = validate_block(block, &context, &snapshot).map_err(|_| Error::Proof)?;
        let mut expected = 0u64;
        for (_, c) in delta.creates() {
            expected = expected.saturating_add((c.script_pubkey.len() + 128) as u64);
        }
        if height.is_multiple_of(64) || expected > 500_000 || height <= 2 {
            budget(
                &self.root,
                expected.saturating_mul(2).saturating_add(4 * 1024 * 1024),
                false,
            )?;
        }
        drop(snapshot);
        drop(read);
        let transaction = db(self.inner.begin_write())?;
        {
            let mut coins = db(transaction.open_table(COINS))?;
            for spend in delta.spends() {
                // An absent entry may be a same-block creation, already
                // eliminated by the validated delta.
                db(coins.remove(key(spend).as_slice()))?;
            }
            let (_, creates) = delta.into_parts();
            for (op, c) in creates {
                let coin = Coin {
                    outpoint: op,
                    output: chain::TxOutput {
                        value_sats: c.value_sats,
                        script_pubkey: c.script_pubkey,
                    },
                    height: c.creation_height,
                    previous_mtp: parent_mtp,
                    coinbase: c.is_coinbase,
                };
                let value = coin.value()?;
                if db(coins.insert(coin.key().as_slice(), value.as_slice()))?.is_some() {
                    return Err(Error::Proof);
                }
            }
        }
        set_anchor(&transaction, &next)?;
        db(transaction.commit())?;
        self.anchor = next;
        Ok(())
    }

    pub(super) fn finish_rebuild(self, candidate: &chain::headers::HeaderChain) -> Result<PathBuf> {
        if !self.rebuilding
            || candidate
                .at_height(self.anchor.height)
                .is_none_or(|entry| entry.hash.to_string() != self.anchor.hash)
            || self.anchor
                != (Anchor {
                    height: candidate.tip().height,
                    hash: candidate.tip().hash.to_string(),
                })
            || self.path.file_name().is_none_or(|name| name != REBUILD_DB)
        {
            return Err(Error::Fork);
        }
        File::open(&self.path)?.sync_all()?;
        let path = self.path.clone();
        drop(self);
        Ok(path)
    }
    /// Rebuild spendable outputs after restoring a signed state or a process
    /// interruption between committing a block and publishing wallet events.
    pub fn matches(&self, watch: &Watch) -> Result<Vec<Delta>> {
        let read = db(self.inner.begin_read())?;
        let coins = db(read.open_table(COINS))?;
        let mut by_tx = BTreeMap::<(u32, String), Delta>::new();
        for pair in db(coins.iter())? {
            let (k, v) = db(pair)?;
            let coin = Coin::parse(
                k.value().try_into().map_err(|_| Error::Database)?,
                v.value(),
            )?;
            let script_hex = hex::encode(coin.output.script_pubkey);
            if let Some(&path) = watch.scripts.get(&script_hex) {
                let txid = coin.outpoint.txid.to_string();
                by_tx
                    .entry((coin.height, txid.clone()))
                    .or_insert_with(|| Delta {
                        txid,
                        height: coin.height,
                        coinbase: coin.coinbase,
                        received: vec![],
                        spent: vec![],
                    })
                    .received
                    .push(Observation {
                        vout: coin.outpoint.vout,
                        value: coin.output.value_sats,
                        path,
                        script_hex,
                        notification: false,
                    });
                if by_tx.len() > wallet_state::ledger::MAX_EVENTS {
                    return Err(Error::Limit);
                }
            }
        }
        Ok(by_tx.into_values().collect())
    }
    pub fn export(&self, out: impl Write) -> Result<bootstrap::CoinFile> {
        let read = db(self.inner.begin_read())?;
        let coins = db(read.open_table(COINS))?;
        let mut encoder = Encoder::new(out, self.anchor.height)?;
        for pair in db(coins.iter())? {
            let (k, v) = db(pair)?;
            let coin = Coin::parse(
                k.value().try_into().map_err(|_| Error::Database)?,
                v.value(),
            )?;
            encoder.push(&coin)?;
        }
        Ok(encoder.finish()?)
    }
}

#[cfg(all(test, feature = "regtest"))]
pub(super) fn test_rebuild_state_at(
    history: &History,
    candidate: &chain::headers::HeaderChain,
) -> Result<PathBuf> {
    let path = history.dir.join(REBUILD_DB);
    let inner = new_db(&path)?;
    let transaction = db(inner.begin_write())?;
    db(transaction.open_table(COINS))?;
    set_anchor(
        &transaction,
        &Anchor {
            height: candidate.tip().height,
            hash: candidate.tip().hash.to_string(),
        },
    )?;
    db(transaction.commit())?;
    drop(inner);
    File::open(&path)?.sync_all()?;
    Ok(path)
}

/// Incoming rows are written to an independent staging database in bounded
/// transactions. Never expose it at the canonical path before EOF and digest
/// verification. A re-import may not replace a more advanced chainstate.
pub fn import_coins(session: &Session, input: impl Read) -> Result<()> {
    let root = session.root();
    let _worker = files::exclusive(&root.join("worker.lck"))?;
    let watch = session.watch()?;
    import_for_watch(root, &watch, input)
}
/// Caller holds the exclusive worker lock. The public watch plan selects
/// only a previously accepted checkpoint and never changes that trust anchor.
pub(super) fn import_for_watch(root: &Path, watch: &Watch, input: impl Read) -> Result<()> {
    let history = History::load(root, watch)?;
    let cp = history.checkpoint.as_ref().ok_or(Error::NeedCoins)?;
    let expected = cp.commitments().coins.ok_or(Error::NeedCoins)?;
    if watch.after.height != cp.height() || watch.sequence != 0 {
        return Err(Error::Stale);
    }
    let temp = history.dir.join("import.part");
    let dest = history.dir.join("pruned.redb");
    if dest.try_exists()? {
        return Err(Error::Stale);
    }
    if temp.try_exists()? {
        fs::remove_file(&temp)?;
    }
    budget(root, expected.length.saturating_add(8 * 1024 * 1024), true)?;
    let result = (|| -> Result<()> {
        let staging = new_db(&temp)?;
        let mut rows = Vec::<Coin>::new();
        let mut bytes = 0usize;
        let flush = |rows: &mut Vec<Coin>| -> Result<()> {
            let tx = db(staging.begin_write())?;
            {
                let mut table = db(tx.open_table(COINS))?;
                for coin in rows.drain(..) {
                    if db(table.insert(coin.key().as_slice(), coin.value()?.as_slice()))?.is_some()
                    {
                        return Err(Error::Proof);
                    }
                }
            }
            db(tx.commit())?;
            budget(root, 4 << 20, true)
        };
        expected.stage(BufReader::new(input), cp.height(), |coin| {
            bytes += coin.output.script_pubkey.len() + 128;
            rows.push(coin);
            if bytes >= 4 * 1024 * 1024 {
                flush(&mut rows).map_err(|_| bootstrap::Error::Coins)?;
                bytes = 0;
            }
            Ok(())
        })?;
        flush(&mut rows)?;
        let tx = db(staging.begin_write())?;
        set_anchor(&tx, &watch.after)?;
        db(tx.commit())?;
        drop(staging);
        budget(root, 0, false)?;
        fs::rename(&temp, &dest)?;
        File::open(&history.dir)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

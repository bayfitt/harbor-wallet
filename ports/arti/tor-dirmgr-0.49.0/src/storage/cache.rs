//! Harbor's Rust implementation of Arti's directory store.
//!
//! Files hold public Tor directory documents, never wallet data. redb provides
//! atomic multi-table commits. Its SingleWriter mode lets a read-only client
//! follow the writer's commits. The Arti lock still elects one downloader.
//! Keep the manager's independent consensus and certificate validation intact.
#![forbid(unsafe_code)]
use super::*;
use crate::err::ReadOnlyStorageError;
use fslock_guard::LockFileGuard;
use redb::{
    ConcurrencyMode, Database, ReadOnlyDatabase, ReadTransaction, ReadableDatabase, ReadableTable,
    TableDefinition, WriteTransaction,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::OpenOptions,
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::UNIX_EPOCH,
};
use tor_netdoc::doc::netstatus::Lifetime;

// Tables use separate domains so that updating "last listed" does not
// rewrite the directory document or re-encode a consensus.
const DOCS: TableDefinition<&str, &str> = TableDefinition::new("document-v1");
const DATES: TableDefinition<&str, (u64, u64)> = TableDefinition::new("times-v1");
const CONS: TableDefinition<&str, &str> = TableDefinition::new("consensus-metadata-v1");
const STATUS: &str = "protocol-v1";
const DB_FILE: &str = "dir-v1.redb";
const LOCK: &str = "dir-v1.lock";
const MAX_DOCUMENT: usize = 16 * 1024 * 1024;

fn cache_err(e: impl std::error::Error + Send + Sync + 'static) -> Error {
    Error::CacheFile {
        action: "accessing",
        fname: PathBuf::from(DB_FILE),
        error: Arc::new(io::Error::other(e)),
    }
}
fn invalid() -> Error {
    Error::CacheCorruption("invalid directory cache record")
}
fn json_err(e: serde_json::Error) -> Error {
    Error::BadJsonInCache(Arc::new(e))
}
fn timestamp(when: SystemTime) -> Result<u64> {
    when.duration_since(UNIX_EPOCH)
        .map_err(|_| invalid())
        .map(|d| d.as_secs())
}
#[cfg(feature = "bridge-client")]
fn system(t: u64) -> Result<SystemTime> {
    UNIX_EPOCH
        .checked_add(std::time::Duration::from_secs(t))
        .ok_or_else(invalid)
}
fn bounded(s: &str) -> Result<&str> {
    if s.len() > MAX_DOCUMENT {
        Err(invalid())
    } else {
        Ok(s)
    }
}
fn auth_key(k: &AuthCertKeyIds) -> String {
    format!(
        "a{}{}",
        hex::encode(k.id_fingerprint.as_bytes()),
        hex::encode(k.sk_fingerprint.as_bytes())
    )
}
fn cons_key(meta: &ConsensusMeta) -> String {
    format!("c{}", hex::encode(meta.sha3_256_of_whole()))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    flavor: String,
    pending: bool,
    start: SystemTime,
    fresh: SystemTime,
    end: SystemTime,
    signed: [u8; 32],
    whole: [u8; 32],
}
impl Entry {
    fn new(c: &ConsensusMeta, flavor: ConsensusFlavor, pending: bool) -> Self {
        let lt = c.lifetime();
        Self {
            flavor: flavor.name().into(),
            pending,
            start: lt.valid_after(),
            fresh: lt.fresh_until(),
            end: lt.valid_until(),
            signed: *c.sha3_256_of_signed(),
            whole: *c.sha3_256_of_whole(),
        }
    }
    fn meta(&self) -> Result<ConsensusMeta> {
        let lifetime = Lifetime::new(self.start, self.fresh, self.end).map_err(|_| invalid())?;
        Ok(ConsensusMeta::new(lifetime, self.signed, self.whole))
    }
}

enum Connection {
    Reader(ReadOnlyDatabase),
    Writer(Database),
}
pub(crate) struct RedbStore {
    // Drop the database before releasing the directory lock.
    db: Connection,
    lock: Option<LockFileGuard>,
    dir: fs_mistrust::CheckedDir,
}
impl RedbStore {
    pub(crate) fn from_path_and_mistrust<P: AsRef<Path>>(
        root: P,
        mistrust: &fs_mistrust::Mistrust,
        readonly: bool,
    ) -> Result<Self> {
        let check = mistrust.verifier().permit_readable().check_content();
        let dir = if readonly {
            check.secure_dir(root)?
        } else {
            check.make_secure_dir(root)?
        };
        for name in [DB_FILE, LOCK] {
            match mistrust
                .verifier()
                .permit_readable()
                .require_file()
                .check(dir.join(name)?)
            {
                Ok(()) | Err(fs_mistrust::Error::NotFound(_)) => (),
                Err(e) => return Err(e.into()),
            }
        }
        let lock = if readonly {
            None
        } else {
            LockFileGuard::try_lock(dir.join(LOCK)?).map_err(Error::from_lockfile)?
        };
        let db = Self::open(&dir, lock.is_some())?;
        Ok(Self { db, dir, lock })
    }
    fn open(dir: &fs_mistrust::CheckedDir, writer: bool) -> Result<Connection> {
        let path = dir.join(DB_FILE)?;
        let mut builder = Database::builder();
        // redb's shared-cache modes need byte-range locks, which its Android
        // backend does not implement. One phone sync worker owns the cache.
        let concurrency = if cfg!(target_os = "android") {
            ConcurrencyMode::ExclusiveWriter
        } else {
            ConcurrencyMode::SingleWriter
        };
        builder
            .set_cache_size(6 * 1024 * 1024)
            .set_concurrency_mode(concurrency);
        if !writer {
            if !path.try_exists().map_err(cache_err)? {
                return Err(ReadOnlyStorageError::NoDatabase.into());
            }
            return Ok(Connection::Reader(
                builder.open_read_only(path).map_err(cache_err)?,
            ));
        }
        // Create with fs-mistrust's restrictive file options even if the
        // caller has a permissive umask. The directory was verified above.
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        drop(dir.open(DB_FILE, &options)?);
        let db = builder.create(path).map_err(cache_err)?;
        let tx = db.begin_write().map_err(cache_err)?;
        tx.open_table(DOCS).map_err(cache_err)?;
        tx.open_table(DATES).map_err(cache_err)?;
        tx.open_table(CONS).map_err(cache_err)?;
        tx.commit().map_err(cache_err)?;
        Ok(Connection::Writer(db))
    }
    fn read(&self) -> Result<ReadTransaction> {
        match &self.db {
            Connection::Reader(db) => db.begin_read().map_err(cache_err),
            Connection::Writer(db) => db.begin_read().map_err(cache_err),
        }
    }
    fn write(&self) -> Result<WriteTransaction> {
        match &self.db {
            Connection::Writer(db) => db.begin_write().map_err(cache_err),
            Connection::Reader(_) => Err(Error::LockFile(Arc::new(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "read-only directory cache",
            )))),
        }
    }
    fn entry(&self, filter: impl Fn(&Entry) -> bool) -> Result<Option<Entry>> {
        let tx = self.read()?;
        let table = tx.open_table(CONS).map_err(cache_err)?;
        let mut winner: Option<Entry> = None;
        for row in table.iter().map_err(cache_err)? {
            let (k, v) = row.map_err(cache_err)?;
            if v.value().len() > 4096 {
                return Err(invalid());
            }
            let entry: Entry = serde_json::from_str(v.value()).map_err(json_err)?;
            if k.value() != cons_key(&entry.meta()?) {
                return Err(invalid());
            }
            if filter(&entry) && winner.as_ref().is_none_or(|w| w.end < entry.end) {
                winner = Some(entry);
            }
        }
        Ok(winner)
    }
    fn doc(&self, meta: &ConsensusMeta) -> Result<InputString> {
        let tx = self.read()?;
        let docs = tx.open_table(DOCS).map_err(cache_err)?;
        let text = docs
            .get(cons_key(meta).as_str())
            .map_err(cache_err)?
            .ok_or_else(invalid)?;
        let text = bounded(text.value())?;
        let digest = ConsensusMeta::from_text_and_lifetime(text, "", meta.lifetime().clone());
        if meta.sha3_256_of_whole() != digest.sha3_256_of_whole() {
            return Err(invalid());
        }
        Ok(InputString::Utf8(text.to_owned()))
    }
    fn get_many<K: Copy + Eq + std::hash::Hash>(
        &self,
        keys: &[K],
        name: impl Fn(&K) -> String,
    ) -> Result<HashMap<K, String>> {
        let tx = self.read()?;
        let table = tx.open_table(DOCS).map_err(cache_err)?;
        let mut found = HashMap::new();
        for id in keys {
            if let Some(v) = table.get(name(id).as_str()).map_err(cache_err)? {
                found.insert(*id, bounded(v.value())?.to_owned());
            }
        }
        Ok(found)
    }
    fn put_many<'a>(
        &self,
        entries: impl IntoIterator<Item = (String, &'a str, SystemTime, SystemTime)>,
    ) -> Result<()> {
        let tx = self.write()?;
        {
            let mut docs = tx.open_table(DOCS).map_err(cache_err)?;
            let mut times = tx.open_table(DATES).map_err(cache_err)?;
            for (key, text, first, last) in entries {
                docs.insert(key.as_str(), bounded(text)?)
                    .map_err(cache_err)?;
                times
                    .insert(key.as_str(), (timestamp(first)?, timestamp(last)?))
                    .map_err(cache_err)?;
            }
        }
        tx.commit().map_err(cache_err)
    }
    fn remove(tx: &WriteTransaction, key: &str) -> Result<()> {
        tx.open_table(DATES)
            .map_err(cache_err)?
            .remove(key)
            .map_err(cache_err)?;
        tx.open_table(DOCS)
            .map_err(cache_err)?
            .remove(key)
            .map_err(cache_err)?;
        if key.starts_with('c') {
            tx.open_table(CONS)
                .map_err(cache_err)?
                .remove(key)
                .map_err(cache_err)?;
        }
        Ok(())
    }
}

impl Store for RedbStore {
    fn is_readonly(&self) -> bool {
        self.lock.is_none()
    }
    fn upgrade_to_readwrite(&mut self) -> Result<bool> {
        if self.is_readonly() {
            let Some(lock) =
                LockFileGuard::try_lock(self.dir.join(LOCK)?).map_err(Error::from_lockfile)?
            else {
                return Ok(false);
            };
            self.db = Self::open(&self.dir, true)?;
            self.lock = Some(lock);
        }
        Ok(true)
    }
    fn expire_all(&mut self, cfg: &ExpirationConfig) -> Result<()> {
        if self.is_readonly() {
            return Ok(());
        }
        let now = timestamp(SystemTime::now())?;
        let cutoff = |lag: Duration| now.saturating_sub(lag.whole_seconds().max(0) as u64);
        let tx = self.write()?;
        let mut discard = Vec::new();
        {
            let dates = tx.open_table(DATES).map_err(cache_err)?;
            for row in dates.iter().map_err(cache_err)? {
                let (key, val) = row.map_err(cache_err)?;
                let (first, last) = val.value();
                let expired = match key.value().as_bytes().first() {
                    Some(b'c') => last < cutoff(cfg.consensuses),
                    Some(b'a') => last < cutoff(cfg.authcerts),
                    Some(b'r') => last < cutoff(cfg.router_descs),
                    Some(b'm') => last < cutoff(cfg.microdescs),
                    Some(b'b') => last < now || first > now,
                    _ => return Err(invalid()),
                };
                if expired {
                    discard.push(key.value().to_owned())
                }
            }
        }
        for k in discard {
            Self::remove(&tx, &k)?;
        }
        tx.commit().map_err(cache_err)
    }
    fn latest_consensus(
        &self,
        flavor: ConsensusFlavor,
        pending: Option<bool>,
    ) -> Result<Option<InputString>> {
        self.entry(|e| e.flavor == flavor.name() && pending.is_none_or(|p| p == e.pending))?
            .map(|e| self.doc(&e.meta()?))
            .transpose()
    }
    fn latest_consensus_meta(&self, flavor: ConsensusFlavor) -> Result<Option<ConsensusMeta>> {
        self.entry(|e| e.flavor == flavor.name() && !e.pending)?
            .map(|e| e.meta())
            .transpose()
    }
    #[cfg(test)]
    fn consensus_by_meta(&self, meta: &ConsensusMeta) -> Result<InputString> {
        self.doc(meta)
    }
    fn consensus_by_sha3_digest_of_signed_part(
        &self,
        d: &[u8; 32],
    ) -> Result<Option<(InputString, ConsensusMeta)>> {
        self.entry(|e| e.signed == *d)?
            .map(|e| {
                let meta = e.meta()?;
                Ok((self.doc(&meta)?, meta))
            })
            .transpose()
    }
    fn store_consensus(
        &mut self,
        meta: &ConsensusMeta,
        flavor: ConsensusFlavor,
        pending: bool,
        contents: &str,
    ) -> Result<()> {
        let key = cons_key(meta);
        let text = bounded(contents)?;
        let digest = ConsensusMeta::from_text_and_lifetime(text, "", meta.lifetime().clone());
        if meta.sha3_256_of_whole() != digest.sha3_256_of_whole() {
            return Err(invalid());
        }
        let info = Entry::new(meta, flavor, pending);
        let value = serde_json::to_string(&info).map_err(json_err)?;
        let tx = self.write()?;
        tx.open_table(CONS)
            .map_err(cache_err)?
            .insert(key.as_str(), value.as_str())
            .map_err(cache_err)?;
        tx.open_table(DOCS)
            .map_err(cache_err)?
            .insert(key.as_str(), text)
            .map_err(cache_err)?;
        tx.open_table(DATES)
            .map_err(cache_err)?
            .insert(key.as_str(), (timestamp(info.start)?, timestamp(info.end)?))
            .map_err(cache_err)?;
        tx.commit().map_err(cache_err)
    }
    fn mark_consensus_usable(&mut self, meta: &ConsensusMeta) -> Result<()> {
        let key = cons_key(meta);
        let tx = self.write()?;
        {
            let mut table = tx.open_table(CONS).map_err(cache_err)?;
            let mut info: Entry = {
                let row = table
                    .get(key.as_str())
                    .map_err(cache_err)?
                    .ok_or_else(invalid)?;
                serde_json::from_str(row.value()).map_err(json_err)?
            };
            if info.whole != *meta.sha3_256_of_whole() || info.signed != *meta.sha3_256_of_signed()
            {
                return Err(invalid());
            }
            info.pending = false;
            let value = serde_json::to_string(&info).map_err(json_err)?;
            table
                .insert(key.as_str(), value.as_str())
                .map_err(cache_err)?;
        }
        tx.commit().map_err(cache_err)
    }
    fn delete_consensus(&mut self, meta: &ConsensusMeta) -> Result<()> {
        let tx = self.write()?;
        Self::remove(&tx, &cons_key(meta))?;
        tx.commit().map_err(cache_err)
    }
    fn authcerts(&self, certs: &[AuthCertKeyIds]) -> Result<HashMap<AuthCertKeyIds, String>> {
        self.get_many(certs, auth_key)
    }
    fn store_authcerts(&mut self, certs: &[(AuthCertMeta, &str)]) -> Result<()> {
        self.put_many(
            certs
                .iter()
                .map(|(m, s)| (auth_key(m.key_ids()), *s, m.published(), m.expires())),
        )
    }
    fn microdescs(&self, digests: &[MdDigest]) -> Result<HashMap<MdDigest, String>> {
        self.get_many(digests, |d| format!("m{}", hex::encode(d)))
    }
    fn store_microdescs(&mut self, digests: &[(&str, &MdDigest)], when: SystemTime) -> Result<()> {
        self.put_many(
            digests
                .iter()
                .map(|(s, d)| (format!("m{}", hex::encode(d)), *s, when, when)),
        )
    }
    fn update_microdescs_listed(&mut self, digests: &[MdDigest], when: SystemTime) -> Result<()> {
        let tx = self.write()?;
        let updated = timestamp(when)?;
        {
            let mut times = tx.open_table(DATES).map_err(cache_err)?;
            for id in digests {
                let k = format!("m{}", hex::encode(id));
                let current = times.get(k.as_str()).map_err(cache_err)?.map(|v| v.value());
                if let Some((first, last)) = current
                    && last < updated
                {
                    times
                        .insert(k.as_str(), (first, updated))
                        .map_err(cache_err)?;
                }
            }
        }
        tx.commit().map_err(cache_err)
    }
    #[cfg(feature = "routerdesc")]
    fn routerdescs(&self, digests: &[RdDigest]) -> Result<HashMap<RdDigest, String>> {
        self.get_many(digests, |d| format!("r{}", hex::encode(d)))
    }
    #[cfg(feature = "routerdesc")]
    fn store_routerdescs(&mut self, digests: &[(&str, SystemTime, &RdDigest)]) -> Result<()> {
        self.put_many(
            digests
                .iter()
                .map(|(s, t, d)| (format!("r{}", hex::encode(d)), *s, *t, *t)),
        )
    }
    #[cfg(feature = "bridge-client")]
    fn lookup_bridgedesc(&self, b: &BridgeConfig) -> Result<Option<CachedBridgeDescriptor>> {
        let k = format!("b{b}");
        let r = self.read()?;
        let dates = r.open_table(DATES).map_err(cache_err)?;
        let Some(row) = dates.get(k.as_str()).map_err(cache_err)? else {
            return Ok(None);
        };
        let docs = r.open_table(DOCS).map_err(cache_err)?;
        let text = docs
            .get(k.as_str())
            .map_err(cache_err)?
            .ok_or_else(invalid)?;
        Ok(Some(CachedBridgeDescriptor {
            fetched: system(row.value().0)?,
            document: bounded(text.value())?.to_owned(),
        }))
    }
    #[cfg(feature = "bridge-client")]
    fn store_bridgedesc(
        &mut self,
        b: &BridgeConfig,
        d: CachedBridgeDescriptor,
        until: SystemTime,
    ) -> Result<()> {
        if self.is_readonly() {
            return Ok(());
        }
        self.put_many([(format!("b{b}"), d.document.as_str(), d.fetched, until)])
    }
    #[cfg(feature = "bridge-client")]
    fn delete_bridgedesc(&mut self, b: &BridgeConfig) -> Result<()> {
        if self.is_readonly() {
            return Ok(());
        }
        let tx = self.write()?;
        Self::remove(&tx, &format!("b{b}"))?;
        tx.commit().map_err(cache_err)
    }
    fn update_protocol_recommendations(
        &mut self,
        valid_after: SystemTime,
        protocols: &ProtoStatuses,
    ) -> Result<()> {
        let s = serde_json::to_string(&(valid_after, protocols)).map_err(json_err)?;
        let tx = self.write()?;
        tx.open_table(DOCS)
            .map_err(cache_err)?
            .insert(STATUS, bounded(&s)?)
            .map_err(cache_err)?;
        tx.commit().map_err(cache_err)
    }
    fn cached_protocol_recommendations(&self) -> Result<Option<(SystemTime, ProtoStatuses)>> {
        let r = self.read()?;
        let t = r.open_table(DOCS).map_err(cache_err)?;
        t.get(STATUS)
            .map_err(cache_err)?
            .map(|v| serde_json::from_str(bounded(v.value())?).map_err(json_err))
            .transpose()
    }
}
#[cfg(test)]
mod redb_tests {
    use super::*;
    const FLAVOR: ConsensusFlavor = ConsensusFlavor::Microdesc;
    fn open(dir: &tempfile::TempDir, readonly: bool) -> Result<RedbStore> {
        // Use only a private, ephemeral fixture directory.
        RedbStore::from_path_and_mistrust(
            dir.path(),
            &fs_mistrust::Mistrust::new_dangerously_trust_everyone(),
            readonly,
        )
    }
    fn metadata(start: SystemTime) -> ConsensusMeta {
        let lifetime = Lifetime::new(
            start,
            start + std::time::Duration::from_secs(3600),
            start + std::time::Duration::from_secs(10800),
        )
        .unwrap();
        ConsensusMeta::from_text_and_lifetime("signed", " part", lifetime)
    }
    #[test]
    fn pending_documents_are_distinct_and_digest_checked() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = open(&dir, false).unwrap();
        let meta = metadata(SystemTime::now());
        assert!(db.store_consensus(&meta, FLAVOR, true, "bad").is_err());
        assert!(db.latest_consensus(FLAVOR, None).unwrap().is_none());
        db.store_consensus(&meta, FLAVOR, true, "signed part")
            .unwrap();
        assert!(db.latest_consensus_meta(FLAVOR).unwrap().is_none());
        assert_eq!(
            db.latest_consensus(FLAVOR, Some(true))
                .unwrap()
                .unwrap()
                .as_str()
                .unwrap(),
            "signed part"
        );
        db.mark_consensus_usable(&meta).unwrap();
        assert!(db.latest_consensus(FLAVOR, Some(true)).unwrap().is_none());
        let found = db.latest_consensus_meta(FLAVOR).unwrap().unwrap();
        assert_eq!(found.sha3_256_of_whole(), meta.sha3_256_of_whole());
        assert_eq!(
            db.consensus_by_meta(&found).unwrap().as_str().unwrap(),
            "signed part"
        );
        assert!(
            db.consensus_by_sha3_digest_of_signed_part(meta.sha3_256_of_signed())
                .unwrap()
                .is_some()
        );
        assert!(
            db.consensus_by_sha3_digest_of_signed_part(&[0; 32])
                .unwrap()
                .is_none()
        );
        let tx = db.write().unwrap();
        tx.open_table(DOCS)
            .unwrap()
            .insert(cons_key(&meta).as_str(), "tampered")
            .unwrap();
        tx.commit().unwrap();
        assert!(db.consensus_by_meta(&found).is_err());
        db.delete_consensus(&meta).unwrap();
        assert!(db.latest_consensus(FLAVOR, None).unwrap().is_none());
    }
    #[test]
    fn reader_can_follow_commits_and_take_over_after_writer_drops() {
        let dir = tempfile::tempdir().unwrap();
        assert!(open(&dir, true).is_err());
        let mut writer = open(&dir, false).unwrap();
        let mut reader = open(&dir, true).unwrap();
        assert!(!writer.is_readonly() && reader.is_readonly());
        assert!(!reader.upgrade_to_readwrite().unwrap());
        let now = SystemTime::now();
        let proto = ProtoStatuses::default();
        assert!(reader.update_protocol_recommendations(now, &proto).is_err());
        writer.update_protocol_recommendations(now, &proto).unwrap();
        assert_eq!(
            reader.cached_protocol_recommendations().unwrap(),
            Some((now, proto))
        );
        drop(writer);
        assert!(reader.upgrade_to_readwrite().unwrap());
        assert!(!reader.is_readonly());
        let id = [1; 32];
        reader.store_microdescs(&[("disk", &id)], now).unwrap();
        drop(reader);
        assert_eq!(
            open(&dir, true).unwrap().microdescs(&[id]).unwrap()[&id],
            "disk"
        );
    }
    #[test]
    fn relisted_descriptors_survive_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = open(&dir, false).unwrap();
        let (one, two) = ([1; 32], [2; 32]);
        db.store_microdescs(&[("old", &one), ("used", &two)], UNIX_EPOCH)
            .unwrap();
        db.update_microdescs_listed(&[two], SystemTime::now())
            .unwrap();
        db.update_microdescs_listed(&[two], UNIX_EPOCH).unwrap();
        let old = metadata(UNIX_EPOCH);
        db.store_consensus(&old, FLAVOR, false, "signed part")
            .unwrap();
        db.expire_all(&EXPIRATION_DEFAULTS).unwrap();
        assert!(db.latest_consensus_meta(FLAVOR).unwrap().is_none());
        let found = db.microdescs(&[one, two]).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[&two], "used");
    }
}

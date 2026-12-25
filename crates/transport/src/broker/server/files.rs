//! Public data only. No caller-supplied path. Hold a directory descriptor
//! across requests and reject path substitution or non-regular files.
use super::*;
use harbor_control::archive::Query;
use k256::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};
use rustix::fs::{Mode, OFlags, open, openat};
use std::{
    fs::{DirBuilder, File},
    os::unix::fs::{DirBuilderExt, FileExt, MetadataExt},
    path::Path,
    sync::RwLock,
};

#[derive(Default, Clone)]
pub(super) struct Files {
    root: Option<Arc<File>>,
    enrolled: Arc<RwLock<BTreeMap<String, VerifyingKey>>>,
}

impl Files {
    pub fn open(root: &Path) -> io::Result<Self> {
        if let Err(e) = DirBuilder::new().mode(0o700).create(root)
            && e.kind() != io::ErrorKind::AlreadyExists
        {
            return Err(e);
        }
        let dir = File::from(open(
            root,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        if dir.metadata()?.mode() & 0o022 != 0 {
            return Err(denied());
        }
        Ok(Self {
            root: Some(Arc::new(dir)),
            ..Self::default()
        })
    }

    pub fn enrolled(&self, tenant: &str, key: &str) -> io::Result<()> {
        let mut sec1 = [0; 33];
        hex::decode_to_slice(key, &mut sec1).map_err(|_| denied())?;
        let public = VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| denied())?;
        let mut bindings = self.enrolled.write().map_err(|_| denied())?;
        if bindings
            .get(tenant)
            .is_some_and(|current| current != &public)
        {
            return Err(denied());
        }
        bindings.insert(tenant.to_owned(), public);
        Ok(())
    }

    pub fn remove(&self, tenant: &str) {
        if let Ok(mut bindings) = self.enrolled.write() {
            bindings.remove(tenant);
        }
    }
    pub async fn read(&self, access: &Access, request: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        let query = Query::decode(request)?;
        let public = *self
            .enrolled
            .read()
            .map_err(|_| denied())?
            .get(&access.member.tenant)
            .ok_or_else(denied)?;
        query
            .authorize(&access.member, lan::seconds()?, |digest, sig| {
                let Ok(signature) = Signature::from_slice(&sig) else {
                    return false;
                };
                signature.normalize_s() == signature
                    && public.verify_prehash(&digest, &signature).is_ok()
            })
            .map_err(|_| denied())?;
        let dir = self.root.clone().ok_or_else(denied)?;
        tokio::task::spawn_blocking(move || read_file(&dir, &query))
            .await
            .map_err(|_| denied())?
    }
}
fn read_file(dir: &File, q: &Query) -> io::Result<Zeroizing<Vec<u8>>> {
    let file = File::from(openat(
        dir,
        q.asset.file_name(),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )?);
    let meta = file.metadata()?;
    let len = meta.len();
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.mode() & 0o022 != 0
        || meta.uid() != dir.metadata()?.uid()
        || !q.asset.length_ok(len)
        || q.offset >= len
    {
        return Err(denied());
    }
    let count = (len - q.offset).min(u64::from(q.count)) as usize;
    let mut out = Zeroizing::new(vec![0; 16 + count]);
    out[..8].copy_from_slice(&len.to_be_bytes());
    out[8..16].copy_from_slice(&q.offset.to_be_bytes());
    file.read_exact_at(&mut out[16..], q.offset)?;
    let after = file.metadata()?;
    if after.len() != len || after.modified()? != meta.modified()? {
        return Err(denied());
    }
    Ok(out)
}

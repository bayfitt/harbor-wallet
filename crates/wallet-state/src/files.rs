//! One-directory atomic writes. A successful write is durable before the
//! caller exposes a fresh address, signature or imported checkpoint.
use super::{Error, Result};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
};

pub fn read(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut data)?;
    if data.len() > limit {
        return Err(Error::Size);
    }
    Ok(data)
}
pub fn json<T: DeserializeOwned>(path: &Path, limit: usize) -> Result<T> {
    serde_json::from_slice(&read(path, limit)?).map_err(|_| Error::Corrupt)
}
pub fn save(path: &Path, content: &impl Serialize) -> Result<()> {
    atomic(
        path,
        &serde_json::to_vec(content).map_err(|_| Error::Corrupt)?,
        true,
    )
}
pub fn atomic(path: &Path, bytes: &[u8], replace: bool) -> Result<()> {
    let parent = path.parent().ok_or(Error::Corrupt)?;
    fs::create_dir_all(parent)?;
    let temp = parent.join(format!(
        ".stage-{:016x}",
        getrandom::u64().map_err(|_| Error::Entropy)?
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&temp)?;
    let outcome = (|| -> Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        if replace {
            fs::rename(&temp, path)?;
        } else {
            // Android's app sandbox denies link(2) in app_data_file.
            // Publish a completed inode atomically without overwriting a
            // competing writer. A check-then-rename sequence would race.
            #[cfg(any(target_os = "android", target_os = "linux"))]
            {
                use rustix::fs::{CWD, RenameFlags, renameat_with};
                renameat_with(CWD, &temp, CWD, path, RenameFlags::NOREPLACE).map_err(|e| {
                    if e == rustix::io::Errno::EXIST {
                        Error::Exists
                    } else {
                        Error::Storage(e.into())
                    }
                })?;
            }
            #[cfg(not(any(target_os = "android", target_os = "linux")))]
            {
                fs::hard_link(&temp, path).map_err(|e| {
                    if e.kind() == std::io::ErrorKind::AlreadyExists {
                        Error::Exists
                    } else {
                        e.into()
                    }
                })?;
                fs::remove_file(&temp)?;
            }
        }
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if outcome.is_err() {
        let _ = fs::remove_file(temp);
    }
    outcome
}
pub fn exclusive(path: &Path) -> Result<File> {
    let file = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    file.try_lock().map_err(|_| Error::Busy)?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn concurrent_new_wallet_publication_never_replaces_the_first() {
        let root = tempfile::tempdir().unwrap();
        let wallet = root.path().join("wallet");
        let threads: Vec<_> = (0..8u8)
            .map(|i| {
                let path = wallet.clone();
                std::thread::spawn(move || match atomic(&path, &[i; 4096], false) {
                    Ok(()) => Some(i),
                    Err(Error::Exists) => None,
                    Err(e) => panic!("atomic publication failed {e}"),
                })
            })
            .collect();
        let winners: Vec<_> = threads
            .into_iter()
            .filter_map(|t| t.join().unwrap())
            .collect();
        assert_eq!(winners.len(), 1);
        assert_eq!(read(&wallet, 4096).unwrap(), [winners[0]; 4096]);
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
        atomic(&wallet, b"next", true).unwrap();
        assert_eq!(read(&wallet, 4).unwrap(), b"next");
    }
}

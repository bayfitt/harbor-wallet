//! Optional, operator-created service endpoints. Kept next to the companion
//! master, never under public-chain. No directory enumeration, no DNS names,
//! no UPnP, no configuration changes outside this directory.
use super::*;
use rustix::fs::{Mode as FsMode, OFlags, open, openat};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::Path,
};
const SETTINGS: &str = "app-routes.json";
const KEY: &str = "app-i2p.key";
fn folder(path: &Path) -> io::Result<File> {
    let dir = File::from(open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        FsMode::empty(),
    )?);
    if dir.metadata()?.mode() & 0o077 != 0 {
        return Err(denied());
    }
    Ok(dir)
}
fn read(dir: &File, name: &str) -> io::Result<Zeroizing<Vec<u8>>> {
    let f = File::from(openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        FsMode::empty(),
    )?);
    let m = f.metadata()?;
    if !m.is_file()
        || m.mode() & 0o077 != 0
        || m.uid() != dir.metadata()?.uid()
        || m.nlink() != 1
        || m.len() > 4096
    {
        return Err(denied());
    }
    let mut data = Zeroizing::new(Vec::with_capacity(4097));
    f.take(4097).read_to_end(&mut data)?;
    if data.len() as u64 != m.len() {
        return Err(denied());
    }
    Ok(data)
}
fn write(dir: &File, name: &str, data: &[u8]) -> io::Result<()> {
    let mut f = File::from(openat(
        dir,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        FsMode::from_bits_truncate(0o600),
    )?);
    f.write_all(data)?;
    f.sync_all()?;
    dir.sync_all()
}
pub(super) struct Settings {
    pub routes: Routes,
    pub key: Option<Zeroizing<String>>,
}
impl Settings {
    pub(super) fn load(path: &Path) -> io::Result<Option<Self>> {
        let dir = folder(path)?;
        let bytes = match read(&dir, SETTINGS) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            result => result?,
        };
        let routes: Routes = serde_json::from_slice(&bytes).map_err(|_| malformed())?;
        routes.validate()?;
        let key = if let Some(host) = &routes.i2p {
            let secret = load_key(&dir)?;
            if harbor_i2p::service_host(&secret)? != *host {
                return Err(denied());
            }
            Some(secret)
        } else {
            None
        };
        Ok(Some(Self { routes, key }))
    }
}

fn load_key(dir: &File) -> io::Result<Zeroizing<String>> {
    let bytes = read(dir, KEY)?;
    Ok(Zeroizing::new(
        std::str::from_utf8(&bytes)
            .map_err(|_| malformed())?
            .to_owned(),
    ))
}

/// Create a new owner-only advertisement. No listener is started. A second
/// call cannot overwrite a current configuration or rotate the I2P service.
pub fn prepare_routes(
    path: &Path,
    tcp: Option<Ipv4Addr>,
    udp: Option<Ipv4Addr>,
    i2p: bool,
) -> io::Result<()> {
    let dir = folder(path)?;
    let mut routes = Routes {
        clearnet: tcp,
        wireguard: udp,
        i2p: None,
    };
    routes.validate()?;
    if matches!(read(&dir,SETTINGS),Err(e) if e.kind()==io::ErrorKind::NotFound) {
        if i2p {
            routes.i2p = Some(match load_key(&dir) {
                Ok(secret) => harbor_i2p::service_host(&secret)?,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let (host, secret) = harbor_i2p::generate_service()?;
                    write(&dir, KEY, secret.as_bytes())?;
                    host
                }
                Err(e) => return Err(e),
            })
        }
        if routes.empty() {
            return Err(malformed());
        }
        routes.validate()?;
        return write(&dir, SETTINGS, &serde_json::to_vec(&routes)?);
    }
    Err(denied())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    #[test]
    fn advertising_is_opt_in_private_immutable_and_key_bound() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(Settings::load(root).unwrap().is_none());
        assert!(prepare_routes(root, None, None, false).is_err());
        assert!(prepare_routes(root, Some(Ipv4Addr::LOCALHOST), None, true).is_err());
        prepare_routes(root, None, Some(Ipv4Addr::new(9, 9, 9, 9)), true).unwrap();
        assert!(prepare_routes(root, None, None, true).is_err());
        let s = Settings::load(root).unwrap().unwrap();
        let key = s.key.unwrap();
        assert_eq!(
            harbor_i2p::service_host(&key).unwrap(),
            s.routes.i2p.unwrap()
        );
        assert!(
            !std::fs::read_to_string(root.join(SETTINGS))
                .unwrap()
                .contains(&*key)
        );
        let file = root.join(KEY);
        std::fs::write(&file, harbor_i2p::generate_service().unwrap().1.as_bytes()).unwrap();
        assert!(Settings::load(root).is_err());
        std::fs::remove_file(&file).unwrap();
        symlink(root.join(SETTINGS), &file).unwrap();
        assert!(Settings::load(root).is_err());
    }
}

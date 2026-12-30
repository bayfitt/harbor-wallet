//! Safe discovery and switching for the legacy wallet and additional wallets.
//!
//! The legacy wallet remains at the application root. Additional wallets are
//! published as complete, private directories under `profiles/`; this module
//! never moves or removes wallet data.
use crate::{Creation, Error, Result, Session, files};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, Metadata},
    path::{Path, PathBuf},
};

pub const DEFAULT_PROFILE_ID: &str = "default";
const PROFILE_DIR: &str = "profiles";
const PROFILE_FILE: &str = "wallet-profile.json";
const PROFILE_SCHEMA: u32 = 1;
const ACTIVE_FILE: &str = "wallet-selection.json";
const ACTIVE_LOCK: &str = ".wallet-selection.lck";
const PROFILE_LOCK: &str = ".manage.lck";
const MAX_PROFILES: usize = 128;

/// Public, non-secret information suitable for rendering a wallet switcher.
/// `id` is stable for the lifetime of an additional profile. No wallet name,
/// address, descriptor or balance is persisted in this catalog.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WalletProfile {
    pub id: String,
    pub is_default: bool,
}

/// Resolves profile IDs beneath one app-owned storage root.
pub struct WalletProfiles {
    root: PathBuf,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProfileManifest {
    id: String,
    schema: u32,
    network: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ActiveSelection {
    id: String,
    schema: u32,
    network: String,
}

impl WalletProfiles {
    /// `root` is the same app-private directory already used by the legacy
    /// `Session::{create,open}` API.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Lists the legacy default first, followed by validated additional
    /// profiles sorted by ID. Any malformed visible profile fails closed and
    /// is left untouched.
    pub fn list(&self) -> Result<Vec<WalletProfile>> {
        let Some(root) = self.existing_root()? else {
            return Ok(Vec::new());
        };
        let root_owner = directory_owner(&root, None, false)?;
        let mut profiles = Vec::new();
        if self.default_wallet_exists(&root, root_owner)? {
            profiles.push(WalletProfile {
                id: DEFAULT_PROFILE_ID.to_owned(),
                is_default: true,
            });
        }

        let base = root.join(PROFILE_DIR);
        let Some(base_metadata) = metadata_if_exists(&base)? else {
            return Ok(profiles);
        };
        let base_owner = validate_directory(&base_metadata, root_owner, true)?;
        let entries = fs::read_dir(&base)?;
        let mut ids = Vec::new();
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_str().ok_or(Error::Corrupt)?;
            let path = entry.path();
            if name == PROFILE_LOCK {
                validate_regular_file(&path, base_owner, false)?;
                continue;
            }
            if let Some(stage_id) = name.strip_prefix(".stage-") {
                validate_profile_id(stage_id)?;
                let metadata = fs::symlink_metadata(&path)?;
                validate_directory(&metadata, base_owner, true)?;
                // A crash may leave a staging directory. Keep it private and
                // do not expose or delete it during discovery.
                continue;
            }
            validate_profile_id(name)?;
            self.validate_profile(&base, base_owner, name)?;
            ids.push(name.to_owned());
            if ids.len() > MAX_PROFILES {
                return Err(Error::Size);
            }
        }
        ids.sort_unstable();
        profiles.extend(ids.into_iter().map(|id| WalletProfile {
            id,
            is_default: false,
        }));
        Ok(profiles)
    }

    /// Returns the validated directory used by `Session` and wallet workers.
    /// The default ID resolves to the original root without relocation.
    pub fn path(&self, id: &str) -> Result<PathBuf> {
        let id = validate_id(id)?;
        let root = self.required_root()?;
        let root_owner = directory_owner(&root, None, false)?;
        if id == DEFAULT_PROFILE_ID {
            self.default_wallet_exists(&root, root_owner)?;
            return Ok(root);
        }
        let base = root.join(PROFILE_DIR);
        let metadata = fs::symlink_metadata(&base)?;
        let base_owner = validate_directory(&metadata, root_owner, true)?;
        self.validate_profile(&base, base_owner, id)?;
        Ok(base.join(id))
    }

    /// Opens a validated profile. Wallet format and network checks still run
    /// in `Session::open` before any encrypted wallet state is returned.
    pub fn open(&self, id: &str, password: &str) -> Result<Session> {
        let root = self.path(id)?;
        Session::open(&root, password)
    }

    /// Creates and atomically publishes an additional wallet profile. The
    /// returned session is already open at its final path. Creation never
    /// overwrites an existing profile or changes the active selection.
    pub fn create_profile(
        &self,
        kind: Creation<'_>,
        password: &str,
    ) -> Result<(WalletProfile, Session)> {
        let root = self.required_root()?;
        let root_owner = directory_owner(&root, None, false)?;
        let base = self.ensure_profile_directory(&root, root_owner)?;
        let base_metadata = fs::symlink_metadata(&base)?;
        let base_owner = validate_directory(&base_metadata, root_owner, true)?;
        validate_optional_regular_file(&base.join(PROFILE_LOCK), base_owner, false)?;
        let _catalog_lock = files::exclusive(&base.join(PROFILE_LOCK))?;

        if self.list()?.iter().filter(|p| !p.is_default).count() >= MAX_PROFILES {
            return Err(Error::Size);
        }

        for _ in 0..8 {
            let mut bytes = [0u8; 16];
            getrandom::fill(&mut bytes).map_err(|_| Error::Entropy)?;
            let id = hex::encode(bytes);
            let stage = base.join(format!(".stage-{id}"));
            let destination = base.join(&id);
            match create_private_directory(&stage) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error.into()),
            }
            let setup = (|| -> Result<()> {
                let manifest = ProfileManifest {
                    id: id.clone(),
                    schema: PROFILE_SCHEMA,
                    network: harbor_net::NAME.to_owned(),
                };
                let bytes = serde_json::to_vec(&manifest).map_err(|_| Error::Corrupt)?;
                files::atomic(&stage.join(PROFILE_FILE), &bytes, false)?;
                let session = Session::create(&stage, kind, password)?;
                drop(session);
                Ok(())
            })();
            if let Err(error) = setup {
                let _ = fs::remove_dir_all(&stage);
                return Err(error);
            }
            if let Err(error) = publish_directory(&stage, &destination) {
                let _ = fs::remove_dir_all(&stage);
                if matches!(error, Error::Exists) {
                    continue;
                }
                return Err(error);
            }
            let session = self.open(&id, password)?;
            return Ok((
                WalletProfile {
                    id,
                    is_default: false,
                },
                session,
            ));
        }
        Err(Error::Exists)
    }

    /// Reads the atomically stored selection. A missing selection means the
    /// legacy default. Stale or malformed IDs are errors, never silent
    /// fallbacks to a different wallet.
    pub fn selected_id(&self) -> Result<String> {
        let root = self.required_root()?;
        let id = read_selection(&root)?;
        self.path(&id)?;
        Ok(id)
    }

    /// Resolves the currently selected wallet directory for app controllers
    /// and background workers.
    pub fn selected_path(&self) -> Result<PathBuf> {
        let id = self.selected_id()?;
        self.path(&id)
    }

    pub fn open_selected(&self, password: &str) -> Result<Session> {
        let id = self.selected_id()?;
        self.open(&id, password)
    }

    /// Persists a profile selection through a same-directory atomic replace.
    /// The selected profile is validated before the selector is changed.
    pub fn select(&self, id: &str) -> Result<()> {
        let id = validate_id(id)?;
        let root = self.required_root()?;
        let root_owner = directory_owner(&root, None, false)?;
        validate_optional_regular_file(&root.join(ACTIVE_LOCK), root_owner, false)?;
        let _lock = files::exclusive(&root.join(ACTIVE_LOCK))?;
        // Do not overwrite a stale or damaged selector without an explicit
        // recovery path; this preserves the user's last known selection.
        let _current = read_selection(&root)?;
        self.path(id)?;
        let selection = ActiveSelection {
            id: id.to_owned(),
            schema: PROFILE_SCHEMA,
            network: harbor_net::NAME.to_owned(),
        };
        files::atomic(
            &root.join(ACTIVE_FILE),
            &serde_json::to_vec(&selection).map_err(|_| Error::Corrupt)?,
            true,
        )
    }

    fn existing_root(&self) -> Result<Option<PathBuf>> {
        let Some(metadata) = metadata_if_exists(&self.root)? else {
            return Ok(None);
        };
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(Error::Corrupt);
        }
        Ok(Some(fs::canonicalize(&self.root)?))
    }

    fn required_root(&self) -> Result<PathBuf> {
        self.existing_root()?.ok_or(Error::Corrupt)
    }

    fn default_wallet_exists(&self, root: &Path, owner: u32) -> Result<bool> {
        let wallet = root.join("harbor.wallet");
        match metadata_if_exists(&wallet)? {
            Some(_) => {
                validate_regular_file(&wallet, owner, true)?;
                Session::validate_wallet_header(root)?;
                validate_optional_regular_file(&root.join("unlock.lck"), owner, false)?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    fn ensure_profile_directory(&self, root: &Path, owner: u32) -> Result<PathBuf> {
        let base = root.join(PROFILE_DIR);
        match create_private_directory(&base) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        let metadata = fs::symlink_metadata(&base)?;
        validate_directory(&metadata, owner, true)?;
        Ok(base)
    }

    fn validate_profile(&self, base: &Path, base_owner: u32, id: &str) -> Result<()> {
        let path = base.join(id);
        let metadata = fs::symlink_metadata(&path)?;
        let owner = validate_directory(&metadata, base_owner, true)?;
        let manifest_path = path.join(PROFILE_FILE);
        validate_regular_file(&manifest_path, owner, true)?;
        let manifest: ProfileManifest = files::json(&manifest_path, 4096)?;
        if manifest.id != id || manifest.schema != PROFILE_SCHEMA {
            return Err(Error::Corrupt);
        }
        if manifest.network != harbor_net::NAME {
            return Err(Error::Mismatch);
        }
        validate_regular_file(&path.join("harbor.wallet"), owner, true)?;
        Session::validate_wallet_header(&path)?;
        validate_optional_regular_file(&path.join("unlock.lck"), owner, false)?;
        Ok(())
    }
}

fn read_selection(root: &Path) -> Result<String> {
    let path = root.join(ACTIVE_FILE);
    let Some(_) = metadata_if_exists(&path)? else {
        return Ok(DEFAULT_PROFILE_ID.to_owned());
    };
    let root_owner = directory_owner(root, None, false)?;
    validate_regular_file(&path, root_owner, true)?;
    let selection: ActiveSelection = files::json(&path, 4096)?;
    if selection.schema != PROFILE_SCHEMA {
        return Err(Error::Corrupt);
    }
    if selection.network != harbor_net::NAME {
        return Err(Error::Mismatch);
    }
    validate_id(&selection.id)?;
    Ok(selection.id)
}

fn validate_id(id: &str) -> Result<&str> {
    if id == DEFAULT_PROFILE_ID {
        return Ok(id);
    }
    validate_profile_id(id)?;
    Ok(id)
}

fn validate_profile_id(id: &str) -> Result<()> {
    if id.len() != 32
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(Error::Corrupt);
    }
    Ok(())
}

fn metadata_if_exists(path: &Path) -> Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn directory_owner(metadata_path: &Path, expected: Option<u32>, private: bool) -> Result<u32> {
    let metadata = fs::symlink_metadata(metadata_path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(Error::Corrupt);
    }
    validate_directory(
        &metadata,
        expected.unwrap_or_else(|| owner(&metadata)),
        private,
    )
}

fn validate_directory(metadata: &Metadata, expected_owner: u32, private: bool) -> Result<u32> {
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(Error::Corrupt);
    }
    let actual_owner = owner(metadata);
    if actual_owner != expected_owner {
        return Err(Error::Corrupt);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode();
        if private && (mode & 0o077 != 0 || mode & 0o700 != 0o700) {
            return Err(Error::Corrupt);
        }
    }
    Ok(actual_owner)
}

fn validate_regular_file(path: &Path, expected_owner: u32, private: bool) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || owner(&metadata) != expected_owner
    {
        return Err(Error::Corrupt);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if private && metadata.permissions().mode() & 0o077 != 0 {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}

fn validate_optional_regular_file(path: &Path, expected_owner: u32, private: bool) -> Result<()> {
    if metadata_if_exists(path)?.is_some() {
        validate_regular_file(path, expected_owner, private)?;
    }
    Ok(())
}

#[cfg(unix)]
fn owner(metadata: &Metadata) -> u32 {
    use std::os::unix::fs::MetadataExt;
    metadata.uid()
}

#[cfg(not(unix))]
fn owner(_metadata: &Metadata) -> u32 {
    0
}

#[cfg(unix)]
fn create_private_directory(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700).create(path)
}

#[cfg(not(unix))]
fn create_private_directory(path: &Path) -> std::io::Result<()> {
    fs::create_dir(path)
}

fn publish_directory(stage: &Path, destination: &Path) -> Result<()> {
    #[cfg(any(target_os = "android", target_os = "linux"))]
    {
        use rustix::fs::{CWD, RenameFlags, renameat_with};
        renameat_with(CWD, stage, CWD, destination, RenameFlags::NOREPLACE).map_err(|error| {
            if error == rustix::io::Errno::EXIST {
                Error::Exists
            } else {
                Error::Storage(error.into())
            }
        })?;
    }
    #[cfg(not(any(target_os = "android", target_os = "linux")))]
    {
        if metadata_if_exists(destination)?.is_some() {
            return Err(Error::Exists);
        }
        fs::rename(stage, destination)?;
    }
    File::open(destination.parent().ok_or(Error::Corrupt)?)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &str = "fixture wallet test only 456";
    const WORDS_ONE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const WORDS_TWO: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";

    fn software(words: &'static str) -> Creation<'static> {
        Creation::Software {
            words,
            passphrase: "",
        }
    }

    fn create_test_wallet(root: &Path, words: &'static str) -> Session {
        if crate::EXTERNAL_MAINNET_SIGNER_ONLY {
            let signer = wallet_keys::restore_mnemonic(words, "").unwrap();
            let descriptor = signer.account().descriptor(0).unwrap();
            Session::create(
                root,
                Creation::Watch {
                    descriptor_or_tpub: &descriptor,
                },
                PASSWORD,
            )
            .unwrap()
        } else {
            Session::create(root, software(words), PASSWORD).unwrap()
        }
    }

    fn create_test_profile(
        profiles: &WalletProfiles,
        words: &'static str,
    ) -> (WalletProfile, Session) {
        if crate::EXTERNAL_MAINNET_SIGNER_ONLY {
            let signer = wallet_keys::restore_mnemonic(words, "").unwrap();
            let descriptor = signer.account().descriptor(0).unwrap();
            profiles
                .create_profile(
                    Creation::Watch {
                        descriptor_or_tpub: &descriptor,
                    },
                    PASSWORD,
                )
                .unwrap()
        } else {
            profiles.create_profile(software(words), PASSWORD).unwrap()
        }
    }

    #[test]
    fn legacy_default_reopens_at_its_original_path() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let original = create_test_wallet(root, WORDS_ONE);
        let account = original.book().descriptor.clone();
        let before = fs::read(root.join("harbor.wallet")).unwrap();
        drop(original);

        let profiles = WalletProfiles::new(root);
        assert_eq!(
            profiles.list().unwrap(),
            vec![WalletProfile {
                id: DEFAULT_PROFILE_ID.to_owned(),
                is_default: true,
            }]
        );
        assert_eq!(profiles.path(DEFAULT_PROFILE_ID).unwrap(), root);
        profiles.select(DEFAULT_PROFILE_ID).unwrap();
        assert_eq!(profiles.selected_path().unwrap(), root);

        let reopened = profiles.open_selected(PASSWORD).unwrap();
        assert_eq!(reopened.root(), root);
        assert_eq!(reopened.book().descriptor, account);
        assert_eq!(fs::read(root.join("harbor.wallet")).unwrap(), before);
    }

    #[test]
    fn additional_profiles_are_private_independent_and_selectable() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let default = create_test_wallet(root, WORDS_ONE);
        let default_descriptor = default.book().descriptor.clone();
        drop(default);

        let profiles = WalletProfiles::new(root);
        let (profile, mut additional) = create_test_profile(&profiles, WORDS_TWO);
        let additional_descriptor = additional.book().descriptor.clone();
        assert!(!profile.is_default);
        assert_eq!(profile.id.len(), 32);
        assert!(
            profile
                .id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        );
        let additional_path = profiles.path(&profile.id).unwrap();
        assert_eq!(additional.root(), additional_path);
        assert_eq!(profiles.path(DEFAULT_PROFILE_ID).unwrap(), root);
        assert_ne!(additional_path, root);
        assert_ne!(additional.book().descriptor, default_descriptor);
        assert_eq!(profiles.selected_id().unwrap(), DEFAULT_PROFILE_ID);
        additional
            .edit(|book| {
                book.source = crate::Source::Blocks;
                Ok(())
            })
            .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&additional_path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }

        let manifest = fs::read_to_string(additional_path.join(PROFILE_FILE)).unwrap();
        assert!(!manifest.contains(WORDS_TWO));
        assert!(!manifest.contains(PASSWORD));
        assert!(!manifest.contains(&additional.book().descriptor));
        drop(additional);

        profiles.select(&profile.id).unwrap();
        assert_eq!(profiles.selected_id().unwrap(), profile.id);
        assert_eq!(profiles.selected_path().unwrap(), additional_path);
        let reopened = profiles.open_selected(PASSWORD).unwrap();
        assert_eq!(reopened.book().descriptor, additional_descriptor);
        assert_eq!(reopened.book().source, crate::Source::Blocks);
        let legacy = profiles.open(DEFAULT_PROFILE_ID, PASSWORD).unwrap();
        assert_eq!(legacy.book().descriptor, default_descriptor);
        assert_eq!(legacy.book().source, crate::Source::Filters);
        assert_eq!(legacy.root(), root);
    }

    #[test]
    fn invalid_paths_and_stale_profiles_fail_closed_without_deleting_state() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let default = create_test_wallet(root, WORDS_ONE);
        let default_bytes = default.encrypted_backup().unwrap();
        drop(default);
        let profiles = WalletProfiles::new(root);

        assert!(profiles.path("../harbor.wallet").is_err());
        assert!(profiles.open("/tmp", PASSWORD).is_err());
        assert!(profiles.select("../harbor.wallet").is_err());
        assert_eq!(fs::read(root.join("harbor.wallet")).unwrap(), default_bytes);

        let profile_base = root.join(PROFILE_DIR);
        create_private_directory(&profile_base).unwrap();
        let stale_id = "00112233445566778899aabbccddeeff";
        let stale = profile_base.join(stale_id);
        create_private_directory(&stale).unwrap();
        let manifest = ProfileManifest {
            id: stale_id.to_owned(),
            schema: PROFILE_SCHEMA,
            network: harbor_net::NAME.to_owned(),
        };
        files::atomic(
            &stale.join(PROFILE_FILE),
            &serde_json::to_vec(&manifest).unwrap(),
            false,
        )
        .unwrap();
        assert!(profiles.list().is_err());
        assert!(stale.is_dir());
        assert!(stale.join(PROFILE_FILE).is_file());
        assert_eq!(fs::read(root.join("harbor.wallet")).unwrap(), default_bytes);
    }

    #[test]
    fn network_mismatch_and_stale_selection_are_preserved_not_repaired() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let default = create_test_wallet(root, WORDS_ONE);
        let default_bytes = default.encrypted_backup().unwrap();
        drop(default);
        let profiles = WalletProfiles::new(root);
        let (profile, session) = create_test_profile(&profiles, WORDS_TWO);
        let wallet_bytes = session.encrypted_backup().unwrap();
        drop(session);
        let additional_path = profiles.path(&profile.id).unwrap();

        let manifest_path = additional_path.join(PROFILE_FILE);
        let manifest_before = fs::read(&manifest_path).unwrap();
        let mut manifest: serde_json::Value = serde_json::from_slice(&manifest_before).unwrap();
        let wrong_network = if harbor_net::NAME == "mainnet" {
            "testnet4"
        } else {
            "mainnet"
        };
        manifest["network"] = serde_json::Value::String(wrong_network.to_owned());
        let mismatched = serde_json::to_vec(&manifest).unwrap();
        fs::write(&manifest_path, &mismatched).unwrap();
        assert!(matches!(profiles.path(&profile.id), Err(Error::Mismatch)));
        assert!(matches!(
            profiles.open(&profile.id, PASSWORD),
            Err(Error::Mismatch)
        ));
        assert_eq!(fs::read(&manifest_path).unwrap(), mismatched);
        assert_eq!(
            fs::read(additional_path.join("harbor.wallet")).unwrap(),
            wallet_bytes
        );
        assert_eq!(fs::read(root.join("harbor.wallet")).unwrap(), default_bytes);

        let selection = ActiveSelection {
            id: "ffeeddccbbaa99887766554433221100".to_owned(),
            schema: PROFILE_SCHEMA,
            network: harbor_net::NAME.to_owned(),
        };
        let selection_bytes = serde_json::to_vec(&selection).unwrap();
        files::atomic(&root.join(ACTIVE_FILE), &selection_bytes, false).unwrap();
        assert!(profiles.selected_id().is_err());
        assert!(profiles.selected_path().is_err());
        assert_eq!(fs::read(root.join(ACTIVE_FILE)).unwrap(), selection_bytes);
        assert_eq!(fs::read(root.join("harbor.wallet")).unwrap(), default_bytes);
    }
}

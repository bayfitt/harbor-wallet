use crate::encoding::{
    base58check_decode, base58check_encode, check_descriptor_checksum, descriptor_checksum,
    hash160, hmac_sha512,
};
use crate::{Result, WalletError};
use bip39::{Language, Mnemonic};
use k256::ecdsa::signature::hazmat::PrehashSigner;
use k256::{
    AffinePoint, FieldBytes, ProjectivePoint, Scalar, Sec1Point,
    elliptic_curve::{
        PrimeField,
        group::Group,
        sec1::{FromSec1Point, ToSec1Point},
    },
};
use std::collections::HashMap;
use std::sync::OnceLock;
use unicode_normalization::{UnicodeNormalization, char::is_combining_mark};
use zeroize::{Zeroize, Zeroizing};

const ACTIVE_XPUB: u32 = u32::from_be_bytes(harbor_net::XPUB);
const ACTIVE_VPUB: u32 = if harbor_net::MAINNET {
    0x04b2_4746
} else {
    0x045f_1cf6
};
const ACTIVE_VPUB_MULTISIG: u32 = if harbor_net::MAINNET {
    0x02aa_7ed3
} else {
    0x0257_5483
};
const HARDENED: u32 = 1 << 31;
const ACCOUNT_PATH: [u32; 3] = [84 | HARDENED, harbor_net::COIN_TYPE | HARDENED, HARDENED];
const ELECTRUM_SINGLE_PATH: [u32; 1] = [HARDENED];
const ELECTRUM_MULTISIG_PATH: [u32; 1] = [1 | HARDENED];

fn bip84_account_path(account_index: u32) -> Result<[u32; 3]> {
    if account_index & HARDENED != 0 {
        return Err(WalletError::InvalidDerivation);
    }
    Ok([
        84 | HARDENED,
        harbor_net::COIN_TYPE | HARDENED,
        account_index | HARDENED,
    ])
}

fn is_bip84_account_path(path: &[u32]) -> bool {
    path.len() == 3
        && path[0] == (84 | HARDENED)
        && path[1] == (harbor_net::COIN_TYPE | HARDENED)
        && (path[2] & HARDENED) != 0
}

fn bip84_path_from_xpub(xpub: &ExtendedPublicKey) -> Result<Vec<u32>> {
    if xpub.version != ACTIVE_XPUB || xpub.depth != 3 || xpub.child_number & HARDENED == 0 {
        return Err(WalletError::InvalidExtendedKey);
    }
    Ok(bip84_account_path(xpub.child_number & !HARDENED)?.to_vec())
}

const ELECTRUM_WORDS: &str = include_str!("electrum_english.txt");

struct ExtendedPrivateKey {
    key: Zeroizing<[u8; 32]>,
    chain_code: Zeroizing<[u8; 32]>,
    depth: u8,
    parent_fingerprint: [u8; 4],
    child_number: u32,
}

#[derive(Clone)]
struct ExtendedPublicKey {
    version: u32,
    public_key: [u8; 33],
    chain_code: [u8; 32],
    depth: u8,
    parent_fingerprint: [u8; 4],
    child_number: u32,
}

/// Active-profile single-sig account key. `from_tpub` accepts that profile's BIP84 xpub form;
/// `from_vpub` accepts its Electrum native SegWit account form.
#[derive(Clone)]
pub struct Account {
    xpub: ExtendedPublicKey,
    master_fingerprint: Option<[u8; 4]>,
    derivation_path: Vec<u32>,
}

/// A watch-only account parsed from a checksummed external or change descriptor.
#[derive(Clone)]
pub struct WatchOnly {
    account: Account,
}

/// A single-sig signer that derives only its configured-profile account and descendants.
/// It intentionally does not implement `Debug` or `Clone` to keep secret material out of logs.
pub struct SigningWallet {
    account: Account,
    account_private: ExtendedPrivateKey,
    master_private: ExtendedPrivateKey,
}

/// A non-cloneable private scalar for protocol-specific key operations.
pub struct DerivedSecretKey {
    key: Zeroizing<[u8; 32]>,
}

/// Private extended node for deriving protocol accounts and public children.
pub struct DerivedExtendedKey {
    private: ExtendedPrivateKey,
}

/// A native Electrum SegWit multisig cosigner. It cannot be used as a single-key wallet.
/// Its exported Vpub is rooted at m/1'; each public branch and address index is non-hardened.
pub struct ElectrumMultisigKeystore {
    account: ElectrumMultisigAccount,
    account_private: ExtendedPrivateKey,
}

/// Public account data for one native Electrum multisig cosigner.
#[derive(Clone)]
pub struct ElectrumMultisigAccount {
    xpub: ExtendedPublicKey,
    master_fingerprint: [u8; 4],
    derivation_path: Vec<u32>,
}

/// BIP48 native-SegWit multisig signer API alias.
pub type Bip48MultisigKeystore = ElectrumMultisigKeystore;

impl ExtendedPrivateKey {
    fn master(seed: &[u8]) -> Result<Self> {
        let digest = Zeroizing::new(hmac_sha512(b"Bitcoin seed", seed));
        let mut key_bytes = [0u8; 32];
        key_bytes.copy_from_slice(&digest[..32]);
        let mut chain_code = [0u8; 32];
        chain_code.copy_from_slice(&digest[32..]);
        if scalar_from_bytes(&key_bytes).is_none_or(|s| bool::from(s.is_zero())) {
            key_bytes.zeroize();
            chain_code.zeroize();
            return Err(WalletError::InvalidSeed);
        }
        Ok(Self {
            key: Zeroizing::new(key_bytes),
            chain_code: Zeroizing::new(chain_code),
            depth: 0,
            parent_fingerprint: [0; 4],
            child_number: 0,
        })
    }

    fn child(&self, index: u32) -> Result<Self> {
        if self.depth == u8::MAX {
            return Err(WalletError::InvalidDerivation);
        }
        let mut data = Zeroizing::new([0u8; 37]);
        if index & HARDENED != 0 {
            data[0] = 0;
            data[1..33].copy_from_slice(&*self.key);
        } else {
            data[..33].copy_from_slice(&public_key_from_secret(&self.key)?.0);
        }
        data[33..].copy_from_slice(&index.to_be_bytes());
        let digest = Zeroizing::new(hmac_sha512(&self.chain_code[..], &*data));
        let mut left = Zeroizing::new([0u8; 32]);
        left.copy_from_slice(&digest[..32]);
        let tweak = scalar_from_bytes(&left).ok_or(WalletError::InvalidDerivation)?;
        let parent = scalar_from_bytes(&self.key).ok_or(WalletError::InvalidSeed)?;
        let child = Zeroizing::new(*parent + *tweak);
        if bool::from(child.is_zero()) {
            return Err(WalletError::InvalidDerivation);
        }
        let child_key = Zeroizing::new(<[u8; 32]>::from(child.to_bytes()));
        let mut chain_code = [0u8; 32];
        chain_code.copy_from_slice(&digest[32..]);
        let parent_fingerprint = fingerprint(&public_key_from_secret(&self.key)?.0);
        Ok(Self {
            key: child_key,
            chain_code: Zeroizing::new(chain_code),
            depth: self.depth + 1,
            parent_fingerprint,
            child_number: index,
        })
    }

    fn public(&self, version: u32) -> Result<ExtendedPublicKey> {
        Ok(ExtendedPublicKey {
            version,
            public_key: public_key_from_secret(&self.key)?.0,
            chain_code: *self.chain_code,
            depth: self.depth,
            parent_fingerprint: self.parent_fingerprint,
            child_number: self.child_number,
        })
    }

    fn duplicate(&self) -> Self {
        Self {
            key: Zeroizing::new(*self.key),
            chain_code: Zeroizing::new(*self.chain_code),
            depth: self.depth,
            parent_fingerprint: self.parent_fingerprint,
            child_number: self.child_number,
        }
    }
}

impl ExtendedPublicKey {
    fn child(&self, index: u32) -> Result<Self> {
        if index & HARDENED != 0 || self.depth == u8::MAX {
            return Err(WalletError::InvalidDerivation);
        }
        let mut data = [0u8; 37];
        data[..33].copy_from_slice(&self.public_key);
        data[33..].copy_from_slice(&index.to_be_bytes());
        let digest = hmac_sha512(&self.chain_code, &data);
        let mut left = Zeroizing::new([0u8; 32]);
        left.copy_from_slice(&digest[..32]);
        let tweak = scalar_from_bytes(&left).ok_or(WalletError::InvalidDerivation)?;
        let parent = parse_public_key(&self.public_key)?;
        let child = ProjectivePoint::from(parent) + ProjectivePoint::GENERATOR * *tweak;
        if bool::from(child.is_identity()) {
            return Err(WalletError::InvalidDerivation);
        }
        let public_key = encode_public_key(child)?;
        let mut chain_code = [0u8; 32];
        chain_code.copy_from_slice(&digest[32..]);
        Ok(Self {
            version: self.version,
            public_key,
            chain_code,
            depth: self.depth + 1,
            parent_fingerprint: fingerprint(&self.public_key),
            child_number: index,
        })
    }

    fn serialize_with_version(&self, version: u32) -> String {
        let mut payload = Vec::with_capacity(78);
        payload.extend_from_slice(&version.to_be_bytes());
        payload.push(self.depth);
        payload.extend_from_slice(&self.parent_fingerprint);
        payload.extend_from_slice(&self.child_number.to_be_bytes());
        payload.extend_from_slice(&self.chain_code);
        payload.extend_from_slice(&self.public_key);
        base58check_encode(&payload)
    }

    fn parse(text: &str) -> Result<Self> {
        let payload = base58check_decode(text).ok_or(WalletError::InvalidExtendedKey)?;
        if payload.len() != 78 {
            return Err(WalletError::InvalidExtendedKey);
        }
        let version = u32::from_be_bytes(payload[..4].try_into().expect("four bytes"));
        if !matches!(version, ACTIVE_XPUB | ACTIVE_VPUB | ACTIVE_VPUB_MULTISIG) {
            return Err(WalletError::InvalidExtendedKey);
        }
        let depth = payload[4];
        let parent_fingerprint = payload[5..9].try_into().expect("four bytes");
        let child_number = u32::from_be_bytes(payload[9..13].try_into().expect("four bytes"));
        let chain_code = payload[13..45].try_into().expect("32 bytes");
        let public_key = payload[45..78].try_into().expect("33 bytes");
        let _ = parse_public_key(&public_key)?;
        Ok(Self {
            version,
            public_key,
            chain_code,
            depth,
            parent_fingerprint,
            child_number,
        })
    }
}

impl Account {
    /// Imports an active-profile BIP84 account key (`xpub` on Mainnet, `tpub` on test profiles).
    pub fn from_account_xpub(account_xpub: &str) -> Result<Self> {
        Self::from_tpub(account_xpub)
    }

    /// Imports an active-profile BIP84 account key. Retained for compatibility; the key prefix
    /// follows the selected profile and is not necessarily a testnet `tpub`.
    pub fn from_tpub(tpub: &str) -> Result<Self> {
        let xpub = ExtendedPublicKey::parse(tpub)?;
        let derivation_path = bip84_path_from_xpub(&xpub)?;
        Ok(Self {
            xpub,
            master_fingerprint: None,
            derivation_path,
        })
    }

    /// Parses an account tpub when the matching master fingerprint is known separately.
    pub fn from_tpub_with_fingerprint(tpub: &str, fingerprint: [u8; 4]) -> Result<Self> {
        let mut account = Self::from_tpub(tpub)?;
        account.master_fingerprint = Some(fingerprint);
        Ok(account)
    }

    /// Profile-neutral companion to `from_tpub_with_fingerprint`.
    pub fn from_account_xpub_with_fingerprint(
        account_xpub: &str,
        fingerprint: [u8; 4],
    ) -> Result<Self> {
        Self::from_tpub_with_fingerprint(account_xpub, fingerprint)
    }

    /// Parses a native Electrum SegWit single-sig account at m/0' using the active profile's
    /// version bytes (`vpub` on test profiles, `zpub` on Mainnet).
    pub fn from_vpub(vpub: &str) -> Result<Self> {
        let xpub = ExtendedPublicKey::parse(vpub)?;
        if xpub.version != ACTIVE_VPUB
            || xpub.depth != 1
            || xpub.child_number != ELECTRUM_SINGLE_PATH[0]
        {
            return Err(WalletError::InvalidExtendedKey);
        }
        Ok(Self {
            xpub,
            master_fingerprint: None,
            derivation_path: ELECTRUM_SINGLE_PATH.to_vec(),
        })
    }

    /// Parses an Electrum `vpub` when its matching master fingerprint is known.
    pub fn from_vpub_with_fingerprint(vpub: &str, fingerprint: [u8; 4]) -> Result<Self> {
        let mut account = Self::from_vpub(vpub)?;
        account.master_fingerprint = Some(fingerprint);
        Ok(account)
    }

    pub fn account_xpub(&self) -> String {
        self.xpub.serialize_with_version(ACTIVE_XPUB)
    }

    /// Returns this account's account-level path from the master key, including hardening bits.
    pub fn derivation_path(&self) -> &[u32] {
        &self.derivation_path
    }

    /// Alias for the BIP32 master fingerprint when one is known.
    pub fn fingerprint(&self) -> Option<[u8; 4]> {
        self.master_fingerprint
    }

    /// Returns the BIP84 account number, or `None` for the native Electrum account path.
    pub fn account_index(&self) -> Option<u32> {
        if is_bip84_account_path(&self.derivation_path) {
            Some(self.derivation_path[2] & !HARDENED)
        } else {
            None
        }
    }

    /// Returns the Electrum single-sig SegWit versioned account key (`vpub`).
    pub fn to_vpub(&self) -> Result<String> {
        if self.derivation_path != ELECTRUM_SINGLE_PATH {
            return Err(WalletError::InvalidExtendedKey);
        }
        Ok(self.xpub.serialize_with_version(ACTIVE_VPUB))
    }

    pub fn address(&self, branch: u32, index: u32) -> Result<String> {
        let public_key = self.derive_public_key(branch, index)?;
        let program = hash160(&public_key);
        crate::encoding::encode_segwit_v0(&program).ok_or(WalletError::InvalidAddress)
    }

    pub fn script_pubkey(&self, branch: u32, index: u32) -> Result<Vec<u8>> {
        let address = self.address(branch, index)?;
        let program =
            crate::encoding::decode_segwit_v0(&address).ok_or(WalletError::InvalidAddress)?;
        if program.len() != 20 {
            return Err(WalletError::InvalidAddress);
        }
        let mut script = Vec::with_capacity(22);
        script.extend_from_slice(&[0x00, 0x14]);
        script.extend_from_slice(&program);
        Ok(script)
    }

    pub fn descriptor(&self, branch: u32) -> Result<String> {
        if branch > 1 {
            return Err(WalletError::InvalidDerivation);
        }
        let origin = self
            .master_fingerprint
            .map_or_else(String::new, |fingerprint| {
                let path = self
                    .derivation_path
                    .iter()
                    .map(|index| {
                        format!(
                            "/{}{}",
                            index & !HARDENED,
                            if index & HARDENED != 0 { "h" } else { "" }
                        )
                    })
                    .collect::<String>();
                format!("[{}{path}]", crate::encoding::hex_encode(&fingerprint))
            });
        let body = format!(
            "wpkh({origin}{}/{branch}/*)",
            self.xpub.serialize_with_version(ACTIVE_XPUB)
        );
        let checksum = descriptor_checksum(&body).ok_or(WalletError::InvalidDescriptor)?;
        Ok(format!("{body}#{checksum}"))
    }

    pub fn descriptors(&self) -> Result<(String, String)> {
        Ok((self.descriptor(0)?, self.descriptor(1)?))
    }

    pub fn from_descriptor(descriptor: &str) -> Result<Self> {
        let body = check_descriptor_checksum(descriptor).ok_or(WalletError::InvalidDescriptor)?;
        let inner = body
            .strip_prefix("wpkh(")
            .and_then(|s| s.strip_suffix(')'))
            .ok_or(WalletError::InvalidDescriptor)?;
        let (origin, rest) = if let Some(rest) = inner.strip_prefix('[') {
            let (origin, after) = rest.split_once(']').ok_or(WalletError::InvalidDescriptor)?;
            (Some(origin), after)
        } else {
            (None, inner)
        };
        let (xpub_text, suffix) = if let Some(x) = rest.strip_suffix("/0/*") {
            (x, 0)
        } else if let Some(x) = rest.strip_suffix("/1/*") {
            (x, 1)
        } else {
            return Err(WalletError::InvalidDescriptor);
        };
        let _ = suffix;
        let xpub = ExtendedPublicKey::parse(xpub_text)?;
        let parsed_origin = if let Some(origin) = origin {
            let mut components = origin.split('/');
            let fp = components.next().ok_or(WalletError::InvalidDescriptor)?;
            let fingerprint = parse_fingerprint(fp).ok_or(WalletError::InvalidDescriptor)?;
            let path = components
                .map(parse_path_component)
                .collect::<Option<Vec<_>>>()
                .ok_or(WalletError::InvalidDescriptor)?;
            Some((fingerprint, path))
        } else {
            None
        };
        let origin_path = parsed_origin.as_ref().map(|(_, path)| path.as_slice());
        let derivation_path = match (xpub.version, origin_path) {
            (ACTIVE_XPUB, Some(path)) if path == ELECTRUM_SINGLE_PATH => {
                ELECTRUM_SINGLE_PATH.to_vec()
            }
            (ACTIVE_XPUB, Some(path)) if is_bip84_account_path(path) => path.to_vec(),
            (ACTIVE_XPUB, None)
                if xpub.depth == 1 && xpub.child_number == ELECTRUM_SINGLE_PATH[0] =>
            {
                ELECTRUM_SINGLE_PATH.to_vec()
            }
            (ACTIVE_XPUB, None) => bip84_path_from_xpub(&xpub)?,
            (ACTIVE_VPUB, Some(path)) if path == ELECTRUM_SINGLE_PATH => {
                ELECTRUM_SINGLE_PATH.to_vec()
            }
            (ACTIVE_VPUB, None) => ELECTRUM_SINGLE_PATH.to_vec(),
            _ => return Err(WalletError::InvalidDescriptor),
        };
        if xpub.depth as usize != derivation_path.len()
            || xpub.child_number != *derivation_path.last().expect("account path is nonempty")
        {
            return Err(WalletError::InvalidDescriptor);
        }
        let master_fingerprint = parsed_origin.map(|(fingerprint, _)| fingerprint);
        Ok(Self {
            xpub,
            master_fingerprint,
            derivation_path,
        })
    }

    pub fn derive_public_key(&self, branch: u32, index: u32) -> Result<[u8; 33]> {
        if branch > 1 || index & HARDENED != 0 {
            return Err(WalletError::InvalidDerivation);
        }
        self.xpub.child(branch)?.child(index).map(|x| x.public_key)
    }

    pub fn master_fingerprint(&self) -> Option<[u8; 4]> {
        self.master_fingerprint
    }
}

impl WatchOnly {
    pub fn from_account_xpub(account_xpub: &str) -> Result<Self> {
        Ok(Self {
            account: Account::from_account_xpub(account_xpub)?,
        })
    }

    pub fn from_descriptor(descriptor: &str) -> Result<Self> {
        Ok(Self {
            account: Account::from_descriptor(descriptor)?,
        })
    }

    pub fn from_tpub(tpub: &str) -> Result<Self> {
        Ok(Self {
            account: Account::from_tpub(tpub)?,
        })
    }

    pub fn from_vpub(vpub: &str) -> Result<Self> {
        Ok(Self {
            account: Account::from_vpub(vpub)?,
        })
    }

    pub fn account(&self) -> &Account {
        &self.account
    }
}

impl SigningWallet {
    pub fn account(&self) -> &Account {
        &self.account
    }

    /// Returns a signer for another BIP84 account derived from the same BIP39 root.
    ///
    /// Electrum seed wallets use their own account path and cannot be reinterpreted as BIP84.
    /// Account numbers are unhardened API values and are hardened exactly once in the BIP32 path.
    pub fn account_at(&self, account_index: u32) -> Result<Self> {
        if !is_bip84_account_path(&self.account.derivation_path) {
            return Err(WalletError::InvalidDerivation);
        }
        let derivation_path = bip84_account_path(account_index)?;
        let mut account_private = self.master_private.duplicate();
        for index in derivation_path {
            account_private = account_private.child(index)?;
        }
        let account = Account {
            xpub: account_private.public(ACTIVE_XPUB)?,
            master_fingerprint: self.account.master_fingerprint,
            derivation_path: derivation_path.to_vec(),
        };
        Ok(Self {
            account,
            account_private,
            master_private: self.master_private.duplicate(),
        })
    }

    pub fn account_xpub(&self) -> String {
        self.account.account_xpub()
    }

    pub fn descriptors(&self) -> Result<(String, String)> {
        self.account.descriptors()
    }

    pub fn address(&self, branch: u32, index: u32) -> Result<String> {
        self.account.address(branch, index)
    }

    /// Signs a 32-byte message digest with a derived wallet child key, using low-S ECDSA.
    pub fn sign_digest(&self, branch: u32, index: u32, digest: [u8; 32]) -> Result<[u8; 64]> {
        let secret = self.derive_private_key(branch, index)?;
        sign_digest_with_secret(&secret, &digest)
    }

    /// Derives a private BIP32 key path below the master node for protocol key operations.
    pub fn derive_secret_path(&self, path: &[u32]) -> Result<DerivedSecretKey> {
        let mut node = self.master_private.duplicate();
        for index in path {
            node = node.child(*index)?;
        }
        Ok(DerivedSecretKey {
            key: Zeroizing::new(*node.key),
        })
    }

    /// Derives a private extended node below the master for payment-code account metadata.
    pub fn derive_extended_key_path(&self, path: &[u32]) -> Result<DerivedExtendedKey> {
        let mut node = self.master_private.duplicate();
        for index in path {
            node = node.child(*index)?;
        }
        Ok(DerivedExtendedKey { private: node })
    }

    pub(crate) fn derive_private_key(
        &self,
        branch: u32,
        index: u32,
    ) -> Result<Zeroizing<[u8; 32]>> {
        if branch > 1 || index & HARDENED != 0 {
            return Err(WalletError::InvalidDerivation);
        }
        let branch_key = self.account_private.child(branch)?;
        let child = branch_key.child(index)?;
        Ok(Zeroizing::new(*child.key))
    }
}

impl DerivedSecretKey {
    /// Imports an already-zeroizing private scalar for offline protocol operations.
    pub fn from_zeroizing_bytes(key: Zeroizing<[u8; 32]>) -> Result<Self> {
        let scalar = scalar_from_bytes(&key).ok_or(WalletError::InvalidSeed)?;
        if bool::from(scalar.is_zero()) {
            return Err(WalletError::InvalidSeed);
        }
        Ok(Self { key })
    }

    pub fn public_key_sec1(&self) -> Result<[u8; 33]> {
        public_key_from_secret(&self.key).map(|(public_key, _)| public_key)
    }

    pub fn xonly_public_key(&self) -> Result<([u8; 32], bool)> {
        let public_key = self.public_key_sec1()?;
        Ok((
            public_key[1..].try_into().expect("32-byte x coordinate"),
            public_key[0] == 3,
        ))
    }

    pub fn ecdh_point(&self, public_key: &[u8; 33]) -> Result<Zeroizing<[u8; 33]>> {
        let scalar = scalar_from_bytes(&self.key).ok_or(WalletError::InvalidSeed)?;
        if bool::from(scalar.is_zero()) {
            return Err(WalletError::InvalidSeed);
        }
        let point = Zeroizing::new(ProjectivePoint::from(parse_public_key(public_key)?) * *scalar);
        Ok(Zeroizing::new(encode_public_key(*point)?))
    }

    pub fn add_scalar(&self, tweak_bytes: &[u8; 32]) -> Result<Self> {
        let tweak = scalar_from_bytes(tweak_bytes).ok_or(WalletError::InvalidDerivation)?;
        let secret = scalar_from_bytes(&self.key).ok_or(WalletError::InvalidSeed)?;
        let child = Zeroizing::new(*secret + *tweak);
        if bool::from(tweak.is_zero()) || bool::from(child.is_zero()) {
            return Err(WalletError::InvalidDerivation);
        }
        Ok(Self {
            key: Zeroizing::new(<[u8; 32]>::from(child.to_bytes())),
        })
    }

    pub fn multiply_scalar(&self, multiplier_bytes: &[u8; 32]) -> Result<Self> {
        let multiplier =
            scalar_from_bytes(multiplier_bytes).ok_or(WalletError::InvalidDerivation)?;
        let secret = scalar_from_bytes(&self.key).ok_or(WalletError::InvalidSeed)?;
        let child = Zeroizing::new(*secret * *multiplier);
        if bool::from(multiplier.is_zero()) || bool::from(child.is_zero()) {
            return Err(WalletError::InvalidDerivation);
        }
        Ok(Self {
            key: Zeroizing::new(<[u8; 32]>::from(child.to_bytes())),
        })
    }

    pub fn combine(&self, other: &Self) -> Result<Self> {
        let left = scalar_from_bytes(&self.key).ok_or(WalletError::InvalidSeed)?;
        let right = scalar_from_bytes(&other.key).ok_or(WalletError::InvalidSeed)?;
        let combined = Zeroizing::new(*left + *right);
        if bool::from(combined.is_zero()) {
            return Err(WalletError::InvalidDerivation);
        }
        Ok(Self {
            key: Zeroizing::new(<[u8; 32]>::from(combined.to_bytes())),
        })
    }

    pub fn normalize_even_y(&self) -> Result<Self> {
        let public_key = self.public_key_sec1()?;
        if public_key[0] == 2 {
            return Ok(Self {
                key: Zeroizing::new(*self.key),
            });
        }
        let scalar = scalar_from_bytes(&self.key).ok_or(WalletError::InvalidSeed)?;
        Ok(Self {
            key: Zeroizing::new(<[u8; 32]>::from((-*scalar).to_bytes())),
        })
    }

    /// Computes the BIP352 scan-key label tweak without returning the scan secret.
    pub fn silent_payment_label_key(
        &self,
        spend_key: &DerivedSecretKey,
        label: u32,
    ) -> Result<DerivedSecretKey> {
        let mut material = Zeroizing::new([0u8; 36]);
        material[..32].copy_from_slice(&self.key[..]);
        material[32..].copy_from_slice(&label.to_be_bytes());
        let tweak = Zeroizing::new(tagged_hash(b"BIP0352/Label", &*material));
        spend_key.add_scalar(&tweak)
    }

    fn silent_payment_label_tweak_scalar(&self, label: u32) -> Result<Zeroizing<Scalar>> {
        let mut material = Zeroizing::new([0u8; 36]);
        material[..32].copy_from_slice(&self.key[..]);
        material[32..].copy_from_slice(&label.to_be_bytes());
        let tweak_bytes = Zeroizing::new(tagged_hash(b"BIP0352/Label", &*material));
        let tweak = scalar_from_bytes(&tweak_bytes).ok_or(WalletError::InvalidDerivation)?;
        if bool::from(tweak.is_zero()) {
            return Err(WalletError::InvalidDerivation);
        }
        Ok(tweak)
    }

    /// Returns the compressed BIP352 label-tweak point m*G without exposing m.
    pub fn silent_payment_label_tweak_public_key(&self, label: u32) -> Result<[u8; 33]> {
        let tweak = self.silent_payment_label_tweak_scalar(label)?;
        encode_public_key(ProjectivePoint::mul_by_generator(&tweak))
    }

    /// Computes a labeled spend public key for scanning without exposing the scan scalar.
    pub fn silent_payment_label_public_key(
        &self,
        spend_public_key: &[u8; 33],
        label: u32,
    ) -> Result<[u8; 33]> {
        let tweak = self.silent_payment_label_tweak_scalar(label)?;
        let spend = ProjectivePoint::from(parse_public_key(spend_public_key)?);
        encode_public_key(spend + ProjectivePoint::mul_by_generator(&tweak))
    }

    pub fn sign_digest(&self, digest: [u8; 32]) -> Result<[u8; 64]> {
        sign_digest_with_secret(&self.key, &digest)
    }

    /// Signs a Taproot key-path message digest using BIP340 Schnorr over the x-only key.
    /// The Schnorr implementation normalizes the secret scalar to the even-Y representative.
    pub fn sign_schnorr_digest(&self, digest: [u8; 32]) -> Result<[u8; 64]> {
        self.sign_schnorr_digest_with_random_source(digest, |aux_rand| {
            getrandom::fill(aux_rand).map_err(|_| WalletError::RandomFailure)
        })
    }

    fn sign_schnorr_digest_with_random_source<F>(
        &self,
        digest: [u8; 32],
        mut fill_aux_rand: F,
    ) -> Result<[u8; 64]>
    where
        F: FnMut(&mut [u8; 32]) -> Result<()>,
    {
        let mut aux_rand = Zeroizing::new([0u8; 32]);
        fill_aux_rand(&mut aux_rand)?;
        self.sign_schnorr_digest_with_aux_rand(digest, &aux_rand)
    }

    fn sign_schnorr_digest_with_aux_rand(
        &self,
        digest: [u8; 32],
        aux_rand: &[u8; 32],
    ) -> Result<[u8; 64]> {
        let field = Zeroizing::new(FieldBytes::from(*self.key));
        let signing_key =
            k256::schnorr::SigningKey::from_bytes(&field).map_err(|_| WalletError::InvalidSeed)?;
        let signature = signing_key
            .sign_raw(&digest, aux_rand)
            .map_err(|_| WalletError::CryptoFailure)?;
        Ok(signature.to_bytes())
    }
}

impl DerivedExtendedKey {
    pub fn public_key_sec1(&self) -> Result<[u8; 33]> {
        public_key_from_secret(&self.private.key).map(|(public_key, _)| public_key)
    }

    pub fn chain_code(&self) -> [u8; 32] {
        *self.private.chain_code
    }

    pub fn public_child_key(&self, index: u32) -> Result<[u8; 33]> {
        self.private
            .public(ACTIVE_XPUB)?
            .child(index)
            .map(|x| x.public_key)
    }

    pub fn private_child_key(&self, index: u32) -> Result<DerivedSecretKey> {
        let child = self.private.child(index)?;
        Ok(DerivedSecretKey {
            key: Zeroizing::new(*child.key),
        })
    }
}

impl ElectrumMultisigKeystore {
    pub fn account(&self) -> &ElectrumMultisigAccount {
        &self.account
    }

    pub fn account_xpub(&self) -> String {
        self.account.account_xpub()
    }

    pub fn to_vpub(&self) -> String {
        self.account.to_vpub()
    }

    pub fn fingerprint(&self) -> [u8; 4] {
        self.account.master_fingerprint
    }

    /// Returns this account node's compressed public key.
    ///
    /// This is useful for BIP-322 proof-of-control messages associated with the account xpub.
    pub(crate) fn bsms_account_secret(&self) -> DerivedSecretKey {
        DerivedSecretKey {
            key: Zeroizing::new(*self.account_private.key),
        }
    }

    /// Derives a non-hardened Electrum multisig branch and address index from m/1'.
    pub fn derive_public_key(&self, branch: u32, index: u32) -> Result<[u8; 33]> {
        self.account.derive_public_key(branch, index)
    }

    /// Signs a 32-byte digest with the matching local child key, using low-S ECDSA.
    pub fn sign_digest(&self, branch: u32, index: u32, digest: [u8; 32]) -> Result<[u8; 64]> {
        if branch > 1 || index & HARDENED != 0 {
            return Err(WalletError::InvalidDerivation);
        }
        let branch_key = self.account_private.child(branch)?;
        let child = branch_key.child(index)?;
        sign_digest_with_secret(&child.key, &digest)
    }
}

impl ElectrumMultisigAccount {
    /// Compressed public key stored in this extended public key node.
    pub fn public_key_sec1(&self) -> [u8; 33] {
        self.xpub.public_key
    }

    pub fn account_xpub(&self) -> String {
        self.xpub.serialize_with_version(ACTIVE_XPUB)
    }

    pub fn to_vpub(&self) -> String {
        self.xpub.serialize_with_version(ACTIVE_VPUB_MULTISIG)
    }

    pub fn fingerprint(&self) -> [u8; 4] {
        self.master_fingerprint
    }

    pub fn derivation_path(&self) -> &[u32] {
        &self.derivation_path
    }

    /// Imports a supported active-profile multisig account key and its claimed master fingerprint.
    /// The m/1' Electrum root embeds the master fingerprint as its parent fingerprint and is
    /// checked when supplied. BIP48 depth-four keys require external master-fingerprint metadata.
    pub fn from_extended_key(tpub_or_vpub: &str, fingerprint: Option<[u8; 4]>) -> Result<Self> {
        let xpub = ExtendedPublicKey::parse(tpub_or_vpub)?;
        let path = if xpub.depth == 1 && xpub.child_number == ELECTRUM_MULTISIG_PATH[0] {
            if fingerprint.is_some_and(|fp| fp != xpub.parent_fingerprint) {
                return Err(WalletError::InvalidExtendedKey);
            }
            vec![ELECTRUM_MULTISIG_PATH[0]]
        } else if xpub.depth == 4 && xpub.child_number == (2 | HARDENED) {
            if fingerprint.is_none() {
                return Err(WalletError::InvalidExtendedKey);
            }
            vec![
                48 | HARDENED,
                harbor_net::COIN_TYPE | HARDENED,
                HARDENED,
                2 | HARDENED,
            ]
        } else {
            return Err(WalletError::InvalidExtendedKey);
        };
        if !matches!(xpub.version, ACTIVE_XPUB | ACTIVE_VPUB_MULTISIG) {
            return Err(WalletError::InvalidExtendedKey);
        }
        let master_fingerprint = fingerprint.unwrap_or(xpub.parent_fingerprint);
        Ok(Self {
            xpub,
            master_fingerprint,
            derivation_path: path,
        })
    }

    pub fn derive_public_key(&self, branch: u32, index: u32) -> Result<[u8; 33]> {
        if branch > 1 || index & HARDENED != 0 {
            return Err(WalletError::InvalidDerivation);
        }
        self.xpub.child(branch)?.child(index).map(|x| x.public_key)
    }
}

pub fn generate_mnemonic() -> Result<String> {
    let mut entropy = Zeroizing::new([0u8; 16]);
    getrandom::fill(&mut *entropy).map_err(|_| WalletError::RandomFailure)?;
    let mnemonic = Mnemonic::from_entropy(&*entropy).map_err(|_| WalletError::InvalidMnemonic)?;
    Ok(mnemonic.to_string())
}

pub fn restore_mnemonic(phrase: &str, passphrase: &str) -> Result<SigningWallet> {
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, phrase)
        .map_err(|_| WalletError::InvalidMnemonic)?;
    let seed = Zeroizing::new(mnemonic.to_seed(passphrase));
    let master = ExtendedPrivateKey::master(&*seed)?;
    let master_fingerprint = fingerprint(&public_key_from_secret(&master.key)?.0);
    let mut account_private = master.duplicate();
    for index in ACCOUNT_PATH {
        account_private = account_private.child(index)?;
    }
    let account = Account {
        xpub: account_private.public(ACTIVE_XPUB)?,
        master_fingerprint: Some(master_fingerprint),
        derivation_path: ACCOUNT_PATH.to_vec(),
    };
    Ok(SigningWallet {
        account,
        account_private,
        master_private: master,
    })
}

/// Generates an English Electrum native-SegWit seed phrase (not a BIP39 mnemonic).
pub fn generate_electrum_mnemonic() -> Result<String> {
    let words = electrum_wordlist();
    let mut entropy = Zeroizing::new([0u8; 17]);
    'sample: loop {
        getrandom::fill(&mut *entropy).map_err(|_| WalletError::RandomFailure)?;
        entropy[0] &= 0x0f;
        if entropy[0] == 0 && entropy[1] & 0xfe == 0 {
            continue;
        }
        loop {
            let mut phrase = Zeroizing::new(electrum_encode_entropy(&entropy, words));
            if electrum_is_segwit_seed(&phrase) && !electrum_bip39_checksum_valid(&phrase) {
                return Ok(std::mem::take(&mut *phrase));
            }
            increment_big_endian(&mut entropy);
            if entropy[0] > 0x0f {
                continue 'sample;
            }
        }
    }
}

/// Restores an active-profile single-sig wallet from an English Electrum native-SegWit seed phrase.
pub fn restore_electrum_mnemonic(words: &str, passphrase: &str) -> Result<SigningWallet> {
    let normalized_words = Zeroizing::new(normalize_electrum_text(words));
    validate_electrum_words(&normalized_words)?;
    if !electrum_is_segwit_seed(&normalized_words) {
        return Err(WalletError::InvalidMnemonic);
    }
    let seed = electrum_mnemonic_to_seed(&normalized_words, passphrase);
    let master = ExtendedPrivateKey::master(&*seed)?;
    let master_fingerprint = fingerprint(&public_key_from_secret(&master.key)?.0);
    let mut account_private = master.duplicate();
    for index in ELECTRUM_SINGLE_PATH {
        account_private = account_private.child(index)?;
    }
    let account = Account {
        xpub: account_private.public(ACTIVE_VPUB)?,
        master_fingerprint: Some(master_fingerprint),
        derivation_path: ELECTRUM_SINGLE_PATH.to_vec(),
    };
    Ok(SigningWallet {
        account,
        account_private,
        master_private: master,
    })
}

/// Restores one Electrum SegWit multisig cosigner rooted at m/1'.
pub fn restore_electrum_multisig_mnemonic(
    words: &str,
    passphrase: &str,
) -> Result<ElectrumMultisigKeystore> {
    let normalized_words = Zeroizing::new(normalize_electrum_text(words));
    validate_electrum_words(&normalized_words)?;
    if !electrum_is_segwit_seed(&normalized_words) {
        return Err(WalletError::InvalidMnemonic);
    }
    let seed = electrum_mnemonic_to_seed(&normalized_words, passphrase);
    let mut account_private = ExtendedPrivateKey::master(&*seed)?;
    let master_fingerprint = fingerprint(&public_key_from_secret(&account_private.key)?.0);
    for index in ELECTRUM_MULTISIG_PATH {
        account_private = account_private.child(index)?;
    }
    let xpub = account_private.public(ACTIVE_VPUB_MULTISIG)?;
    Ok(ElectrumMultisigKeystore {
        account: ElectrumMultisigAccount {
            xpub,
            master_fingerprint,
            derivation_path: ELECTRUM_MULTISIG_PATH.to_vec(),
        },
        account_private,
    })
}

/// Restores a BIP39 BIP48 P2WSH cosigner at m/48'/coin_type'/0'/2' for the active profile.
pub fn restore_bip48_multisig_mnemonic(
    words: &str,
    passphrase: &str,
) -> Result<Bip48MultisigKeystore> {
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, words)
        .map_err(|_| WalletError::InvalidMnemonic)?;
    let seed = Zeroizing::new(mnemonic.to_seed(passphrase));
    let mut account_private = ExtendedPrivateKey::master(&*seed)?;
    let master_fingerprint = fingerprint(&public_key_from_secret(&account_private.key)?.0);
    let derivation_path = [
        48 | HARDENED,
        harbor_net::COIN_TYPE | HARDENED,
        HARDENED,
        2 | HARDENED,
    ];
    for index in derivation_path {
        account_private = account_private.child(index)?;
    }
    let xpub = account_private.public(ACTIVE_VPUB_MULTISIG)?;
    Ok(ElectrumMultisigKeystore {
        account: ElectrumMultisigAccount {
            xpub,
            master_fingerprint,
            derivation_path: derivation_path.to_vec(),
        },
        account_private,
    })
}

fn scalar_from_bytes(bytes: &[u8; 32]) -> Option<Zeroizing<Scalar>> {
    // k256::Scalar implements DefaultIsZeroes, so Zeroizing clears this explicit
    // parsed scalar storage on drop, including invalid-derivation exits.
    let field = Zeroizing::new(FieldBytes::from(*bytes));
    Option::<Scalar>::from(Scalar::from_repr(*field)).map(Zeroizing::new)
}

pub(crate) fn public_key_from_secret(bytes: &[u8; 32]) -> Result<([u8; 33], ProjectivePoint)> {
    let scalar = scalar_from_bytes(bytes).ok_or(WalletError::InvalidSeed)?;
    if bool::from(scalar.is_zero()) {
        return Err(WalletError::InvalidSeed);
    }
    let point = ProjectivePoint::GENERATOR * *scalar;
    Ok((encode_public_key(point)?, point))
}

pub(crate) fn parse_public_key(bytes: &[u8; 33]) -> Result<AffinePoint> {
    let encoded = Sec1Point::from_bytes(bytes).map_err(|_| WalletError::InvalidExtendedKey)?;
    Option::<AffinePoint>::from(AffinePoint::from_sec1_point(&encoded))
        .ok_or(WalletError::InvalidExtendedKey)
}

fn encode_public_key(point: ProjectivePoint) -> Result<[u8; 33]> {
    if bool::from(point.is_identity()) {
        return Err(WalletError::InvalidDerivation);
    }
    let encoded = AffinePoint::from(point).to_sec1_point(true);
    encoded
        .as_bytes()
        .try_into()
        .map_err(|_| WalletError::InvalidExtendedKey)
}

fn fingerprint(public_key: &[u8; 33]) -> [u8; 4] {
    hash160(public_key)[..4].try_into().expect("four bytes")
}

fn parse_fingerprint(input: &str) -> Option<[u8; 4]> {
    if input.len() != 8 {
        return None;
    }
    let mut out = [0u8; 4];
    for (i, pair) in input.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let value = |b: u8| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        };
        out[i] = (value(pair[0])? << 4) | value(pair[1])?;
    }
    Some(out)
}

fn parse_path_component(component: &str) -> Option<u32> {
    let hardened = component.ends_with('h') || component.ends_with('\'');
    let number = if hardened {
        &component[..component.len().checked_sub(1)?]
    } else {
        component
    };
    let value = number.parse::<u32>().ok()?;
    if value >= HARDENED {
        return None;
    }
    Some(value | if hardened { HARDENED } else { 0 })
}

fn electrum_wordlist() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&str>> = OnceLock::new();
    WORDS
        .get_or_init(|| ELECTRUM_WORDS.split_whitespace().collect())
        .as_slice()
}

fn validate_electrum_words(words: &str) -> Result<()> {
    let indices = electrum_word_indices();
    let tokens: Vec<_> = words.split_whitespace().collect();
    if tokens.is_empty()
        || tokens.len() > 32
        || tokens.iter().any(|word| !indices.contains_key(word))
    {
        return Err(WalletError::InvalidMnemonic);
    }
    Ok(())
}

fn electrum_bip39_checksum_valid(words: &str) -> bool {
    let tokens: Vec<_> = words.split_whitespace().collect();
    if !matches!(tokens.len(), 12 | 15 | 18 | 21 | 24) {
        return false;
    }
    let indices = electrum_word_indices();
    let mut integer = Zeroizing::new([0u8; 33]); // 24 words carry up to 264 bits.
    for (position, word) in tokens.iter().enumerate() {
        let Some(&index) = indices.get(word) else {
            return false;
        };
        for bit in 0..11 {
            if (index >> bit) & 1 != 0 {
                let bit_position = position * 11 + bit;
                integer[bit_position / 8] |= 1 << (bit_position % 8);
            }
        }
    }
    let checksum_length = 11 * tokens.len() / 33;
    let entropy_length = 32 * checksum_length;
    let mut entropy = Zeroizing::new(vec![0u8; entropy_length / 8]);
    for bit in 0..entropy_length {
        let source_bit = checksum_length + bit;
        if (integer[source_bit / 8] >> (source_bit % 8)) & 1 != 0 {
            let target_byte = entropy.len() - 1 - bit / 8;
            entropy[target_byte] |= 1 << (bit % 8);
        }
    }
    let hash = crate::encoding::sha256(&entropy);
    (0..checksum_length).all(|bit| {
        let actual = (integer[bit / 8] >> (bit % 8)) & 1;
        let expected = (hash[bit / 8] >> (7 - (bit % 8))) & 1;
        actual == expected
    })
}

fn electrum_word_indices() -> &'static HashMap<&'static str, usize> {
    static INDICES: OnceLock<HashMap<&str, usize>> = OnceLock::new();
    INDICES.get_or_init(|| {
        electrum_wordlist()
            .iter()
            .enumerate()
            .map(|(index, word)| (*word, index))
            .collect()
    })
}

fn normalize_electrum_text(text: &str) -> String {
    let decomposed = text.nfkd().flat_map(char::to_lowercase);
    let without_accents: String = decomposed.filter(|ch| !is_combining_mark(*ch)).collect();
    let collapsed = without_accents
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let chars: Vec<char> = collapsed.chars().collect();
    let mut normalized = String::with_capacity(collapsed.len());
    for (index, ch) in chars.iter().copied().enumerate() {
        let between_cjk = ch.is_whitespace()
            && index > 0
            && index + 1 < chars.len()
            && is_cjk(chars[index - 1])
            && is_cjk(chars[index + 1]);
        if !between_cjk {
            normalized.push(ch);
        }
    }
    normalized
}

fn is_cjk(ch: char) -> bool {
    let n = ch as u32;
    [
        (0x4e00, 0x9fff),
        (0x3400, 0x4dbf),
        (0x20000, 0x2a6df),
        (0x2a700, 0x2b73f),
        (0x2b740, 0x2b81f),
        (0xf900, 0xfaff),
        (0x2f800, 0x2fa1d),
        (0x3190, 0x319f),
        (0x2e80, 0x2eff),
        (0x2f00, 0x2fdf),
        (0x31c0, 0x31ef),
        (0x2ff0, 0x2fff),
        (0xe0100, 0xe01ef),
        (0x3100, 0x312f),
        (0x31a0, 0x31bf),
        (0xff00, 0xffef),
        (0x3040, 0x309f),
        (0x30a0, 0x30ff),
        (0x31f0, 0x31ff),
        (0x1b000, 0x1b0ff),
        (0xac00, 0xd7af),
        (0x1100, 0x11ff),
        (0xa960, 0xa97f),
        (0xd7b0, 0xd7ff),
        (0x3130, 0x318f),
        (0xa4d0, 0xa4ff),
        (0x16f00, 0x16f9f),
        (0xa000, 0xa48f),
        (0xa490, 0xa4cf),
    ]
    .iter()
    .any(|(min, max)| (*min..=*max).contains(&n))
}

fn electrum_is_segwit_seed(words: &str) -> bool {
    let digest = Zeroizing::new(crate::encoding::hmac_sha512(
        b"Seed version",
        words.as_bytes(),
    ));
    digest[0] == 0x10 && digest[1] & 0xf0 == 0
}

fn electrum_mnemonic_to_seed(words: &str, passphrase: &str) -> Zeroizing<[u8; 64]> {
    let normalized_passphrase = Zeroizing::new(normalize_electrum_text(passphrase));
    let salt = Zeroizing::new(format!("electrum{}", normalized_passphrase.as_str()));
    pbkdf2_sha512_block(words.as_bytes(), salt.as_bytes(), 2048, 1)
}

// RFC 8018 F(P,S,c,i). Only the fixed c=2048, i=1 call above is used for
// native Electrum mnemonics. Keep the block testable on arbitrary octets.
fn pbkdf2_sha512_block(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    index: u32,
) -> Zeroizing<[u8; 64]> {
    debug_assert!(iterations > 0 && index > 0);
    let mut first_block = Zeroizing::new(salt.to_vec());
    first_block.extend_from_slice(&index.to_be_bytes());
    let mut u = Zeroizing::new(crate::encoding::hmac_sha512(password, &first_block));
    let mut seed = Zeroizing::new(*u);
    for _ in 1..iterations {
        u = Zeroizing::new(crate::encoding::hmac_sha512(password, &*u));
        for (dst, src) in seed.iter_mut().zip(u.iter()) {
            *dst ^= src;
        }
    }
    seed
}

#[test]
fn wycheproof_pbkdf2_sha512() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../fixtures/wycheproof/pbkdf2_hmacsha512_test.json"
    ))
    .unwrap();
    let mut count = 0;
    for group in vectors["testGroups"].as_array().unwrap() {
        for t in group["tests"].as_array().unwrap() {
            assert_eq!(t["result"], "valid");
            let bytes = |k: &str| hex::decode(t[k].as_str().unwrap()).unwrap();
            let n = usize::try_from(t["dkLen"].as_u64().unwrap()).unwrap();
            let c = u32::try_from(t["iterationCount"].as_u64().unwrap()).unwrap();
            let mut dk = vec![];
            for i in 1..=n.div_ceil(64) {
                dk.extend_from_slice(&*pbkdf2_sha512_block(
                    &bytes("password"),
                    &bytes("salt"),
                    c,
                    i as u32,
                ));
            }
            assert_eq!(dk[..n], bytes("dk"), "tcId {}", t["tcId"]);
            count += 1;
        }
    }
    assert_eq!(count, 58);
}

fn electrum_encode_entropy(entropy: &[u8; 17], wordlist: &[&str]) -> String {
    let mut entropy = Zeroizing::new(*entropy);
    let mut words = Vec::with_capacity(13);
    while entropy.iter().any(|byte| *byte != 0) {
        let mut remainder = 0u32;
        for byte in entropy.iter_mut() {
            let value = remainder * 256 + u32::from(*byte);
            *byte = (value / 2048) as u8;
            remainder = value % 2048;
        }
        words.push(wordlist[remainder as usize]);
    }
    words.join(" ")
}

fn increment_big_endian(value: &mut [u8; 17]) {
    for byte in value.iter_mut().rev() {
        let (next, overflow) = byte.overflowing_add(1);
        *byte = next;
        if !overflow {
            break;
        }
    }
}

fn sign_digest_with_secret(secret: &[u8; 32], digest: &[u8; 32]) -> Result<[u8; 64]> {
    let field = Zeroizing::new(FieldBytes::from(*secret));
    let signing_key =
        k256::ecdsa::SigningKey::from_bytes(&field).map_err(|_| WalletError::InvalidSeed)?;
    let signature: k256::ecdsa::Signature = signing_key
        .sign_prehash(digest)
        .map_err(|_| WalletError::CryptoFailure)?;
    let signature = signature.normalize_s();
    Ok(signature.to_bytes().into())
}

fn tagged_hash(tag: &[u8], data: &[u8]) -> [u8; 32] {
    let tag_hash = crate::encoding::sha256(tag);
    let mut preimage = Zeroizing::new(Vec::with_capacity(64 + data.len()));
    preimage.extend_from_slice(&tag_hash);
    preimage.extend_from_slice(&tag_hash);
    preimage.extend_from_slice(data);
    crate::encoding::sha256(&preimage)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::{hex_decode_32, hex_encode};

    const VECTOR_MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn bip39_seed_matches_official_trezor_vector() {
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, VECTOR_MNEMONIC).unwrap();
        let seed = Zeroizing::new(mnemonic.to_seed("TREZOR"));
        assert_eq!(
            hex_encode(&*seed),
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
        );
    }

    #[test]
    fn bip84_mainnet_public_key_matches_official_vector() {
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, VECTOR_MNEMONIC).unwrap();
        let seed = Zeroizing::new(mnemonic.to_seed(""));
        let mut node = ExtendedPrivateKey::master(&*seed).unwrap();
        for index in [84 | HARDENED, HARDENED, HARDENED, 0, 0] {
            node = node.child(index).unwrap();
        }
        let (public_key, _) = public_key_from_secret(&node.key).unwrap();
        assert_eq!(
            hex_encode(&public_key),
            "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c"
        );
    }

    #[test]
    fn bip340_signing_matches_official_vectors_zero_through_three() {
        // Published signing vectors 0-3 from BIP340's test-vectors.csv.
        // Deterministic auxiliary input is confined to this private test helper.
        let vectors = [
            (
                "0000000000000000000000000000000000000000000000000000000000000003",
                "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                concat!(
                    "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215",
                    "25F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0"
                ),
            ),
            (
                "B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF",
                "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
                "0000000000000000000000000000000000000000000000000000000000000001",
                "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
                concat!(
                    "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE3341",
                    "8906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A"
                ),
            ),
            (
                "C90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B14E5C9",
                "DD308AFEC5777E13121FA72B9CC1B7CC0139715309B086C960E18FD969774EB8",
                "C87AA53824B4D7AE2EB035A2B5BBBCCC080E76CDC6D1692C4B0B62D798E6D906",
                "7E2D58D8B3BCDF1ABADEC7829054F90DDA9805AAB56C77333024B9D0A508B75C",
                concat!(
                    "5831AAEED7B44BB74E5EAB94BA9D4294C49BCF2A60728D8B4C200F50DD313C1B",
                    "AB745879A5AD954A72C45A91C3A51D3C7ADEA98D82F8481E0E1E03674A6F3FB7"
                ),
            ),
            (
                "0B432B2677937381AEF05BB02A66ECD012773062CF3FA2549E44F58ED2401710",
                "25D1DFF95105F5253C4022F628A996AD3A0D95FBF21D468A1B33F8C160D8F517",
                "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
                "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
                concat!(
                    "7EB0509757E246F19449885651611CB965ECC1A187DD51B64FDA1EDC9637D5EC",
                    "97582B9CB13DB3933705B32BA982AF5AF25FD78881EBB32771FC5922EFC66EA3"
                ),
            ),
        ];

        for (secret_hex, public_hex, aux_hex, message_hex, signature_hex) in vectors {
            let secret = hex_decode_32(secret_hex).unwrap();
            let expected_public = hex_decode_32(public_hex).unwrap();
            let aux_rand = hex_decode_32(aux_hex).unwrap();
            let message = hex_decode_32(message_hex).unwrap();
            let expected_signature: [u8; 64] =
                hex::decode(signature_hex).unwrap().try_into().unwrap();
            let key = DerivedSecretKey::from_zeroizing_bytes(Zeroizing::new(secret)).unwrap();

            assert_eq!(key.xonly_public_key().unwrap().0, expected_public);
            assert_eq!(
                key.sign_schnorr_digest_with_aux_rand(message, &aux_rand)
                    .unwrap(),
                expected_signature
            );
        }
    }

    #[test]
    fn bip340_signing_uses_os_aux_randomness_and_returns_verifiable_signatures() {
        use k256::schnorr::signature::hazmat::PrehashVerifier;

        let mut secret = [0u8; 32];
        secret[31] = 3;
        let key = DerivedSecretKey::from_zeroizing_bytes(Zeroizing::new(secret)).unwrap();
        let xonly = key.xonly_public_key().unwrap().0;
        let xonly_field = FieldBytes::from(xonly);
        let verifying_key = k256::schnorr::VerifyingKey::from_bytes(&xonly_field).unwrap();
        let message = [0x5a; 32];

        let first = key.sign_schnorr_digest(message).unwrap();
        let second = key.sign_schnorr_digest(message).unwrap();
        assert_ne!(
            first, second,
            "fresh OS auxiliary randomness should vary signatures"
        );

        for signature in [first, second] {
            let signature = k256::schnorr::Signature::from_bytes(&signature).unwrap();
            verifying_key.verify_prehash(&message, &signature).unwrap();
        }
    }

    #[test]
    fn bip340_signing_fails_closed_when_os_randomness_is_unavailable() {
        let mut secret = [0u8; 32];
        secret[31] = 3;
        let key = DerivedSecretKey::from_zeroizing_bytes(Zeroizing::new(secret)).unwrap();
        let mut calls = 0;

        let result = key.sign_schnorr_digest_with_random_source([0; 32], |_aux_rand| {
            calls += 1;
            Err(WalletError::RandomFailure)
        });

        assert_eq!(result, Err(WalletError::RandomFailure));
        assert_eq!(
            calls, 1,
            "entropy failure must not trigger a zero-aux fallback"
        );
    }

    #[test]
    fn active_profile_account_exports_watch_only_descriptors_and_both_chains() {
        let wallet = restore_mnemonic(VECTOR_MNEMONIC, "").unwrap();
        let receive = wallet.address(0, 0).unwrap();
        let change = wallet.address(1, 0).unwrap();
        assert!(receive.starts_with(&format!("{}1q", harbor_net::HRP)));
        assert!(change.starts_with(&format!("{}1q", harbor_net::HRP)));
        assert_ne!(receive, change);
        assert_eq!(wallet.account().script_pubkey(0, 0).unwrap().len(), 22);

        let (external, internal) = wallet.descriptors().unwrap();
        assert!(crate::encoding::check_descriptor_checksum(&external).is_some());
        assert!(crate::encoding::check_descriptor_checksum(&internal).is_some());
        let external_account = Account::from_descriptor(&external).unwrap();
        let watch = WatchOnly::from_descriptor(&internal).unwrap();
        assert_eq!(
            external_account.address(0, 5).unwrap(),
            wallet.address(0, 5).unwrap()
        );
        assert_eq!(
            watch.account().address(1, 5).unwrap(),
            wallet.address(1, 5).unwrap()
        );
        assert_eq!(
            watch.account().master_fingerprint(),
            wallet.account().master_fingerprint()
        );
        assert!(Account::from_descriptor(&external.replace("#", "#0")).is_err());
    }

    #[test]
    fn bip84_account_indexes_roundtrip_and_match_published_and_core_vectors() {
        let first = restore_mnemonic(VECTOR_MNEMONIC, "").unwrap();
        let second = first.account_at(1).unwrap();
        assert_eq!(first.account().account_index(), Some(0));
        assert_eq!(second.account().account_index(), Some(1));
        assert_eq!(
            second.account().derivation_path(),
            &[
                84 | HARDENED,
                harbor_net::COIN_TYPE | HARDENED,
                1 | HARDENED
            ]
        );
        assert_ne!(first.address(0, 0).unwrap(), second.address(0, 0).unwrap());

        let public = Account::from_account_xpub(&second.account_xpub()).unwrap();
        assert_eq!(public.derivation_path(), second.account().derivation_path());
        assert_eq!(public.address(0, 0).unwrap(), second.address(0, 0).unwrap());
        let descriptors = second.descriptors().unwrap();
        assert_eq!(
            Account::from_descriptor(&descriptors.0)
                .unwrap()
                .account_index(),
            Some(1)
        );
        assert_eq!(
            Account::from_descriptor(&descriptors.1)
                .unwrap()
                .account_index(),
            Some(1)
        );

        assert!(first.account_at(HARDENED).is_err());
        assert!(first.account_at(u32::MAX).is_err());

        use k256::ecdsa::signature::hazmat::PrehashVerifier;
        let digest = [0x42; 32];
        let signature = second.sign_digest(0, 0, digest).unwrap();
        let verifying_key = k256::ecdsa::VerifyingKey::from_sec1_bytes(
            &second.account().derive_public_key(0, 0).unwrap(),
        )
        .unwrap();
        let signature = k256::ecdsa::Signature::from_slice(&signature).unwrap();
        verifying_key.verify_prehash(&digest, &signature).unwrap();

        // The published BIP84 account-0 address is checked against the standard vector at
        // https://bips.dev/84/. Account 1
        // was independently derived with Bitcoin Core 32.1 `getdescriptorinfo`/`deriveaddresses`
        // from the same BIP39 root using m/84'/0'/1'/0/0.
        #[cfg(feature = "mainnet")]
        {
            assert_eq!(
                first.address(0, 0).unwrap(),
                "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
            );
            assert_eq!(
                second.address(0, 0).unwrap(),
                "bc1qku0qh0mc00y8tk0n65x2tqw4trlspak0fnjmfz"
            );
        }
    }

    #[test]
    fn bip84_account_import_rejects_wrong_network_and_origin_path() {
        let wallet = restore_mnemonic(VECTOR_MNEMONIC, "")
            .unwrap()
            .account_at(1)
            .unwrap();
        let mut payload = base58check_decode(&wallet.account_xpub()).unwrap();
        let other_version = if harbor_net::MAINNET {
            0x0435_87cf_u32
        } else {
            0x0488_b21e_u32
        };
        payload[..4].copy_from_slice(&other_version.to_be_bytes());
        let wrong_network = base58check_encode(&payload);
        assert!(Account::from_account_xpub(&wrong_network).is_err());

        let descriptor = wallet.account().descriptor(0).unwrap();
        let body = check_descriptor_checksum(&descriptor).unwrap();
        let wrong_path = body.replace("/1h]", "/2h]");
        let wrong_path = format!("{wrong_path}#{}", descriptor_checksum(&wrong_path).unwrap());
        assert!(Account::from_descriptor(&wrong_path).is_err());
    }

    #[test]
    fn generated_mnemonic_is_restorable_without_logging_secrets() {
        let phrase = generate_mnemonic().unwrap();
        assert_eq!(phrase.split_whitespace().count(), 12);
        let a = restore_mnemonic(&phrase, "").unwrap();
        let b = restore_mnemonic(&phrase, "").unwrap();
        assert_eq!(a.account_xpub(), b.account_xpub());
        assert_eq!(a.address(0, 17).unwrap(), b.address(0, 17).unwrap());
        assert!(restore_mnemonic("abandon abandon", "").is_err());
    }

    #[test]
    fn electrum_pbkdf2_matches_upstream_vectors() {
        let words =
            "wild father tree among universe such mobile favorite target dynamic credit identify";
        assert!(electrum_is_segwit_seed(words));
        assert_eq!(
            hex_encode(&*electrum_mnemonic_to_seed(words, "")),
            "aac2a6302e48577ab4b46f23dbae0774e2e62c796f797d0a1b5faeb528301e3064342dafb79069e7c4c6b8c38ae11d7a973bec0d4f70626f8cc5184a8d0b0756"
        );
        let passphrase = "Did you ever hear the tragedy of Darth Plagueis the Wise?";
        assert_eq!(
            hex_encode(&*electrum_mnemonic_to_seed(words, passphrase)),
            "4aa29f2aeb0127efb55138ab9e7be83b36750358751906f86c662b21a1ea1370f949e6d1a12fa56d3d93cadda93038c76ac8118597364e46f5156fde6183c82f"
        );
        assert_eq!(
            hex_encode(&*electrum_mnemonic_to_seed("foobar", "none")),
            "741b72fd15effece6bfe5a26a52184f66811bd2be363190e07a42cca442b1a5bb22b3ad0eb338197287e6d314866c7fba863ac65d3f156087a5052ebc7157fce"
        );

        let japanese = "なのか ひろい しなん まなぶ つぶす さがす おしゃれ かわく おいかける けさき かいとう さたん";
        let normalized_japanese = normalize_electrum_text(japanese);
        assert!(!normalized_japanese.contains(' '));
        assert_eq!(
            hex_encode(&*electrum_mnemonic_to_seed(&normalized_japanese, "")),
            "d3eaf0e44ddae3a5769cb08a26918e8b308258bcb057bb704c6f69713245c0b35cb92c03df9c9ece5eff826091b4e74041e010b701d44d610976ce8bfb66a8ad"
        );

        let chinese = "眼 悲 叛 改 节 跃 衡 响 疆 股 遂 冬";
        let passphrase = "给我一些测试向量谷歌";
        assert_eq!(
            hex_encode(&*electrum_mnemonic_to_seed(
                &normalize_electrum_text(chinese),
                &normalize_electrum_text(passphrase),
            )),
            "6c03dd0615cf59963620c0af6840b52e867468cc64f20a1f4c8155705738e87b8edb0fc8a6cee4085776cb3a629ff88bb1a38f37085efdbf11ce9ec5a7fa5f71"
        );
    }

    #[test]
    fn electrum_single_sig_derivation_and_descriptor_match_upstream() {
        let words = "bitter grass shiver impose acquire brush forget axis eager alone wine silver";
        let wallet = restore_electrum_mnemonic(words, "").unwrap();
        let actual = base58check_decode(&wallet.account().to_vpub().unwrap()).unwrap();
        let upstream_mainnet = base58check_decode(
            "zpub6nsHdRuY92FsMKdbn9BfjBCG6X8pyhCibNP6uDvpnw2cyrVhecvHRMa3Ne8kdJZxjxgwnpbHLkcR4bfnhHy6auHPJyDTQ3kianeuVLdkCYQ",
        )
        .unwrap();
        assert_eq!(actual[..4], ACTIVE_VPUB.to_be_bytes());
        assert_eq!(&actual[4..], &upstream_mainnet[4..]);
        assert_eq!(wallet.account().derivation_path(), &[HARDENED]);
        assert_eq!(
            &base58check_decode(&wallet.account_xpub()).unwrap()[..4],
            &ACTIVE_XPUB.to_be_bytes()
        );
        assert_eq!(
            &base58check_decode(&wallet.account().to_vpub().unwrap()).unwrap()[..4],
            &ACTIVE_VPUB.to_be_bytes()
        );
        assert!(wallet.account_at(1).is_err());

        let descriptor = wallet.account().descriptor(0).unwrap();
        assert!(descriptor.contains("/0h]"));
        let restored = Account::from_descriptor(&descriptor).unwrap();
        assert_eq!(restored.account_xpub(), wallet.account_xpub());
        assert_eq!(restored.fingerprint(), wallet.account().fingerprint());
        assert_eq!(
            restored.address(1, 0).unwrap(),
            wallet.address(1, 0).unwrap()
        );
        let nonstandard_body = format!(
            "wpkh([{} /0h]{} /0/*)",
            crate::encoding::hex_encode(&wallet.account().master_fingerprint().unwrap()),
            wallet.account().to_vpub().unwrap()
        )
        .replace(" ", "");
        let legacy_vpub_descriptor = format!(
            "{nonstandard_body}#{}",
            crate::descriptor_checksum(&nonstandard_body).unwrap()
        );
        assert_eq!(
            Account::from_descriptor(&legacy_vpub_descriptor)
                .unwrap()
                .address(0, 0)
                .unwrap(),
            wallet.address(0, 0).unwrap()
        );
        assert!(
            restore_electrum_mnemonic(
                "cram swing cover prefer miss modify ritual silly deliver chunk behind inform able",
                ""
            )
            .is_err()
        );
    }

    #[test]
    fn electrum_multisig_account_matches_upstream_vpub_payload() {
        let words = "snow nest raise royal more walk demise rotate smooth spirit canyon gun";
        let wallet = restore_electrum_multisig_mnemonic(words, "").unwrap();
        let actual = base58check_decode(&wallet.to_vpub()).unwrap();
        let upstream_mainnet = base58check_decode(
            "Zpub6xwgqLvc42wXB1wEELTdALD9iXwStMUkGqBgxkJFYumaL2dWgNvUkjEDWyDFZD3fZuDWDzd1KQJ4NwVHS7hs6H6QkpNYSShfNiUZsgMdtNg",
        )
        .unwrap();
        assert_eq!(actual[..4], ACTIVE_VPUB_MULTISIG.to_be_bytes());
        assert_eq!(&actual[4..], &upstream_mainnet[4..]);
        assert_eq!(wallet.account().derivation_path(), &[1 | HARDENED]);
        assert_eq!(
            &base58check_decode(&wallet.account_xpub()).unwrap()[..4],
            &ACTIVE_XPUB.to_be_bytes()
        );
        assert_eq!(
            &base58check_decode(&wallet.to_vpub()).unwrap()[..4],
            &ACTIVE_VPUB_MULTISIG.to_be_bytes()
        );
        assert_eq!(
            wallet.derive_public_key(0, 0).unwrap(),
            wallet.account().derive_public_key(0, 0).unwrap()
        );
        assert_eq!(
            &base58check_decode(&wallet.to_vpub()).unwrap()[..4],
            &ACTIVE_VPUB_MULTISIG.to_be_bytes()
        );

        let imported = ElectrumMultisigAccount::from_extended_key(
            &wallet.to_vpub(),
            Some(wallet.fingerprint()),
        )
        .unwrap();
        assert_eq!(imported.fingerprint(), wallet.fingerprint());
        assert_eq!(
            imported.derive_public_key(1, 7).unwrap(),
            wallet.derive_public_key(1, 7).unwrap()
        );
        assert!(
            ElectrumMultisigAccount::from_extended_key(&wallet.to_vpub(), Some([0, 0, 0, 0]))
                .is_err()
        );
        let testnet_tpub = wallet.account.xpub.serialize_with_version(ACTIVE_XPUB);
        assert_eq!(
            ElectrumMultisigAccount::from_extended_key(&testnet_tpub, Some(wallet.fingerprint()))
                .unwrap()
                .derive_public_key(0, 0)
                .unwrap(),
            wallet.derive_public_key(0, 0).unwrap()
        );
    }

    #[test]
    fn electrum_generation_is_valid_native_segwit_not_bip39() {
        let phrase = generate_electrum_mnemonic().unwrap();
        assert!(electrum_is_segwit_seed(&phrase));
        assert!(!electrum_bip39_checksum_valid(&phrase));
        assert_eq!(phrase.split_whitespace().count(), 12);
        assert!(restore_electrum_mnemonic(&phrase, "").is_ok());
    }

    #[test]
    fn bip48_multisig_returns_active_profile_vpub_and_signs_low_s() {
        use k256::ecdsa::signature::hazmat::PrehashVerifier;

        let wallet = restore_bip48_multisig_mnemonic(VECTOR_MNEMONIC, "").unwrap();
        assert_eq!(
            &base58check_decode(&wallet.to_vpub()).unwrap()[..4],
            &ACTIVE_VPUB_MULTISIG.to_be_bytes()
        );
        assert_eq!(wallet.account().derivation_path().len(), 4);
        let digest = [7u8; 32];
        let signature = wallet.sign_digest(0, 3, digest).unwrap();
        let verifying_key =
            k256::ecdsa::VerifyingKey::from_sec1_bytes(&wallet.derive_public_key(0, 3).unwrap())
                .unwrap();
        let signature = k256::ecdsa::Signature::from_slice(&signature).unwrap();
        assert_eq!(signature.normalize_s(), signature);
        verifying_key.verify_prehash(&digest, &signature).unwrap();

        let public_account = ElectrumMultisigAccount::from_extended_key(
            &wallet.account_xpub(),
            Some(wallet.fingerprint()),
        )
        .unwrap();
        assert_eq!(
            public_account.derivation_path(),
            &[
                48 | HARDENED,
                harbor_net::COIN_TYPE | HARDENED,
                HARDENED,
                2 | HARDENED,
            ]
        );
        assert!(ElectrumMultisigAccount::from_extended_key(&wallet.account_xpub(), None).is_err());
    }

    #[test]
    fn active_profile_drives_bip84_path_address_hrp_and_xpub_version() {
        let wallet = restore_mnemonic(VECTOR_MNEMONIC, "").unwrap();
        assert_eq!(wallet.account().derivation_path(), &ACCOUNT_PATH);
        assert!(
            wallet
                .address(0, 0)
                .unwrap()
                .starts_with(&format!("{}1", harbor_net::HRP))
        );
        let payload = base58check_decode(&wallet.account_xpub()).unwrap();
        assert_eq!(&payload[..4], &harbor_net::XPUB);
        assert_eq!(
            Account::from_account_xpub(&wallet.account_xpub())
                .unwrap()
                .address(0, 0)
                .unwrap(),
            wallet.address(0, 0).unwrap()
        );
    }
}

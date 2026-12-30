//! Network-specific native P2WSH, sorted by compressed child key (BIP67).
//!
//! Cosigner origins are explicit. A BIP48 origin is a claim by its owner.
//! Compare the descriptor and first receive address on independent devices.
//! No seed or private account material is serialized by this crate.
#![forbid(unsafe_code)]

mod bsms;
mod packet;
pub use bsms::{BsmsKeyRecord, BsmsToken};
pub use packet::{Input, Output, Packet, Review, ReviewedInput};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use wallet_keys::{ElectrumMultisigAccount as Account, ElectrumMultisigKeystore as Signer};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Use a native multisig extended public key with a matching network and key origin")]
    Origin,
    #[error("Invalid or duplicate cosigner, threshold or descriptor checksum")]
    Policy,
    #[error(
        "Malformed or unsupported multisig PSBT. Use native P2WSH with full key paths and SIGHASH_ALL."
    )]
    Packet,
    #[error("This cosigner or script does not belong to this policy")]
    Mismatch,
    #[error("Invalid, duplicate or conflicting partial signature")]
    Signature,
    #[error("More cosigners are required")]
    Pending,
    #[error("Invalid payment, input value or fee")]
    Amount,
    #[error("The reviewed packet changed")]
    Review,
    #[error("{0}")]
    Key(#[from] wallet_keys::WalletError),
}
pub type Result<T> = std::result::Result<T, Error>;

fn origin(a: &Account) -> String {
    let mut s = format!("[{}", hex::encode(a.fingerprint()));
    for level in a.derivation_path() {
        s.push_str(&format!("/{}h", level & 0x7fff_ffff));
    }
    s.push(']');
    s
}
pub fn public_cosigner(signer: &Signer) -> String {
    format!("{}{}", origin(signer.account()), signer.to_vpub())
}
fn parse_account(text: &str) -> Result<Account> {
    let s = text.trim();
    if s.len() > 200 || !s.is_ascii() {
        return Err(Error::Origin);
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (prefix, key) = rest.split_once(']').ok_or(Error::Origin)?;
        let fp = prefix.split_once('/').ok_or(Error::Origin)?.0;
        let fp = hex::decode(fp)
            .map_err(|_| Error::Origin)?
            .try_into()
            .map_err(|_| Error::Origin)?;
        let account = Account::from_extended_key(key, Some(fp)).map_err(|_| Error::Origin)?;
        let (_, path) = prefix.split_once('/').ok_or(Error::Origin)?;
        if origin(&account) != format!("[{}/{}]", hex::encode(fp), path.replace(['\'', 'H'], "h")) {
            return Err(Error::Origin);
        }
        Ok(account)
    } else {
        Account::from_extended_key(s, None).map_err(|_| Error::Origin)
    }
}

/// A native BIP48 or Electrum policy with 2 to 15 independent cosigners.
#[derive(Clone)]
pub struct Policy {
    threshold: u8,
    accounts: Vec<Account>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Derived {
    pub witness_script: Vec<u8>,
    pub script_pubkey: Vec<u8>,
    /// Compressed key to BIP174 origin (fp + little-endian derivation).
    pub origins: BTreeMap<[u8; 33], Vec<u8>>,
}

/// A public BIP129 BSMS 1.0 descriptor record. The descriptor and first
/// address are public wallet-policy data; this type never contains signing
/// material. Importers verify concrete descriptor checksums, supported path
/// restrictions, and the first receive address before returning a record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BsmsDescriptorRecord {
    descriptor: String,
    path_restrictions: Vec<String>,
    first_address: String,
}

impl BsmsDescriptorRecord {
    /// Create the standard receive/change template used for this policy.
    pub fn for_policy(policy: &Policy) -> Result<Self> {
        let mut body = format!("wsh(sortedmulti({}", policy.threshold);
        for account in &policy.accounts {
            body.push_str(&format!(
                ",{}{}/**",
                origin(account),
                account.account_xpub()
            ));
        }
        body.push_str("))");
        let record = Self {
            // BIP129's descriptor-template form uses `/**`, which is not a
            // concrete BIP380 descriptor. The official BSMS 1.0 vectors leave
            // this template without a checksum; the expanded descriptor is
            // checksummed when parsed below.
            descriptor: body,
            path_restrictions: vec!["/0/*".into(), "/1/*".into()],
            first_address: policy.address(0, 0)?,
        };
        record.verify()?;
        Ok(record)
    }

    /// Parse a BIP129 round-2 descriptor record. One final LF is accepted;
    /// CRLF, extra records, duplicate restrictions, and unsupported paths are
    /// rejected instead of being silently normalized.
    pub fn parse(text: &str) -> Result<Self> {
        if text.len() > 8192 || !text.is_ascii() || text.contains('\r') {
            return Err(Error::Policy);
        }
        let text = text.strip_suffix('\n').unwrap_or(text);
        let lines = text.split('\n').collect::<Vec<_>>();
        if lines.len() != 4 || lines[0] != "BSMS 1.0" || lines[1].is_empty() || lines[3].is_empty()
        {
            return Err(Error::Policy);
        }

        let path_restrictions = if lines[2] == "No path restrictions" {
            Vec::new()
        } else {
            let paths = lines[2].split(',').map(str::to_owned).collect::<Vec<_>>();
            let mut seen = BTreeSet::new();
            if paths.is_empty()
                || paths.len() > 2
                || paths
                    .iter()
                    .any(|p| !matches!(p.as_str(), "/0/*" | "/1/*") || !seen.insert(p.clone()))
            {
                return Err(Error::Policy);
            }
            paths
        };

        let (body, check) = lines[1]
            .split_once('#')
            .map_or((lines[1], None), |(body, check)| (body, Some(check)));
        if body.contains('#') {
            return Err(Error::Policy);
        }
        let is_template = body.contains("/**");
        match (is_template, check) {
            (true, Some(check)) if wallet_keys::descriptor_checksum(body)? != check => {
                return Err(Error::Policy);
            }
            (false, Some(check)) if wallet_keys::descriptor_checksum(body)? != check => {
                return Err(Error::Policy);
            }
            (false, None) => return Err(Error::Policy),
            _ => {}
        }
        if is_template != !path_restrictions.is_empty() {
            return Err(Error::Policy);
        }
        let record = Self {
            descriptor: lines[1].to_owned(),
            path_restrictions,
            first_address: lines[3].to_owned(),
        };
        record.verify()?;
        Ok(record)
    }

    /// Serialize the four BIP129 record lines without an added final newline.
    pub fn serialize(&self) -> String {
        let restrictions = if self.path_restrictions.is_empty() {
            "No path restrictions".to_owned()
        } else {
            self.path_restrictions.join(",")
        };
        format!(
            "BSMS 1.0\n{}\n{}\n{}",
            self.descriptor, restrictions, self.first_address
        )
    }

    pub fn descriptor(&self) -> &str {
        &self.descriptor
    }

    pub fn path_restrictions(&self) -> &[String] {
        &self.path_restrictions
    }

    pub fn first_address(&self) -> &str {
        &self.first_address
    }

    /// Reconstruct the supported policy and authenticate the first address.
    /// BIP129 path templates are currently accepted for the standard
    /// `/0/*,/1/*` branches (in either order); other valid BIP129 paths remain
    /// unsupported until Harbor supports those derivation paths.
    pub fn verify(&self) -> Result<Policy> {
        let (body, check) = self
            .descriptor
            .split_once('#')
            .map_or((self.descriptor.as_str(), None), |(body, check)| {
                (body, Some(check))
            });
        if body.contains('#') {
            return Err(Error::Policy);
        }
        let is_template = body.contains("/**");
        match (is_template, check) {
            (true, Some(check)) if wallet_keys::descriptor_checksum(body)? != check => {
                return Err(Error::Policy);
            }
            (false, Some(check)) if wallet_keys::descriptor_checksum(body)? != check => {
                return Err(Error::Policy);
            }
            (false, None) => return Err(Error::Policy),
            _ => {}
        }
        let (expanded, branch) = if is_template {
            let first = self.path_restrictions.first().ok_or(Error::Policy)?;
            let branch = if first == "/0/*" { 0 } else { 1 };
            let expanded_body = body.replace("/**", first);
            if expanded_body.matches("/*").count() < 2 {
                return Err(Error::Policy);
            }
            let expanded = format!(
                "{expanded_body}#{}",
                wallet_keys::descriptor_checksum(&expanded_body)?
            );
            (expanded, branch)
        } else {
            if !self.path_restrictions.is_empty() {
                return Err(Error::Policy);
            }
            let branch = if body.contains("/<0;1>/*") || body.contains("/0/*") {
                0
            } else if body.contains("/1/*") {
                1
            } else {
                return Err(Error::Policy);
            };
            (self.descriptor.clone(), branch)
        };
        let policy = Policy::from_descriptor(&expanded)?;
        if policy.address(branch, 0)? != self.first_address {
            return Err(Error::Mismatch);
        }
        Ok(policy)
    }
}

impl Policy {
    pub fn new(threshold: u8, members: &[impl AsRef<str>]) -> Result<Self> {
        if !(2..=15).contains(&members.len())
            || !(1..=members.len()).contains(&(threshold as usize))
        {
            return Err(Error::Policy);
        }
        let mut fps = BTreeSet::new();
        let mut keys = BTreeSet::new();
        let mut accounts = Vec::new();
        for item in members {
            let a = parse_account(item.as_ref())?;
            if !fps.insert(a.fingerprint()) || !keys.insert(a.derive_public_key(0, 0)?) {
                return Err(Error::Policy);
            }
            accounts.push(a);
        }
        accounts.sort_by_key(Account::account_xpub);
        Ok(Self {
            threshold,
            accounts,
        })
    }
    pub fn threshold(&self) -> u8 {
        self.threshold
    }
    pub fn count(&self) -> usize {
        self.accounts.len()
    }
    pub fn fingerprints(&self) -> Vec<String> {
        self.accounts
            .iter()
            .map(|a| hex::encode(a.fingerprint()))
            .collect()
    }
    pub fn has_signer(&self, s: &Signer) -> bool {
        self.accounts
            .iter()
            .any(|a| a.account_xpub() == s.account_xpub() && a.fingerprint() == s.fingerprint())
    }
    pub fn descriptor(&self, branch: u32) -> Result<String> {
        if branch > 1 {
            return Err(Error::Policy);
        }
        self.descriptor_suffix(if branch == 0 { "0" } else { "1" })
    }
    /// BIP389 receive/change descriptor, as exchanged by Sparrow.
    pub fn multipath_descriptor(&self) -> Result<String> {
        self.descriptor_suffix("<0;1>")
    }
    /// The signing keys never cross this interface.
    pub fn public_accounts(&self) -> &[Account] {
        &self.accounts
    }
    fn descriptor_suffix(&self, branch: &str) -> Result<String> {
        let mut s = format!("wsh(sortedmulti({}", self.threshold);
        for a in &self.accounts {
            s.push_str(&format!(",{}{}/{branch}/*", origin(a), a.account_xpub()))
        }
        s.push_str("))");
        Ok(format!("{}#{}", s, wallet_keys::descriptor_checksum(&s)?))
    }
    /// Import the public receive or change descriptor, requiring the checksum.
    pub fn from_descriptor(text: &str) -> Result<Self> {
        if text.len() > 4096 || !text.is_ascii() {
            return Err(Error::Policy);
        }
        let (body, check) = text.trim().split_once('#').ok_or(Error::Policy)?;
        if wallet_keys::descriptor_checksum(body)? != check {
            return Err(Error::Policy);
        }
        let mut parts = body
            .strip_prefix("wsh(sortedmulti(")
            .and_then(|s| s.strip_suffix("))"))
            .ok_or(Error::Policy)?
            .split(',');
        let threshold = parts
            .next()
            .ok_or(Error::Policy)?
            .parse::<u8>()
            .map_err(|_| Error::Policy)?;
        let mut branch = None;
        let mut members = Vec::new();
        for item in parts {
            let (member, b) = item
                .strip_suffix("/*")
                .and_then(|s| s.rsplit_once('/'))
                .ok_or(Error::Policy)?;
            if !matches!(b, "0" | "1" | "<0;1>") || branch.replace(b).is_some_and(|prev| prev != b)
            {
                return Err(Error::Policy);
            }
            members.push(member);
        }
        Self::new(threshold, &members)
    }
    pub fn derive(&self, branch: u32, index: u32) -> Result<Derived> {
        if branch > 1 || index >= 0x8000_0000 {
            return Err(Error::Mismatch);
        }
        let mut origins = BTreeMap::new();
        for a in &self.accounts {
            let key = a.derive_public_key(branch, index)?;
            let mut path = a.fingerprint().to_vec();
            for n in a.derivation_path().iter().chain([branch, index].iter()) {
                path.extend(n.to_le_bytes())
            }
            if origins.insert(key, path).is_some() {
                return Err(Error::Policy);
            }
        }
        let mut witness_script = vec![0x50 + self.threshold];
        for key in origins.keys() {
            witness_script.push(33);
            witness_script.extend(key);
        }
        witness_script.extend([0x50 + self.count() as u8, 0xae]);
        let mut script_pubkey = vec![0x00, 0x20];
        script_pubkey.extend(Sha256::digest(&witness_script));
        Ok(Derived {
            witness_script,
            script_pubkey,
            origins,
        })
    }
    pub fn address(&self, branch: u32, index: u32) -> Result<String> {
        Ok(wallet_keys::script_pubkey_to_testnet_address(
            &self.derive(branch, index)?.script_pubkey,
        )?)
    }
}

/// Normalize an imported cosigner into an origin and standard xpub/tpub.
pub fn account(key: &str) -> Result<Account> {
    parse_account(key)
}

/// Check a single public key before adding it to a proposed policy.
pub fn validate_cosigner(key: &str) -> Result<()> {
    parse_account(key).map(|_| ())
}

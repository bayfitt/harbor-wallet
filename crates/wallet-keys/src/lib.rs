//! Pure-Rust profile-aware wallet keys, BIP84 and Electrum descriptors, encrypted secrets, PSBTv0
//! creation, and PSBTv0/v2 import, review, and signing.
//!
//! The empty feature set selects Testnet4 through `harbor-net`. Regtest, Signet and Mainnet
//! are selected with explicit network features. This crate does not broadcast transactions.

mod bip32;
mod encoding;
mod message;
mod psbt;
mod secret;

pub use bip32::{
    Account, Bip48MultisigKeystore, DerivedExtendedKey, DerivedSecretKey, ElectrumMultisigAccount,
    ElectrumMultisigKeystore, SigningWallet, WatchOnly, generate_electrum_mnemonic,
    generate_mnemonic, restore_bip48_multisig_mnemonic, restore_electrum_mnemonic,
    restore_electrum_multisig_mnemonic, restore_mnemonic,
};
pub use message::{
    MessageApproval, approve_bip322_message, sign_bip322_simple,
    sign_bip322_simple_multisig_account, sign_bip322_simple_with_key, verify_bip322_legacy_for_key,
    verify_bip322_simple, verify_bip322_simple_for_key,
};
pub use psbt::{
    Payment, Psbt, PsbtInputDetails, PsbtOutputDetails, PsbtReview, PsbtTransactionDetails,
    ReviewWarning, ReviewWarningReason, ReviewedData, ReviewedOutput, SigningApproval,
    TaprootSigningInput, TaprootUtxo, Utxo, approve_review, create_cpfp_child, create_psbt,
    create_rbf_replacement, create_taproot_psbt, create_watch_psbt, create_watch_psbt_with_data,
    extract_signed_transaction, parse_psbt, review_psbt, review_psbt_with_account, sign_psbt,
    sign_taproot_psbt, verify_psbt_signatures,
};
pub use secret::{MAX_WALLET_PASSWORD_BYTES, decrypt_secret, encrypt_secret};

/// Strictly converts an active-profile P2PKH/P2SH/P2WPKH/P2WSH/P2TR address to scriptPubKey.
pub fn address_to_script_pubkey(address: &str) -> Result<Vec<u8>> {
    encoding::active_address_script(address).ok_or(WalletError::InvalidAddress)
}

/// Compatibility name; converts an address for the active harbor profile.
pub fn testnet_address_to_script_pubkey(address: &str) -> Result<Vec<u8>> {
    address_to_script_pubkey(address)
}

/// Encodes a recognized P2PKH/P2SH/P2WPKH/P2WSH/P2TR script for the active harbor profile.
pub fn script_pubkey_to_address(script: &[u8]) -> Result<String> {
    encoding::active_script_address(script).ok_or(WalletError::InvalidAddress)
}

/// Compatibility name; encodes for the active harbor profile.
pub fn script_pubkey_to_testnet_address(script: &[u8]) -> Result<String> {
    script_pubkey_to_address(script)
}

/// Returns the network selected for this build.
pub const fn active_profile() -> harbor_net::Profile {
    harbor_net::active()
}

/// Computes a BIP380 output descriptor checksum for a checksum-free descriptor body.
pub fn descriptor_checksum(body: &str) -> Result<String> {
    encoding::descriptor_checksum(body).ok_or(WalletError::InvalidDescriptor)
}

pub type Result<T> = std::result::Result<T, WalletError>;

/// Errors contain no mnemonic, passphrase, private key, or decrypted secret data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalletError {
    RandomFailure,
    InvalidMnemonic,
    InvalidSeed,
    InvalidDerivation,
    InvalidExtendedKey,
    InvalidDescriptor,
    InvalidAddress,
    InvalidAmount,
    DuplicateInput,
    EmptyInputs,
    EmptyOutputs,
    InsufficientFunds,
    FeeRateOutOfRange,
    InvalidTransaction,
    InvalidPsbt,
    UnsupportedPsbtVersion,
    MissingUtxo,
    InputNotOwned,
    ApprovalRequired,
    ApprovalMismatch,
    InvalidSignature,
    UnsupportedMessageScript,
    UnsupportedMessageVariant,
    MessageTooLarge,
    RbfNotSignaled,
    AmbiguousChange,
    ChangeWouldBeDust,
    UnsupportedFeeBump,
    UnsupportedCpfp,
    ParentTxidMismatch,
    InvalidEnvelope,
    AuthenticationFailed,
    CryptoFailure,
}

impl std::fmt::Display for WalletError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::RandomFailure => "operating-system randomness is unavailable",
            Self::InvalidMnemonic => "invalid English BIP39 mnemonic",
            Self::InvalidSeed => "invalid BIP32 seed or private scalar",
            Self::InvalidDerivation => "invalid or unsupported BIP32 derivation",
            Self::InvalidExtendedKey => "invalid active-profile extended public key",
            Self::InvalidDescriptor => "invalid or unchecked wallet descriptor",
            Self::InvalidAddress => "invalid address for the active profile",
            Self::InvalidAmount => "invalid or out-of-range satoshi amount",
            Self::DuplicateInput => "duplicate transaction input",
            Self::EmptyInputs => "transaction has no inputs",
            Self::EmptyOutputs => "transaction has no outputs",
            Self::InsufficientFunds => "selected inputs do not cover outputs and fee",
            Self::FeeRateOutOfRange => "fee rate is outside the supported safety range",
            Self::InvalidTransaction => "invalid or unsafe transaction",
            Self::InvalidPsbt => "invalid PSBT",
            Self::UnsupportedPsbtVersion => "PSBT version is not supported",
            Self::MissingUtxo => "PSBT input is missing its witness UTXO",
            Self::InputNotOwned => "PSBT input does not match this wallet",
            Self::ApprovalRequired => "explicit approval is required before signing",
            Self::ApprovalMismatch => "approval does not match the reviewed transaction",
            Self::InvalidSignature => "transaction signature is invalid",
            Self::UnsupportedMessageScript => {
                "BIP322 simple supports only native P2WPKH and Taproot key-path addresses"
            }
            Self::UnsupportedMessageVariant => {
                "BIP322 signature variant is not supported by the simple verifier"
            }
            Self::MessageTooLarge => "BIP322 message exceeds the supported size limit",
            Self::RbfNotSignaled => "original transaction does not explicitly signal BIP125 RBF",
            Self::AmbiguousChange => {
                "fee bump requires one unambiguous account-verified change output"
            }
            Self::ChangeWouldBeDust => "fee bump would consume or dust the change output",
            Self::UnsupportedFeeBump => {
                "fee bump supports only tested PSBTv0 P2WPKH inputs without unknown fields"
            }
            Self::UnsupportedCpfp => {
                "CPFP requires a supported, fully signed PSBTv0 parent without unknown fields"
            }
            Self::ParentTxidMismatch => "observed parent txid does not match the signed PSBT",
            Self::InvalidEnvelope => "invalid encrypted wallet secret envelope",
            Self::AuthenticationFailed => "wallet secret authentication failed",
            Self::CryptoFailure => "cryptographic operation failed",
        })
    }
}

impl std::error::Error for WalletError {}

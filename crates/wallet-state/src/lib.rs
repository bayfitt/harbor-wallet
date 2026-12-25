//! Local wallet persistence, scan results and authorization rules.
#![forbid(unsafe_code)]
pub mod fiat;
pub mod files;
pub mod friend;
pub mod inbox;
pub mod ledger;
pub mod personal;
pub mod private_worker;
pub mod profiles;
pub mod settings;
mod vault;
pub use ledger::{
    Anchor, Batch, Book, Coin, Delta, Observation, Path, SharedAccount, Source, Track, Watch,
};
use thiserror::Error;
pub use vault::{Creation, Session, towers};

/// Enforce external signing only for a dedicated external-signer Mainnet build.
pub const EXTERNAL_MAINNET_SIGNER_ONLY: bool =
    cfg!(feature = "external-mainnet-signer") && harbor_net::MAINNET;

#[derive(Debug, Error)]
pub enum Error {
    #[error("{0}")]
    Tower(#[from] tower_link::Error),
    #[error("Local storage is unavailable")]
    Storage(#[from] std::io::Error),
    #[error("A wallet already exists. It was left intact.")]
    Exists,
    #[error("Data exceeds the wallet size limit")]
    Size,
    #[error("Missing or damaged wallet data")]
    Corrupt,
    #[error("Wallet in use. Try again in a moment.")]
    Busy,
    #[error("System entropy unavailable")]
    Entropy,
    #[error("Use at least 12 characters, up to 65,535 UTF-8 bytes")]
    Password,
    #[error("Cannot unlock. Check your password and wallet backup.")]
    Unlock,
    #[error("Signing requires a local test wallet")]
    WatchOnly,
    #[error(
        "This Mainnet profile requires an external signer; local seed storage and signing are disabled"
    )]
    ExternalSignerRequired,
    #[error("The selected BIP352 scan range is not supported by this sync source")]
    Unsupported,
    #[error(
        "Historical BIP352 scan start {from_height} is at or below accepted trust checkpoint {checkpoint_height}; choose a height above {checkpoint_height}."
    )]
    HistoricalScanBeforeCheckpoint {
        from_height: u32,
        checkpoint_height: u32,
    },
    #[error("Sync again before using these coins")]
    Stale,
    #[error("Unlock Harbor to refresh this legacy scan plan with post-quantum encryption")]
    UpgradeRequired,
    #[error("Rescan required. The address window may have missed payments.")]
    Gap,
    #[error("Wrong network, outpoint or account")]
    Mismatch,
    #[error("Input is unconfirmed, frozen, already reserved, or spent")]
    Spend,
    #[error("Invalid amount or excessive fee")]
    Amount,
    #[error("Operation requires explicit approval")]
    Consent,
    #[error("Account address limit reached. Restore or consolidate before continuing.")]
    AddressLimit,
    #[error("{0}")]
    Shared(#[from] multisig::Error),
    #[error("{0}")]
    Wallet(#[from] wallet_keys::WalletError),
    #[error("{0}")]
    Bootstrap(#[from] bootstrap::Error),
}
pub type Result<T> = std::result::Result<T, Error>;

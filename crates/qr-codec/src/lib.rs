//! Pure-Rust air-gap QR transports for BBQr and Blockchain Commons UR.
//!
//! The crate transports PSBT bytes as `crypto-psbt` and account export CBOR as
//! `crypto-account`. It does not parse, approve, sign, or broadcast transactions.

mod bbqr;
mod crypto_account;
mod error;
mod ur_codec;

pub use bbqr::{BbqrDecoder, BbqrEncoder, BbqrEncoding, BbqrFile, BbqrFileType};
pub use crypto_account::CryptoAccount;
pub use error::{QrCodecError, Result};
pub use ur_codec::{
    UrDecoder, UrEncoder, UrPayload, UrType, encode_crypto_account, encode_crypto_psbt,
    encode_public_cbor,
};

/// Maximum data accepted from a completed air-gap transfer.
pub const MAX_TRANSFER_BYTES: usize = 3_470_600;

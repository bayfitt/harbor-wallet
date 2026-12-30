#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod key_envelope;
#[cfg(test)]
mod tests;
mod unlock_qr;

pub use key_envelope::{
    HarborKeyEnvelope, HarborKeyEnvelopeError, open_harbor_key, seal_harbor_key,
};
pub use unlock_qr::{HarborUnlockPassword, UnlockQrError};

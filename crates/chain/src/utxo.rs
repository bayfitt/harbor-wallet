//! Read-only UTXO lookup interface for block/script consensus validation.

use crate::{OutPoint, Result};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Coin {
    pub value_sats: u64,
    pub script_pubkey: Vec<u8>,
    pub creation_height: u32,
    pub is_coinbase: bool,
}

/// Storage backends implement this trait to supply previous outputs to the
/// consensus validator. Returning None means the outpoint is absent or spent.
pub trait UtxoLookup {
    fn get_coin(&self, outpoint: &OutPoint) -> Result<Option<Coin>>;

    /// Median time past of the block immediately before the block that
    /// created this coin, as required by BIP68 time-based relative locks.
    ///
    /// Backends that do not store this context return `None`; consensus code
    /// must fail closed when it needs the value for an enabled time lock.
    fn get_previous_mtp(&self, _outpoint: &OutPoint) -> Result<Option<u32>> {
        Ok(None)
    }
}

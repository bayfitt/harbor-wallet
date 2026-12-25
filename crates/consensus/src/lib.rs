//! Transaction and block consensus validation for supported network profiles.
//!
//! The crate accepts parsed [`chain::Block`] values but does not trust their
//! structural checks as consensus validation. Every spend must pass this
//! layer before a caller applies its returned UTXO delta. Callers derive the
//! opaque validation context from a locally checked `chain::HeaderChain`; that
//! binds network, height, parent MTP, and block identity. A trusted snapshot
//! remains explicitly distinguishable from genesis-validated history.

#![forbid(unsafe_code)]

use chain::{
    Coin, Hash256, OutPoint, UtxoLookup,
    block::Block,
    headers::{HeaderChain, HeaderTrust},
};
use thiserror::Error;

mod block;
mod script;
mod txwire;

/// Opaque context derived from the locally validated header chain for one
/// exact block. Callers cannot supply an independent network, height, block
/// time, or MTP.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConsensusContext {
    profile: harbor_net::Profile,
    height: u32,
    parent_mtp: u32,
    block_time: u32,
    block_hash: Hash256,
    header_trust: Option<HeaderTrust>,
}

impl ConsensusContext {
    /// Derive the only production context accepted by block validation.
    ///
    /// The block must already be present at `height` in `headers`, whose
    /// network, ancestry, timestamps, work, and difficulty rules were checked
    /// by `HeaderChain`. If the chain came from a trusted snapshot, that
    /// assumption remains visible through [`Self::header_trust`].
    pub fn from_validated_header_chain(
        block: &Block,
        height: u32,
        headers: &HeaderChain,
    ) -> Result<Self, ConsensusError> {
        if height == 0
            || headers
                .at_height(height)
                .is_none_or(|entry| entry.hash != block.hash() || entry.header != block.header)
        {
            return Err(ConsensusError::ContextMismatch);
        }

        let parent = height - 1;
        let first = parent.saturating_sub(10);
        let mut times = Vec::with_capacity(11);
        for at in first..=parent {
            times.push(
                headers
                    .at_height(at)
                    .ok_or(ConsensusError::ContextMismatch)?
                    .header
                    .time,
            );
        }
        times.sort_unstable();
        let parent_mtp = *times
            .get(times.len() / 2)
            .ok_or(ConsensusError::ContextMismatch)?;

        Ok(Self {
            profile: headers.network().profile(),
            height,
            parent_mtp,
            block_time: block.header.time,
            block_hash: block.hash(),
            header_trust: Some(*headers.trust()),
        })
    }

    /// Network profile authenticated by the header chain.
    pub const fn profile(&self) -> harbor_net::Profile {
        self.profile
    }

    /// Height bound to the block and header chain.
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Median time past derived from the parent headers in the chain.
    pub const fn parent_mtp(&self) -> u32 {
        self.parent_mtp
    }

    /// Timestamp from the candidate block header.
    pub const fn block_time(&self) -> u32 {
        self.block_time
    }

    /// Header ancestry mode. `TrustedSnapshot` explicitly identifies skipped
    /// history; it must not be treated as a genesis-validated chain.
    pub fn header_trust(&self) -> Option<&HeaderTrust> {
        self.header_trust.as_ref()
    }

    /// True only for the exact block from which this context was derived.
    pub fn is_bound_to(&self, block: &Block) -> bool {
        self.block_hash == block.hash()
    }

    /// Test-only context for transaction and block-rule fixtures that are
    /// intentionally independent of header-chain validation. This is absent
    /// from ordinary builds.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn test_only_for_block(
        block: &Block,
        profile: harbor_net::Profile,
        height: u32,
        parent_mtp: u32,
    ) -> Self {
        Self {
            profile,
            height,
            parent_mtp,
            block_time: block.header.time,
            block_hash: block.hash(),
            header_trust: None,
        }
    }

    /// Test-only activation context for script-rule unit tests that do not
    /// call block validation and therefore have no block to bind.
    #[cfg(test)]
    pub(crate) fn test_only_for_rules(
        profile: harbor_net::Profile,
        height: u32,
        parent_mtp: u32,
    ) -> Self {
        Self::test_only_for_rules_at_time(profile, height, parent_mtp, u32::MAX)
    }

    #[cfg(test)]
    pub(crate) fn test_only_for_rules_at_time(
        profile: harbor_net::Profile,
        height: u32,
        parent_mtp: u32,
        block_time: u32,
    ) -> Self {
        Self {
            profile,
            height,
            parent_mtp,
            block_time,
            block_hash: Hash256::ZERO,
            header_trust: None,
        }
    }
}

/// Ordered state changes to apply only after a block has fully validated.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedBlock {
    /// Every consumed outpoint, including outputs created earlier in this
    /// block. Callers can remove absent in-block outputs as a no-op.
    spends: Vec<OutPoint>,
    /// New outputs that remain unspent at the end of the block.
    creates: Vec<(OutPoint, Coin)>,
}

impl ValidatedBlock {
    /// Consumed outpoints in block order. Only [`validate_block`] can create
    /// this validated result; callers can inspect but cannot forge its state
    /// transition by constructing public fields.
    pub fn spends(&self) -> &[OutPoint] {
        &self.spends
    }

    /// Unspent outputs created by the validated block, in block order.
    pub fn creates(&self) -> &[(OutPoint, Coin)] {
        &self.creates
    }

    /// Consume the validated result when applying its state transition.
    pub fn into_parts(self) -> (Vec<OutPoint>, Vec<(OutPoint, Coin)>) {
        (self.spends, self.creates)
    }
}

/// Consensus validation failure. Reasons are static and safe to show in logs.
#[derive(Debug, Error)]
pub enum ConsensusError {
    #[error("consensus context is not bound to this block and locally checked header chain")]
    ContextMismatch,
    #[error("block validation is not available for this block yet")]
    UnsupportedValidation,
    #[error("invalid block: {0}")]
    InvalidBlock(&'static str),
    #[error("invalid transaction: {0}")]
    InvalidTransaction(&'static str),
    #[error("invalid script: {0}")]
    InvalidScript(&'static str),
    #[error("missing or spent previous output")]
    MissingCoin,
    #[error("previous-output lookup is missing median-time-past context")]
    MissingPreviousMtp,
    #[error("previous-output lookup failed: {0}")]
    UtxoLookup(#[from] chain::Error),
}

/// Validate a parsed block for the selected network and return its UTXO delta.
///
/// The caller must have already validated the corresponding header with the
/// matching header chain. Blocks with a script form that has no complete
/// verifier return `UnsupportedValidation` and produce no UTXO delta.
pub fn validate_block(
    block: &Block,
    context: &ConsensusContext,
    utxos: &dyn UtxoLookup,
) -> Result<ValidatedBlock, ConsensusError> {
    if !context.is_bound_to(block) {
        return Err(ConsensusError::ContextMismatch);
    }
    block::validate_foundation(block, context, utxos)
}

/// Return historical mainnet BIP30 outputs that are replaced by this exact
/// block. Proof based UTXO backends must include these outpoints as deletions;
/// the block does not list them as transaction inputs.
pub fn bip30_overwrite_outpoints(block: &Block, context: &ConsensusContext) -> Vec<OutPoint> {
    if context.is_bound_to(block) {
        block::bip30_overwrite_outpoints(block, context)
    } else {
        Vec::new()
    }
}

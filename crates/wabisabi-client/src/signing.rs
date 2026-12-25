//! Permission-aware transaction review. This crate never signs or broadcasts.
use crate::{Coordinator, RoundPhase, RoundState};
use chain::Transaction;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use thiserror::Error;

const MAX_MONEY: u64 = 21_000_000 * 100_000_000;
const MAX_INPUTS: usize = 1_000;
const MAX_OUTPUTS: usize = 256;
const MAX_SCRIPT_BYTES: usize = 10_000;
const MAX_UNSIGNED_TX_BYTES: usize = 400_000;
const MAX_FINAL_VSIZE: u64 = 400_000;

/// A trusted previous output. `txid` uses conventional displayed byte order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InputPrevout {
    pub txid: [u8; 32],
    pub vout: u32,
    pub value_sats: u64,
    pub script_pubkey: Vec<u8>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutputExpectation {
    pub value_sats: u64,
    pub script_pubkey: Vec<u8>,
}
#[derive(Clone, Copy, Debug)]
pub struct FeePolicy {
    pub max_fee_sats: u64,
    pub max_fee_rate_sat_vbyte: u64,
    /// The signer must enforce this against the final signed transaction.
    pub max_vsize: u64,
}
/// Exact unsigned transaction wire bytes and trusted prevout metadata.
#[derive(Clone, Copy)]
pub struct TransactionReview<'a> {
    pub unsigned_transaction: &'a [u8],
    pub prevouts: &'a [InputPrevout],
}
/// Local wallet facts and the fee/output limits chosen for this review.
#[derive(Clone, Copy)]
pub struct WalletReview<'a> {
    /// Exactly one wallet-owned input is permitted for each Alice authorization.
    pub inputs: &'a [InputPrevout],
    /// Outputs and multiplicities the user intends to authorize.
    pub expected_outputs: &'a [OutputExpectation],
    /// Scripts controlled by this wallet; every matching output must be reviewed.
    pub wallet_scripts: &'a [Vec<u8>],
    pub fee_policy: FeePolicy,
}
/// Origin and local round state associated with the exact review.
#[derive(Clone, Copy)]
pub struct SigningContext<'a> {
    pub coordinator: &'a Coordinator,
    pub round: &'a RoundState,
    pub round_id: &'a str,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum SigningReviewError {
    #[error("transaction bytes are malformed, signed, or outside the size bound")]
    Transaction,
    #[error("transaction has duplicate or excessive inputs/outputs")]
    Inputs,
    #[error("complete trusted prevout data is required")]
    MissingPrevout,
    #[error("input or output amount exceeds Bitcoin money range")]
    MoneyRange,
    #[error("transaction outputs exceed inputs")]
    NegativeFee,
    #[error("transaction fee exceeds explicit policy")]
    Fee,
    #[error("transaction is too large")]
    Vsize,
    #[error("an expected owned input is absent or altered")]
    OwnedInput,
    #[error("expected output is absent or altered")]
    OwnedOutput,
    #[error("a wallet-controlled output is not on the reviewed list")]
    UnexpectedWalletOutput,
    #[error("a secure explicit coordinator origin is required")]
    Coordinator,
    #[error("review is not for the active signing phase of this round")]
    Round,
    #[error("explicit user approval is required")]
    NotApproved,
}

#[derive(Clone, Debug)]
pub struct SigningReview {
    authorization: SigningAuthorization,
    fee_rate_sat_vbyte_upper_bound: u64,
    output_summary: Vec<OutputExpectation>,
}
/// Byte-bound permission for one Alice input. It grants no signing capability.
#[derive(Clone, Debug)]
pub struct SigningAuthorization {
    coordinator_origin: String,
    round_id: String,
    txid_display: [u8; 32],
    unsigned_sha256: [u8; 32],
    unsigned_len: u32,
    input_index: u32,
    input_txid_display: [u8; 32],
    input_vout: u32,
    fee_sats: u64,
    max_fee_rate_sat_vbyte: u64,
    min_final_vsize: u64,
    max_final_vsize: u64,
}
impl SigningAuthorization {
    pub fn coordinator_origin(&self) -> &str {
        &self.coordinator_origin
    }
    pub fn round_id(&self) -> &str {
        &self.round_id
    }
    /// Conventional displayed transaction identifier.
    pub fn txid(&self) -> [u8; 32] {
        self.txid_display
    }
    pub fn input_index(&self) -> u32 {
        self.input_index
    }
    pub fn input_txid(&self) -> [u8; 32] {
        self.input_txid_display
    }
    pub fn input_vout(&self) -> u32 {
        self.input_vout
    }
    pub fn fee_sats(&self) -> u64 {
        self.fee_sats
    }
    pub fn unsigned_sha256(&self) -> [u8; 32] {
        self.unsigned_sha256
    }
    pub fn unsigned_len(&self) -> u32 {
        self.unsigned_len
    }
    /// Checks exact unsigned bytes at the eventual signer boundary.
    pub fn matches_unsigned_transaction(&self, raw: &[u8]) -> bool {
        if raw.len() != self.unsigned_len as usize
            || <[u8; 32]>::from(Sha256::digest(raw)) != self.unsigned_sha256
        {
            return false;
        }
        let Ok(tx) = Transaction::parse_with_limit(raw, MAX_UNSIGNED_TX_BYTES) else {
            return false;
        };
        !tx.has_witness()
            && tx.inputs.iter().all(|input| input.script_sig.is_empty())
            && display_hash(tx.txid.0.0) == self.txid_display
            && tx
                .inputs
                .get(self.input_index as usize)
                .is_some_and(|input| {
                    display_hash(input.previous_output.txid.0.0) == self.input_txid_display
                        && input.previous_output.vout == self.input_vout
                })
    }
    /// Must be enforced by the signer after it constructs the final witness.
    pub fn permits_final_vsize(&self, vsize: u64) -> bool {
        vsize >= self.min_final_vsize
            && vsize <= self.max_final_vsize
            && div_ceil(self.fee_sats, vsize)
                .is_some_and(|rate| rate <= self.max_fee_rate_sat_vbyte)
    }
}

impl SigningReview {
    /// Parses and reviews exact unsigned bytes, binds the permission to the
    /// secure coordinator origin and active round, and checks trusted prevouts.
    pub fn inspect(
        tx: TransactionReview<'_>,
        wallet: WalletReview<'_>,
        context: SigningContext<'_>,
    ) -> Result<Self, SigningReviewError> {
        let raw = tx.unsigned_transaction;
        if raw.is_empty() || raw.len() > MAX_UNSIGNED_TX_BYTES {
            return Err(SigningReviewError::Transaction);
        }
        let parsed = Transaction::parse_with_limit(raw, MAX_UNSIGNED_TX_BYTES)
            .map_err(|_| SigningReviewError::Transaction)?;
        if parsed.has_witness() || parsed.inputs.iter().any(|i| !i.script_sig.is_empty()) {
            return Err(SigningReviewError::Transaction);
        }
        if parsed.inputs.is_empty()
            || parsed.inputs.len() > MAX_INPUTS
            || parsed.outputs.is_empty()
            || parsed.outputs.len() > MAX_OUTPUTS
        {
            return Err(SigningReviewError::Inputs);
        }
        let origin = context
            .coordinator
            .base_url()
            .ok_or(SigningReviewError::Coordinator)?;
        if context
            .round
            .require_round(context.round_id, RoundPhase::Signing)
            .is_err()
        {
            return Err(SigningReviewError::Round);
        }

        let tx_inputs: Vec<([u8; 32], u32)> = parsed
            .inputs
            .iter()
            .map(|i| {
                (
                    display_hash(i.previous_output.txid.0.0),
                    i.previous_output.vout,
                )
            })
            .collect();
        let outputs: Vec<OutputExpectation> = parsed
            .outputs
            .iter()
            .map(|o| OutputExpectation {
                value_sats: o.value_sats,
                script_pubkey: o.script_pubkey.clone(),
            })
            .collect();
        let policy = wallet.fee_policy;
        if wallet.expected_outputs.is_empty()
            || wallet.expected_outputs.len() > MAX_OUTPUTS
            || wallet.wallet_scripts.len() > MAX_OUTPUTS
        {
            return Err(SigningReviewError::OwnedOutput);
        }
        if policy.max_vsize == 0
            || policy.max_vsize > MAX_FINAL_VSIZE
            || raw.len() as u64 > policy.max_vsize
        {
            return Err(SigningReviewError::Vsize);
        }
        let mut seen = HashSet::new();
        if tx_inputs.iter().any(|x| !seen.insert(*x)) {
            return Err(SigningReviewError::Inputs);
        }
        if tx.prevouts.len() != tx_inputs.len() {
            return Err(SigningReviewError::MissingPrevout);
        }
        let mut input_sum = 0u64;
        for (outpoint, prevout) in tx_inputs.iter().zip(tx.prevouts) {
            if (prevout.txid, prevout.vout) != *outpoint {
                return Err(SigningReviewError::MissingPrevout);
            }
            if prevout.value_sats > MAX_MONEY {
                return Err(SigningReviewError::MoneyRange);
            }
            if prevout.script_pubkey.len() > MAX_SCRIPT_BYTES {
                return Err(SigningReviewError::MissingPrevout);
            }
            input_sum = input_sum
                .checked_add(prevout.value_sats)
                .filter(|x| *x <= MAX_MONEY)
                .ok_or(SigningReviewError::MoneyRange)?;
        }
        if wallet.inputs.len() != 1
            || wallet.inputs.iter().any(|want| {
                tx.prevouts
                    .iter()
                    .filter(|p| {
                        p.txid == want.txid
                            && p.vout == want.vout
                            && p.value_sats == want.value_sats
                            && p.script_pubkey == want.script_pubkey
                    })
                    .count()
                    != 1
            })
        {
            return Err(SigningReviewError::OwnedInput);
        }
        let wallet_input = &wallet.inputs[0];
        if wallet_input.script_pubkey.is_empty()
            || wallet_input.script_pubkey.len() > MAX_SCRIPT_BYTES
            || wallet
                .wallet_scripts
                .iter()
                .any(|s| s.len() > MAX_SCRIPT_BYTES)
            || outputs
                .iter()
                .any(|p| p.script_pubkey.len() > MAX_SCRIPT_BYTES)
        {
            return Err(SigningReviewError::MissingPrevout);
        }
        let mut output_sum = 0u64;
        for output in &outputs {
            if output.value_sats > MAX_MONEY {
                return Err(SigningReviewError::MoneyRange);
            }
            output_sum = output_sum
                .checked_add(output.value_sats)
                .filter(|x| *x <= MAX_MONEY)
                .ok_or(SigningReviewError::MoneyRange)?;
        }
        let fee = input_sum
            .checked_sub(output_sum)
            .ok_or(SigningReviewError::NegativeFee)?;
        let minimum_final_vsize = raw.len() as u64;
        let fee_rate = div_ceil(fee, minimum_final_vsize).ok_or(SigningReviewError::Fee)?;
        if fee > policy.max_fee_sats || fee_rate > policy.max_fee_rate_sat_vbyte {
            return Err(SigningReviewError::Fee);
        }

        for required in wallet.expected_outputs {
            if outputs.iter().filter(|actual| *actual == required).count()
                != wallet
                    .expected_outputs
                    .iter()
                    .filter(|expected| *expected == required)
                    .count()
            {
                return Err(SigningReviewError::OwnedOutput);
            }
        }
        for output in &outputs {
            if wallet
                .wallet_scripts
                .iter()
                .any(|script| script == &output.script_pubkey)
                && !wallet.expected_outputs.contains(output)
            {
                return Err(SigningReviewError::UnexpectedWalletOutput);
            }
        }
        let input_index = tx_inputs
            .iter()
            .position(|x| *x == (wallet_input.txid, wallet_input.vout))
            .ok_or(SigningReviewError::OwnedInput)? as u32;
        let unsigned_sha256 = Sha256::digest(raw).into();
        let unsigned_len = u32::try_from(raw.len()).map_err(|_| SigningReviewError::Vsize)?;
        let mut txid_display = parsed.txid.0.0;
        txid_display.reverse();
        Ok(Self {
            authorization: SigningAuthorization {
                coordinator_origin: origin.to_owned(),
                round_id: context.round_id.to_owned(),
                txid_display,
                unsigned_sha256,
                unsigned_len,
                input_index,
                input_txid_display: wallet_input.txid,
                input_vout: wallet_input.vout,
                fee_sats: fee,
                max_fee_rate_sat_vbyte: policy.max_fee_rate_sat_vbyte,
                min_final_vsize: unsigned_len as u64,
                max_final_vsize: policy.max_vsize,
            },
            fee_rate_sat_vbyte_upper_bound: fee_rate,
            output_summary: outputs,
        })
    }
    pub fn fee_sats(&self) -> u64 {
        self.authorization.fee_sats
    }
    /// A conservative upper bound using unsigned bytes as the smallest final vsize.
    pub fn fee_rate_sat_vbyte_upper_bound(&self) -> u64 {
        self.fee_rate_sat_vbyte_upper_bound
    }
    pub fn outputs(&self) -> &[OutputExpectation] {
        &self.output_summary
    }
    /// The only way to release the byte-bound permission; it performs no signing.
    pub fn approve_by_user(
        self,
        approved: bool,
    ) -> Result<SigningAuthorization, SigningReviewError> {
        if !approved {
            return Err(SigningReviewError::NotApproved);
        }
        Ok(self.authorization)
    }
}

fn display_hash(mut wire: [u8; 32]) -> [u8; 32] {
    wire.reverse();
    wire
}

fn div_ceil(n: u64, d: u64) -> Option<u64> {
    let quotient = n.checked_div(d)?;
    let remainder = n.checked_rem(d)?;
    quotient.checked_add(u64::from(remainder != 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tx_bytes(prevouts: &[(InputPrevout, u32)], outputs: &[OutputExpectation]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&2i32.to_le_bytes());
        bytes.push(prevouts.len() as u8);
        for (prevout, sequence) in prevouts {
            let mut txid = prevout.txid;
            txid.reverse();
            bytes.extend_from_slice(&txid);
            bytes.extend_from_slice(&prevout.vout.to_le_bytes());
            bytes.push(0); // unsigned scriptSig
            bytes.extend_from_slice(&sequence.to_le_bytes());
        }
        bytes.push(outputs.len() as u8);
        for output in outputs {
            bytes.extend_from_slice(&output.value_sats.to_le_bytes());
            bytes.push(output.script_pubkey.len() as u8);
            bytes.extend_from_slice(&output.script_pubkey);
        }
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes
    }

    fn prevout(id: u8, value: u64, script: &[u8]) -> InputPrevout {
        InputPrevout {
            txid: [id; 32],
            vout: 0,
            value_sats: value,
            script_pubkey: script.to_vec(),
        }
    }

    struct ReviewInput<'a> {
        raw: &'a [u8],
        prevouts: &'a [InputPrevout],
        owned: &'a [InputPrevout],
        expected_outputs: &'a [OutputExpectation],
        wallet_scripts: &'a [Vec<u8>],
        coordinator: &'a Coordinator,
        round: &'a RoundState,
        round_id: &'a str,
    }

    impl ReviewInput<'_> {
        fn inspect(self) -> Result<SigningReview, SigningReviewError> {
            SigningReview::inspect(
                TransactionReview {
                    unsigned_transaction: self.raw,
                    prevouts: self.prevouts,
                },
                WalletReview {
                    inputs: self.owned,
                    expected_outputs: self.expected_outputs,
                    wallet_scripts: self.wallet_scripts,
                    fee_policy: FeePolicy {
                        max_fee_sats: 2_000,
                        max_fee_rate_sat_vbyte: 10,
                        max_vsize: 1_000,
                    },
                },
                SigningContext {
                    coordinator: self.coordinator,
                    round: self.round,
                    round_id: self.round_id,
                },
            )
        }
    }

    fn fixture() -> (InputPrevout, InputPrevout, Vec<OutputExpectation>) {
        (
            prevout(1, 100_000, &[0x51]),
            prevout(2, 200_000, &[0x52]),
            vec![
                OutputExpectation {
                    value_sats: 99_000,
                    script_pubkey: vec![0x53],
                },
                OutputExpectation {
                    value_sats: 200_000,
                    script_pubkey: vec![0x54],
                },
            ],
        )
    }

    #[test]
    fn fee_division_rounds_up_and_rejects_zero_divisor() {
        assert_eq!(div_ceil(0, 1), Some(0));
        assert_eq!(div_ceil(1, 1), Some(1));
        assert_eq!(div_ceil(1, 2), Some(1));
        assert_eq!(div_ceil(u64::MAX, 2), Some((u64::MAX / 2) + 1));
        assert_eq!(div_ceil(u64::MAX, 1), Some(u64::MAX));
        assert_eq!(div_ceil(1, 0), None);
    }

    #[test]
    fn authorization_binds_origin_round_unsigned_bytes_and_final_limits() {
        let (own, other, outputs) = fixture();
        let prevouts = [own.clone(), other.clone()];
        let raw = tx_bytes(&[(own.clone(), u32::MAX), (other, u32::MAX)], &outputs);
        let owned = [own];
        let scripts = [vec![0x51]];
        let coordinator = Coordinator::new("https://coordinator.example/").unwrap();
        let mut round = RoundState::for_round("round-17").unwrap();
        round.advance(RoundPhase::ConnectionConfirmation).unwrap();
        round.advance(RoundPhase::OutputRegistration).unwrap();
        round.advance(RoundPhase::Signing).unwrap();
        let review = ReviewInput {
            raw: &raw,
            prevouts: &prevouts,
            owned: &owned,
            expected_outputs: &outputs[..1],
            wallet_scripts: &scripts,
            coordinator: &coordinator,
            round: &round,
            round_id: "round-17",
        }
        .inspect()
        .unwrap();
        assert_eq!(review.fee_sats(), 1_000);
        assert!(review.fee_rate_sat_vbyte_upper_bound() <= 10);
        assert!(review.clone().approve_by_user(false).is_err());
        let permission = review.approve_by_user(true).unwrap();
        assert_eq!(
            permission.coordinator_origin(),
            "https://coordinator.example"
        );
        assert_eq!(permission.round_id(), "round-17");
        assert_eq!(permission.input_index(), 0);
        assert!(permission.matches_unsigned_transaction(&raw));
        assert!(permission.permits_final_vsize(raw.len() as u64));
        assert!(!permission.permits_final_vsize(1_001));
        let sign_message =
            crate::AliceRequest::sign_transaction(permission.clone(), vec![vec![0x30, 0x01]])
                .unwrap();
        let wire = serde_json::to_value(sign_message).unwrap();
        assert_eq!(wire["type"], "signTransaction");
        assert!(wire["payload"].get("authorization").is_none());
        assert_eq!(wire["payload"]["roundId"], "round-17");
        let mut altered = raw.clone();
        let output_value_offset = altered.len() - 4 - 1 - 1 - 1 - 8 - 1 - 1;
        altered[output_value_offset] ^= 1;
        assert!(!permission.matches_unsigned_transaction(&altered));
    }

    #[test]
    fn rejects_unbound_round_non_signing_phase_untrusted_outputs_and_bad_bytes() {
        let (own, other, outputs) = fixture();
        let prevouts = [own.clone(), other.clone()];
        let raw = tx_bytes(&[(own.clone(), u32::MAX), (other, u32::MAX)], &outputs);
        let owned = [own];
        let scripts = [vec![0x51]];
        let coordinator = Coordinator::new("https://coordinator.example").unwrap();
        let mut round = RoundState::for_round("round-17").unwrap();
        assert!(
            ReviewInput {
                raw: &raw,
                prevouts: &prevouts,
                owned: &owned,
                expected_outputs: &outputs[..1],
                wallet_scripts: &scripts,
                coordinator: &coordinator,
                round: &round,
                round_id: "round-17",
            }
            .inspect()
            .is_err_and(|error| error == SigningReviewError::Round)
        );
        round.advance(RoundPhase::ConnectionConfirmation).unwrap();
        round.advance(RoundPhase::OutputRegistration).unwrap();
        round.advance(RoundPhase::Signing).unwrap();
        assert!(
            ReviewInput {
                raw: &raw,
                prevouts: &prevouts,
                owned: &owned,
                expected_outputs: &outputs[..1],
                wallet_scripts: &scripts,
                coordinator: &coordinator,
                round: &round,
                round_id: "other-round",
            }
            .inspect()
            .is_err_and(|error| error == SigningReviewError::Round)
        );
        assert!(
            ReviewInput {
                raw: &raw,
                prevouts: &prevouts,
                owned: &owned,
                expected_outputs: &outputs[..1],
                wallet_scripts: &scripts,
                coordinator: &coordinator,
                round: &round,
                round_id: "round-17",
            }
            .inspect()
            .is_ok()
        );
        let mut malformed = raw.clone();
        malformed.push(0);
        assert!(
            ReviewInput {
                raw: &malformed,
                prevouts: &prevouts,
                owned: &owned,
                expected_outputs: &outputs[..1],
                wallet_scripts: &scripts,
                coordinator: &coordinator,
                round: &round,
                round_id: "round-17",
            }
            .inspect()
            .is_err_and(|error| error == SigningReviewError::Transaction)
        );
    }
}

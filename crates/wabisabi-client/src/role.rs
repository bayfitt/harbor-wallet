//! Typed, offline role requests and a fail-closed round phase tracker.
use crate::{CredentialsRequest, SigningAuthorization};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

const MAX_WITNESS_ITEMS: usize = 100;
const MAX_WITNESS_BYTES: usize = 400_000;

/// Intentionally empty by default: an integrating transport must receive an
/// explicit coordinator URL from the user or application configuration.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Coordinator {
    base_url: String,
}
impl Coordinator {
    pub fn new(base_url: impl Into<String>) -> Result<Self, &'static str> {
        let u = base_url.into();
        if u.len() > 2048 || u.bytes().any(|b| b.is_ascii_control()) {
            return Err("coordinator origin is invalid or too long");
        }
        // The URL parser normalizes an empty userinfo marker and dot segments
        // away. Reject them on the input before checking the parsed origin.
        let (_, raw) = u.split_once("://").ok_or("missing coordinator authority")?;
        let authority = raw.strip_suffix('/').unwrap_or(raw);
        if authority.is_empty() || authority.contains(['@', '/', '\\', '?', '#']) || u.trim() != u {
            return Err("coordinator must be a credential-free HTTPS origin");
        }
        let parsed = Url::parse(&u).map_err(|_| "coordinator origin is invalid")?;
        if parsed.scheme() != "https"
            || parsed.host_str().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.path() != "/"
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err("coordinator must be a credential-free HTTPS origin");
        }
        Ok(Self {
            base_url: parsed.origin().ascii_serialization(),
        })
    }
    pub fn is_configured(&self) -> bool {
        !self.base_url.is_empty()
    }
    pub fn base_url(&self) -> Option<&str> {
        self.is_configured().then_some(self.base_url.as_str())
    }
}

/// Alice's input-owning requests. The credential objects themselves are
/// generated/validated by `Client`; transport serialization remains explicit.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "type", content = "payload", rename_all = "camelCase")]
pub enum AliceRequest {
    RegisterInput {
        round_id: String,
        txid: String,
        vout: u32,
        ownership_proof: Vec<u8>,
        amount_credentials: CredentialsRequest,
        vsize_credentials: CredentialsRequest,
    },
    RegisterOutput {
        round_id: String,
        script_pubkey: Vec<u8>,
        amount_credentials: CredentialsRequest,
        vsize_credentials: CredentialsRequest,
    },
    RemoveInput {
        round_id: String,
        alice_id: String,
    },
    ReadyToSign {
        round_id: String,
        alice_id: String,
    },
    SignTransaction(AuthorizedSignRequest),
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizedSignRequest {
    round_id: String,
    txid: String,
    input_index: u32,
    witness: Vec<Vec<u8>>,
    #[serde(skip)]
    authorization: SigningAuthorization,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum RoleMessageError {
    #[error("signed witness exceeds the request size bound")]
    WitnessBounds,
}

impl AliceRequest {
    /// Creates the signing message only from an explicit byte-bound review
    /// authorization. The authorization remains local and is not serialized.
    pub fn sign_transaction(
        authorization: SigningAuthorization,
        witness: Vec<Vec<u8>>,
    ) -> Result<Self, RoleMessageError> {
        let total_bytes = witness
            .iter()
            .try_fold(0usize, |sum, item| sum.checked_add(item.len()));
        if witness.is_empty()
            || witness.len() > MAX_WITNESS_ITEMS
            || total_bytes.is_none_or(|n| n > MAX_WITNESS_BYTES)
            || witness.iter().any(|item| item.len() > MAX_WITNESS_BYTES)
        {
            return Err(RoleMessageError::WitnessBounds);
        }
        let txid = authorization
            .txid()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let request = AuthorizedSignRequest {
            round_id: authorization.round_id().to_owned(),
            txid,
            input_index: authorization.input_index(),
            witness,
            authorization,
        };
        Ok(Self::SignTransaction(request))
    }
}

impl AuthorizedSignRequest {
    pub fn authorization(&self) -> &SigningAuthorization {
        &self.authorization
    }
    pub fn witness(&self) -> &[Vec<u8>] {
        &self.witness
    }
}

/// Bob's credential-only reissuance request is kept separate from Alice's
/// input/ownership and signing messages.
#[derive(Clone, Debug, Serialize)]
pub struct BobRequest {
    pub round_id: String,
    pub amount_credentials: CredentialsRequest,
    pub vsize_credentials: CredentialsRequest,
    pub zero_amount_credentials: CredentialsRequest,
    pub zero_vsize_credentials: CredentialsRequest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RoundPhase {
    InputRegistration,
    ConnectionConfirmation,
    OutputRegistration,
    Signing,
    Ended,
    Blame,
}

#[derive(Clone, Debug)]
pub struct RoundState {
    phase: RoundPhase,
    generation: u64,
    round_id: Option<String>,
}
impl Default for RoundState {
    fn default() -> Self {
        Self {
            phase: RoundPhase::InputRegistration,
            generation: 0,
            round_id: None,
        }
    }
}
impl RoundState {
    /// Creates a state machine bound to one bounded coordinator round id.
    pub fn for_round(round_id: impl Into<String>) -> Result<Self, &'static str> {
        let round_id = round_id.into();
        if round_id.is_empty()
            || round_id.len() > 256
            || round_id.bytes().any(|b| b.is_ascii_control())
        {
            return Err("invalid WabiSabi round id");
        }
        Ok(Self {
            phase: RoundPhase::InputRegistration,
            generation: 0,
            round_id: Some(round_id),
        })
    }
    pub fn phase(&self) -> RoundPhase {
        self.phase
    }
    pub fn round_id(&self) -> Option<&str> {
        self.round_id.as_deref()
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    /// Advances only along the protocol graph. Terminal states cannot be left;
    /// stale or skipped phase notifications are rejected.
    pub fn advance(&mut self, next: RoundPhase) -> Result<(), &'static str> {
        let valid = matches!(
            (self.phase, next),
            (
                RoundPhase::InputRegistration,
                RoundPhase::ConnectionConfirmation
            ) | (
                RoundPhase::ConnectionConfirmation,
                RoundPhase::OutputRegistration
            ) | (RoundPhase::OutputRegistration, RoundPhase::Signing)
                | (RoundPhase::Signing, RoundPhase::Ended)
                | (RoundPhase::InputRegistration, RoundPhase::Blame)
                | (RoundPhase::ConnectionConfirmation, RoundPhase::Blame)
                | (RoundPhase::OutputRegistration, RoundPhase::Blame)
                | (RoundPhase::Signing, RoundPhase::Blame)
        );
        if !valid {
            return Err("invalid or stale WabiSabi phase transition");
        }
        let next_generation = self
            .generation
            .checked_add(1)
            .ok_or("phase generation overflow")?;
        self.phase = next;
        self.generation = next_generation;
        Ok(())
    }
    pub fn require(&self, expected: RoundPhase) -> Result<(), &'static str> {
        if self.phase == expected {
            Ok(())
        } else {
            Err("operation is not allowed in current WabiSabi phase")
        }
    }
    pub fn require_round(&self, round_id: &str, expected: RoundPhase) -> Result<(), &'static str> {
        if self.round_id.as_deref() != Some(round_id) {
            return Err("operation belongs to a different WabiSabi round");
        }
        self.require(expected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn coordinator_is_blank_until_configured() {
        let c = Coordinator::default();
        assert!(!c.is_configured());
        assert_eq!(c.base_url(), None);
        assert!(
            Coordinator::new("https://example.invalid/")
                .unwrap()
                .is_configured()
        );
        assert_eq!(
            Coordinator::new("https://example.invalid/")
                .unwrap()
                .base_url(),
            Some("https://example.invalid")
        );
        assert!(Coordinator::new("file:///etc/passwd").is_err());
        assert!(Coordinator::new("http://example.invalid").is_err());
        assert!(Coordinator::new("https://user@example.invalid").is_err());
        assert!(Coordinator::new("https://@example.invalid").is_err());
        for invalid in [
            "https://example.invalid/path/..",
            "https://example.invalid/%2e",
            "https:example.invalid",
            "https:////example.invalid",
            "https://example.invalid\\",
            " https://example.invalid",
            "https://example.invalid/ ",
        ] {
            assert!(Coordinator::new(invalid).is_err(), "{invalid}");
        }
        assert!(Coordinator::new("https://example.invalid/path").is_err());
        assert!(Coordinator::new("https://example.invalid/?next=bad").is_err());
        assert!(Coordinator::new("https://example.invalid/#fragment").is_err());
    }
    #[test]
    fn phases_reject_skips_and_terminal_reentry() {
        let mut s = RoundState::default();
        assert!(s.advance(RoundPhase::Signing).is_err());
        s.advance(RoundPhase::ConnectionConfirmation).unwrap();
        s.advance(RoundPhase::OutputRegistration).unwrap();
        s.advance(RoundPhase::Signing).unwrap();
        s.advance(RoundPhase::Ended).unwrap();
        assert!(s.advance(RoundPhase::Blame).is_err());
    }

    #[test]
    fn round_state_is_bound_to_its_round_identifier() {
        let state = RoundState::for_round("round-a").unwrap();
        assert!(
            state
                .require_round("round-b", RoundPhase::InputRegistration)
                .is_err()
        );
        assert!(
            state
                .require_round("round-a", RoundPhase::InputRegistration)
                .is_ok()
        );
        assert!(RoundState::for_round("bad\nround").is_err());
    }
}

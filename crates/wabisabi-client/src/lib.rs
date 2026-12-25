//! Offline, interoperable WabiSabi v1 credential primitives.
//!
//! This crate implements the credential proof protocol and typed role messages;
//! it intentionally contains no coordinator transport or transaction signer.
//! A caller must independently verify a transaction and obtain explicit user
//! approval before signing.

mod crypto;
mod role;
mod signing;

pub use crypto::{
    Client, Credential, CredentialIssuerParameters, CredentialsRequest, CredentialsResponse,
    CredentialsValidation, IssuanceRequest, Mac, Point, Proof, ProtocolError, RequestKind,
    ScalarValue,
};
pub use role::{
    AliceRequest, AuthorizedSignRequest, BobRequest, Coordinator, RoleMessageError, RoundPhase,
    RoundState,
};
pub use signing::{
    FeePolicy, InputPrevout, OutputExpectation, SigningAuthorization, SigningContext,
    SigningReview, SigningReviewError, TransactionReview, WalletReview,
};

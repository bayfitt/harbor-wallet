//! A second, pinned identity for the established connection. The classical
//! TLS identity must also verify. Bind the signature to the TLS exporter,
//! the active service and its listener purpose, never a peer-selected digest.
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Keypair, MlDsa65, Signature, SigningKey, VerifyingKey,
};
use sha2::{Digest, Sha384};
use std::io;

pub const EXPORTER: &[u8] = b"EXPORTER-Harbor-broker-v2";
pub const PUBLIC: usize = 1952;
pub const SIGNATURE: usize = 3309;
pub const SIZE: usize = PUBLIC + SIGNATURE;
pub type Pin = [u8; 48];
pub type Export = [u8; 48];
const CONTEXT: &[u8] = b"Harbor broker server / TLS exporter / v2";

pub struct Identity(SigningKey<MlDsa65>);

fn rejected() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Hybrid peer authentication failed",
    )
}

impl Identity {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_seed(seed.into()))
    }
    pub fn pin(&self) -> Pin {
        Sha384::digest(self.0.verifying_key().encode()).into()
    }
    pub fn sign(&self, exporter: &Export) -> io::Result<Vec<u8>> {
        let signature = self
            .0
            .expanded_key()
            .sign_randomized(exporter, CONTEXT, &mut getrandom::SysRng)
            .map_err(|_| rejected())?;
        let mut proof = Vec::with_capacity(SIZE);
        proof.extend_from_slice(&self.0.verifying_key().encode());
        proof.extend_from_slice(&signature.encode());
        Ok(proof)
    }
}

pub fn verify(pin: &Pin, exporter: &Export, proof: &[u8]) -> io::Result<()> {
    if proof.len() != SIZE {
        return Err(rejected());
    }
    let (pk, sig) = proof.split_at(PUBLIC);
    if Sha384::digest(pk).as_slice() != pin {
        return Err(rejected());
    }
    let pk: &EncodedVerifyingKey<MlDsa65> = pk.try_into().map_err(|_| rejected())?;
    let sig: &EncodedSignature<MlDsa65> = sig.try_into().map_err(|_| rejected())?;
    let sig = Signature::<MlDsa65>::decode(sig).ok_or_else(rejected)?;
    if !VerifyingKey::decode(pk).verify_with_context(exporter, CONTEXT, &sig) {
        return Err(rejected());
    }
    Ok(())
}

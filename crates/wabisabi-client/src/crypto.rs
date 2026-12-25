use core::{
    fmt,
    ops::{Add, Mul, Neg, Sub},
};

use k256::{
    AffinePoint, FieldBytes, ProjectivePoint, Scalar, Sec1Point,
    elliptic_curve::{
        Group, PrimeField,
        hazmat::FieldArithmetic,
        sec1::{FromSec1Point, ToSec1Point},
    },
};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use sha2::{Digest, Sha256};
use strobe_rs::{SecParam, Strobe};
use thiserror::Error;

const PROTOCOL_ID: &[u8] = b"WabiSabi_v1.0";
const MAX_CREDENTIALS: usize = 2;
const MAX_RANGE_WIDTH: usize = 51;
const MAX_WIRE_BYTES: usize = 1_048_576;
const IDENTITY: [u8; 33] = [0; 33];

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("invalid WabiSabi input: {0}")]
    Invalid(&'static str),
    #[error("invalid point or scalar encoding")]
    Encoding,
    #[error("credential proof validation failed")]
    InvalidProof,
    #[error("credential response count mismatch")]
    CountMismatch,
    #[error("credential value is outside the configured range")]
    ValueOutOfRange,
    #[error("secure randomness source failed")]
    Randomness,
    #[error("invalid bounded WabiSabi JSON: {0}")]
    Wire(String),
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Point(ProjectivePoint);

impl Point {
    const ID: Self = Self(ProjectivePoint::IDENTITY);
    fn is_identity(self) -> bool {
        bool::from(self.0.is_identity())
    }
    fn bytes(self) -> [u8; 33] {
        if self.is_identity() {
            return IDENTITY;
        }
        let enc = self.0.to_affine().to_sec1_point(true);
        let b = enc.as_bytes();
        let mut out = [0u8; 33];
        out.copy_from_slice(b);
        out
    }
    fn from_bytes(b: &[u8]) -> Result<Self, ProtocolError> {
        if b == IDENTITY {
            return Ok(Self::ID);
        }
        if b.len() != 33 || !(b[0] == 2 || b[0] == 3) {
            return Err(ProtocolError::Encoding);
        }
        let enc = Sec1Point::from_bytes(b).map_err(|_| ProtocolError::Encoding)?;
        let affine = AffinePoint::from_sec1_point(&enc).ok_or(ProtocolError::Encoding)?;
        Ok(Self(ProjectivePoint::from(affine)))
    }
    fn from_hash_text(s: &str) -> Self {
        Self::from_buffer(s.as_bytes())
    }
    fn from_buffer(input: &[u8]) -> Self {
        let mut bytes = input.to_vec();
        loop {
            bytes = Sha256::digest(&bytes).to_vec();
            let mut raw = [0u8; 32];
            raw.copy_from_slice(&bytes);
            type FE = <k256::Secp256k1 as FieldArithmetic>::FieldElement;
            let x = Option::<FE>::from(FE::from_repr(FieldBytes::from(raw)));
            let Some(x) = x else {
                continue;
            };
            let rhs = x.square() * x
                + FE::from_repr(FieldBytes::from({
                    let mut b = [0u8; 32];
                    b[31] = 7;
                    b
                }))
                .unwrap();
            let Some(mut y) = Option::<FE>::from(rhs.sqrt()) else {
                continue;
            };
            // Upstream TryCreateXQuad chooses the square-root y that is itself
            // a quadratic residue. Since p = 3 mod 4, exactly one of y and -y
            // has that property.
            if Option::<FE>::from(y.sqrt()).is_none() {
                y = -y;
            }
            y = y.normalize();
            let mut sec = [0u8; 33];
            sec[0] = if bool::from(y.is_odd()) { 3 } else { 2 };
            sec[1..].copy_from_slice(&raw);
            if let Ok(p) = Self::from_bytes(&sec) {
                return p;
            }
        }
    }
}

impl fmt::Debug for Point {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Point(..)")
    }
}
impl Add for Point {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        Self(self.0 + rhs.0)
    }
}
impl Sub for Point {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        Self(self.0 - rhs.0)
    }
}
impl Mul<Scalar> for Point {
    type Output = Self;
    fn mul(self, rhs: Scalar) -> Self {
        Self(self.0 * rhs)
    }
}
impl Neg for Point {
    type Output = Self;
    fn neg(self) -> Self {
        Self(-self.0)
    }
}

impl Serialize for Point {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex(&self.bytes()))
    }
}
impl<'de> Deserialize<'de> for Point {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        let b = unhex(&s).map_err(de::Error::custom)?;
        Self::from_bytes(&b).map_err(de::Error::custom)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ScalarValue(pub(crate) Scalar);
impl ScalarValue {
    fn bytes(self) -> [u8; 32] {
        self.0.to_bytes().into()
    }
}
impl fmt::Debug for ScalarValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ScalarValue(..)")
    }
}
impl Serialize for ScalarValue {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex(&self.bytes()))
    }
}
impl<'de> Deserialize<'de> for ScalarValue {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        let b = unhex(&s).map_err(de::Error::custom)?;
        let a: [u8; 32] = b
            .try_into()
            .map_err(|_| de::Error::custom("scalar length"))?;
        let v = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(a)))
            .ok_or_else(|| de::Error::custom("non-canonical scalar"))?;
        Ok(Self(v))
    }
}

fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(b.len() * 2);
    for x in b {
        out.push(H[(x >> 4) as usize] as char);
        out.push(H[(x & 15) as usize] as char);
    }
    out
}
fn unhex(s: &str) -> Result<Vec<u8>, &'static str> {
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length");
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let (chunks, remainder) = s.as_bytes().as_chunks::<2>();
    debug_assert!(remainder.is_empty());
    for c in chunks {
        fn n(b: u8) -> Option<u8> {
            match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                b'A'..=b'F' => Some(b - b'A' + 10),
                _ => None,
            }
        }
        out.push((n(c[0]).ok_or("invalid hex")? << 4) | n(c[1]).ok_or("invalid hex")?);
    }
    Ok(out)
}
fn scalar_from_bytes(b: &[u8]) -> Result<Scalar, ProtocolError> {
    let a: [u8; 32] = b.try_into().map_err(|_| ProtocolError::Encoding)?;
    Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(a))).ok_or(ProtocolError::Encoding)
}
trait RandomSource {
    fn fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), ProtocolError>;
}

struct OsRandom;
impl RandomSource for OsRandom {
    fn fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), ProtocolError> {
        getrandom::fill(bytes).map_err(|_| ProtocolError::Randomness)
    }
}

fn random_bytes<const N: usize>(rng: &mut impl RandomSource) -> Result<[u8; N], ProtocolError> {
    let mut b = [0u8; N];
    rng.fill_bytes(&mut b)?;
    Ok(b)
}
fn random_scalar(rng: &mut impl RandomSource, nonzero: bool) -> Result<Scalar, ProtocolError> {
    loop {
        let b = random_bytes::<32>(rng)?;
        if let Ok(s) = scalar_from_bytes(&b)
            && (!nonzero || !bool::from(s.is_zero()))
        {
            return Ok(s);
        }
    }
}
fn scalar_u64(v: u64) -> Scalar {
    Scalar::from(v)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CredentialIssuerParameters {
    #[serde(rename = "Cw")]
    pub cw: Point,
    #[serde(rename = "I")]
    pub i: Point,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Mac {
    #[serde(rename = "T")]
    pub t: ScalarValue,
    #[serde(rename = "V")]
    pub v: Point,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct IssuanceRequest {
    #[serde(rename = "Ma")]
    pub ma: Point,
    #[serde(rename = "BitCommitments")]
    pub bit_commitments: Vec<Point>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Presentation {
    #[serde(rename = "Ca")]
    pub ca: Point,
    #[serde(rename = "Cx0")]
    pub cx0: Point,
    #[serde(rename = "Cx1")]
    pub cx1: Point,
    #[serde(rename = "CV")]
    pub cv: Point,
    #[serde(rename = "S")]
    pub s: Point,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Proof {
    #[serde(rename = "PublicNonces")]
    pub public_nonces: Vec<Point>,
    #[serde(rename = "Responses")]
    pub responses: Vec<ScalarValue>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CredentialsRequest {
    #[serde(rename = "Delta")]
    pub delta: i64,
    #[serde(rename = "Presented")]
    pub presented: Vec<Presentation>,
    #[serde(rename = "Requested")]
    pub requested: Vec<IssuanceRequest>,
    #[serde(rename = "Proofs")]
    pub proofs: Vec<Proof>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CredentialsResponse {
    #[serde(rename = "IssuedCredentials")]
    pub issued_credentials: Vec<Mac>,
    #[serde(rename = "Proofs")]
    pub proofs: Vec<Proof>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestKind {
    Null,
    Real,
}

/// A spendable protocol credential. Its fields are private to prevent callers
/// from fabricating credentials or accidentally treating them as a wallet key.
pub struct Credential {
    value: u64,
    randomness: Scalar,
    mac: Mac,
}
impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credential(..)")
    }
}

pub struct CredentialsValidation {
    transcript: Transcript,
    requested: Vec<(u64, Scalar, Point)>,
}
impl fmt::Debug for CredentialsValidation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CredentialsValidation(..)")
    }
}

#[derive(Clone)]
struct Transcript {
    strobe: Strobe,
}
impl Transcript {
    fn new(label: &[u8]) -> Self {
        let mut s = Strobe::new(PROTOCOL_ID, SecParam::B128);
        Self::message(&mut s, b"domain-separator", label);
        Self { strobe: s }
    }
    fn message(s: &mut Strobe, label: &[u8], msg: &[u8]) {
        s.meta_ad(label, false);
        s.meta_ad(&(msg.len() as i32).to_le_bytes(), true);
        s.ad(msg, false);
    }
    fn messages(s: &mut Strobe, label: &[u8], items: &[Vec<u8>]) {
        s.meta_ad(label, false);
        s.meta_ad(&(items.len() as i32).to_le_bytes(), true);
        for (i, m) in items.iter().enumerate() {
            Self::message(s, &(i as i32).to_le_bytes(), m);
        }
    }
    fn commit_statement(&mut self, st: &Statement) {
        let mut b = st
            .public
            .iter()
            .map(|p| p.bytes().to_vec())
            .collect::<Vec<_>>();
        for row in &st.generators {
            for p in row {
                b.push(p.bytes().to_vec());
            }
        }
        Self::messages(&mut self.strobe, b"statement", &b);
    }
    fn commit_nonces(&mut self, p: &[Point]) {
        Self::messages(
            &mut self.strobe,
            b"nonce-commitment",
            &p.iter().map(|x| x.bytes().to_vec()).collect::<Vec<_>>(),
        );
    }
    fn challenge(&mut self) -> Result<Scalar, ProtocolError> {
        loop {
            self.strobe.meta_ad(b"challenge", false);
            let mut b = [0u8; 32];
            self.strobe.prf(&mut b, false);
            if let Ok(s) = scalar_from_bytes(&b)
                && !bool::from(s.is_zero())
            {
                return Ok(s);
            }
        }
    }
}

#[derive(Clone)]
struct Statement {
    public: Vec<Point>,
    generators: Vec<Vec<Point>>,
}
struct Knowledge {
    statement: Statement,
    witness: Vec<Scalar>,
}
impl Statement {
    fn new(public: Vec<Point>, generators: Vec<Vec<Point>>) -> Result<Self, ProtocolError> {
        if public.len() != generators.len()
            || public.is_empty()
            || generators
                .iter()
                .any(|g| g.is_empty() || g.len() != generators[0].len())
        {
            return Err(ProtocolError::Invalid("malformed linear relation"));
        }
        Ok(Self { public, generators })
    }
}

fn prove(
    transcript: &mut Transcript,
    knowledge: &[Knowledge],
    rng: &mut impl RandomSource,
) -> Result<Vec<Proof>, ProtocolError> {
    #[cfg(test)]
    let initial_transcript = transcript.clone();
    for k in knowledge {
        transcript.commit_statement(&k.statement);
    }
    let mut nonce_vectors = Vec::new();
    let mut witnesses = Vec::new();
    for k in knowledge {
        let mut st = transcript.strobe.clone();
        for w in &k.witness {
            st.key(&w.to_bytes(), false);
        }
        st.key(&random_bytes::<32>(rng)?, false);
        let mut nonces = Vec::with_capacity(k.witness.len());
        for _ in &k.witness {
            loop {
                let mut b = [0u8; 32];
                st.prf(&mut b, false);
                if let Ok(v) = scalar_from_bytes(&b)
                    && !bool::from(v.is_zero())
                {
                    nonces.push(v);
                    break;
                }
            }
        }
        let pub_nonces = k
            .statement
            .generators
            .iter()
            .map(|g| dot(&nonces, g))
            .collect::<Vec<_>>();
        transcript.commit_nonces(&pub_nonces);
        nonce_vectors.push((nonces, pub_nonces));
        witnesses.push(k.witness.clone());
    }
    let e = transcript.challenge()?;
    let proofs = nonce_vectors
        .into_iter()
        .zip(witnesses)
        .map(|((nonce, pub_nonces), witness)| Proof {
            public_nonces: pub_nonces,
            responses: nonce
                .into_iter()
                .zip(witness)
                .map(|(k, w)| ScalarValue(k + e * w))
                .collect(),
        })
        .collect::<Vec<_>>();
    #[cfg(test)]
    {
        let mut check = initial_transcript;
        let statements = knowledge
            .iter()
            .map(|k| k.statement.clone())
            .collect::<Vec<_>>();
        verify(&mut check, &statements, &proofs)?;
    }
    Ok(proofs)
}
fn verify(
    transcript: &mut Transcript,
    statements: &[Statement],
    proofs: &[Proof],
) -> Result<(), ProtocolError> {
    if statements.len() != proofs.len() {
        return Err(ProtocolError::CountMismatch);
    }
    for s in statements {
        transcript.commit_statement(s);
    }
    for (s, p) in statements.iter().zip(proofs) {
        if p.public_nonces.len() != s.public.len() || p.responses.len() != s.generators[0].len() {
            return Err(ProtocolError::InvalidProof);
        }
        transcript.commit_nonces(&p.public_nonces);
    }
    let e = transcript.challenge()?;
    for (s, p) in statements.iter().zip(proofs) {
        for (i, row) in s.generators.iter().enumerate() {
            if dot(&p.responses.iter().map(|x| x.0).collect::<Vec<_>>(), row)
                != p.public_nonces[i] + s.public[i] * e
            {
                return Err(ProtocolError::InvalidProof);
            }
        }
    }
    Ok(())
}
fn dot(s: &[Scalar], p: &[Point]) -> Point {
    s.iter().zip(p).fold(Point::ID, |a, (x, g)| a + (*g * *x))
}

struct Gens {
    gw: Point,
    gwp: Point,
    gx0: Point,
    gx1: Point,
    gv: Point,
    gg: Point,
    gh: Point,
    ga: Point,
    gs: Point,
}
fn gens() -> Gens {
    Gens {
        gw: Point::from_hash_text("Gw"),
        gwp: Point::from_hash_text("Gwp"),
        gx0: Point::from_hash_text("Gx0"),
        gx1: Point::from_hash_text("Gx1"),
        gv: Point::from_hash_text("GV"),
        gg: Point::from_hash_text("Gg"),
        gh: Point::from_hash_text("Gh"),
        ga: Point::from_hash_text("Ga"),
        gs: Point::from_hash_text("Gs"),
    }
}
fn hash_point(t: Scalar) -> Point {
    Point::from_buffer(&t.to_bytes())
}
fn pedersen(v: u64, r: Scalar) -> Point {
    let g = gens();
    g.gg * scalar_u64(v) + g.gh * r
}
fn issuer_statement(p: &CredentialIssuerParameters, ma: Point, mac: &Mac) -> Statement {
    let g = gens();
    let u = hash_point(mac.t.0);
    Statement::new(
        vec![mac.v, g.gv - p.i, p.cw],
        vec![
            vec![g.gw, Point::ID, u, u * mac.t.0, ma],
            vec![Point::ID, Point::ID, g.gx0, g.gx1, g.ga],
            vec![g.gw, g.gwp, Point::ID, Point::ID, Point::ID],
        ],
    )
    .expect("constant statement")
}
fn zero_knowledge(ma: Point, r: Scalar) -> Knowledge {
    Knowledge {
        statement: Statement::new(vec![ma], vec![vec![gens().gh]]).expect("zero statement"),
        witness: vec![r],
    }
}
fn show_knowledge(
    p: &Presentation,
    z: Scalar,
    c: &Credential,
    issuer: &CredentialIssuerParameters,
) -> Knowledge {
    let g = gens();
    let t = c.mac.t.0;
    Knowledge {
        statement: Statement::new(
            vec![issuer.i * z, p.cx1, p.ca, p.s],
            vec![
                vec![issuer.i, Point::ID, Point::ID, Point::ID, Point::ID],
                vec![g.gx1, g.gx0, p.cx0, Point::ID, Point::ID],
                vec![g.ga, Point::ID, Point::ID, g.gg, g.gh],
                vec![Point::ID, Point::ID, Point::ID, Point::ID, g.gs],
            ],
        )
        .expect("show statement"),
        witness: vec![z, -t * z, t, scalar_u64(c.value), c.randomness],
    }
}
fn range_knowledge(
    value: u64,
    r: Scalar,
    width: usize,
    rng: &mut impl RandomSource,
) -> Result<(Knowledge, Vec<Point>), ProtocolError> {
    if width > MAX_RANGE_WIDTH {
        return Err(ProtocolError::Invalid(
            "range proof width exceeds protocol cap",
        ));
    }
    let g = gens();
    let ma = pedersen(value, r);
    let mut bits = Vec::with_capacity(width);
    let mut rs = Vec::with_capacity(width);
    let mut commitments = Vec::with_capacity(width);
    for i in 0..width {
        let b = if (value >> i) & 1 == 0 {
            Scalar::ZERO
        } else {
            Scalar::ONE
        };
        let ri = random_scalar(rng, false)?;
        bits.push(b);
        rs.push(ri);
        commitments.push(g.gg * b + g.gh * ri);
    }
    let mut witness = vec![r];
    for i in 0..width {
        witness.extend([bits[i], rs[i], bits[i] * rs[i]]);
    }
    let mut public = vec![ma];
    let mut rows = Vec::with_capacity(width * 2 + 1);
    let total = commitments
        .iter()
        .enumerate()
        .fold(Point::ID, |a, (i, p)| a + *p * Scalar::from(1u64 << i));
    public[0] = ma - total;
    let mut first = vec![g.gh];
    for i in 0..width {
        first.push(Point::ID);
        first.push(-(g.gh * Scalar::from(1u64 << i)));
        first.push(Point::ID);
    }
    rows.push(first);
    for (i, commitment) in commitments.iter().enumerate() {
        let mut repr = vec![Point::ID; 1 + width * 3];
        let bi = 1 + 3 * i;
        repr[bi] = g.gg;
        repr[bi + 1] = g.gh;
        rows.push(repr);
        let mut bit = vec![Point::ID; 1 + width * 3];
        bit[bi] = *commitment - g.gg;
        bit[bi + 2] = -g.gh;
        rows.push(bit);
        public.push(*commitment);
        public.push(Point::ID);
    }
    let knowledge = Knowledge {
        statement: Statement::new(public, rows)?,
        witness,
    };
    Ok((knowledge, commitments))
}

/// Protocol client for one issuer and one bounded credential domain (amount
/// or virtual size). Values use the upstream exclusive upper-bound convention.
pub struct Client {
    issuer: CredentialIssuerParameters,
    max_value: u64,
    width: usize,
}
impl Client {
    pub fn new(issuer: CredentialIssuerParameters, max_value: u64) -> Result<Self, ProtocolError> {
        if max_value == 0 {
            return Err(ProtocolError::Invalid("range upper bound must be positive"));
        }
        if issuer.cw.is_identity() || issuer.i.is_identity() {
            return Err(ProtocolError::Invalid(
                "issuer parameters must be non-identity points",
            ));
        }
        let width = if max_value <= 1 {
            0
        } else {
            64 - (max_value - 1).leading_zeros() as usize
        };
        if width > MAX_RANGE_WIDTH {
            return Err(ProtocolError::Invalid(
                "range width exceeds 51-bit protocol maximum",
            ));
        }
        Ok(Self {
            issuer,
            max_value,
            width,
        })
    }
    /// Encodes a request after checking protocol shape and configured range.
    /// The output is capped so callers can safely hand it to a transport.
    pub fn encode_request_json(
        &self,
        request: &CredentialsRequest,
        kind: RequestKind,
    ) -> Result<Vec<u8>, ProtocolError> {
        self.validate_request(request, kind)?;
        let bytes = serde_json::to_vec(request).map_err(|e| ProtocolError::Wire(e.to_string()))?;
        if bytes.len() > MAX_WIRE_BYTES {
            return Err(ProtocolError::Invalid("request exceeds wire size limit"));
        }
        Ok(bytes)
    }
    /// Decodes a size-limited request and rejects ambiguous or malformed proof
    /// dimensions before any expensive cryptographic verification.
    pub fn decode_request_json(
        &self,
        bytes: &[u8],
        kind: RequestKind,
    ) -> Result<CredentialsRequest, ProtocolError> {
        if bytes.len() > MAX_WIRE_BYTES {
            return Err(ProtocolError::Invalid("request exceeds wire size limit"));
        }
        let request: CredentialsRequest =
            serde_json::from_slice(bytes).map_err(|e| ProtocolError::Wire(e.to_string()))?;
        self.validate_request(&request, kind)?;
        Ok(request)
    }
    /// Decodes a bounded issuance response. Response proofs are checked only
    /// by `handle_response`, against the retained request transcript.
    pub fn decode_response_json(&self, bytes: &[u8]) -> Result<CredentialsResponse, ProtocolError> {
        if bytes.len() > MAX_WIRE_BYTES {
            return Err(ProtocolError::Invalid("response exceeds wire size limit"));
        }
        let response: CredentialsResponse =
            serde_json::from_slice(bytes).map_err(|e| ProtocolError::Wire(e.to_string()))?;
        let count = response.issued_credentials.len();
        if !matches!(count, 0 | MAX_CREDENTIALS)
            || response.proofs.len() != count
            || response
                .proofs
                .iter()
                .any(|p| p.public_nonces.len() != 3 || p.responses.len() != 5)
        {
            return Err(ProtocolError::Invalid("invalid response proof dimensions"));
        }
        Ok(response)
    }
    fn validate_request(
        &self,
        request: &CredentialsRequest,
        kind: RequestKind,
    ) -> Result<(), ProtocolError> {
        let presentation_only =
            kind == RequestKind::Real && request.delta < 0 && request.requested.is_empty();
        if request.requested.len() > MAX_CREDENTIALS
            || request.presented.len() > MAX_CREDENTIALS
            || request.proofs.len() > MAX_CREDENTIALS + 3
            || (kind == RequestKind::Null
                && request
                    .requested
                    .iter()
                    .any(|r| !r.bit_commitments.is_empty()))
            || (kind == RequestKind::Real
                && request
                    .requested
                    .iter()
                    .any(|r| r.bit_commitments.len() != self.width))
        {
            return Err(ProtocolError::Invalid("invalid credential request shape"));
        }
        let dimensions_ok = match kind {
            RequestKind::Null => {
                request.delta == 0
                    && request.presented.is_empty()
                    && request.requested.len() == MAX_CREDENTIALS
                    && request.proofs.len() == MAX_CREDENTIALS
                    && request
                        .proofs
                        .iter()
                        .all(|p| p.public_nonces.len() == 1 && p.responses.len() == 1)
            }
            RequestKind::Real => {
                request.presented.len() == MAX_CREDENTIALS
                    && if presentation_only {
                        request.requested.is_empty() && request.proofs.len() == MAX_CREDENTIALS + 1
                    } else {
                        request.requested.len() == MAX_CREDENTIALS
                            && request.proofs.len()
                                == request.presented.len() + request.requested.len() + 1
                    }
                    && request
                        .proofs
                        .iter()
                        .take(request.presented.len())
                        .all(|p| p.public_nonces.len() == 4 && p.responses.len() == 5)
                    && request
                        .proofs
                        .iter()
                        .skip(request.presented.len())
                        .take(request.requested.len())
                        .all(|p| {
                            p.public_nonces.len() == 1 + 2 * self.width
                                && p.responses.len() == 1 + 3 * self.width
                        })
                    && request
                        .proofs
                        .last()
                        .is_some_and(|p| p.public_nonces.len() == 1 && p.responses.len() == 2)
            }
        };
        if !dimensions_ok {
            return Err(ProtocolError::Invalid(
                "invalid credential request proof dimensions",
            ));
        }
        Ok(())
    }
    pub fn create_zero_request(
        &self,
    ) -> Result<(CredentialsRequest, CredentialsValidation), ProtocolError> {
        let mut rng = OsRandom;
        self.create_zero_request_with_rng(&mut rng)
    }

    fn create_zero_request_with_rng(
        &self,
        rng: &mut impl RandomSource,
    ) -> Result<(CredentialsRequest, CredentialsValidation), ProtocolError> {
        let mut requested = Vec::with_capacity(2);
        let mut validation = Vec::with_capacity(2);
        let mut know = Vec::with_capacity(2);
        for _ in 0..MAX_CREDENTIALS {
            let r = random_scalar(rng, false)?;
            let ma = gens().gh * r;
            requested.push(IssuanceRequest {
                ma,
                bit_commitments: vec![],
            });
            validation.push((0, r, ma));
            know.push(zero_knowledge(ma, r));
        }
        let mut transcript = Transcript::new(b"UnifiedRegistration/2/True");
        let proofs = prove(&mut transcript, &know, rng)?;
        Ok((
            CredentialsRequest {
                delta: 0,
                presented: vec![],
                requested,
                proofs,
            },
            CredentialsValidation {
                transcript,
                requested: validation,
            },
        ))
    }
    pub fn create_real_request(
        &self,
        amounts: &[u64],
        credentials: Vec<Credential>,
    ) -> Result<(CredentialsRequest, CredentialsValidation), ProtocolError> {
        if amounts.is_empty() {
            return Err(ProtocolError::Invalid(
                "use create_presentation_request when no credentials are requested",
            ));
        }
        let mut rng = OsRandom;
        self.create_real_request_with_rng(amounts, credentials, &mut rng)
    }

    /// Presents exactly two credentials and requests none, as used by
    /// presentation-only output registration. The issuer response must contain
    /// no credentials and no issuance proofs.
    pub fn create_presentation_request(
        &self,
        credentials: Vec<Credential>,
    ) -> Result<(CredentialsRequest, CredentialsValidation), ProtocolError> {
        let mut rng = OsRandom;
        self.create_presentation_request_with_rng(credentials, &mut rng)
    }

    fn create_real_request_with_rng(
        &self,
        amounts: &[u64],
        credentials: Vec<Credential>,
        rng: &mut impl RandomSource,
    ) -> Result<(CredentialsRequest, CredentialsValidation), ProtocolError> {
        self.create_request_inner(amounts, credentials, false, rng)
    }

    fn create_presentation_request_with_rng(
        &self,
        credentials: Vec<Credential>,
        rng: &mut impl RandomSource,
    ) -> Result<(CredentialsRequest, CredentialsValidation), ProtocolError> {
        self.create_request_inner(&[], credentials, true, rng)
    }

    fn create_request_inner(
        &self,
        amounts: &[u64],
        credentials: Vec<Credential>,
        presentation_only: bool,
        rng: &mut impl RandomSource,
    ) -> Result<(CredentialsRequest, CredentialsValidation), ProtocolError> {
        if amounts.len() > MAX_CREDENTIALS || credentials.len() != MAX_CREDENTIALS {
            return Err(ProtocolError::Invalid(
                "real requests require exactly two presentations and at most two outputs",
            ));
        }
        let mut values = amounts.to_vec();
        if presentation_only {
            if !values.is_empty() {
                return Err(ProtocolError::Invalid(
                    "presentation-only requests cannot request credentials",
                ));
            }
        } else {
            if values.is_empty() {
                return Err(ProtocolError::Invalid(
                    "real requests need at least one requested amount",
                ));
            }
            values.resize(MAX_CREDENTIALS, 0);
        }
        if values.iter().any(|v| *v >= self.max_value) {
            return Err(ProtocolError::ValueOutOfRange);
        }
        for i in 0..credentials.len() {
            for j in 0..i {
                if credentials[i].mac.t == credentials[j].mac.t
                    || credentials[i].mac.v == credentials[j].mac.v
                {
                    return Err(ProtocolError::Invalid("duplicate presented credential"));
                }
            }
        }
        let g = gens();
        let mut pres = Vec::with_capacity(credentials.len());
        let mut knowledge = Vec::new();
        let mut zsum = Scalar::ZERO;
        let mut old_r = Scalar::ZERO;
        let mut old_value = 0u64;
        for c in &credentials {
            let z = random_scalar(rng, true)?;
            let t = c.mac.t.0;
            let u = hash_point(t);
            let commitment = pedersen(c.value, c.randomness);
            let p = Presentation {
                ca: commitment + g.ga * z,
                cx0: u + g.gx0 * z,
                cx1: u * t + g.gx1 * z,
                cv: c.mac.v + g.gv * z,
                s: g.gs * c.randomness,
            };
            knowledge.push(show_knowledge(&p, z, c, &self.issuer));
            pres.push(p);
            zsum += z;
            old_r += c.randomness;
            old_value = old_value
                .checked_add(c.value)
                .ok_or(ProtocolError::Invalid("credential sum overflow"))?;
        }
        let mut requests = Vec::with_capacity(MAX_CREDENTIALS);
        let mut validation = Vec::with_capacity(MAX_CREDENTIALS);
        let mut request_r = Scalar::ZERO;
        for value in &values {
            let r = random_scalar(rng, false)?;
            let (k, bits) = range_knowledge(*value, r, self.width, rng)?;
            let ma = pedersen(*value, r);
            knowledge.push(k);
            requests.push(IssuanceRequest {
                ma,
                bit_commitments: bits,
            });
            validation.push((*value, r, ma));
            request_r += r;
        }
        let delta: i64 = (values
            .iter()
            .try_fold(0u64, |a, v| a.checked_add(*v))
            .ok_or(ProtocolError::Invalid("requested sum overflow"))?
            as i128
            - old_value as i128)
            .try_into()
            .map_err(|_| ProtocolError::Invalid("delta overflow"))?;
        if presentation_only && delta >= 0 {
            return Err(ProtocolError::Invalid(
                "presentation-only requests require positive presented value",
            ));
        }
        let balance = g.ga * zsum + g.gh * (old_r - request_r);
        knowledge.push(Knowledge {
            statement: Statement::new(vec![balance], vec![vec![g.ga, g.gh]])?,
            witness: vec![zsum, old_r - request_r],
        });
        let mut transcript = Transcript::new(b"UnifiedRegistration/2/False");
        let proofs = prove(&mut transcript, &knowledge, rng)?;
        Ok((
            CredentialsRequest {
                delta,
                presented: pres,
                requested: requests,
                proofs,
            },
            CredentialsValidation {
                transcript,
                requested: validation,
            },
        ))
    }
    pub fn handle_response(
        &self,
        validation: CredentialsValidation,
        response: CredentialsResponse,
    ) -> Result<Vec<Credential>, ProtocolError> {
        if response.issued_credentials.len() != validation.requested.len()
            || !matches!(validation.requested.len(), 0 | MAX_CREDENTIALS)
            || response.proofs.len() != response.issued_credentials.len()
        {
            return Err(ProtocolError::CountMismatch);
        }
        // Output registration is presentation-only: upstream deliberately
        // returns no issuance credentials and no response proofs.
        if validation.requested.is_empty() {
            return if response.proofs.is_empty() {
                Ok(Vec::new())
            } else {
                Err(ProtocolError::CountMismatch)
            };
        }
        let statements = validation
            .requested
            .iter()
            .zip(&response.issued_credentials)
            .map(|((_, _, ma), mac)| issuer_statement(&self.issuer, *ma, mac))
            .collect::<Vec<_>>();
        let mut tr = validation.transcript;
        verify(&mut tr, &statements, &response.proofs)?;
        Ok(validation
            .requested
            .into_iter()
            .zip(response.issued_credentials)
            .map(|((v, r, _), mac)| Credential {
                value: v,
                randomness: r,
                mac,
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    struct ChainRandom {
        state: [u8; 32],
    }
    impl ChainRandom {
        fn new(seed: [u8; 32]) -> Self {
            Self {
                state: Sha256::digest(seed).into(),
            }
        }
    }
    impl RandomSource for ChainRandom {
        fn fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), ProtocolError> {
            for chunk in bytes.chunks_mut(32) {
                self.state = Sha256::digest(self.state).into();
                chunk.copy_from_slice(&self.state[..chunk.len()]);
            }
            Ok(())
        }
    }

    #[derive(Deserialize)]
    struct ManagedSeedSet {
        #[serde(rename = "Client")]
        client: String,
    }
    #[derive(Deserialize)]
    struct ManagedStep {
        #[serde(rename = "Request")]
        request: CredentialsRequest,
    }
    #[derive(Deserialize)]
    struct ManagedSession {
        #[serde(rename = "Commit")]
        commit: String,
        #[serde(rename = "MaxAmount")]
        max_amount: u64,
        #[serde(rename = "Seeds")]
        seeds: ManagedSeedSet,
        #[serde(rename = "IssuerParameters")]
        issuer: CredentialIssuerParameters,
        #[serde(rename = "Zero")]
        zero: ManagedStep,
        #[serde(rename = "InputRegistration")]
        input_registration: ManagedStep,
        #[serde(rename = "OutputRegistration")]
        output_registration: ManagedStep,
    }
    #[derive(Deserialize)]
    struct ManagedResponseOnly {
        #[serde(rename = "Response")]
        response: CredentialsResponse,
    }
    #[derive(Deserialize)]
    struct ManagedResponseSteps {
        #[serde(rename = "Zero")]
        zero: Option<ManagedResponseOnly>,
        #[serde(rename = "InputRegistration")]
        input_registration: Option<ManagedResponseOnly>,
        #[serde(rename = "OutputRegistration")]
        output_registration: Option<ManagedResponseOnly>,
    }
    #[derive(Deserialize)]
    struct ManagedResponses {
        #[serde(rename = "Commit")]
        commit: String,
        #[serde(rename = "IssuerParameters")]
        issuer: CredentialIssuerParameters,
        #[serde(rename = "Responses")]
        responses: ManagedResponseSteps,
        #[serde(rename = "FinalIssuerBalance")]
        final_issuer_balance: i64,
    }

    fn assert_public_request_matches(actual: &CredentialsRequest, expected: &CredentialsRequest) {
        let mut actual = serde_json::to_value(actual).unwrap();
        let mut expected = serde_json::to_value(expected).unwrap();
        actual.as_object_mut().unwrap().remove("Proofs");
        expected.as_object_mut().unwrap().remove("Proofs");
        assert_eq!(actual, expected);
    }

    fn export_interop_stage(stage: &str, requests: &[(&str, &CredentialsRequest)]) -> bool {
        if std::env::var("WABISABI_INTEROP_STAGE").as_deref() != Ok(stage) {
            return false;
        }
        let path = std::env::var_os("WABISABI_INTEROP_REQUESTS")
            .expect("WABISABI_INTEROP_REQUESTS is required when exporting a stage");
        let object = requests
            .iter()
            .map(|(name, request)| ((*name).to_owned(), serde_json::to_value(request).unwrap()))
            .collect::<serde_json::Map<_, _>>();
        std::fs::write(path, serde_json::to_vec_pretty(&object).unwrap()).unwrap();
        true
    }
    #[derive(Deserialize)]
    struct TestValidation {
        #[serde(rename = "Value")]
        value: u64,
        #[serde(rename = "Randomness")]
        randomness: ScalarValue,
        #[serde(rename = "Ma")]
        ma: Point,
    }
    #[derive(Deserialize)]
    struct Oracle {
        #[serde(rename = "IssuerParameters")]
        issuer: CredentialIssuerParameters,
        #[serde(rename = "IssuerSecretKey")]
        secret: TestSecret,
        #[serde(rename = "ShowZ")]
        show_z: Vec<Point>,
        #[serde(rename = "IssuedU")]
        issued_u: Vec<Point>,
        #[serde(rename = "ZeroValidation")]
        zero_validation: Vec<TestValidation>,
        #[serde(rename = "ZeroResponse")]
        zero: CredentialsResponse,
        #[serde(rename = "MaxValue")]
        max: u64,
        #[serde(rename = "ZeroRequest")]
        zero_req: CredentialsRequest,
        #[serde(rename = "RealRequest")]
        real_req: CredentialsRequest,
    }
    #[test]
    fn generators_match_pinned_walletwasabi_source() {
        let g = gens();
        assert_eq!(
            &hex(&g.ga.bytes()),
            "03AB8F46084B4FA0FC8261328A5A71AF267B1D1F8FE229C63C751D02A2E996E0EC"
        );
        assert_eq!(
            &hex(&g.gg.bytes()),
            "02FB8868ACD9CBBD68964BAA1CFA6B893A6269E01569183474E6C1C4242A0071A9"
        );
    }
    #[test]
    fn verifies_official_amount_and_vsize_oracle_proofs() {
        let data: Vec<Oracle> =
            serde_json::from_str(include_str!("../fixtures/nwabisabi-852affa-vectors.json"))
                .unwrap();
        assert_eq!(data.len(), 2);
        for o in data {
            let g = gens();
            assert_eq!(o.issuer.cw, g.gw * o.secret.w.0 + g.gwp * o.secret._wp.0);
            assert_eq!(
                o.issuer.i,
                g.gv - (g.gx0 * o.secret.x0.0 + g.gx1 * o.secret.x1.0 + g.ga * o.secret.ya.0)
            );
            for (p, z) in o.real_req.presented.iter().zip(&o.show_z) {
                assert_eq!(
                    p.cv - (g.gw * o.secret.w.0
                        + p.cx0 * o.secret.x0.0
                        + p.cx1 * o.secret.x1.0
                        + p.ca * o.secret.ya.0),
                    *z
                );
            }
            for (mac, u) in o.zero.issued_credentials.iter().zip(&o.issued_u) {
                assert_eq!(hash_point(mac.t.0), *u);
            }
            for (mac, request) in o.zero.issued_credentials.iter().zip(&o.zero_req.requested) {
                let u = hash_point(mac.t.0);
                assert_eq!(
                    mac.v,
                    u * (o.secret.x0.0 + o.secret.x1.0 * mac.t.0)
                        + g.gw * o.secret.w.0
                        + request.ma * o.secret.ya.0
                );
            }
            let mut client_transcript = Transcript::new(b"UnifiedRegistration/2/True");
            let zs = o
                .zero_req
                .requested
                .iter()
                .map(|r| Statement::new(vec![r.ma], vec![vec![g.gh]]).unwrap())
                .collect::<Vec<_>>();
            verify(&mut client_transcript, &zs, &o.zero_req.proofs).unwrap();
            let mut real_transcript = Transcript::new(b"UnifiedRegistration/2/False");
            let real_statements =
                real_request_statements(&o.real_req, &o.issuer, &o.show_z).unwrap();
            verify(&mut real_transcript, &real_statements, &o.real_req.proofs).unwrap();
            let c = Client::new(o.issuer, o.max).unwrap();
            let validation = CredentialsValidation {
                transcript: client_transcript,
                requested: o
                    .zero_validation
                    .iter()
                    .map(|v| (v.value, v.randomness.0, v.ma))
                    .collect(),
            };
            c.handle_response(validation, o.zero).unwrap();
        }
    }
    #[test]
    fn creates_and_verifies_real_request_proofs() {
        let data: Vec<Oracle> =
            serde_json::from_str(include_str!("../fixtures/nwabisabi-852affa-vectors.json"))
                .unwrap();
        for o in data {
            let c = Client::new(o.issuer.clone(), o.max).unwrap();
            let mut null_transcript = Transcript::new(b"UnifiedRegistration/2/True");
            let null_statements = o
                .zero_req
                .requested
                .iter()
                .map(|r| Statement::new(vec![r.ma], vec![vec![gens().gh]]).unwrap())
                .collect::<Vec<_>>();
            verify(&mut null_transcript, &null_statements, &o.zero_req.proofs).unwrap();
            let v = CredentialsValidation {
                transcript: null_transcript,
                requested: o
                    .zero_validation
                    .iter()
                    .map(|v| (v.value, v.randomness.0, v.ma))
                    .collect(),
            };
            let creds = c.handle_response(v, o.zero).unwrap();
            let (request, _) = c.create_real_request(&[17], creds).unwrap();
            let g = gens();
            let show_z = request
                .presented
                .iter()
                .map(|p| {
                    p.cv - (g.gw * o.secret.w.0
                        + p.cx0 * o.secret.x0.0
                        + p.cx1 * o.secret.x1.0
                        + p.ca * o.secret.ya.0)
                })
                .collect::<Vec<_>>();
            let statements = real_request_statements(&request, &o.issuer, &show_z).unwrap();
            let mut tr = Transcript::new(b"UnifiedRegistration/2/False");
            verify(&mut tr, &statements, &request.proofs).unwrap();
            let wire = serde_json::to_vec(&request).unwrap();
            let decoded: CredentialsRequest = serde_json::from_slice(&wire).unwrap();
            assert_eq!(decoded.requested.len(), 2);
        }
    }

    #[test]
    fn bounded_wire_codecs_accept_protocol_fixtures_and_reject_bad_shapes() {
        let data: Vec<Oracle> =
            serde_json::from_str(include_str!("../fixtures/nwabisabi-852affa-vectors.json"))
                .unwrap();
        for o in data {
            let c = Client::new(o.issuer, o.max).unwrap();
            let null = c
                .encode_request_json(&o.zero_req, RequestKind::Null)
                .unwrap();
            let null_decoded = c.decode_request_json(&null, RequestKind::Null).unwrap();
            assert_eq!(null_decoded.delta, 0);
            assert_eq!(null_decoded.proofs.len(), 2);

            let real = c
                .encode_request_json(&o.real_req, RequestKind::Real)
                .unwrap();
            let real_decoded = c.decode_request_json(&real, RequestKind::Real).unwrap();
            assert_eq!(real_decoded.presented.len(), o.real_req.presented.len());
            assert_eq!(real_decoded.proofs.len(), o.real_req.proofs.len());

            let response = serde_json::to_vec(&o.zero).unwrap();
            assert_eq!(
                c.decode_response_json(&response)
                    .unwrap()
                    .issued_credentials
                    .len(),
                2
            );
            assert!(
                c.decode_request_json(&vec![b' '; MAX_WIRE_BYTES + 1], RequestKind::Null)
                    .is_err()
            );
            assert!(
                c.decode_response_json(&vec![b' '; MAX_WIRE_BYTES + 1])
                    .is_err()
            );
            let mut malformed = o.zero_req;
            malformed.proofs.pop();
            assert!(
                c.encode_request_json(&malformed, RequestKind::Null)
                    .is_err()
            );
        }
    }

    #[test]
    fn duplicate_presentations_and_tampered_issuance_proofs_fail_closed() {
        let data: Vec<Oracle> =
            serde_json::from_str(include_str!("../fixtures/nwabisabi-852affa-vectors.json"))
                .unwrap();
        let o = &data[0];
        let c = Client::new(o.issuer.clone(), o.max).unwrap();
        let mut tr = Transcript::new(b"UnifiedRegistration/2/True");
        let statements = o
            .zero_req
            .requested
            .iter()
            .map(|r| Statement::new(vec![r.ma], vec![vec![gens().gh]]).unwrap())
            .collect::<Vec<_>>();
        verify(&mut tr, &statements, &o.zero_req.proofs).unwrap();
        let validation = CredentialsValidation {
            transcript: tr,
            requested: o
                .zero_validation
                .iter()
                .map(|v| (v.value, v.randomness.0, v.ma))
                .collect(),
        };
        let credentials = c.handle_response(validation, o.zero.clone()).unwrap();
        let first = credentials.into_iter().next().unwrap();
        let duplicate = Credential {
            value: first.value,
            randomness: first.randomness,
            mac: first.mac.clone(),
        };
        assert!(c.create_real_request(&[], vec![first, duplicate]).is_err());

        let mut tr = Transcript::new(b"UnifiedRegistration/2/True");
        verify(&mut tr, &statements, &o.zero_req.proofs).unwrap();
        let validation = CredentialsValidation {
            transcript: tr,
            requested: o
                .zero_validation
                .iter()
                .map(|v| (v.value, v.randomness.0, v.ma))
                .collect(),
        };
        let mut bad = o.zero.clone();
        bad.proofs[0].responses[0] = ScalarValue(Scalar::ZERO);
        assert!(matches!(
            c.handle_response(validation, bad),
            Err(ProtocolError::InvalidProof)
        ));
    }

    #[test]
    fn deterministic_managed_session_matches_pinned_walletwasabi() {
        let fixture: ManagedSession = serde_json::from_str(include_str!(
            "../../../qa/wabisabi/fixtures/nwabisabi-852affa-managed-session.json"
        ))
        .unwrap();
        assert_eq!(fixture.commit, "852affa5b8acc70a59617ad3ced0ea78aecfc947");
        let seed: [u8; 32] = unhex(&fixture.seeds.client).unwrap().try_into().unwrap();
        let mut rng = ChainRandom::new(seed);
        let client = Client::new(fixture.issuer.clone(), fixture.max_amount).unwrap();

        let (zero_request, zero_validation) =
            client.create_zero_request_with_rng(&mut rng).unwrap();
        assert_public_request_matches(&zero_request, &fixture.zero.request);
        assert_eq!(zero_request.proofs.len(), fixture.zero.request.proofs.len());
        if export_interop_stage("zero", &[("Zero", &zero_request)]) {
            return;
        }
        let interop: ManagedResponses = serde_json::from_str(include_str!(
            "../../../qa/wabisabi/fixtures/nwabisabi-852affa-rust-managed-responses.json"
        ))
        .unwrap();
        assert_eq!(interop.commit, fixture.commit);
        assert_eq!(interop.issuer.cw, fixture.issuer.cw);
        assert_eq!(interop.issuer.i, fixture.issuer.i);
        let zero_response = client
            .decode_response_json(
                &serde_json::to_vec(&interop.responses.zero.as_ref().unwrap().response).unwrap(),
            )
            .unwrap();
        let zero_credentials = client
            .handle_response(zero_validation, zero_response)
            .unwrap();

        let (input_request, input_validation) = client
            .create_real_request_with_rng(&[500_000, 300_000], zero_credentials, &mut rng)
            .unwrap();
        assert_public_request_matches(&input_request, &fixture.input_registration.request);
        assert_eq!(
            input_request.proofs.len(),
            fixture.input_registration.request.proofs.len()
        );
        if export_interop_stage(
            "input",
            &[
                ("Zero", &zero_request),
                ("InputRegistration", &input_request),
            ],
        ) {
            return;
        }
        let input_response = client
            .decode_response_json(
                &serde_json::to_vec(
                    &interop
                        .responses
                        .input_registration
                        .as_ref()
                        .unwrap()
                        .response,
                )
                .unwrap(),
            )
            .unwrap();
        let value_credentials = client
            .handle_response(input_validation, input_response)
            .unwrap();

        let (output_request, output_validation) = client
            .create_presentation_request_with_rng(value_credentials, &mut rng)
            .unwrap();
        assert_public_request_matches(&output_request, &fixture.output_registration.request);
        assert!(output_request.requested.is_empty());
        assert_eq!(output_request.proofs.len(), 3);
        if export_interop_stage(
            "output",
            &[
                ("Zero", &zero_request),
                ("InputRegistration", &input_request),
                ("OutputRegistration", &output_request),
            ],
        ) {
            return;
        }
        assert_eq!(interop.final_issuer_balance, 0);
        let output_response = client
            .decode_response_json(
                &serde_json::to_vec(
                    &interop
                        .responses
                        .output_registration
                        .as_ref()
                        .unwrap()
                        .response,
                )
                .unwrap(),
            )
            .unwrap();
        assert!(
            client
                .handle_response(output_validation, output_response)
                .unwrap()
                .is_empty()
        );
    }
}

#[cfg(test)]
#[derive(Deserialize)]
struct TestSecret {
    #[serde(rename = "W")]
    w: ScalarValue,
    #[serde(rename = "Wp")]
    _wp: ScalarValue,
    #[serde(rename = "X0")]
    x0: ScalarValue,
    #[serde(rename = "X1")]
    x1: ScalarValue,
    #[serde(rename = "Ya")]
    ya: ScalarValue,
}
#[cfg(test)]
fn real_request_statements(
    req: &CredentialsRequest,
    issuer: &CredentialIssuerParameters,
    show_z: &[Point],
) -> Result<Vec<Statement>, ProtocolError> {
    let g = gens();
    let mut out = Vec::new();
    if show_z.len() != req.presented.len() {
        return Err(ProtocolError::InvalidProof);
    }
    for (p, z) in req.presented.iter().zip(show_z) {
        out.push(Statement::new(
            vec![*z, p.cx1, p.ca, p.s],
            vec![
                vec![issuer.i, Point::ID, Point::ID, Point::ID, Point::ID],
                vec![g.gx1, g.gx0, p.cx0, Point::ID, Point::ID],
                vec![g.ga, Point::ID, Point::ID, g.gg, g.gh],
                vec![Point::ID, Point::ID, Point::ID, Point::ID, g.gs],
            ],
        )?);
    }
    for r in &req.requested {
        let width = r.bit_commitments.len();
        if width > MAX_RANGE_WIDTH {
            return Err(ProtocolError::InvalidProof);
        }
        let mut public = vec![r.ma];
        let total = r
            .bit_commitments
            .iter()
            .enumerate()
            .fold(Point::ID, |a, (i, p)| a + *p * Scalar::from(1u64 << i));
        public[0] = r.ma - total;
        let mut rows = vec![{
            let mut row = vec![Point::ID; 1 + width * 3];
            row[0] = g.gh;
            for i in 0..width {
                row[1 + 3 * i] = Point::ID;
                row[2 + 3 * i] = -(g.gh * Scalar::from(1u64 << i));
            }
            row
        }];
        for (i, b) in r.bit_commitments.iter().enumerate() {
            let mut repr = vec![Point::ID; 1 + width * 3];
            repr[1 + 3 * i] = g.gg;
            repr[2 + 3 * i] = g.gh;
            rows.push(repr);
            public.push(*b);
            let mut bit = vec![Point::ID; 1 + width * 3];
            bit[1 + 3 * i] = *b - g.gg;
            bit[3 + 3 * i] = -g.gh;
            rows.push(bit);
            public.push(Point::ID);
        }
        out.push(Statement::new(public, rows)?);
    }
    let pres_sum = req.presented.iter().fold(Point::ID, |a, p| a + p.ca);
    let req_sum = req.requested.iter().fold(Point::ID, |a, r| a + r.ma);
    let bal = pres_sum - req_sum
        + g.gg
            * Scalar::from(req.delta.unsigned_abs())
            * if req.delta < 0 {
                -Scalar::ONE
            } else {
                Scalar::ONE
            };
    out.push(Statement::new(vec![bal], vec![vec![g.ga, g.gh]])?);
    Ok(out)
}

//! Transport-agnostic signed client for the active-profile companion API.
//!
//! This module does not dial sockets, resolve names, or choose a network. The
//! caller supplies an HTTP response and is responsible for routing it only over
//! an explicitly selected transport. Server identity is pinned to the key
//! obtained from the private one-time invitation receipt.

use std::{collections::BTreeMap, io::Read};

use serde::{Serialize, de::DeserializeOwned};

use crate::{
    AuthorizationRequest, ChallengeRequest, ClientSigner, CompanionError, EnrollmentClaimRequest,
    EnrollmentReceipt, Network, Result, SignedChainEvent, VaultConfig, canonical_pubkey_hex,
    decode_nonce, sign_enrollment_claim_with_owner, sign_tenant_request, validate_id,
    validate_pubkey, validate_vault_config, verify_tenant_response,
};

pub const MAX_CLIENT_HTTP_HEADER_BYTES: usize = 4_096;
pub const MAX_CLIENT_HTTP_BODY_BYTES: usize = crate::MAX_JSON_BODY_BYTES;
pub use crate::CpfpBudgetRequest;

/// Exact request data to hand to a caller-owned HTTP/Tor transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientRequest {
    pub method: String,
    pub path: String,
    /// Lowercase ASCII names; Host is separately configurable and not signed.
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub host_header: Option<String>,
    tenant_id: String,
    nonce_hex: String,
    server_pubkey_hex: String,
}

impl ClientRequest {
    /// Encodes bounded HTTP/1.1 with `Connection: close`. If no Host header was
    /// configured on the client, the transport can supply one here. A v3 onion
    /// Host value should be the hostname only, without the port.
    pub fn encode_http1(&self, host_override: Option<&str>) -> Result<Vec<u8>> {
        let host = host_override
            .or(self.host_header.as_deref())
            .ok_or_else(|| CompanionError::Invalid("HTTP Host header is required".into()))?;
        validate_host_header(host)?;
        if self.body.len() > MAX_CLIENT_HTTP_BODY_BYTES
            || self.path.len() > 128
            || !matches!(self.method.as_str(), "GET" | "POST")
        {
            return Err(CompanionError::Invalid(
                "client HTTP request exceeds limits".into(),
            ));
        }
        let mut request = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\n",
            self.method, self.path, host
        )
        .into_bytes();
        for (name, value) in &self.headers {
            validate_header_name(name)?;
            validate_header_value(value)?;
            if name.eq_ignore_ascii_case("host")
                || name.eq_ignore_ascii_case("content-length")
                || name.eq_ignore_ascii_case("transfer-encoding")
                || name.eq_ignore_ascii_case("connection")
            {
                return Err(CompanionError::Invalid(
                    "transport-controlled HTTP header was supplied by caller".into(),
                ));
            }
            request.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        request.extend_from_slice(
            format!(
                "Content-Length: {}\r\nConnection: close\r\n\r\n",
                self.body.len()
            )
            .as_bytes(),
        );
        if request.len() > MAX_CLIENT_HTTP_HEADER_BYTES {
            return Err(CompanionError::Invalid(
                "client HTTP headers exceed 4 KB".into(),
            ));
        }
        request.extend_from_slice(&self.body);
        Ok(request)
    }

    /// Verifies the exact response bytes against the per-tenant key and the
    /// original request method, path, tenant, and nonce.
    pub fn verify_response(&self, response: &ClientResponse) -> Result<()> {
        let signature = response
            .headers
            .get("x-companion-response-signature")
            .ok_or(CompanionError::Crypto)?;
        verify_tenant_response(
            &self.server_pubkey_hex,
            &self.tenant_id,
            &self.method,
            &self.path,
            &self.nonce_hex,
            response.status,
            &response.body,
            signature,
        )
    }

    pub fn verify_json_response<T: DeserializeOwned>(
        &self,
        response: &ClientResponse,
        accepted_status: u16,
    ) -> Result<T> {
        self.verify_response(response)?;
        if response.status != accepted_status {
            return Err(CompanionError::Invalid(format!(
                "tenant API returned HTTP {}",
                response.status
            )));
        }
        Ok(serde_json::from_slice(&response.body)?)
    }
}

/// Minimal response object from a transport or the bounded HTTP/1.1 parser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientResponse {
    pub status: u16,
    /// Header names are normalized to lowercase by [`parse_http1_response`].
    pub headers: BTreeMap<String, String>,
    /// Raw bytes exactly as signed by the server.
    pub body: Vec<u8>,
}

/// Parses the daemon's bounded Content-Length HTTP/1.1 response format.
pub fn parse_http1_response(raw: &[u8]) -> Result<ClientResponse> {
    if raw.len() > MAX_CLIENT_HTTP_HEADER_BYTES + MAX_CLIENT_HTTP_BODY_BYTES {
        return Err(CompanionError::Invalid(
            "HTTP response exceeds size limit".into(),
        ));
    }
    let header_end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|position| position + 4)
        .ok_or_else(|| CompanionError::Invalid("malformed HTTP response".into()))?;
    if header_end > MAX_CLIENT_HTTP_HEADER_BYTES {
        return Err(CompanionError::Invalid(
            "HTTP response headers exceed 4 KB".into(),
        ));
    }
    let header = std::str::from_utf8(&raw[..header_end - 4])
        .map_err(|_| CompanionError::Invalid("HTTP response headers must be ASCII".into()))?;
    if !header.is_ascii() {
        return Err(CompanionError::Invalid(
            "HTTP response headers must be ASCII".into(),
        ));
    }
    let mut lines = header.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| CompanionError::Invalid("malformed HTTP status line".into()))?;
    let mut status_fields = status_line.split_ascii_whitespace();
    if status_fields.next() != Some("HTTP/1.1") {
        return Err(CompanionError::Invalid(
            "unsupported HTTP response version".into(),
        ));
    }
    let status = status_fields
        .next()
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|status| (100..=599).contains(status))
        .ok_or_else(|| CompanionError::Invalid("invalid HTTP response status".into()))?;
    let mut headers = BTreeMap::new();
    let mut content_length = None;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| CompanionError::Invalid("malformed HTTP response header".into()))?;
        validate_header_name(name)?;
        let name = name.to_ascii_lowercase();
        let value = value.trim().to_owned();
        validate_header_value(&value)?;
        if name == "transfer-encoding" {
            return Err(CompanionError::Invalid(
                "chunked responses are unsupported".into(),
            ));
        }
        if name == "content-length" {
            if content_length.is_some() {
                return Err(CompanionError::Invalid(
                    "duplicate response Content-Length".into(),
                ));
            }
            content_length =
                Some(value.parse::<usize>().map_err(|_| {
                    CompanionError::Invalid("invalid response Content-Length".into())
                })?);
        }
        if headers.insert(name, value).is_some() {
            return Err(CompanionError::Invalid("duplicate response header".into()));
        }
    }
    let content_length = content_length
        .ok_or_else(|| CompanionError::Invalid("missing response Content-Length".into()))?;
    if content_length > MAX_CLIENT_HTTP_BODY_BYTES || raw.len() - header_end != content_length {
        return Err(CompanionError::Invalid(
            "invalid response body length".into(),
        ));
    }
    Ok(ClientResponse {
        status,
        headers,
        body: raw[header_end..].to_vec(),
    })
}

/// Reads one response with an absolute body/header cap. Caller configures a
/// socket timeout or a transport-level deadline before calling.
pub fn read_http1_response(reader: &mut impl Read) -> Result<ClientResponse> {
    let mut raw = Vec::with_capacity(2_048);
    reader
        .take((MAX_CLIENT_HTTP_HEADER_BYTES + MAX_CLIENT_HTTP_BODY_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    parse_http1_response(&raw)
}

/// Constructs and signs all tenant-bound HTTP operations. `host_header` is
/// optional so the Tor adapter can supply the onion hostname at send time.
pub struct TenantClient<S> {
    tenant_id: String,
    server_pubkey_hex: String,
    signer: S,
    host_header: Option<String>,
}

impl<S: ClientSigner> TenantClient<S> {
    pub fn new(tenant_id: &str, server_pubkey_hex: &str, signer: S) -> Result<Self> {
        validate_id(tenant_id)?;
        validate_pubkey(server_pubkey_hex)?;
        Ok(Self {
            tenant_id: tenant_id.to_owned(),
            server_pubkey_hex: server_pubkey_hex.to_ascii_lowercase(),
            signer,
            host_header: None,
        })
    }

    pub fn with_host_header(mut self, host: &str) -> Result<Self> {
        validate_host_header(host)?;
        self.host_header = Some(host.to_ascii_lowercase());
        Ok(self)
    }

    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    pub fn server_pubkey_hex(&self) -> &str {
        &self.server_pubkey_hex
    }

    pub fn get_status(&self, request_nonce_hex: &str) -> Result<ClientRequest> {
        self.build_request("GET", "/v1/tenant/status", Vec::new(), request_nonce_hex)
    }

    /// Reads this device's current broker grant revision for encrypted wallet
    /// persistence. The server response must still be verified by the caller.
    pub fn get_permissions(&self, request_nonce_hex: &str) -> Result<ClientRequest> {
        self.build_request("GET", "/v1/permissions", Vec::new(), request_nonce_hex)
    }

    pub fn list_peers(&self, request_nonce_hex: &str) -> Result<ClientRequest> {
        self.build_request("GET", "/v1/peers", Vec::new(), request_nonce_hex)
    }

    pub fn invite_peer(
        &self,
        tenant_id: &str,
        label: &str,
        grants: harbor_control::Grants,
        request_nonce_hex: &str,
    ) -> Result<ClientRequest> {
        validate_id(tenant_id)?;
        if label.is_empty() || label.len() > 96 || label.chars().any(char::is_control) {
            return Err(CompanionError::Invalid("invalid peer label".into()));
        }
        self.post_json(
            "/v1/peers/invite",
            &PeerInviteBody {
                network: Network::active(),
                tenant_id,
                label,
                grants,
            },
            request_nonce_hex,
        )
    }

    pub fn replace_peer_permissions(
        &self,
        tenant_id: &str,
        expected_revision: u64,
        grants: harbor_control::Grants,
        request_nonce_hex: &str,
    ) -> Result<ClientRequest> {
        validate_id(tenant_id)?;
        self.post_json(
            "/v1/peers/permissions",
            &PeerPermissionsBody {
                network: Network::active(),
                tenant_id,
                expected_revision,
                grants,
            },
            request_nonce_hex,
        )
    }

    pub fn revoke_peer(&self, tenant_id: &str, request_nonce_hex: &str) -> Result<ClientRequest> {
        validate_id(tenant_id)?;
        self.post_json(
            "/v1/peers/revoke",
            &PeerRevokeBody {
                network: Network::active(),
                tenant_id,
            },
            request_nonce_hex,
        )
    }

    pub fn list_vaults(&self, request_nonce_hex: &str) -> Result<ClientRequest> {
        self.build_request("GET", "/v1/vaults", Vec::new(), request_nonce_hex)
    }

    pub fn add_vault(&self, vault: &VaultConfig, request_nonce_hex: &str) -> Result<ClientRequest> {
        self.validate_vault_config(vault)?;
        self.post_json("/v1/vaults", vault, request_nonce_hex)
    }

    /// Runs the server's deterministic policy/template checks locally before
    /// creating a signed upload request. The configured phone public key must
    /// also match this authenticated client signer.
    pub fn validate_vault_config(&self, vault: &VaultConfig) -> Result<()> {
        validate_vault_config(vault, &self.server_pubkey_hex)?;
        let client_key = canonical_pubkey_hex(&hex::encode(self.signer.public_key_sec1()))?;
        let vault_phone_key = canonical_pubkey_hex(&vault.phone_pubkey_hex)?;
        if client_key != vault_phone_key {
            return Err(CompanionError::Invalid(
                "vault phone key does not match the authenticated tenant client".into(),
            ));
        }
        Ok(())
    }

    pub fn challenge(
        &self,
        vault_id: &str,
        template_id: &str,
        spend_nonce_hex: &str,
        request_nonce_hex: &str,
    ) -> Result<ClientRequest> {
        validate_id(vault_id)?;
        validate_id(template_id)?;
        decode_nonce(spend_nonce_hex)?;
        self.post_json(
            "/v1/challenge",
            &ChallengeRequest {
                network: Network::active(),
                vault_id: vault_id.to_owned(),
                template_id: template_id.to_owned(),
                nonce_hex: spend_nonce_hex.to_ascii_lowercase(),
            },
            request_nonce_hex,
        )
    }

    pub fn authorize(
        &self,
        authorization: &AuthorizationRequest,
        request_nonce_hex: &str,
    ) -> Result<ClientRequest> {
        self.post_json("/v1/authorize", authorization, request_nonce_hex)
    }

    pub fn submit_event(
        &self,
        event: &SignedChainEvent,
        request_nonce_hex: &str,
    ) -> Result<ClientRequest> {
        self.post_json("/v1/events", event, request_nonce_hex)
    }

    pub fn cpfp_budget(
        &self,
        request: &CpfpBudgetRequest,
        request_nonce_hex: &str,
    ) -> Result<ClientRequest> {
        self.post_json("/v1/cpfp-budget", request, request_nonce_hex)
    }

    pub fn build_request(
        &self,
        method: &str,
        path: &str,
        body: Vec<u8>,
        request_nonce_hex: &str,
    ) -> Result<ClientRequest> {
        if (method == "GET" && !body.is_empty()) || (method == "POST" && body.is_empty()) {
            return Err(CompanionError::Invalid(
                "GET bodies are empty and POST bodies are required".into(),
            ));
        }
        let signature = sign_tenant_request(
            &self.signer,
            &self.tenant_id,
            method,
            path,
            &body,
            request_nonce_hex,
        )?;
        let nonce = hex::encode(decode_nonce(request_nonce_hex)?);
        let mut headers = BTreeMap::new();
        headers.insert("content-type".into(), "application/json".into());
        headers.insert("x-companion-tenant".into(), self.tenant_id.clone());
        headers.insert("x-companion-nonce".into(), nonce.clone());
        headers.insert("x-companion-signature".into(), signature);
        Ok(ClientRequest {
            method: method.to_owned(),
            path: path.to_owned(),
            headers,
            body,
            host_header: self.host_header.clone(),
            tenant_id: self.tenant_id.clone(),
            nonce_hex: nonce,
            server_pubkey_hex: self.server_pubkey_hex.clone(),
        })
    }

    fn post_json<T: Serialize>(
        &self,
        path: &str,
        value: &T,
        request_nonce_hex: &str,
    ) -> Result<ClientRequest> {
        let body = serde_json::to_vec(value)?;
        if body.len() > MAX_CLIENT_HTTP_BODY_BYTES {
            return Err(CompanionError::Invalid(
                "JSON request body exceeds 512 KB".into(),
            ));
        }
        self.build_request("POST", path, body, request_nonce_hex)
    }
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct PeerInviteBody<'a> {
    network: Network,
    tenant_id: &'a str,
    label: &'a str,
    grants: harbor_control::Grants,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct PeerPermissionsBody<'a> {
    network: Network,
    tenant_id: &'a str,
    expected_revision: u64,
    grants: harbor_control::Grants,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct PeerRevokeBody<'a> {
    network: Network,
    tenant_id: &'a str,
}

/// Builds the unauthenticated one-time enrollment request. The invitation's
/// claim token is sent only in the signed body to `/v1/enroll`.
pub fn enrollment_request(
    signer: &impl ClientSigner,
    tenant_id: &str,
    claim_token_hex: &str,
    event_pubkey_hex: &str,
    nonce_hex: &str,
    host_header: Option<&str>,
) -> Result<ClientRequest> {
    enrollment_request_with_owner(
        signer,
        tenant_id,
        claim_token_hex,
        event_pubkey_hex,
        nonce_hex,
        host_header,
        false,
    )
}

pub fn enrollment_request_with_owner(
    signer: &impl ClientSigner,
    tenant_id: &str,
    claim_token_hex: &str,
    event_pubkey_hex: &str,
    nonce_hex: &str,
    host_header: Option<&str>,
    owner: bool,
) -> Result<ClientRequest> {
    let claim: EnrollmentClaimRequest = sign_enrollment_claim_with_owner(
        signer,
        tenant_id,
        claim_token_hex,
        event_pubkey_hex,
        nonce_hex,
        owner,
    )?;
    let body = serde_json::to_vec(&claim)?;
    let mut headers = BTreeMap::new();
    headers.insert("content-type".into(), "application/json".into());
    Ok(ClientRequest {
        method: "POST".into(),
        path: "/v1/enroll".into(),
        headers,
        body,
        host_header: host_header.map(|host| host.to_ascii_lowercase()),
        tenant_id: tenant_id.to_owned(),
        nonce_hex: hex::encode(decode_nonce(nonce_hex)?),
        // The key is not known to the new client until its private invitation
        // is supplied. `verify_enrollment_response` accepts that pinned key.
        server_pubkey_hex: String::new(),
    })
}

/// Verifies an enrollment receipt under the key delivered in the private
/// invitation, then checks that the receipt is bound to this exact claim.
pub fn verify_enrollment_response(
    request: &ClientRequest,
    response: &ClientResponse,
    expected_server_pubkey_hex: &str,
) -> Result<EnrollmentReceipt> {
    validate_pubkey(expected_server_pubkey_hex)?;
    let signature = response
        .headers
        .get("x-companion-response-signature")
        .ok_or(CompanionError::Crypto)?;
    verify_tenant_response(
        expected_server_pubkey_hex,
        &request.tenant_id,
        &request.method,
        &request.path,
        &request.nonce_hex,
        response.status,
        &response.body,
        signature,
    )?;
    if response.status != 200 {
        return Err(CompanionError::Invalid(format!(
            "enrollment returned HTTP {}",
            response.status
        )));
    }
    let claim: EnrollmentClaimRequest = serde_json::from_slice(&request.body)?;
    let receipt: EnrollmentReceipt = serde_json::from_slice(&response.body)?;
    if receipt.tenant_id != request.tenant_id
        || receipt.network != Network::active()
        || !receipt
            .server_pubkey_hex
            .eq_ignore_ascii_case(expected_server_pubkey_hex)
        || receipt.nonce_hex.to_ascii_lowercase() != request.nonce_hex
        || receipt.auth_pubkey_hex.to_ascii_lowercase() != claim.auth_pubkey_hex
        || receipt.event_pubkey_hex.to_ascii_lowercase() != claim.event_pubkey_hex
    {
        return Err(CompanionError::Crypto);
    }
    Ok(receipt)
}

fn validate_host_header(host: &str) -> Result<()> {
    if host.is_empty()
        || host.len() > 253
        || !host.is_ascii()
        || host.contains(':')
        || host.contains(['/', '@', '?', '#', '\\'])
        || host
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
    {
        return Err(CompanionError::Invalid(
            "Host must be a hostname without a port".into(),
        ));
    }
    Ok(())
}

fn validate_header_name(name: &str) -> Result<()> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(CompanionError::Invalid("invalid HTTP header name".into()));
    }
    Ok(())
}

fn validate_header_value(value: &str) -> Result<()> {
    if !value.is_ascii() || value.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(CompanionError::Invalid("invalid HTTP header value".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use k256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner};

    use super::*;

    struct TestSigner(SigningKey);

    impl ClientSigner for TestSigner {
        fn public_key_sec1(&self) -> Vec<u8> {
            self.0
                .verifying_key()
                .to_sec1_point(true)
                .as_bytes()
                .to_vec()
        }

        fn sign_digest(&self, digest: [u8; 32]) -> Result<[u8; 64]> {
            let signature: Signature = self
                .0
                .sign_prehash(&digest)
                .map_err(|_| CompanionError::Crypto)?;
            Ok(signature.to_bytes().into())
        }
    }

    fn signer(value: u8) -> TestSigner {
        TestSigner(SigningKey::from_slice(&[value; 32]).unwrap())
    }

    #[test]
    fn builds_signed_status_request_with_transport_selected_host() {
        let phone = signer(31);
        let server = signer(32);
        let server_pub = hex::encode(server.0.verifying_key().to_sec1_point(true).as_bytes());
        let client = TenantClient::new("tenant-a", &server_pub, phone)
            .unwrap()
            .with_host_header("abc123.onion")
            .unwrap();
        let request = client.get_status(&hex::encode([7u8; 16])).unwrap();
        let raw = request.encode_http1(None).unwrap();
        let wire = String::from_utf8(raw).unwrap();
        assert!(wire.starts_with("GET /v1/tenant/status HTTP/1.1\r\nHost: abc123.onion\r\n"));
        assert!(wire.contains("x-companion-tenant: tenant-a\r\n"));
        assert!(!wire.contains("Authorization: Bearer"));

        let body = br#"{"height":0}"#;
        let signature = crate::sign_tenant_response(
            &server.0,
            "tenant-a",
            "GET",
            "/v1/tenant/status",
            &hex::encode([7u8; 16]),
            200,
            body,
        )
        .unwrap();
        let response = ClientResponse {
            status: 200,
            headers: BTreeMap::from([("x-companion-response-signature".into(), signature)]),
            body: body.to_vec(),
        };
        request.verify_response(&response).unwrap();
        let mut tampered = response;
        tampered.body.push(b' ');
        assert!(request.verify_response(&tampered).is_err());
    }

    #[test]
    fn enrollment_receipt_is_pinned_to_invitation_server_key_and_nonce() {
        let phone = signer(41);
        let event = signer(42);
        let server = signer(43);
        let server_pub = hex::encode(server.0.verifying_key().to_sec1_point(true).as_bytes());
        let host = format!("{}.onion", "x".repeat(56));
        let request = enrollment_request(
            &phone,
            "tenant-b",
            &"ab".repeat(32),
            &hex::encode(event.public_key_sec1()),
            &hex::encode([4u8; 16]),
            Some(&host),
        )
        .unwrap();
        let receipt = EnrollmentReceipt {
            tenant_id: "tenant-b".into(),
            network: crate::Network::active(),
            owner: false,
            server_pubkey_hex: server_pub.clone(),
            auth_pubkey_hex: hex::encode(phone.public_key_sec1()),
            event_pubkey_hex: hex::encode(event.public_key_sec1()),
            nonce_hex: hex::encode([4u8; 16]),
        };
        let body = serde_json::to_vec(&receipt).unwrap();
        let signature = crate::sign_tenant_response(
            &server.0,
            "tenant-b",
            "POST",
            "/v1/enroll",
            &receipt.nonce_hex,
            200,
            &body,
        )
        .unwrap();
        let response = ClientResponse {
            status: 200,
            headers: BTreeMap::from([("x-companion-response-signature".into(), signature)]),
            body,
        };
        verify_enrollment_response(&request, &response, &server_pub).unwrap();
        assert!(verify_enrollment_response(&request, &response, &hex::encode([1u8; 33])).is_err());
    }

    #[test]
    fn http_response_parser_rejects_duplicate_and_unbounded_fields() {
        assert!(
            parse_http1_response(
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\ncontent-length: 0\r\n\r\n"
            )
            .is_err()
        );
        assert!(
            parse_http1_response(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n"
            )
            .is_err()
        );
    }
}

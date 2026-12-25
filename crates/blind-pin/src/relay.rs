use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{fmt, net::IpAddr, str};

pub const MAX_JADE_RPC_BYTES: usize = 16 * 1024;
pub const MAX_ORACLE_RESPONSE_BYTES: usize = 4 * 1024;
const MIN_V2_DATA_BYTES: usize = 37 + 16 + 16 + 32;
const MAX_V2_DATA_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JadeOperation {
    GetPin,
    SetPin,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OracleRequest {
    /// Exact URL offered by Jade and selected by the caller. This library
    /// never chooses a remote host or falls back between URLs.
    pub url: String,
    pub operation: JadeOperation,
    pub body: Vec<u8>,
    id: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinRelayError {
    InvalidJadeReply,
    InvalidEndpoint,
    EndpointNotOffered,
    UnsupportedProtocol,
    InvalidOracleResponse,
    Oversized,
}

impl fmt::Display for PinRelayError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidJadeReply => "invalid Jade PIN request",
            Self::InvalidEndpoint => "invalid PIN server endpoint",
            Self::EndpointNotOffered => "selected PIN server endpoint was not offered by Jade",
            Self::UnsupportedProtocol => "unsupported Jade PIN protocol request",
            Self::InvalidOracleResponse => "invalid PIN oracle response",
            Self::Oversized => "PIN relay payload exceeds the size limit",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for PinRelayError {}

/// Validates a Jade `auth_user` response and prepares the exact JSON body for
/// the caller-owned HTTP/Tor transport. `data` remains opaque ciphertext.
/// `selected_url` must be one of the URLs returned by the device.
pub fn prepare_oracle_request(
    jade_rpc_reply: &[u8],
    selected_url: &str,
) -> Result<OracleRequest, PinRelayError> {
    if jade_rpc_reply.len() > MAX_JADE_RPC_BYTES {
        return Err(PinRelayError::Oversized);
    }
    validate_selected_url(selected_url)?;
    let rpc: Value =
        serde_json::from_slice(jade_rpc_reply).map_err(|_| PinRelayError::InvalidJadeReply)?;
    let id = rpc
        .get("id")
        .filter(|value| !value.is_null())
        .cloned()
        .ok_or(PinRelayError::InvalidJadeReply)?;
    let request = rpc
        .get("result")
        .and_then(|result| result.get("http_request"))
        .ok_or(PinRelayError::InvalidJadeReply)?;
    let params = request
        .get("params")
        .ok_or(PinRelayError::InvalidJadeReply)?;
    if request.get("method").and_then(Value::as_str) != Some("POST")
        || request.get("accept").and_then(Value::as_str) != Some("json")
        || request.get("on-reply").and_then(Value::as_str) != Some("pin")
    {
        return Err(PinRelayError::UnsupportedProtocol);
    }
    let operation = operation_for_url(selected_url)?;
    if !url_was_offered(params.get("urls"), selected_url) {
        return Err(PinRelayError::EndpointNotOffered);
    }
    let data = params
        .get("data")
        .and_then(|value| value.get("data"))
        .and_then(Value::as_str)
        .ok_or(PinRelayError::InvalidJadeReply)?;
    if data.len() > MAX_V2_DATA_BYTES * 2 {
        return Err(PinRelayError::Oversized);
    }
    let decoded = STANDARD
        .decode(data.as_bytes())
        .map_err(|_| PinRelayError::InvalidJadeReply)?;
    if !(MIN_V2_DATA_BYTES..=MAX_V2_DATA_BYTES).contains(&decoded.len())
        || decoded.len() < 37
        || !(decoded.len() - 37 - 16 - 32).is_multiple_of(16)
    {
        return Err(PinRelayError::InvalidJadeReply);
    }
    let body = serde_json::to_vec(&json!({ "data": data }))
        .map_err(|_| PinRelayError::InvalidJadeReply)?;
    Ok(OracleRequest {
        url: selected_url.to_owned(),
        operation,
        body,
        id,
    })
}

/// Validates the Blockstream v2 response and builds the Jade `pin` RPC call.
/// The encrypted response is passed through unchanged.
pub fn apply_oracle_response(
    request: &OracleRequest,
    response_body: &[u8],
) -> Result<Vec<u8>, PinRelayError> {
    if response_body.len() > MAX_ORACLE_RESPONSE_BYTES {
        return Err(PinRelayError::Oversized);
    }
    let response: Value =
        serde_json::from_slice(response_body).map_err(|_| PinRelayError::InvalidOracleResponse)?;
    let data = response
        .get("data")
        .and_then(Value::as_str)
        .ok_or(PinRelayError::InvalidOracleResponse)?;
    if response.as_object().is_none_or(|object| object.len() != 1) {
        return Err(PinRelayError::InvalidOracleResponse);
    }
    let decoded = STANDARD
        .decode(data.as_bytes())
        .map_err(|_| PinRelayError::InvalidOracleResponse)?;
    if decoded.len() != 16 + 48 + 32 {
        return Err(PinRelayError::InvalidOracleResponse);
    }
    serde_json::to_vec(&json!({
        "id": request.id,
        "method": "pin",
        "params": { "data": data },
    }))
    .map_err(|_| PinRelayError::InvalidOracleResponse)
}

/// Builds the Jade cancellation message for a user-aborted in-flight unlock.
pub fn cancellation_message(id: &Value) -> Result<Vec<u8>, PinRelayError> {
    serde_json::to_vec(&json!({ "id": id, "method": "cancel" }))
        .map_err(|_| PinRelayError::InvalidJadeReply)
}

fn operation_for_url(url: &str) -> Result<JadeOperation, PinRelayError> {
    if url.ends_with("/get_pin") {
        Ok(JadeOperation::GetPin)
    } else if url.ends_with("/set_pin") {
        Ok(JadeOperation::SetPin)
    } else {
        Err(PinRelayError::InvalidEndpoint)
    }
}

fn validate_selected_url(url: &str) -> Result<(), PinRelayError> {
    if url.is_empty()
        || url.len() > 1024
        || url
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        || url.contains(['?', '#', '@'])
    {
        return Err(PinRelayError::InvalidEndpoint);
    }
    let (scheme, host_and_path) = if let Some(rest) = url.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        ("http", rest)
    } else {
        return Err(PinRelayError::InvalidEndpoint);
    };
    let (authority, path) = host_and_path
        .split_once('/')
        .ok_or(PinRelayError::InvalidEndpoint)?;
    let host = validate_authority(authority).ok_or(PinRelayError::InvalidEndpoint)?;
    if !(path.ends_with("get_pin") || path.ends_with("set_pin")) {
        return Err(PinRelayError::InvalidEndpoint);
    }
    if scheme == "http"
        && !host.ends_with(".onion")
        && !host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|address| address == std::net::Ipv4Addr::LOCALHOST)
    {
        return Err(PinRelayError::InvalidEndpoint);
    }
    operation_for_url(url)?;
    Ok(())
}

fn validate_authority(authority: &str) -> Option<String> {
    if authority.is_empty() || authority.contains(['@', '%']) {
        return None;
    }

    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let close = bracketed.find(']')?;
        let host = &bracketed[..close];
        host.parse::<std::net::Ipv6Addr>().ok()?;
        let suffix = &bracketed[close + 1..];
        let port = if suffix.is_empty() {
            None
        } else {
            Some(suffix.strip_prefix(':')?.parse::<u16>().ok()?)
        };
        (host.to_ascii_lowercase(), port)
    } else {
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) if !port.contains(':') => (host, Some(port.parse::<u16>().ok()?)),
            Some(_) => return None,
            None => (authority, None),
        };
        if host.is_empty() {
            return None;
        }
        let normalized = host.to_ascii_lowercase();
        if normalized.parse::<IpAddr>().is_err()
            && (normalized.starts_with('.')
                || normalized.ends_with('.')
                || normalized.contains("..")
                || normalized.len() > 253
                || !normalized
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.')
                || normalized.split('.').any(|label| {
                    label.is_empty() || label.starts_with('-') || label.ends_with('-')
                }))
        {
            return None;
        }
        (normalized, port)
    };

    if port == Some(0) {
        return None;
    }
    Some(host)
}

fn url_was_offered(urls: Option<&Value>, selected: &str) -> bool {
    let Some(urls) = urls.and_then(Value::as_array) else {
        return false;
    };
    urls.iter().any(|item| match item {
        Value::String(url) => url == selected,
        Value::Object(fields) => fields
            .values()
            .any(|value| value.as_str() == Some(selected)),
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jade_reply() -> Vec<u8> {
        let opaque = STANDARD.encode(vec![0x42; 37 + 16 + 16 + 32]);
        serde_json::to_vec(&json!({
            "id": "unlock-7",
            "result": {
                "http_request": {
                    "method": "POST",
                    "accept": "json",
                    "on-reply": "pin",
                    "params": {
                        "urls": ["https://jadepin.example/get_pin", "http://mrrxtq6tjpbnbm7vh5jt6mpjctn7ggyfy5wegvbeff3x7jrznqawlmid.onion/get_pin"],
                        "data": { "data": opaque }
                    }
                }
            }
        })).unwrap()
    }

    #[test]
    fn relays_opaque_v2_payload_only_to_a_jade_offered_url() {
        let reply = jade_reply();
        let req = prepare_oracle_request(
            &reply,
            "http://mrrxtq6tjpbnbm7vh5jt6mpjctn7ggyfy5wegvbeff3x7jrznqawlmid.onion/get_pin",
        )
        .unwrap();
        assert_eq!(req.operation, JadeOperation::GetPin);
        assert_eq!(
            req.url,
            "http://mrrxtq6tjpbnbm7vh5jt6mpjctn7ggyfy5wegvbeff3x7jrznqawlmid.onion/get_pin"
        );

        assert_eq!(
            prepare_oracle_request(&reply, "https://attacker.example/get_pin"),
            Err(PinRelayError::EndpointNotOffered)
        );
        assert_eq!(
            prepare_oracle_request(&reply, "http://attacker.example/get_pin"),
            Err(PinRelayError::InvalidEndpoint)
        );
    }

    #[test]
    fn supports_self_hosted_local_endpoints_with_ports() {
        assert_eq!(
            validate_selected_url("http://localhost:8096/get_pin"),
            Err(PinRelayError::InvalidEndpoint)
        );
        assert_eq!(
            validate_selected_url("http://127.0.0.1:8096/set_pin"),
            Ok(())
        );
        assert_eq!(
            validate_selected_url("http://[::1]:8096/get_pin"),
            Err(PinRelayError::InvalidEndpoint)
        );
        assert_eq!(
            validate_selected_url("http://192.0.2.1:8096/get_pin"),
            Err(PinRelayError::InvalidEndpoint)
        );
        assert_eq!(
            validate_selected_url("http://127.0.0.2:8096/get_pin"),
            Err(PinRelayError::InvalidEndpoint)
        );
        assert_eq!(
            validate_selected_url("http://localhost:0/get_pin"),
            Err(PinRelayError::InvalidEndpoint)
        );
    }

    #[test]
    fn validates_oracle_response_and_returns_pin_rpc_without_changing_ciphertext() {
        let request =
            prepare_oracle_request(&jade_reply(), "https://jadepin.example/get_pin").unwrap();
        let data = STANDARD.encode(vec![0x77; 96]);
        let pin =
            apply_oracle_response(&request, &json!({ "data": data }).to_string().into_bytes())
                .unwrap();
        let value: Value = serde_json::from_slice(&pin).unwrap();
        assert_eq!(value["id"], "unlock-7");
        assert_eq!(value["method"], "pin");
        assert_eq!(value["params"]["data"], data);
        assert!(apply_oracle_response(&request, br#"{"data":"bad"}"#).is_err());
    }
}

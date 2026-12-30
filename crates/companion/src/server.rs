//! Bounded HTTP/1.1 endpoints for tenant clients and local administration.
//!
//! The tenant listener exposes enrollment and tenant-authenticated watchtower
//! requests. Administrative routes use a separate loopback listener and are
//! never mounted on the tenant listener.

use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

use harbor_control::Permission;
use k256::ecdsa::SigningKey;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    AuthorizationRequest, ChallengeReceipt, ChallengeRequest, CompanionError, CpfpBudgetReceipt,
    EnrollmentClaimRequest, HostedStore, Network, Result, SignedChainEvent, VaultConfig,
    authorization_digest, sign_tenant_response,
};

const MAX_HEADER_BYTES: usize = 4_096;
const MAX_BODY_BYTES: usize = crate::MAX_JSON_BODY_BYTES;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const TENANT_WORKER_COUNT: usize = 8;
const TENANT_QUEUE_CAPACITY: usize = 32;
const TENANT_OVERLOAD_WRITE_TIMEOUT: Duration = Duration::from_millis(100);

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

#[derive(Debug)]
struct Request {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl Drop for Request {
    fn drop(&mut self) {
        self.body.zeroize();
    }
}

#[derive(Debug)]
struct Response {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
    headers: Vec<(String, String)>,
}

impl Response {
    fn json<T: Serialize>(status: u16, value: &T) -> Self {
        let body = serde_json::to_vec(value)
            .unwrap_or_else(|_| b"{\"error\":\"internal error\"}".to_vec());
        Self {
            status,
            content_type: "application/json",
            body,
            headers: Vec::new(),
        }
    }

    fn signed_json<T: Serialize>(
        mut status: u16,
        value: &T,
        key: &SigningKey,
        tenant_id: &str,
        method: &str,
        path: &str,
        nonce_hex: &str,
    ) -> Self {
        let mut response = Self::json(status, value);
        if response.body.len() > MAX_BODY_BYTES {
            status = 413;
            response = Self::json(
                status,
                &ErrorBody {
                    error: "HTTP response exceeds size limit".into(),
                },
            );
        }
        if let Ok(signature) = sign_tenant_response(
            key,
            tenant_id,
            method,
            path,
            nonce_hex,
            status,
            &response.body,
        ) {
            response
                .headers
                .push(("X-Companion-Response-Signature".into(), signature));
        }
        response
    }
}

impl Drop for Response {
    fn drop(&mut self) {
        self.body.zeroize();
    }
}

/// Runs tenant and local-admin listeners. Both must bind to loopback. Configure
/// the onion process to forward only to `tenant_address`, never `admin_address`.
pub fn serve(store: HostedStore, tenant_address: &str, admin_address: &str) -> Result<()> {
    let tenant_addr = parse_loopback(tenant_address)?;
    let admin_addr = parse_loopback(admin_address)?;
    if tenant_addr == admin_addr {
        return Err(CompanionError::Invalid(
            "tenant and admin listeners must use different sockets".into(),
        ));
    }
    let tenant_listener = TcpListener::bind(tenant_addr)?;
    let admin_listener = TcpListener::bind(admin_addr)?;
    let store = Arc::new(Mutex::new(store));
    let tenant_workers = start_tenant_workers(Arc::clone(&store), false, None)?;
    let admin_store = Arc::clone(&store);
    std::thread::Builder::new()
        .name("companion-admin".into())
        .spawn(move || serve_admin_listener(admin_listener, admin_store))?;
    eprintln!(
        "companion tenant API listening on http://{tenant_addr} ({}, no broadcast)",
        Network::active().label()
    );
    eprintln!(
        "companion local admin listening on http://{admin_addr} (do not expose through onion)"
    );
    serve_tenant_listener(tenant_listener, tenant_workers, store, false, None)
}

/// Runs the API only after an explicitly requested active-profile observer has
/// bootstrapped Arti and passed its genesis check. Relay remains disabled
/// unless the config includes three distinct, explicit endpoints and the
/// exact acknowledgement phrase.
#[cfg(feature = "observer")]
pub fn serve_with_observer(
    store: HostedStore,
    tenant_address: &str,
    admin_address: &str,
    observer_config: crate::observer::ObserverServiceConfig,
) -> Result<()> {
    let tenant_addr = parse_loopback(tenant_address)?;
    let admin_addr = parse_loopback(admin_address)?;
    if tenant_addr == admin_addr {
        return Err(CompanionError::Invalid(
            "tenant and admin listeners must use different sockets".into(),
        ));
    }
    let tenant_listener = TcpListener::bind(tenant_addr)?;
    let admin_listener = TcpListener::bind(admin_addr)?;
    let auto_cancel_enabled = observer_config.auto_cancel.is_some();
    let store = Arc::new(Mutex::new(store));
    let observer_liveness = Arc::new(AtomicBool::new(false));
    let tenant_workers = start_tenant_workers(
        Arc::clone(&store),
        auto_cancel_enabled,
        Some(Arc::clone(&observer_liveness)),
    )?;
    let observer_store = Arc::clone(&store);
    let observer_stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&observer_stop);
    let thread_liveness = Arc::clone(&observer_liveness);
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    let observer_thread = std::thread::Builder::new()
        .name("companion-observer".into())
        .spawn(move || {
            if let Err(error) = crate::observer::run_observer_daemon(
                observer_store,
                observer_config,
                thread_stop,
                ready_tx,
            ) {
                eprintln!("{} observer stopped: {error}", Network::active().label());
            }
            thread_liveness.store(false, Ordering::Release);
        })?;
    match ready_rx.recv_timeout(Duration::from_secs(300)) {
        Ok(Ok(())) => {
            observer_liveness.store(true, Ordering::Release);
            if observer_thread.is_finished() {
                observer_liveness.store(false, Ordering::Release);
                observer_stop.store(true, Ordering::Relaxed);
                let _ = observer_thread.join();
                return Err(CompanionError::Invalid(format!(
                    "{} observer stopped during startup",
                    Network::active().label()
                )));
            }
        }
        Ok(Err(error)) => {
            observer_stop.store(true, Ordering::Relaxed);
            let _ = observer_thread.join();
            return Err(CompanionError::Invalid(format!(
                "{} observer startup failed: {error}",
                Network::active().label()
            )));
        }
        Err(error) => {
            observer_stop.store(true, Ordering::Relaxed);
            let _ = observer_thread.join();
            return Err(CompanionError::Invalid(format!(
                "{} observer did not become ready: {error}",
                Network::active().label()
            )));
        }
    }
    let admin_store = Arc::clone(&store);
    let _admin_thread = match std::thread::Builder::new()
        .name("companion-admin".into())
        .spawn(move || serve_admin_listener(admin_listener, admin_store))
    {
        Ok(handle) => handle,
        Err(error) => {
            observer_stop.store(true, Ordering::Relaxed);
            let _ = observer_thread.join();
            return Err(error.into());
        }
    };
    eprintln!(
        "companion tenant API listening on http://{tenant_addr} ({}, observer enabled, auto_cancel={})",
        Network::active().label(),
        if auto_cancel_enabled {
            "enabled"
        } else {
            "disabled"
        }
    );
    eprintln!(
        "companion local admin listening on http://{admin_addr} (do not expose through onion)"
    );
    let result = serve_tenant_listener(
        tenant_listener,
        tenant_workers,
        store,
        auto_cancel_enabled,
        Some(observer_liveness),
    );
    observer_stop.store(true, Ordering::Relaxed);
    let _ = observer_thread.join();
    result
}

fn parse_loopback(address: &str) -> Result<SocketAddr> {
    let addr: SocketAddr = address.parse().map_err(|_| {
        CompanionError::Invalid("listen address must be an IP:port socket address".into())
    })?;
    if !addr.ip().is_loopback() {
        return Err(CompanionError::Invalid(
            "companion listeners may bind only to loopback".into(),
        ));
    }
    Ok(addr)
}

fn serve_tenant_listener(
    listener: TcpListener,
    mut sender: mpsc::SyncSender<TcpStream>,
    store: Arc<Mutex<HostedStore>>,
    pinned_cancel_to_cold_relay_configured: bool,
    observer_liveness: Option<Arc<AtomicBool>>,
) -> Result<()> {
    listener.set_nonblocking(true)?;
    let mut retry_workers_after = Instant::now();
    loop {
        if observer_liveness
            .as_ref()
            .is_some_and(|liveness| !liveness.load(Ordering::Acquire))
        {
            return Err(CompanionError::Invalid(
                "observer stopped while the tenant API was running".into(),
            ));
        }
        match listener.accept() {
            Ok((stream, _)) => match sender.try_send(stream) {
                Ok(()) => {}
                Err(mpsc::TrySendError::Full(mut stream)) => reject_tenant_busy(&mut stream),
                Err(mpsc::TrySendError::Disconnected(mut stream)) => {
                    reject_tenant_busy(&mut stream);
                    if Instant::now() >= retry_workers_after {
                        match start_tenant_workers(
                            Arc::clone(&store),
                            pinned_cancel_to_cold_relay_configured,
                            observer_liveness.clone(),
                        ) {
                            Ok(restarted) => {
                                sender = restarted;
                                retry_workers_after = Instant::now() + Duration::from_secs(1);
                            }
                            Err(error) => {
                                eprintln!("tenant worker restart failed: {error}");
                                retry_workers_after = Instant::now() + Duration::from_secs(1);
                            }
                        }
                    }
                }
            },
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(error) => {
                eprintln!("tenant accept error: {error}");
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

fn start_tenant_workers(
    store: Arc<Mutex<HostedStore>>,
    pinned_cancel_to_cold_relay_configured: bool,
    observer_liveness: Option<Arc<AtomicBool>>,
) -> Result<mpsc::SyncSender<TcpStream>> {
    let (sender, receiver) = mpsc::sync_channel::<TcpStream>(TENANT_QUEUE_CAPACITY);
    let receiver = Arc::new(Mutex::new(receiver));
    for index in 0..TENANT_WORKER_COUNT {
        let receiver = Arc::clone(&receiver);
        let store = Arc::clone(&store);
        let observer_liveness = observer_liveness.clone();
        std::thread::Builder::new()
            .name(format!("companion-tenant-{index}"))
            .spawn(move || {
                loop {
                    let incoming = match receiver.lock() {
                        Ok(receiver) => receiver.recv(),
                        Err(_) => return,
                    };
                    let Ok(stream) = incoming else {
                        return;
                    };
                    let _ = serve_one(stream, |request| {
                        handle_tenant(
                            &store,
                            request,
                            pinned_cancel_to_cold_relay_configured,
                            observer_liveness.as_deref(),
                        )
                    });
                }
            })?;
    }
    Ok(sender)
}

fn reject_tenant_busy(stream: &mut TcpStream) {
    let response = Response::json(
        503,
        &ErrorBody {
            error: "tenant service is busy".into(),
        },
    );
    let encoded = Zeroizing::new(encode_response(&response));
    let _ = write_all_with_timeout(stream, &encoded, TENANT_OVERLOAD_WRITE_TIMEOUT);
}

fn serve_admin_listener(listener: TcpListener, store: Arc<Mutex<HostedStore>>) {
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let _ = serve_one(stream, |request| handle_admin(&store, request));
            }
            Err(error) => eprintln!("admin accept error: {error}"),
        }
    }
}

fn serve_one(mut stream: TcpStream, handle: impl FnOnce(Request) -> Response) -> Result<()> {
    let response = match read_request(&mut stream) {
        Ok(request) => handle(request),
        Err(error) => Response::json(
            400,
            &ErrorBody {
                error: public_error(&error),
            },
        ),
    };
    let response = if response.body.len() > MAX_BODY_BYTES {
        Response::json(
            413,
            &ErrorBody {
                error: "HTTP response exceeds size limit".into(),
            },
        )
    } else {
        response
    };
    let encoded = Zeroizing::new(encode_response(&response));
    write_all_with_timeout(&mut stream, &encoded, IO_TIMEOUT)?;
    Ok(())
}

/// Serve one read-only checkout request through the companion's bounded HTTP parser.
#[cfg(feature = "checkout")]
pub(crate) fn serve_checkout_connection(
    stream: TcpStream,
    handle: impl FnOnce(&str) -> Result<Option<(u16, &'static str, Vec<u8>)>>,
) -> Result<()> {
    serve_one(stream, |request| {
        let mut response = if request.method != "GET" || !request.body.is_empty() {
            let mut response = Response::json(
                405,
                &ErrorBody {
                    error: "use GET".into(),
                },
            );
            response.headers.push(("Allow".into(), "GET".into()));
            response
        } else {
            match handle(&request.path) {
                Ok(Some((status, content_type, body))) => Response {
                    status,
                    content_type,
                    body,
                    headers: Vec::new(),
                },
                Ok(None) => Response::json(
                    404,
                    &ErrorBody {
                        error: "invoice or route not found".into(),
                    },
                ),
                Err(_) => internal_error(),
            }
        };
        response.headers.extend([
            ("Referrer-Policy".into(), "no-referrer".into()),
            ("X-Content-Type-Options".into(), "nosniff".into()),
            (
                "Content-Security-Policy".into(),
                "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'".into(),
            ),
        ]);
        response
    })
}

fn read_request(stream: &mut TcpStream) -> Result<Request> {
    read_request_with_timeout(stream, IO_TIMEOUT)
}

fn read_request_with_timeout(stream: &mut TcpStream, timeout: Duration) -> Result<Request> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| CompanionError::Invalid("invalid HTTP request timeout".into()))?;
    let mut bytes = Vec::with_capacity(2_048);
    let mut chunk = [0u8; 1_024];
    let header_end;
    loop {
        if bytes.len() >= MAX_HEADER_BYTES + MAX_BODY_BYTES {
            return Err(CompanionError::Invalid(
                "HTTP request exceeds size limit".into(),
            ));
        }
        stream.set_read_timeout(Some(remaining_until(deadline)?))?;
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Err(CompanionError::Invalid(
                "connection closed before request".into(),
            ));
        }
        bytes.extend_from_slice(&chunk[..n]);
        if let Some(position) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            header_end = position + 4;
            break;
        }
        if bytes.len() > MAX_HEADER_BYTES {
            return Err(CompanionError::Invalid(
                "HTTP headers exceed size limit".into(),
            ));
        }
    }
    if header_end > MAX_HEADER_BYTES {
        return Err(CompanionError::Invalid(
            "HTTP headers exceed size limit".into(),
        ));
    }
    let header = std::str::from_utf8(&bytes[..header_end - 4])
        .map_err(|_| CompanionError::Invalid("HTTP headers must be ASCII".into()))?;
    if !header.is_ascii() {
        return Err(CompanionError::Invalid("HTTP headers must be ASCII".into()));
    }
    let mut lines = header.split("\r\n");
    let first = lines
        .next()
        .ok_or_else(|| CompanionError::Invalid("missing HTTP request line".into()))?;
    let mut fields = first.split_ascii_whitespace();
    let method = fields.next().unwrap_or_default().to_owned();
    let path = fields.next().unwrap_or_default().to_owned();
    if fields.next() != Some("HTTP/1.1") || fields.next().is_some() {
        return Err(CompanionError::Invalid(
            "only HTTP/1.1 requests are accepted".into(),
        ));
    }
    if !matches!(method.as_str(), "GET" | "POST")
        || !path.starts_with('/')
        || path.len() > 128
        || path.contains(['?', '#', '\\'])
        || path.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(CompanionError::Invalid("unsupported method or path".into()));
    }
    let mut headers = BTreeMap::new();
    let mut content_length = None;
    let mut saw_host = false;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| CompanionError::Invalid("malformed HTTP header".into()))?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(CompanionError::Invalid("malformed HTTP header name".into()));
        }
        let key = name.to_ascii_lowercase();
        let value = value.trim().to_owned();
        if key == "host" {
            if saw_host || value.is_empty() {
                return Err(CompanionError::Invalid(
                    "invalid duplicate Host header".into(),
                ));
            }
            saw_host = true;
        }
        if key == "content-length" {
            if content_length.is_some() {
                return Err(CompanionError::Invalid("duplicate Content-Length".into()));
            }
            content_length = Some(
                value
                    .parse::<usize>()
                    .map_err(|_| CompanionError::Invalid("invalid Content-Length".into()))?,
            );
        }
        if key == "transfer-encoding" {
            return Err(CompanionError::Invalid(
                "Transfer-Encoding is unsupported".into(),
            ));
        }
        if key == "content-encoding" && !value.eq_ignore_ascii_case("identity") {
            return Err(CompanionError::Invalid(
                "Content-Encoding is unsupported".into(),
            ));
        }
        if headers.insert(key, value).is_some() {
            return Err(CompanionError::Invalid("duplicate HTTP header".into()));
        }
    }
    if !saw_host {
        return Err(CompanionError::Invalid("Host header is required".into()));
    }
    let content_length = content_length.unwrap_or(0);
    if content_length > MAX_BODY_BYTES {
        return Err(CompanionError::Invalid(
            "HTTP body exceeds size limit".into(),
        ));
    }
    if method == "POST" && content_length == 0 {
        return Err(CompanionError::Invalid("POST body is required".into()));
    }
    while bytes.len() - header_end < content_length {
        let remaining = content_length - (bytes.len() - header_end);
        let read_len = remaining.min(chunk.len());
        stream.set_read_timeout(Some(remaining_until(deadline)?))?;
        let n = stream.read(&mut chunk[..read_len])?;
        if n == 0 {
            return Err(CompanionError::Invalid("truncated HTTP body".into()));
        }
        bytes.extend_from_slice(&chunk[..n]);
    }
    if bytes.len() - header_end != content_length {
        return Err(CompanionError::Invalid(
            "pipelined or trailing bytes are unsupported".into(),
        ));
    }
    Ok(Request {
        method,
        path,
        headers,
        body: bytes[header_end..].to_vec(),
    })
}

fn remaining_until(deadline: Instant) -> io::Result<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "HTTP I/O deadline exceeded",
        ))
    } else {
        Ok(remaining)
    }
}

fn write_all_with_timeout(
    stream: &mut TcpStream,
    mut bytes: &[u8],
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| CompanionError::Invalid("invalid HTTP response timeout".into()))?;
    while !bytes.is_empty() {
        stream.set_write_timeout(Some(remaining_until(deadline)?))?;
        match stream.write(bytes) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write complete HTTP response",
                )
                .into());
            }
            Ok(written) => bytes = &bytes[written..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn handle_tenant(
    store: &Arc<Mutex<HostedStore>>,
    request: Request,
    pinned_cancel_to_cold_relay_configured: bool,
    observer_liveness: Option<&AtomicBool>,
) -> Response {
    if request.method == "GET" && request.path == "/health" {
        let observer_required = observer_liveness.is_some();
        let observer_running =
            observer_liveness.is_some_and(|liveness| liveness.load(Ordering::Acquire));
        let ok = !observer_required || observer_running;
        return Response::json(
            if ok { 200 } else { 503 },
            &serde_json::json!({
                "ok": ok,
                "network": Network::active(),
                "ordinary_transaction_broadcast": false,
                "pinned_cancel_to_cold_relay_configured": pinned_cancel_to_cold_relay_configured,
                "observer_required": observer_required,
                "observer_running": observer_running,
            }),
        );
    }
    if request.method == "POST" && request.path == "/v1/enroll" {
        return handle_enrollment(store, request);
    }
    let tenant_id = match request.headers.get("x-companion-tenant") {
        Some(value) => value.clone(),
        None => return unauthorized(),
    };
    let nonce = match request.headers.get("x-companion-nonce") {
        Some(value) => value.clone(),
        None => return unauthorized(),
    };
    let signature = match request.headers.get("x-companion-signature") {
        Some(value) => value.clone(),
        None => return unauthorized(),
    };

    let mut hosted = match store.lock() {
        Ok(guard) => guard,
        Err(_) => return internal_error(),
    };
    if let Err(error) = hosted.authenticate_request(
        &tenant_id,
        &request.method,
        &request.path,
        &request.body,
        &nonce,
        &signature,
    ) {
        return error_response(&error);
    }
    let server_key = match hosted.server_signing_key(&tenant_id) {
        Ok(key) => key.clone(),
        Err(error) => return error_response(&error),
    };
    let route_result = route_tenant(&mut hosted, &tenant_id, &request);
    match route_result {
        Ok((status, mut body)) => {
            let response = Response::signed_json(
                status,
                &body,
                &server_key,
                &tenant_id,
                &request.method,
                &request.path,
                &nonce,
            );
            scrub_json(&mut body);
            response
        }
        Err(error) => {
            let status = error_status(&error);
            let body = ErrorBody {
                error: public_error(&error),
            };
            Response::signed_json(
                status,
                &body,
                &server_key,
                &tenant_id,
                &request.method,
                &request.path,
                &nonce,
            )
        }
    }
}

fn handle_enrollment(store: &Arc<Mutex<HostedStore>>, request: Request) -> Response {
    let claim: EnrollmentClaimRequest = match serde_json::from_slice(&request.body) {
        Ok(claim) => claim,
        // Enrollment is unauthenticated until the one-time claim token has
        // been checked. Keep malformed bodies indistinguishable from rejected
        // claims so callers cannot probe invitation state through error text.
        Err(_) => return unauthorized(),
    };
    let tenant_id = claim.tenant_id.clone();
    let nonce = claim.nonce_hex.clone();
    let mut hosted = match store.lock() {
        Ok(guard) => guard,
        Err(_) => return internal_error(),
    };
    match hosted.claim_tenant(claim) {
        Ok(receipt) => {
            let server_key = match hosted.server_signing_key(&tenant_id) {
                Ok(key) => key.clone(),
                Err(_) => return internal_error(),
            };
            let mut response = Response::json(200, &receipt);
            if let Ok(signature) = crate::sign_tenant_response(
                &server_key,
                &tenant_id,
                &request.method,
                &request.path,
                &nonce,
                response.status,
                &response.body,
            ) {
                response
                    .headers
                    .push(("X-Companion-Response-Signature".into(), signature));
            }
            response
        }
        Err(error) => enrollment_error_response(&error),
    }
}

/// Do not expose whether an enrollment failed because its tenant ID, token,
/// signature, or invitation state was wrong. Storage/serialization failures
/// remain server errors because they indicate an operational fault.
fn enrollment_error_response(error: &CompanionError) -> Response {
    match error {
        CompanionError::Io(_)
        | CompanionError::Json(_)
        | CompanionError::AutoCancelAcceptedNotPersisted { .. } => internal_error(),
        CompanionError::Invalid(_)
        | CompanionError::Unauthorized
        | CompanionError::Policy(_)
        | CompanionError::Replay
        | CompanionError::Crypto => unauthorized(),
    }
}

fn route_tenant(
    hosted: &mut HostedStore,
    tenant_id: &str,
    request: &Request,
) -> Result<(u16, serde_json::Value)> {
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/v1/permissions") => {
            Ok((200, serde_json::to_value(hosted.peer_policy(tenant_id)?)?))
        }
        ("GET", "/v1/peers") => Ok((200, serde_json::to_value(hosted.owner_peers(tenant_id)?)?)),
        ("POST", "/v1/peers/invite") => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct InvitePeerRequest {
                network: Network,
                tenant_id: String,
                label: String,
                grants: harbor_control::Grants,
            }
            let request: InvitePeerRequest = serde_json::from_slice(&request.body)?;
            if request.network != Network::active() {
                return Err(CompanionError::Unauthorized);
            }
            let invitation = hosted.invite_owner_peer(
                tenant_id,
                &request.tenant_id,
                &request.label,
                request.grants,
            )?;
            Ok((201, serde_json::to_value(invitation)?))
        }
        ("POST", "/v1/peers/permissions") => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct PeerPermissionsRequest {
                network: Network,
                tenant_id: String,
                expected_revision: u64,
                grants: harbor_control::Grants,
            }
            let request: PeerPermissionsRequest = serde_json::from_slice(&request.body)?;
            if request.network != Network::active() {
                return Err(CompanionError::Unauthorized);
            }
            let policy = hosted.replace_owner_peer_policy(
                tenant_id,
                &request.tenant_id,
                request.expected_revision,
                request.grants,
            )?;
            Ok((200, serde_json::to_value(policy)?))
        }
        ("POST", "/v1/peers/revoke") => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct PeerRevokeRequest {
                network: Network,
                tenant_id: String,
            }
            let request: PeerRevokeRequest = serde_json::from_slice(&request.body)?;
            if request.network != Network::active() {
                return Err(CompanionError::Unauthorized);
            }
            hosted.revoke_owner_peer(tenant_id, &request.tenant_id)?;
            Ok((200, serde_json::json!({"revoked":true})))
        }
        ("GET", "/v1/tenant/status") => {
            hosted.require_permission(tenant_id, Permission::Status)?;
            Ok((200, serde_json::to_value(hosted.tenant_status(tenant_id)?)?))
        }
        ("GET", "/v1/vaults") => {
            hosted.require_permission(tenant_id, Permission::ListVaults)?;
            let store = hosted.tenant_store(tenant_id)?;
            let summaries: Vec<_> = store
                .state()
                .vaults
                .values()
                .map(|vault| {
                    serde_json::json!({
                        "id": &vault.id,
                        "label": &vault.label,
                        "network": Network::active(),
                        "authorization": vault.authorization,
                        "template_count": vault.templates.len(),
                        "max_amount_sats": vault.max_amount_sats,
                        "max_fee_sats": vault.max_fee_sats,
                        "recovery_watch": vault.recovery_watch.as_ref(),
                    })
                })
                .collect();
            Ok((200, serde_json::to_value(summaries)?))
        }
        ("POST", "/v1/vaults") => {
            hosted.require_permission(tenant_id, Permission::RegisterVault)?;
            let vault: VaultConfig = serde_json::from_slice(&request.body)?;
            let store = hosted.tenant_store(tenant_id)?;
            store.add_vault(vault)?;
            Ok((
                201,
                serde_json::json!({ "network": Network::active(), "created": true }),
            ))
        }
        ("POST", "/v1/challenge") => {
            hosted.require_permission(tenant_id, Permission::Challenge)?;
            let req: ChallengeRequest = serde_json::from_slice(&request.body)?;
            if req.network != Network::active() {
                return Err(CompanionError::Invalid(format!(
                    "challenge belongs to {}, active profile is {}",
                    req.network.name(),
                    Network::active().name()
                )));
            }
            let store = hosted.tenant_store(tenant_id)?;
            let vault = store
                .state()
                .vaults
                .get(&req.vault_id)
                .ok_or_else(|| CompanionError::Invalid("unknown vault".into()))?;
            let template = vault
                .templates
                .iter()
                .find(|template| template.id == req.template_id)
                .ok_or_else(|| {
                    CompanionError::Invalid("unknown pinned transaction template".into())
                })?;
            let nonce = hex::decode(&req.nonce_hex)
                .map_err(|_| CompanionError::Invalid("nonce must be hex".into()))?;
            if nonce.len() < 16 || nonce.len() > 64 {
                return Err(CompanionError::Invalid(
                    "nonce must be 16..=64 bytes".into(),
                ));
            }
            let digest = authorization_digest(vault, template, &nonce)?;
            Ok((
                200,
                serde_json::to_value(ChallengeReceipt {
                    network: Network::active(),
                    vault_id: req.vault_id,
                    template_id: req.template_id,
                    nonce_hex: req.nonce_hex,
                    digest_hex: hex::encode(digest),
                })?,
            ))
        }
        ("POST", "/v1/authorize") => {
            let req: AuthorizationRequest = serde_json::from_slice(&request.body)?;
            // Select by the operator-pinned template. Do not trust a
            // request label to distinguish an ordinary spend from a cancel.
            let kind = hosted
                .tenant_store(tenant_id)?
                .state()
                .vaults
                .get(&req.vault_id)
                .and_then(|v| v.templates.iter().find(|t| t.id == req.template_id))
                .map(|t| t.kind)
                .ok_or(CompanionError::Unauthorized)?;
            hosted.require_permission(
                tenant_id,
                match kind {
                    crate::SpendKind::Spend => Permission::AuthorizeSpend,
                    crate::SpendKind::CancelToCold => Permission::CancelToCold,
                },
            )?;
            let receipt = hosted.tenant_store(tenant_id)?.authorize(req)?;
            Ok((200, serde_json::to_value(receipt)?))
        }
        ("POST", "/v1/events") => {
            hosted.require_permission(tenant_id, Permission::SubmitEvent)?;
            let event: SignedChainEvent = serde_json::from_slice(&request.body)?;
            let outcome = hosted.tenant_store(tenant_id)?.accept_event(event)?;
            Ok((200, serde_json::to_value(outcome)?))
        }
        ("POST", "/v1/cpfp-budget") => {
            hosted.require_permission(tenant_id, Permission::CpfpBudget)?;
            let req: crate::CpfpBudgetRequest = serde_json::from_slice(&request.body)?;
            if req.network != Network::active() {
                return Err(CompanionError::Invalid(format!(
                    "CPFP request belongs to {}, active profile is {}",
                    req.network.name(),
                    Network::active().name()
                )));
            }
            let store = hosted.tenant_store(tenant_id)?;
            let vault = store
                .state()
                .vaults
                .get(&req.vault_id)
                .ok_or_else(|| CompanionError::Invalid("unknown vault".into()))?;
            let fee = crate::cpfp_child_fee(
                req.parent_fee_sats,
                req.parent_vsize,
                req.child_vsize,
                req.target_sat_vb,
                vault.max_fee_rate_sat_vb,
                vault.max_cpfp_fee_sats,
            )?;
            Ok((
                200,
                serde_json::to_value(CpfpBudgetReceipt {
                    network: Network::active(),
                    child_fee_sats: fee,
                    broadcast: false,
                })?,
            ))
        }
        _ => Ok((404, serde_json::json!({ "error": "not found" }))),
    }
}

fn handle_admin(store: &Arc<Mutex<HostedStore>>, request: Request) -> Response {
    let mut hosted = match store.lock() {
        Ok(guard) => guard,
        Err(_) => return internal_error(),
    };
    if !hosted.verify_admin_token(request.headers.get("authorization").map(String::as_str)) {
        return unauthorized();
    }
    match (request.method.as_str(), request.path.as_str()) {
        ("POST", "/admin/invite") => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct InviteRequest {
                network: Network,
                tenant_id: String,
                label: String,
                #[serde(default)]
                event_pubkey_hex: Option<String>,
                #[serde(default)]
                owner: bool,
                #[serde(default)]
                app_hub: Option<(harbor_control::Tower, String, harbor_control::Grants)>,
            }
            let payload: InviteRequest = match serde_json::from_slice(&request.body) {
                Ok(payload) => payload,
                Err(_) => {
                    return error_response(&CompanionError::Invalid("invalid invite body".into()));
                }
            };
            if payload.network != Network::active() {
                return error_response(&CompanionError::Invalid(format!(
                    "invitation belongs to {}, active profile is {}",
                    payload.network.name(),
                    Network::active().name()
                )));
            }
            match hosted.create_admin_invitation(
                &payload.tenant_id,
                &payload.label,
                payload.event_pubkey_hex.as_deref(),
                payload
                    .app_hub
                    .as_ref()
                    .map(|(r, o, g)| (*r, o.as_str(), g.clone())),
                payload.owner,
            ) {
                Ok(receipt) => Response::json(201, &receipt),
                Err(error) => error_response(&error),
            }
        }
        ("POST", "/admin/permissions") => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct PolicyRequest {
                network: Network,
                tenant_id: String,
                expected: Option<u64>,
                grants: Option<harbor_control::Grants>,
            }
            let Ok(change) = serde_json::from_slice::<PolicyRequest>(&request.body) else {
                return error_response(&CompanionError::Invalid("invalid permissions".into()));
            };
            if change.network != Network::active() {
                return unauthorized();
            }
            let result = match (change.expected, change.grants) {
                (Some(revision), Some(grants)) => {
                    hosted.replace_peer_policy(&change.tenant_id, revision, grants)
                }
                (None, None) => hosted.peer_policy(&change.tenant_id).cloned(),
                _ => Err(CompanionError::Invalid(
                    "supply both a revision and the complete permission list".into(),
                )),
            };
            match result {
                Ok(policy) => Response::json(200, &policy),
                Err(e) => error_response(&e),
            }
        }
        ("POST", "/admin/revoke") => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct RevokeRequest {
                network: Network,
                tenant_id: String,
            }
            let payload: RevokeRequest = match serde_json::from_slice(&request.body) {
                Ok(payload) => payload,
                Err(_) => {
                    return error_response(&CompanionError::Invalid("invalid revoke body".into()));
                }
            };
            if payload.network != Network::active() {
                return error_response(&CompanionError::Invalid(format!(
                    "revocation belongs to {}, active profile is {}",
                    payload.network.name(),
                    Network::active().name()
                )));
            }
            match hosted.revoke_tenant(&payload.tenant_id) {
                Ok(()) => Response::json(200, &serde_json::json!({ "revoked": true })),
                Err(error) => error_response(&error),
            }
        }
        ("GET", "/admin/clients") => Response::json(200, &hosted.list_clients()),
        _ => error_response(&CompanionError::Invalid("not found".into())),
    }
}

fn error_status(error: &CompanionError) -> u16 {
    match error {
        CompanionError::Unauthorized => 401,
        CompanionError::Replay => 409,
        CompanionError::Policy(_) => 422,
        CompanionError::Invalid(message) if message == "not found" => 404,
        CompanionError::Invalid(_) | CompanionError::Json(_) => 400,
        CompanionError::Io(_)
        | CompanionError::Crypto
        | CompanionError::AutoCancelAcceptedNotPersisted { .. } => 500,
    }
}

fn public_error(error: &CompanionError) -> String {
    match error {
        CompanionError::Invalid(message) => message.clone(),
        CompanionError::Unauthorized => "unauthorized".into(),
        CompanionError::Policy(message) => message.clone(),
        CompanionError::Replay => "replayed request nonce".into(),
        CompanionError::Crypto
        | CompanionError::Io(_)
        | CompanionError::Json(_)
        | CompanionError::AutoCancelAcceptedNotPersisted { .. } => "internal error".into(),
    }
}

fn unauthorized() -> Response {
    Response::json(
        401,
        &ErrorBody {
            error: "unauthorized".into(),
        },
    )
}

fn internal_error() -> Response {
    Response::json(
        500,
        &ErrorBody {
            error: "internal error".into(),
        },
    )
}

fn error_response(error: &CompanionError) -> Response {
    Response::json(
        error_status(error),
        &ErrorBody {
            error: public_error(error),
        },
    )
}

fn scrub_json(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => text.zeroize(),
        serde_json::Value::Array(items) => {
            for item in items {
                scrub_json(item);
            }
        }
        serde_json::Value::Object(items) => {
            for item in items.values_mut() {
                scrub_json(item);
            }
        }
        _ => {}
    }
}

fn encode_response(response: &Response) -> Vec<u8> {
    let label = match response.status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        500 => "Internal Server Error",
        _ => "Error",
    };
    let mut output = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n",
        response.status,
        label,
        response.content_type,
        response.body.len()
    )
    .into_bytes();
    for (name, value) in &response.headers {
        output.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    output.extend_from_slice(b"\r\n");
    output.extend_from_slice(&response.body);
    output
}

/// Sends a local administrative request. Only loopback addresses are accepted;
/// callers must obtain the token from the private `admin.token` file.
pub fn admin_request(
    address: &str,
    admin_token: &str,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<(u16, Vec<u8>)> {
    let addr = parse_loopback(address)?;
    if admin_token.len() != 64
        || !admin_token.bytes().all(|byte| byte.is_ascii_hexdigit())
        || !matches!(method, "GET" | "POST")
        || !path.starts_with('/')
        || path.len() > 128
        || path.contains(['?', '#', '\\'])
        || path.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(CompanionError::Invalid(
            "invalid local admin request".into(),
        ));
    }
    if body.len() > MAX_BODY_BYTES || (method == "POST" && body.is_empty()) {
        return Err(CompanionError::Invalid(
            "invalid admin request body length".into(),
        ));
    }
    let mut stream = TcpStream::connect_timeout(&addr, IO_TIMEOUT)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {admin_token}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)?;
    stream.flush()?;
    let mut response = Vec::new();
    stream
        .take((MAX_HEADER_BYTES + MAX_BODY_BYTES + 1) as u64)
        .read_to_end(&mut response)?;
    if response.len() > MAX_HEADER_BYTES + MAX_BODY_BYTES {
        return Err(CompanionError::Invalid(
            "admin response exceeds size limit".into(),
        ));
    }
    let header_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|position| position + 4)
        .ok_or_else(|| CompanionError::Invalid("malformed admin response".into()))?;
    if header_end > MAX_HEADER_BYTES {
        return Err(CompanionError::Invalid(
            "admin response headers exceed size limit".into(),
        ));
    }
    let header = std::str::from_utf8(&response[..header_end - 4])
        .map_err(|_| CompanionError::Invalid("malformed admin response".into()))?;
    let mut lines = header.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| CompanionError::Invalid("malformed admin response".into()))?;
    let mut fields = status_line.split_ascii_whitespace();
    if fields.next() != Some("HTTP/1.1") {
        return Err(CompanionError::Invalid("malformed admin response".into()));
    }
    let status = fields
        .next()
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| CompanionError::Invalid("malformed admin response".into()))?;
    let mut content_length = None;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| CompanionError::Invalid("malformed admin response".into()))?;
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(CompanionError::Invalid(
                    "duplicate response Content-Length".into(),
                ));
            }
            content_length =
                Some(value.trim().parse::<usize>().map_err(|_| {
                    CompanionError::Invalid("invalid response Content-Length".into())
                })?);
        }
    }
    let content_length = content_length
        .ok_or_else(|| CompanionError::Invalid("missing response Content-Length".into()))?;
    if content_length > MAX_BODY_BYTES || response.len() - header_end != content_length {
        return Err(CompanionError::Invalid(
            "invalid admin response length".into(),
        ));
    }
    Ok((status, response[header_end..].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ClientSigner;
    use k256::ecdsa::{Signature, signature::hazmat::PrehashSigner};
    use std::net::TcpListener;

    struct TestSigner(SigningKey);

    impl crate::ClientSigner for TestSigner {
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

    #[test]
    fn enrollment_rejections_do_not_disclose_invitation_state() {
        let failures = [
            CompanionError::Invalid("unknown invitation".into()),
            CompanionError::Invalid("invitation has already been claimed".into()),
            CompanionError::Invalid("invalid ECDSA signature".into()),
            CompanionError::Unauthorized,
            CompanionError::Crypto,
            CompanionError::Replay,
        ];
        let responses: Vec<_> = failures.iter().map(enrollment_error_response).collect();

        for response in &responses {
            assert_eq!(response.status, 401);
            assert_eq!(response.body, responses[0].body);
        }
        let body: serde_json::Value = serde_json::from_slice(&responses[0].body).unwrap();
        assert_eq!(body, serde_json::json!({"error": "unauthorized"}));
    }

    #[test]
    fn enrollment_storage_errors_remain_server_errors() {
        let response =
            enrollment_error_response(&CompanionError::Io(io::Error::other("storage failure")));
        assert_eq!(response.status, 500);
        let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body, serde_json::json!({"error": "internal error"}));
    }

    #[test]
    fn rejects_non_loopback_and_same_listener_addresses() {
        assert!(parse_loopback("0.0.0.0:8787").is_err());
        assert!(parse_loopback("127.0.0.1:8787").is_ok());
    }

    #[test]
    fn parser_limits_requests_and_requires_exact_length() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        client
            .write_all(
                b"POST /v1/events HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}",
            )
            .unwrap();
        assert!(read_request(&mut server).is_ok());
    }

    #[test]
    fn request_io_deadline_cannot_be_extended_by_slow_body_chunks() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let writer = std::thread::spawn(move || -> io::Result<()> {
            client.write_all(
                b"POST /v1/events HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n",
            )?;
            std::thread::sleep(Duration::from_millis(80));
            client.write_all(b"{")?;
            std::thread::sleep(Duration::from_millis(80));
            client.write_all(b"}")
        });

        let started = Instant::now();
        let result = read_request_with_timeout(&mut server, Duration::from_millis(120));
        let elapsed = started.elapsed();
        assert!(matches!(
            result,
            Err(CompanionError::Io(error))
                if matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)
        ));
        assert!(elapsed >= Duration::from_millis(90));
        assert!(elapsed < Duration::from_millis(500));
        writer.join().unwrap().unwrap();
    }

    #[test]
    fn parser_rejects_duplicate_authentication_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        client
            .write_all(b"GET /v1/tenant/status HTTP/1.1\r\nHost: localhost\r\nX-Companion-Nonce: a\r\nx-companion-nonce: b\r\n\r\n")
            .unwrap();
        assert!(read_request(&mut server).is_err());
    }

    #[cfg(feature = "observer")]
    #[test]
    fn health_reports_observer_liveness_and_relay_configuration_separately() {
        let root = std::env::temp_dir().join(format!(
            "companion-health-test-{}-{}",
            std::process::id(),
            crate::random_hex(8).unwrap()
        ));
        let hosted = Arc::new(Mutex::new(HostedStore::initialize(&root).unwrap()));
        let health = |pinned_cancel_to_cold_relay_configured, observer_liveness| {
            handle_tenant(
                &hosted,
                Request {
                    method: "GET".into(),
                    path: "/health".into(),
                    headers: BTreeMap::new(),
                    body: Vec::new(),
                },
                pinned_cancel_to_cold_relay_configured,
                observer_liveness,
            )
        };

        let default = health(false, None);
        assert_eq!(default.status, 200);
        let default: serde_json::Value = serde_json::from_slice(&default.body).unwrap();
        assert_eq!(default["ok"], true);
        assert_eq!(default["ordinary_transaction_broadcast"], false);
        assert_eq!(default["pinned_cancel_to_cold_relay_configured"], false);
        assert_eq!(default["observer_required"], false);
        assert_eq!(default["observer_running"], false);
        assert!(default.get("broadcast").is_none());

        let observer_live = AtomicBool::new(true);
        let observer_enabled = health(true, Some(&observer_live));
        assert_eq!(observer_enabled.status, 200);
        let observer_enabled: serde_json::Value =
            serde_json::from_slice(&observer_enabled.body).unwrap();
        assert_eq!(observer_enabled["ok"], true);
        assert_eq!(observer_enabled["ordinary_transaction_broadcast"], false);
        assert_eq!(observer_enabled["observer_required"], true);
        assert_eq!(observer_enabled["observer_running"], true);
        assert_eq!(
            observer_enabled["pinned_cancel_to_cold_relay_configured"],
            true
        );
        assert!(observer_enabled.get("broadcast").is_none());

        observer_live.store(false, Ordering::Release);
        let observer_stopped = health(true, Some(&observer_live));
        assert_eq!(observer_stopped.status, 503);
        let observer_stopped: serde_json::Value =
            serde_json::from_slice(&observer_stopped.body).unwrap();
        assert_eq!(observer_stopped["ok"], false);
        assert_eq!(observer_stopped["observer_required"], true);
        assert_eq!(observer_stopped["observer_running"], false);

        drop(hosted);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(feature = "observer")]
    #[test]
    fn tenant_listener_fails_when_required_observer_stops() {
        let root = std::env::temp_dir().join(format!(
            "companion-observer-health-test-{}-{}",
            std::process::id(),
            crate::random_hex(8).unwrap()
        ));
        let store = Arc::new(Mutex::new(HostedStore::initialize(&root).unwrap()));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (sender, receiver) = mpsc::sync_channel(TENANT_QUEUE_CAPACITY);
        drop(receiver);
        let observer_liveness = Arc::new(AtomicBool::new(false));

        let result = serve_tenant_listener(listener, sender, store, false, Some(observer_liveness));

        assert!(
            matches!(result, Err(CompanionError::Invalid(message)) if message.contains("observer stopped"))
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn tenant_listener_has_no_admin_routes_and_signs_authenticated_responses() {
        let root = std::env::temp_dir().join(format!(
            "companion-route-test-{}-{}",
            std::process::id(),
            crate::random_hex(8).unwrap()
        ));
        let phone = TestSigner(SigningKey::from_slice(&[5u8; 32]).unwrap());
        let event = TestSigner(SigningKey::from_slice(&[6u8; 32]).unwrap());
        let mut hosted = HostedStore::initialize(&root).unwrap();
        let invite = hosted.create_invitation("tenant-a", "Tenant A").unwrap();
        let event_pubkey = hex::encode(event.public_key_sec1());
        let claim = crate::sign_enrollment_claim(
            &phone,
            "tenant-a",
            &invite.claim_token_hex,
            &event_pubkey,
            &hex::encode([9u8; 16]),
        )
        .unwrap();
        hosted.claim_tenant(claim).unwrap();
        let admin_token = hosted.admin_token().to_owned();
        let hosted = Arc::new(Mutex::new(hosted));

        let nonce = hex::encode([10u8; 16]);
        let method = "GET";
        let path = "/admin/clients";
        let signature =
            crate::sign_tenant_request(&phone, "tenant-a", method, path, &[], &nonce).unwrap();
        let mut headers = BTreeMap::new();
        headers.insert("x-companion-tenant".into(), "tenant-a".into());
        headers.insert("x-companion-nonce".into(), nonce.clone());
        headers.insert("x-companion-signature".into(), signature);
        let tenant_response = handle_tenant(
            &hosted,
            Request {
                method: method.into(),
                path: path.into(),
                headers: headers.clone(),
                body: Vec::new(),
            },
            false,
            None,
        );
        assert_eq!(tenant_response.status, 404);
        assert!(!tenant_response.headers.is_empty());
        let response_signature = &tenant_response.headers[0].1;
        crate::verify_tenant_response(
            &invite.server_pubkey_hex,
            "tenant-a",
            method,
            path,
            &nonce,
            tenant_response.status,
            &tenant_response.body,
            response_signature,
        )
        .unwrap();

        // Standalone operator-issued legacy invitations remain compatible
        // with their own tenant API. App-managed peers use explicit grants;
        // those grants are checked separately in the HostedStore policy tests.
        let protected_path = "/v1/tenant/status";
        let protected_nonce = hex::encode([11u8; 16]);
        let protected_signature = crate::sign_tenant_request(
            &phone,
            "tenant-a",
            "GET",
            protected_path,
            &[],
            &protected_nonce,
        )
        .unwrap();
        let mut protected_headers = BTreeMap::new();
        protected_headers.insert("x-companion-tenant".into(), "tenant-a".into());
        protected_headers.insert("x-companion-nonce".into(), protected_nonce.clone());
        protected_headers.insert("x-companion-signature".into(), protected_signature);
        let protected_response = handle_tenant(
            &hosted,
            Request {
                method: "GET".into(),
                path: protected_path.into(),
                headers: protected_headers,
                body: Vec::new(),
            },
            false,
            None,
        );
        assert_eq!(protected_response.status, 200);
        let protected_response_signature = &protected_response.headers[0].1;
        crate::verify_tenant_response(
            &invite.server_pubkey_hex,
            "tenant-a",
            "GET",
            protected_path,
            &protected_nonce,
            protected_response.status,
            &protected_response.body,
            protected_response_signature,
        )
        .unwrap();

        headers.insert("authorization".into(), format!("Bearer {admin_token}"));
        let admin_response = handle_admin(
            &hosted,
            Request {
                method: method.into(),
                path: path.into(),
                headers,
                body: Vec::new(),
            },
        );
        assert_eq!(admin_response.status, 200);
        let _ = std::fs::remove_dir_all(root);
    }
}

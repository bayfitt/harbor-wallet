use companion::{
    AuthorizationPolicy, ChallengeReceipt, HostedStore, Network, RecoveryWatch, SpendKind,
    SpendTemplate, VaultConfig, authorization_digest, sign_tenant_response, transaction_id,
};
use k256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner};
use std::{
    io::{Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread::{self, JoinHandle},
};
use wallet_state::{Creation, Session, towers};

const PASSWORD: &str = "tower fixture password 4829";
const NOW: u64 = 1_790_000_000;
const ONION: &str = "mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion";
const WORDS: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

struct LoopbackServer {
    address: SocketAddr,
    worker: JoinHandle<()>,
}

impl LoopbackServer {
    fn start(hosted: HostedStore, request_count: usize) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let hosted = Arc::new(Mutex::new(hosted));
        let worker = thread::spawn(move || {
            for _ in 0..request_count {
                let (stream, _) = listener.accept().unwrap();
                serve_one(stream, &hosted);
            }
        });
        Self { address, worker }
    }

    fn finish(self) {
        self.worker.join().unwrap();
    }
}

fn invite(host: &mut HostedStore, tenant: &str, seed: u8) -> towers::Invitation {
    let event_key = SigningKey::from_slice(&[seed; 32]).unwrap();
    let event_pubkey_hex = hex::encode(event_key.verifying_key().to_sec1_point(true).as_bytes());
    let receipt = host
        .create_invitation_with_event_key(tenant, tenant, Some(&event_pubkey_hex))
        .unwrap();
    let value = serde_json::json!({
        "network": receipt.network,
        "service": "recovery",
        "onion": ONION,
        "tenant_id": receipt.tenant_id,
        "server_pubkey_hex": receipt.server_pubkey_hex,
        "claim_token_hex": receipt.claim_token_hex,
        "event_pubkey_hex": event_pubkey_hex,
    });
    towers::Invitation::parse(value.to_string().as_bytes()).unwrap()
}

fn vault_config(link: &towers::Link, hardware: &SigningKey) -> VaultConfig {
    let spend = template("hot-withdraw", SpendKind::Spend, 9_000, 0x51);
    let cancel = template("cold-cancel", SpendKind::CancelToCold, 9_000, 0x52);
    VaultConfig {
        id: "vault-a".into(),
        label: "fixture emergency vault".into(),
        network: Network::active(),
        authorization: AuthorizationPolicy::PhoneHardware,
        phone_pubkey_hex: link.auth_pubkey_hex.clone(),
        hardware_pubkey_hex: Some(hex::encode(
            hardware.verifying_key().to_sec1_point(true).as_bytes(),
        )),
        server_pubkey_hex: link.server_pubkey_hex.clone(),
        cold_script_pubkey_hex: "52".into(),
        allowed_script_pubkeys_hex: vec!["51".into()],
        max_amount_sats: 10_000,
        max_fee_sats: 2_000,
        max_fee_rate_sat_vb: 20,
        max_cpfp_fee_sats: 1_500,
        templates: vec![spend, cancel],
        script_policy: None,
        recovery_watch: Some(RecoveryWatch {
            confirmation_height: 100,
            delay_blocks: 20,
        }),
    }
}

fn template(id: &str, kind: SpendKind, output_value: u64, script: u8) -> SpendTemplate {
    let raw_tx_hex = hex::encode(raw_tx(output_value, script));
    let txid = transaction_id(&raw_tx_hex).unwrap();
    SpendTemplate {
        id: id.into(),
        kind,
        txid,
        psbt_hex: None,
        raw_tx_hex,
        input_value_sats: 10_000,
        vsize: 100,
    }
}

fn raw_tx(output_value: u64, script: u8) -> Vec<u8> {
    let mut raw = Vec::new();
    raw.extend_from_slice(&1i32.to_le_bytes());
    raw.push(1);
    raw.extend_from_slice(&[1; 32]);
    raw.extend_from_slice(&0u32.to_le_bytes());
    raw.push(0);
    raw.extend_from_slice(&u32::MAX.to_le_bytes());
    raw.push(1);
    raw.extend_from_slice(&output_value.to_le_bytes());
    raw.push(1);
    raw.push(script);
    raw.extend_from_slice(&0u32.to_le_bytes());
    raw
}

fn exchange(
    session: &mut Session,
    address: SocketAddr,
    ticket: &str,
    now: u64,
) -> towers::TowerResponse {
    exchange_with_route(session, address, ticket, now).0
}

fn exchange_with_route(
    session: &mut Session,
    address: SocketAddr,
    ticket: &str,
    now: u64,
) -> (towers::TowerResponse, Option<String>) {
    let delivery = towers::Delivery::take(session.root(), ticket, now).unwrap();
    let route = delivery.request.mesh.clone();
    let mut stream = TcpStream::connect(address).unwrap();
    stream.write_all(&delivery.request.wire).unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    delivery.deliver(session.root(), &response).unwrap();
    let mut accepted = session.consume_tower_responses(now).unwrap();
    assert_eq!(accepted.len(), 1);
    (accepted.remove(0), route)
}

fn serve_one(mut stream: TcpStream, hosted: &Arc<Mutex<HostedStore>>) {
    let mut wire = Vec::new();
    stream.read_to_end(&mut wire).unwrap();
    let split = wire
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap()
        + 4;
    let header = std::str::from_utf8(&wire[..split - 4]).unwrap();
    let mut lines = header.split("\r\n");
    let mut target = lines.next().unwrap().split_ascii_whitespace();
    let method = target.next().unwrap();
    let path = target.next().unwrap();
    let headers: std::collections::BTreeMap<_, _> = lines
        .map(|line| {
            let (key, value) = line.split_once(':').unwrap();
            (key.to_ascii_lowercase(), value.trim().to_owned())
        })
        .collect();
    let body = &wire[split..];
    assert_eq!(
        body.len(),
        headers["content-length"].parse::<usize>().unwrap()
    );
    let enrollment_claim = if path == "/v1/enroll" {
        Some(serde_json::from_slice::<companion::EnrollmentClaimRequest>(body).unwrap())
    } else {
        None
    };
    let tenant = headers
        .get("x-companion-tenant")
        .map(String::as_str)
        .or_else(|| {
            enrollment_claim
                .as_ref()
                .map(|claim| claim.tenant_id.as_str())
        })
        .unwrap_or_default();
    let nonce = headers
        .get("x-companion-nonce")
        .map(String::as_str)
        .or_else(|| {
            enrollment_claim
                .as_ref()
                .map(|claim| claim.nonce_hex.as_str())
        })
        .unwrap_or_default();
    let signature = headers
        .get("x-companion-signature")
        .map(String::as_str)
        .unwrap_or_default();
    let mut hosted = hosted.lock().unwrap();

    let (status, response_body) = if method == "POST" && path == "/v1/enroll" {
        let request: companion::EnrollmentClaimRequest = serde_json::from_slice(body).unwrap();
        let receipt = hosted.claim_tenant(request).unwrap();
        (200, serde_json::to_vec(&receipt).unwrap())
    } else {
        hosted
            .authenticate_request(tenant, method, path, body, nonce, signature)
            .unwrap();
        let value = match (method, path) {
            ("GET", "/v1/tenant/status") => {
                serde_json::to_value(hosted.tenant_status(tenant).unwrap()).unwrap()
            }
            ("POST", "/v1/vaults") => {
                let vault: VaultConfig = serde_json::from_slice(body).unwrap();
                hosted
                    .tenant_store(tenant)
                    .unwrap()
                    .add_vault(vault)
                    .unwrap();
                serde_json::json!({ "network": Network::active(), "created": true })
            }
            ("POST", "/v1/challenge") => {
                let request: companion::ChallengeRequest = serde_json::from_slice(body).unwrap();
                let store = hosted.tenant_store(tenant).unwrap();
                assert_eq!(request.network, Network::active());
                let vault = store.state().vaults.get(&request.vault_id).unwrap();
                let template = vault
                    .templates
                    .iter()
                    .find(|template| template.id == request.template_id)
                    .unwrap();
                let nonce_bytes = hex::decode(&request.nonce_hex).unwrap();
                let digest = authorization_digest(vault, template, &nonce_bytes).unwrap();
                serde_json::to_value(ChallengeReceipt {
                    network: Network::active(),
                    vault_id: vault.id.clone(),
                    template_id: template.id.clone(),
                    nonce_hex: hex::encode(nonce_bytes),
                    digest_hex: hex::encode(digest),
                })
                .unwrap()
            }
            ("POST", "/v1/authorize") => {
                let request: companion::AuthorizationRequest =
                    serde_json::from_slice(body).unwrap();
                serde_json::to_value(
                    hosted
                        .tenant_store(tenant)
                        .unwrap()
                        .authorize(request)
                        .unwrap(),
                )
                .unwrap()
            }
            _ => panic!("unexpected test route: {method} {path}"),
        };
        let status = if method == "POST" && path == "/v1/vaults" {
            201
        } else {
            200
        };
        (status, serde_json::to_vec(&value).unwrap())
    };
    let response_signature = sign_tenant_response(
        hosted.server_signing_key(tenant).unwrap(),
        tenant,
        method,
        path,
        nonce,
        status,
        &response_body,
    )
    .unwrap();
    let head = format!(
        "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nContent-Type: application/json\r\nX-Companion-Response-Signature: {response_signature}\r\nConnection: close\r\n\r\n",
        response_body.len()
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(&response_body).unwrap();
}

fn hardware_signature(key: &SigningKey, digest_hex: &str) -> String {
    let digest: [u8; 32] = hex::decode(digest_hex).unwrap().try_into().unwrap();
    let signature: Signature = key.sign_prehash(&digest).unwrap();
    hex::encode(signature.normalize_s().to_bytes())
}

#[test]
fn challenge_approval_cancel_and_route_are_bound_to_verified_intent() {
    let root = tempfile::tempdir().unwrap();
    let mut hosted = HostedStore::initialize(root.path()).unwrap();
    let alice = invite(&mut hosted, "alice", 24);
    let bob = invite(&mut hosted, "bob", 25);
    let server = LoopbackServer::start(hosted, 7);
    let wallet_dir = tempfile::tempdir().unwrap();
    let mut session = if wallet_state::EXTERNAL_MAINNET_SIGNER_ONLY {
        let signer = wallet_keys::restore_mnemonic(WORDS, "").unwrap();
        let descriptor = signer.account().descriptor(0).unwrap();
        Session::create(
            wallet_dir.path(),
            Creation::Watch {
                descriptor_or_tpub: &descriptor,
            },
            PASSWORD,
        )
        .unwrap()
    } else {
        Session::create(
            wallet_dir.path(),
            Creation::Software {
                words: WORDS,
                passphrase: "",
            },
            PASSWORD,
        )
        .unwrap()
    };

    let enroll_alice = session.join_tower(&alice, PASSWORD, NOW).unwrap();
    let response = exchange(&mut session, server.address, &enroll_alice, NOW + 1);
    assert!(matches!(
        response.operation,
        towers::TowerOperation::Accepted
    ));
    let alice_id = response.tower_id;
    let alice_key = session.tower(&alice_id).unwrap().auth_pubkey_hex.clone();

    let enroll_bob = session.join_tower(&bob, PASSWORD, NOW + 2).unwrap();
    let response = exchange(&mut session, server.address, &enroll_bob, NOW + 3);
    let bob_id = response.tower_id;
    assert!(matches!(
        response.operation,
        towers::TowerOperation::Accepted
    ));
    assert_ne!(alice_key, session.tower(&bob_id).unwrap().auth_pubkey_hex);

    let alice_identity = session.tower(&alice_id).unwrap().identity();
    let mesh = server.address.to_string();
    session
        .set_tower_route(alice_id, Some(mesh.clone()), PASSWORD)
        .unwrap();
    assert_eq!(session.tower(&alice_id).unwrap().identity(), alice_identity);
    assert_eq!(
        session.tower(&alice_id).unwrap().mesh.as_deref(),
        Some(mesh.as_str())
    );
    assert!(
        session
            .set_tower_route(alice_id, Some("λ-route".into()), PASSWORD)
            .is_err()
    );
    assert!(
        session
            .set_tower_route(alice_id, Some("x".repeat(385)), PASSWORD)
            .is_err()
    );
    assert!(
        session
            .set_tower_route(alice_id, Some("route".into()), "wrong password")
            .is_err()
    );

    let hardware = SigningKey::from_slice(&[33; 32]).unwrap();
    let vault = vault_config(session.tower(&alice_id).unwrap(), &hardware);
    let registration = session
        .register_vault(alice_id, &vault, PASSWORD, NOW + 4)
        .unwrap();
    let (response, route) =
        exchange_with_route(&mut session, server.address, &registration, NOW + 5);
    assert_eq!(route.as_deref(), Some(mesh.as_str()));
    assert!(matches!(
        response.operation,
        towers::TowerOperation::Accepted
    ));

    let fake_receipt = ChallengeReceipt {
        network: Network::active(),
        vault_id: vault.id.clone(),
        template_id: "hot-withdraw".into(),
        nonce_hex: hex::encode([88; 32]),
        digest_hex: "00".repeat(32),
    };
    assert!(
        session
            .authorize_vault(alice_id, &vault, &fake_receipt, None, PASSWORD, NOW + 6,)
            .is_err()
    );

    let challenge_ticket = session
        .challenge_vault(alice_id, &vault, "hot-withdraw", PASSWORD, NOW + 6)
        .unwrap();
    let response = exchange(&mut session, server.address, &challenge_ticket, NOW + 7);
    let challenge = match response.operation {
        towers::TowerOperation::Challenge(receipt) => receipt,
        other => panic!("unexpected challenge response: {other:?}"),
    };

    let mut altered_intent = vault.clone();
    altered_intent.id = "other-vault".into();
    assert!(
        session
            .authorize_vault(
                alice_id,
                &altered_intent,
                &challenge,
                None,
                PASSWORD,
                NOW + 8,
            )
            .is_err()
    );

    let mut altered_fee = vault.clone();
    let spend = altered_fee
        .templates
        .iter_mut()
        .find(|template| template.id == "hot-withdraw")
        .unwrap();
    spend.raw_tx_hex = hex::encode(raw_tx(8_000, 0x51));
    spend.txid = transaction_id(&spend.raw_tx_hex).unwrap();
    assert!(
        session
            .authorize_vault(alice_id, &altered_fee, &challenge, None, PASSWORD, NOW + 8,)
            .is_err()
    );

    let mut wrong_output = vault.clone();
    let spend = wrong_output
        .templates
        .iter_mut()
        .find(|template| template.id == "hot-withdraw")
        .unwrap();
    spend.raw_tx_hex = hex::encode(raw_tx(9_000, 0x53));
    spend.txid = transaction_id(&spend.raw_tx_hex).unwrap();
    assert!(
        session
            .authorize_vault(alice_id, &wrong_output, &challenge, None, PASSWORD, NOW + 8,)
            .is_err()
    );

    let authorization_ticket = session
        .authorize_vault(
            alice_id,
            &vault,
            &challenge,
            Some(hardware_signature(&hardware, &challenge.digest_hex)),
            PASSWORD,
            NOW + 9,
        )
        .unwrap();
    let response = exchange(
        &mut session,
        server.address,
        &authorization_ticket,
        NOW + 10,
    );
    let authorization = match response.operation {
        towers::TowerOperation::Authorization(receipt) => receipt,
        other => panic!("unexpected authorization response: {other:?}"),
    };
    assert!(!authorization.broadcast);
    assert_eq!(authorization.raw_tx_hex, vault.templates[0].raw_tx_hex);
    assert!(
        session
            .authorize_vault(
                alice_id,
                &vault,
                &challenge,
                Some(hardware_signature(&hardware, &challenge.digest_hex)),
                PASSWORD,
                NOW + 11,
            )
            .is_err()
    );

    let cancel_challenge_ticket = session
        .challenge_vault(alice_id, &vault, "cold-cancel", PASSWORD, NOW + 11)
        .unwrap();
    let response = exchange(
        &mut session,
        server.address,
        &cancel_challenge_ticket,
        NOW + 12,
    );
    let cancel_challenge = match response.operation {
        towers::TowerOperation::Challenge(receipt) => receipt,
        other => panic!("unexpected cancellation challenge: {other:?}"),
    };
    let cancel_ticket = session
        .cancel_vault(
            alice_id,
            &vault,
            &cancel_challenge,
            Some(hardware_signature(&hardware, &cancel_challenge.digest_hex)),
            PASSWORD,
            NOW + 13,
        )
        .unwrap();
    let response = exchange(&mut session, server.address, &cancel_ticket, NOW + 14);
    let cancellation = match response.operation {
        towers::TowerOperation::Cancellation(receipt) => receipt,
        other => panic!("unexpected cancellation response: {other:?}"),
    };
    assert!(!cancellation.broadcast);
    assert_eq!(cancellation.template_id, "cold-cancel");

    server.finish();
}

#[test]
fn old_tower_links_load_without_a_mesh_route() {
    let dir = tempfile::tempdir().unwrap();
    let mut hosted = HostedStore::initialize(dir.path()).unwrap();
    let invitation = invite(&mut hosted, "legacy", 26);
    let (link, _) = towers::Link::enroll(&invitation, &[42; 32], NOW).unwrap();
    let identity = link.identity();
    let mut value = serde_json::to_value(link).unwrap();
    value.as_object_mut().unwrap().remove("mesh");
    let restored: towers::Link = serde_json::from_value(value).unwrap();
    assert_eq!(restored.mesh, None);
    assert_eq!(restored.identity(), identity);
}

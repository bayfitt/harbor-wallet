use super::*;
use companion::{EnrollmentClaimRequest, HostedStore, sign_tenant_response};

const ADDRESS: &str = "mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion";
fn invitation(store: &mut HostedStore, name: &str) -> serde_json::Value {
    let event = Login(SigningKey::from_slice(&[27; 32]).unwrap());
    let event_pub = hex::encode(event.public_key_sec1());
    let r = store
        .create_invitation_with_event_key(name, name, Some(&event_pub))
        .unwrap();
    serde_json::json!({
        "network":Network::active(),"service":"recovery","onion":ADDRESS,
        "tenant_id":r.tenant_id,"server_pubkey_hex":r.server_pubkey_hex,
        "claim_token_hex":r.claim_token_hex,"event_pubkey_hex":event_pub
    })
}

fn app_access(
    tenant_id: &str,
    service: Service,
    onion: &str,
    server_key: &Login,
    event_key: &Login,
    grants: harbor_control::Grants,
) -> Access {
    let server_pubkey_hex = hex::encode(server_key.public_key_sec1());
    let event_pubkey_hex = hex::encode(event_key.public_key_sec1());
    let member = harbor_control::Member {
        role: service.hub_role(),
        onion: onion.to_owned(),
        tenant: tenant_id.to_owned(),
        slot: 2,
        policy: harbor_control::Policy {
            revision: 1,
            grants,
        },
        server: server_pubkey_hex,
        observer: event_pubkey_hex,
    };
    let pins = harbor_control::Pins {
        ed25519: "5866666666666666666666666666666666666666666666666666666666666666".into(),
        ml_dsa_65: "01".repeat(48),
        mini_lease: None,
        wireguard: hex::encode(harbor_control::public(&[51; 32])),
        relay: hex::encode(harbor_control::public(&[52; 32])),
        relay_hub: hex::encode(harbor_control::public(&[53; 32])),
    };
    Access::issue(&[54; 32], member, pins, None).unwrap()
}

fn app_invitation(grants: &str) -> serde_json::Value {
    let server = Login(SigningKey::from_slice(&[55; 32]).unwrap());
    let event = Login(SigningKey::from_slice(&[56; 32]).unwrap());
    let broker = app_access(
        "owner-device",
        Service::Recovery,
        ADDRESS,
        &server,
        &event,
        grants.parse().unwrap(),
    );
    serde_json::json!({
        "network": Network::active(),
        "service": "recovery",
        "onion": ADDRESS,
        "tenant_id": "owner-device",
        "label": "Owner phone",
        "owner": true,
        "claim_token_hex": "ab".repeat(32),
        "server_pubkey_hex": broker.member.server,
        "event_pubkey_hex": broker.member.observer,
        "broker": broker,
    })
}

fn signed(store: &HostedStore, link: &Link, body: &impl serde::Serialize) -> Vec<u8> {
    let pending = link.pending.as_ref().unwrap();
    let (method, path) = pending.operation.route();
    let key = store.server_signing_key(&link.tenant_id).unwrap();
    let bytes = serde_json::to_vec(body).unwrap();
    let sig = sign_tenant_response(
        key,
        &link.tenant_id,
        method,
        path,
        &hex::encode(pending.nonce),
        200,
        &bytes,
    )
    .unwrap();
    let mut response=format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/json\r\nX-Companion-Response-Signature: {sig}\r\nConnection: close\r\n\r\n",bytes.len()).into_bytes();
    response.extend(bytes);
    response
}

#[test]
fn strict_invitation_does_not_enable_direct_network() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = HostedStore::initialize(dir.path()).unwrap();
    let original = invitation(&mut host, "guest");
    assert!(Invitation::parse(original.to_string().as_bytes()).is_ok());
    let wrong_network = if Network::active() == Network::Mainnet {
        "testnet4"
    } else {
        "mainnet"
    };
    for (field, wrong) in [
        ("onion", "127.0.0.1"),
        ("onion", "example.org"),
        ("onion", "http://example.com"),
        (
            "onion",
            "mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ae.onion",
        ),
        ("service", "other"),
        ("network", wrong_network),
        ("tenant_id", "../"),
        ("claim_token_hex", "1"),
        ("extra", "a"),
    ] {
        let mut bad = original.clone();
        bad[field] = wrong.into();
        assert!(
            Invitation::parse(bad.to_string().as_bytes()).is_err(),
            "{field}"
        );
    }
    let mut same = original.clone();
    same["event_pubkey_hex"] = same["server_pubkey_hex"].clone();
    assert!(Invitation::parse(same.to_string().as_bytes()).is_err());
}
#[test]
fn host_accepts_claim_phone_pins_key_and_rejects_signed_replay() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = HostedStore::initialize(dir.path()).unwrap();
    let inv = Invitation::parse(invitation(&mut host, "alice").to_string().as_bytes()).unwrap();
    let (mut link, request) = Link::enroll(&inv, &[6; 32], 100).unwrap();
    let split = request
        .wire
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap()
        + 4;
    let claim: EnrollmentClaimRequest = serde_json::from_slice(&request.wire[split..]).unwrap();
    let receipt = host.claim_tenant(claim.clone()).unwrap();
    assert!(host.claim_tenant(claim).is_err());
    let reply = signed(&host, &link, &receipt);
    let mut tampered = reply.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(link.accept(&tampered, 101).is_err());
    assert!(link.accept(&reply, 3701).is_err());
    let bob = Invitation::parse(invitation(&mut host, "bob").to_string().as_bytes()).unwrap();
    let (mut other, _) = Link::enroll(&bob, &[6; 32], 100).unwrap();
    assert_ne!(link.auth_pubkey_hex, other.auth_pubkey_hex);
    assert!(other.accept(&reply, 101).is_err());
    link.accept(&reply, 101).unwrap();
    assert!(link.enrolled);
    assert!(link.accept(&reply, 101).is_err());
    assert!(link.status(&[7; 32], 102).is_err());
    let _request = link.status(&[6; 32], 102).unwrap();
    assert!(link.accept(&reply, 103).is_err());
    let mut info = host.tenant_status("alice").unwrap();
    info.sequence = 9;
    info.height = 42;
    let fresh = signed(&host, &link, &info);
    link.accept(&fresh, 103).unwrap();
    assert_eq!(link.observed_height, 42);
    let _request = link.status(&[6; 32], 104).unwrap();
    assert!(link.accept(&fresh, 105).is_err());
    info.sequence = 8;
    assert!(link.accept(&signed(&host, &link, &info), 105).is_err());
    let persisted = serde_json::to_string(&link).unwrap();
    assert!(!persisted.contains(&inv.claim_token_hex));
    assert!(!persisted.contains(&hex::encode([6; 32])));
}

#[test]
fn read_only_status_recovers_a_lost_enrollment_ack_without_unlocking_mutations() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = HostedStore::initialize(dir.path()).unwrap();
    let inv =
        Invitation::parse(invitation(&mut host, "recover-ack").to_string().as_bytes()).unwrap();
    let (mut link, enroll) = Link::enroll(&inv, &[19; 32], 100).unwrap();
    let split = enroll
        .wire
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap()
        + 4;
    let claim: EnrollmentClaimRequest = serde_json::from_slice(&enroll.wire[split..]).unwrap();
    host.claim_tenant(claim).unwrap();
    // The server consumed the invitation, but the phone intentionally drops
    // the enrollment receipt to model a response lost in transit.
    assert!(!link.enrolled);
    assert!(
        link.pending
            .as_ref()
            .is_some_and(|pending| pending.operation == Operation::Enroll)
    );

    let config = VaultConfig {
        id: "v1".into(),
        label: "recovery".into(),
        network: Network::active(),
        authorization: companion::AuthorizationPolicy::PhoneHardware,
        phone_pubkey_hex: link.auth_pubkey_hex.clone(),
        hardware_pubkey_hex: None,
        server_pubkey_hex: link.server_pubkey_hex.clone(),
        cold_script_pubkey_hex: "52".into(),
        allowed_script_pubkeys_hex: vec![],
        max_amount_sats: 1,
        max_fee_sats: 1,
        max_fee_rate_sat_vb: 1,
        max_cpfp_fee_sats: 0,
        templates: vec![],
        script_policy: None,
        recovery_watch: None,
    };
    let authorization = AuthorizationRequest {
        network: Network::active(),
        vault_id: config.id.clone(),
        template_id: "cold".into(),
        nonce_hex: hex::encode([4; 32]),
        phone_signature_hex: "00".into(),
        hardware_signature_hex: None,
    };
    assert!(link.register(&[19; 32], 101, &config).is_err());
    assert!(
        link.challenge(&[19; 32], 101, &config, "cold", &hex::encode([4; 32]))
            .is_err()
    );
    assert!(
        link.authorize(&[19; 32], 101, &config, &authorization)
            .is_err()
    );
    assert!(
        link.cancel(&[19; 32], 101, &config, &authorization)
            .is_err()
    );

    let status = link.status(&[19; 32], 101).unwrap();
    assert!(
        status
            .wire
            .starts_with(b"GET /v1/tenant/status HTTP/1.1\r\n")
    );
    let status_body = host.tenant_status("recover-ack").unwrap();
    let response = signed(&host, &link, &status_body);
    link.accept(&response, 102).unwrap();
    assert!(link.enrolled);

    let mut unauthenticated = link.clone();
    unauthenticated.enrolled = false;
    unauthenticated.auth_pubkey_hex.clear();
    assert!(unauthenticated.status(&[19; 32], 103).is_err());
}

#[test]
fn read_lease_signs_exact_digest_and_requires_bound_app_permissions() {
    let raw_invitation = app_invitation("headers");
    let invitation = Invitation::parse(raw_invitation.to_string().as_bytes()).unwrap();
    let root = [57; 32];
    let (mut link, _) = Link::enroll(&invitation, &root, 100).unwrap();
    link.enrolled = true;
    let lease = link
        .read_lease(&root, &[harbor_control::archive::Asset::Headers], 200)
        .unwrap();
    let query_bytes = lease
        .query(harbor_control::archive::Asset::Headers, 0, 1)
        .unwrap();
    let query = harbor_control::archive::Query::decode(&query_bytes).unwrap();
    let member = &link.broker.as_ref().unwrap().member;
    query
        .authorize(member, 200, |digest, signature| {
            companion::verify_signature(&link.auth_pubkey_hex, &hex::encode(signature), &digest)
                .is_ok()
        })
        .unwrap();

    assert!(matches!(
        link.read_lease(&root, &[harbor_control::archive::Asset::Block(1)], 200),
        Err(Error::Denied)
    ));
    let mut not_enrolled = link.clone();
    not_enrolled.enrolled = false;
    assert!(
        not_enrolled
            .read_lease(&root, &[harbor_control::archive::Asset::Headers], 200)
            .is_err()
    );
    let mut misbound = link;
    misbound.broker.as_mut().unwrap().member.server =
        hex::encode(Login(SigningKey::from_slice(&[58; 32]).unwrap()).public_key_sec1());
    assert!(
        misbound
            .read_lease(&root, &[harbor_control::archive::Asset::Headers], 200)
            .is_err()
    );
}

#[test]
fn one_login_per_role_and_account_even_on_same_server() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = HostedStore::initialize(dir.path()).unwrap();
    let mut inv = Invitation::parse(invitation(&mut host, "alice").to_string().as_bytes()).unwrap();
    let (first, _) = Link::enroll(&inv, &[8; 32], 200).unwrap();
    let (again, _) = Link::enroll(&inv, &[8; 32], 201).unwrap();
    assert_eq!(first.auth_pubkey_hex, again.auth_pubkey_hex);
    assert_ne!(first.pending, again.pending);
    let mut other_network = first.clone();
    other_network.network = if Network::active() == Network::Mainnet {
        Network::Testnet4
    } else {
        Network::Mainnet
    };
    assert_ne!(first.identity(), other_network.identity());
    assert!(other_network.status(&[8; 32], 202).is_err());
    inv.service = Service::Clawback;
    let (other_role, _) = Link::enroll(&inv, &[8; 32], 202).unwrap();
    assert_ne!(first.auth_pubkey_hex, other_role.auth_pubkey_hex);
    inv.service = Service::Recovery;
    inv.tenant_id = "bob".into();
    let (other_account, _) = Link::enroll(&inv, &[8; 32], 202).unwrap();
    assert_ne!(first.auth_pubkey_hex, other_account.auth_pubkey_hex);
}

#[test]
fn peer_mutation_receipts_use_the_nonce_sent_on_the_wire() {
    let owner = Invitation::parse(app_invitation("status").to_string().as_bytes()).unwrap();
    let root = [17; 32];
    let (mut link, _) = Link::enroll(&owner, &root, 100).unwrap();
    link.enrolled = true;
    link.complete_response(100);
    let grants: harbor_control::Grants = "headers,blocks".parse().unwrap();
    let server_key = SigningKey::from_slice(&[55; 32]).unwrap();

    for operation in [
        Operation::InvitePeer,
        Operation::ReplacePeerPermissions,
        Operation::RevokePeer,
    ] {
        let dispatch = match operation {
            Operation::InvitePeer => link
                .invite_peer(&root, 101, "guest", "Guest device", grants.clone())
                .unwrap(),
            Operation::ReplacePeerPermissions => link
                .replace_peer_permissions(&root, 101, "guest", 1, grants.clone())
                .unwrap(),
            Operation::RevokePeer => link.revoke_peer(&root, 101, "guest").unwrap(),
            _ => unreachable!(),
        };
        let headers = std::str::from_utf8(&dispatch.wire)
            .unwrap()
            .split_once("\r\n\r\n")
            .unwrap()
            .0;
        let nonce = headers
            .lines()
            .find_map(|line| line.strip_prefix("x-companion-nonce: "))
            .unwrap();
        let (method, path) = operation.route();
        let status = if operation == Operation::InvitePeer {
            201
        } else {
            200
        };
        let sig = sign_tenant_response(
            &server_key,
            &link.tenant_id,
            method,
            path,
            nonce,
            status,
            b"{}",
        )
        .unwrap();
        let response = format!(
            "HTTP/1.1 {status} Success\r\nContent-Length: 2\r\nX-Companion-Response-Signature: {sig}\r\n\r\n{{}}"
        );
        let (pending, _) = link
            .checked_response(response.as_bytes(), 102, operation)
            .unwrap();
        assert_eq!(hex::encode(dispatch.nonce), nonce);
        assert_eq!(pending.nonce, dispatch.nonce);
        assert_eq!(pending.peer_context.unwrap().tenant_id, "guest");
        link.complete_response(102);
    }
}

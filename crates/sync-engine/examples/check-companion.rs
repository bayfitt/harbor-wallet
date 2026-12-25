//! Destructive for a disposable Testnet4 QA invitation only. Exercise the
//! phone's actual one-use delivery, signed reply and verified route sequence.
//! No seed, wallet, address, transaction, PIN or credential is logged.
#![forbid(unsafe_code)]
use std::{env, path::Path};
use sync_engine::{Status, run, time};
use wallet_policy::{Conditions, Link};
use wallet_state::towers::{RouteMode, TowerOperation};
use wallet_state::{Creation, Session, settings::Settings, towers::Invitation};
use zeroize::Zeroizing;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    let [invite] = args.as_slice() else {
        return Err("Pass a private QA invitation".into());
    };
    if harbor_net::ACTIVE != harbor_net::Profile::Testnet4 {
        return Err("Only a Testnet4 QA account is accepted".into());
    }
    let inv = Invitation::parse(&wallet_state::files::read(Path::new(invite), 16_384)?)?;
    if !inv.tenant_id.starts_with("qa-") {
        return Err("Needs an empty qa- test tenant".into());
    }
    if inv.broker.as_ref().is_none_or(|b| b.lan.is_none()) {
        return Err("Needs a private app hub with LAN routes".into());
    }
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let mut settings = Settings::default();
    settings.online = true;
    settings.set_mobile(true, true)?;
    settings.save(root)?;
    const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const PASSWORD: &str = "Harbor disposable fixture 051 only";
    let mut session = Session::create(
        root,
        Creation::Software {
            words: WORDS,
            passphrase: "",
        },
        PASSWORD,
    )?;
    let request = session.join_tower(&inv, PASSWORD, time())?;
    let signed =
        |token: &str, link: Link, expected: &str| -> Result<(), Box<dyn std::error::Error>> {
            let state = Conditions {
                link,
                ..Default::default()
            };
            run(root, "tower", token, state, true)?;
            if !Status::load(root)?.stage.contains(expected) {
                return Err("Unexpected transport".into());
            }
            Ok(())
        };
    signed(&request, Link::Wifi, "over Tor")?;
    assert_eq!(session.consume_towers(time())?, 1);
    let account = &session.book().towers[0];
    assert!(account.enrolled);
    let id = account.identity();
    println!("Signed Tor enrollment passed");
    for (mode, link, name) in [
        (RouteMode::Automatic, Link::Wifi, "over WireGuard ·"),
        (RouteMode::Relay, Link::Wifi, "over WireGuard via DERP ·"),
        (RouteMode::Automatic, Link::Mobile, "over Tor ·"),
        (RouteMode::Tor, Link::Wifi, "over Tor ·"),
    ] {
        session.set_app_route(id, mode, PASSWORD)?;
        let job = session.refresh_tower(id, PASSWORD, time())?;
        signed(&job, link, name)?;
        assert_eq!(session.consume_towers(time())?, 1);
        assert!(session.tower(&id)?.pending.is_none());
        println!("Verified signed status {name} hybrid TLS");
    }
    if inv.owner {
        session.set_app_route(id, RouteMode::Automatic, PASSWORD)?;
        owner_flow(session, id, &inv, WORDS, PASSWORD)?;
    }
    Ok(())
}

type Qa<T> = Result<T, Box<dyn std::error::Error>>;
fn wifi() -> Conditions {
    Conditions {
        link: Link::Wifi,
        ..Default::default()
    }
}
fn receipt(s: &mut Session, job: Zeroizing<String>) -> Qa<TowerOperation> {
    run(s.root(), "tower", &job, wifi(), true)?;
    let mut result = s.consume_tower_responses(time())?;
    if result.len() != 1 {
        return Err("Expected one authenticated receipt".into());
    }
    Ok(result.remove(0).operation)
}

fn owner_flow(mut owner: Session, id: [u8; 32], inv: &Invitation, words: &str, pw: &str) -> Qa<()> {
    use airgap::{Deck, Kind, Payload, Reader};
    use wallet_state::{Source, friend::Action};
    let tenant = format!("{}-peer", inv.tenant_id);
    let grants = "direct,status,headers,blocks".parse()?;
    let issue = owner.invite_peer(id, pw, time(), &tenant, "Testing", grants)?;
    if !matches!(receipt(&mut owner,issue)?,TowerOperation::FriendInvitation(ref i) if i.tenant_id==tenant&&i.token_available)
    {
        return Err("No private invitation was delivered".into());
    }
    // Exercise the encrypted invitation sidecar across lock/unlock, then
    // feed the actual private BBQr frames backwards to a separate reader.
    let owner_directory = owner.root().to_path_buf();
    drop(owner);
    let mut owner = Session::open(&owner_directory, pw)?;
    let issue = owner.take_peer_invitation_for_display(id, pw, &tenant)?;
    assert!(
        owner
            .take_peer_invitation_for_display(id, pw, &tenant)
            .is_err()
    );
    let encoded = Zeroizing::new(serde_json::to_vec(&issue)?);
    let mut deck = Deck::invitation(&encoded)?;
    let mut reader = Reader::new(Kind::Invitation);
    let total = deck.progress().1;
    assert!(total > 1);
    let mut scanned = None;
    for _ in 0..total {
        if let Some(Payload::Invitation(bytes)) = reader.receive(deck.frame().as_bytes())? {
            scanned = Some(Invitation::parse(&bytes)?);
        }
        deck.advance(true);
    }
    let invitation = scanned.ok_or("Incomplete QR invitation")?;
    if invitation.owner || invitation.tenant_id != tenant {
        return Err("Unexpected owner or tenant".into());
    }
    assert_eq!(
        invitation.broker.as_ref().unwrap().fingerprint(),
        issue.broker.fingerprint()
    );
    drop((deck, reader, encoded, issue));
    println!(
        "Private invitation survived lock, displayed once and decoded from {total} animated frames"
    );
    let station = tempfile::tempdir()?;
    let root = station.path();
    let mut prefs = Settings::default();
    prefs.online = true;
    prefs.source = Source::Blocks;
    prefs.save(root)?;
    let mut guest = Session::create(
        root,
        Creation::Software {
            words,
            passphrase: "qa-friend",
        },
        pw,
    )?;
    guest.edit(|b| b.reset(Source::Blocks, None))?;
    let enrollment = guest.join_tower(&invitation, pw, time())?;
    receipt(&mut guest, enrollment)?;
    let guest_id = guest.book().towers[0].identity();
    let account = guest.tower(&guest_id)?;
    assert!(account.enrolled && !account.owner);
    assert!(guest.list_peers(guest_id, pw, time()).is_err());
    assert!(guest.set_app_route(guest_id, RouteMode::Relay, pw).is_err());
    guest.set_app_route(guest_id, RouteMode::Automatic, pw)?;
    let list = owner.list_peers(id, pw, time())?;
    let TowerOperation::Peers(peers) = receipt(&mut owner, list)? else {
        return Err("Missing friend list".into());
    };
    let peer = peers
        .iter()
        .find(|p| p.tenant_id == tenant)
        .ok_or("Enrollment missing from owner list")?;
    assert!(!peer.owner && peer.enrolled && peer.active && !peer.invited);
    let revision = peer.policy.revision;
    assert_eq!(revision, 1);
    println!("Enrollment, scoped listing, forbidden delegation and denied DERP passed");
    let mut agreed = None;
    for source in [Source::Blocks, Source::Accumulator] {
        if source == Source::Accumulator {
            guest.edit(|b| b.reset(source, None))?;
            prefs.source = source;
            prefs.save(root)?;
            assert!(
                guest
                    .friend_job(guest_id, pw, Action::Scan, time())
                    .is_err()
            );
            // Replace atomically. Removing status or direct access never
            // silently enables anything beyond these exact new grants.
            let new = "derp,headers,blocks,utreexo-proofs".parse()?;
            let change = owner.replace_peer_permissions(id, pw, time(), &tenant, revision, new)?;
            let TowerOperation::PeerPermissions(p) = receipt(&mut owner, change)? else {
                return Err("Missing signed permission receipt".into());
            };
            assert_eq!(p.revision, revision + 1);
            guest.set_app_route(guest_id, RouteMode::Tor, pw)?;
            let refresh = guest.refresh_permissions(guest_id, pw, time())?;
            let TowerOperation::OwnPermissions(updated) = receipt(&mut guest, refresh)? else {
                return Err("Missing refreshed policy".into());
            };
            assert_eq!(p, updated);
            guest.set_app_route(guest_id, RouteMode::Relay, pw)?;
            println!("Signed replacement and guest policy refresh passed");
        }
        sync_engine::prepare(&guest)?;
        let token = guest.friend_job(guest_id, pw, Action::Scan, time())?;
        run(root, "friend", &token, wifi(), true)?;
        let status = Status::load(root)?;
        let route = if source == Source::Blocks {
            "over WireGuard reached"
        } else {
            "over WireGuard via DERP reached"
        };
        if !status.stage.contains(route) || status.height == 0 || status.height != status.tip {
            return Err("Failed to sync through selected route".into());
        }
        assert_ne!(sync_engine::consume(&mut guest)?, 0);
        let anchor = guest.book().at.clone();
        assert_eq!(anchor.height, status.tip);
        if let Some(other) = &agreed {
            assert_eq!(&anchor, other)
        } else {
            agreed = Some(anchor)
        }
        println!(
            "Verified {} Testnet4 blocks using {}.",
            status.height,
            source.name()
        );
        sync_engine::prepare(&guest)?;
        assert!(run(root, "friend", &token, wifi(), true).is_err());
    }
    // Keep a signed, unexpired entitlement. The live server must reject
    // it once revoked, even before this guest refreshes the permissions.
    sync_engine::prepare(&guest)?;
    let stale = guest.friend_job(guest_id, pw, Action::Scan, time())?;
    let revoke = owner.revoke_peer(id, pw, time(), &tenant)?;
    if !matches!(receipt(&mut owner,revoke)?,TowerOperation::PeerRevoked(ref who) if who==&tenant) {
        return Err("Missing signed revocation".into());
    }
    let result = run(root, "friend", &stale, wifi(), true);
    if !matches!(result, Err(sync_engine::Error::PrivateRoute)) {
        return Err("Revoked job was not denied by private route".into());
    }
    let list = owner.list_peers(id, pw, time())?;
    let TowerOperation::Peers(peers) = receipt(&mut owner, list)? else {
        return Err("Missing final list".into());
    };
    assert!(
        peers
            .iter()
            .any(|p| p.tenant_id == tenant && !p.active && !p.invited)
    );
    println!("Reusable-ticket rejection, live revocation and stale-lease denial passed");
    Ok(())
}

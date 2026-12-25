use super::*;
use rustls::{ProtocolVersion, crypto::SupportedKxGroup};

#[test]
fn no_classical_group_or_tls12_on_private_channels() {
    let cfg = required_provider();
    assert_eq!(cfg.kx_groups.len(), 1);
    let kx = cfg.kx_groups[0];
    assert_eq!(u16::from(kx.name()), 0x11ec);
    assert!(kx.usable_for_version(ProtocolVersion::TLSv1_3));
    assert!(!kx.usable_for_version(ProtocolVersion::TLSv1_2));
    assert_eq!(cfg.cipher_suites.len(), 2);
    assert!(kx.start().unwrap().hybrid_component().is_none());
    let cfg = compatible_provider();
    assert_eq!(cfg.kx_groups[0].name(), GROUP);
    assert!(cfg.kx_groups.iter().any(|k| k.name() == NamedGroup::X25519));
}
#[test]
fn independent_fresh_shares_and_concatenation() {
    let c = kx::Hybrid.start().unwrap();
    let other = kx::Hybrid.start().unwrap();
    assert_eq!(c.pub_key().len(), 1216);
    assert_ne!(&c.pub_key()[..1184], &other.pub_key()[..1184]);
    assert_ne!(&c.pub_key()[1184..], &other.pub_key()[1184..]);
    let s = kx::Hybrid.start_and_complete(c.pub_key()).unwrap();
    assert_eq!(s.pub_key.len(), 1120);
    let secret = c.complete(&s.pub_key).unwrap();
    assert_eq!(secret.secret_bytes().len(), 64);
    assert_eq!(secret.secret_bytes(), s.secret.secret_bytes());
    let wrong = other.complete(&s.pub_key).unwrap();
    assert_ne!(secret.secret_bytes()[..32], wrong.secret_bytes()[..32]);
    assert_ne!(secret.secret_bytes()[32..], wrong.secret_bytes()[32..]);
}

#[test]
fn invalid_modulus_and_exact_share_lengths() {
    let mut share = kx::Hybrid.start().unwrap().pub_key().to_vec();
    for n in 0..share.len() {
        assert!(kx::Hybrid.start_and_complete(&share[..n]).is_err());
    }
    let server = kx::Hybrid.start_and_complete(&share).unwrap();
    share.push(0);
    assert!(kx::Hybrid.start_and_complete(&share).is_err());
    share.pop();
    // Encode coefficient 3329 (q) as the first 12 little-endian bits.
    share[0] = 1;
    share[1] = (share[1] & 0xf0) | 13;
    assert!(kx::Hybrid.start_and_complete(&share).is_err());
    let mut reply = server.pub_key;
    for n in [0, 32, 1088, 1119] {
        assert!(kx::Hybrid.start().unwrap().complete(&reply[..n]).is_err());
    }
    reply.push(0);
    assert!(kx::Hybrid.start().unwrap().complete(&reply).is_err());
}

#[test]
fn implicit_rejection_changes_only_pq_half() {
    let client = kx::Hybrid.start().unwrap();
    let mut s = kx::Hybrid.start_and_complete(client.pub_key()).unwrap();
    s.pub_key[13] ^= 1;
    let other = client.complete(&s.pub_key).unwrap();
    assert_ne!(s.secret.secret_bytes()[..32], other.secret_bytes()[..32]);
    assert_eq!(s.secret.secret_bytes()[32..], other.secret_bytes()[32..]);
}

#[test]
fn reject_low_order_x25519_in_either_role_and_compatible_tls() {
    let mut p = [255; 32];
    p[31] = 127;
    let mut zero = [0u8; 32];
    for low in [0, 1, 236, 237, 238] {
        for high in [0, 128] {
            let point = if low < 2 {
                zero[0] = low;
                zero[31] = high;
                zero
            } else {
                p[0] = low;
                p[31] = 127 | high;
                p
            };
            let c = kx::Hybrid.start().unwrap();
            let mut offer = c.pub_key().to_vec();
            let mut reply = kx::Hybrid.start_and_complete(&offer).unwrap().pub_key;
            offer[1184..].copy_from_slice(&point);
            reply[1088..].copy_from_slice(&point);
            assert!(kx::Hybrid.start_and_complete(&offer).is_err());
            assert!(c.complete(&reply).is_err());
            for g in compatible_provider().kx_groups {
                if g.name() == NamedGroup::X25519 {
                    assert!(g.start_and_complete(&point).is_err());
                }
            }
        }
    }
}

#[test]
fn pin_and_exporter_are_both_required() {
    let id = proof::Identity::from_seed(&[13; 32]);
    let other = proof::Identity::from_seed(&[14; 32]);
    let exporter = [7; 48];
    let pin = id.pin();
    let proof = id.sign(&exporter).unwrap();
    assert_eq!(proof.len(), proof::SIZE);
    assert_ne!(id.sign(&exporter).unwrap(), proof);
    proof::verify(&pin, &exporter, &proof).unwrap();
    assert!(proof::verify(&other.pin(), &exporter, &proof).is_err());
    assert!(proof::verify(&pin, &[8; 48], &proof).is_err());
    for n in 0..proof.len() {
        assert!(proof::verify(&pin, &exporter, &proof[..n]).is_err());
    }
    for n in [
        0,
        proof::PUBLIC - 1,
        proof::PUBLIC,
        proof::SIZE / 2,
        proof::SIZE - 1,
    ] {
        let mut bad = proof.clone();
        bad[n] ^= 1;
        assert!(proof::verify(&pin, &exporter, &bad).is_err());
    }
    let mut bad = proof;
    bad.push(0);
    assert!(proof::verify(&pin, &exporter, &bad).is_err());
}

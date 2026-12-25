//! Wycheproof tcId is unique inside each file. A vector cannot disappear
//! silently. Acceptable encodings can be rejected but never yield a different
//! shared secret. Raw X25519 can return the identity. A protocol must refuse
//! that result before using it as a key (also tested in wallet-state).
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce, XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use hmac::{Hmac, Mac};
use k256::{
    PublicKey, SecretKey,
    ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier},
    pkcs8::DecodePublicKey,
};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};
use std::{collections::HashSet, fs, path::Path};

struct Case<'a> {
    group: &'a Value,
    test: &'a Value,
}
impl Case<'_> {
    fn bytes(&self, name: &str) -> Vec<u8> {
        unhex(&self.test[name])
    }
    fn valid(&self) -> bool {
        self.test["result"] == "valid"
    }
    fn acceptable(&self) -> bool {
        self.test["result"] == "acceptable"
    }
    fn id(&self) -> u64 {
        self.test["tcId"].as_u64().unwrap()
    }
    fn check(&self, accepted: bool) {
        if !self.acceptable() {
            assert_eq!(
                accepted,
                self.valid(),
                "tcId {} flags {}",
                self.id(),
                self.test["flags"]
            );
        }
    }
}
fn unhex(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn vectors(name: &str, count: usize, mut run: impl FnMut(&Case<'_>)) {
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/wycheproof")
        .join(format!("{name}_test.json"));
    let db: Value = serde_json::from_slice(&fs::read(file).unwrap()).unwrap();
    assert_eq!(db["numberOfTests"], count as u64);
    let mut ids = HashSet::new();
    for g in db["testGroups"].as_array().unwrap() {
        for t in g["tests"].as_array().unwrap() {
            let case = Case { group: g, test: t };
            assert!(case.valid() || case.acceptable() || t["result"] == "invalid");
            assert!(ids.insert(case.id()));
            run(&case);
        }
    }
    assert_eq!(ids.len(), count);
}

#[test]
fn secp256k1_der_ecdsa_476() {
    vectors("ecdsa_secp256k1_sha256", 476, |t| {
        let public =
            VerifyingKey::from_sec1_bytes(&unhex(&t.group["publicKey"]["uncompressed"])).unwrap();
        let der = t.bytes("sig");
        let digest = Sha256::digest(t.bytes("msg"));
        // Legacy Bitcoin consensus permits a high S. Normalize only after
        // strict DER parsing, as in the legacy script engine.
        let valid = Signature::from_der(&der).is_ok_and(|sig| {
            sig.to_der().as_bytes() == der
                && public.verify_prehash(&digest, &sig.normalize_s()).is_ok()
        });
        t.check(valid);
    });
}

#[test]
fn secp256k1_ecdh_752() {
    vectors("ecdh_secp256k1", 752, |t| {
        let pk = match PublicKey::from_public_key_der(&t.bytes("public")) {
            Ok(pk) => pk,
            Err(_) => return t.check(false),
        };
        let private = t.bytes("private");
        let scalar = private.strip_prefix(&[0]).unwrap_or(&private);
        assert!(scalar.len() <= 32);
        let mut bytes = [0u8; 32];
        bytes[32 - scalar.len()..].copy_from_slice(scalar);
        let Ok(key) = SecretKey::from_slice(&bytes) else {
            return t.check(false);
        };
        let shared = k256::ecdh::diffie_hellman(key.to_nonzero_scalar(), pk.as_affine());
        t.check(true);
        assert_eq!(
            shared.raw_secret_bytes().as_slice(),
            t.bytes("shared"),
            "tcId {}",
            t.id()
        );
    });
}

#[test]
fn ed25519_strict_210() {
    vectors("ed25519", 210, |t| {
        let pk: [u8; 32] = unhex(&t.group["publicKey"]["pk"]).try_into().unwrap();
        let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&pk) else {
            return t.check(false);
        };
        let Ok(sig) = ed25519_dalek::Signature::try_from(t.bytes("sig").as_slice()) else {
            return t.check(false);
        };
        let accepted = key.verify_strict(&t.bytes("msg"), &sig).is_ok();
        if key.is_weak() {
            assert!(!accepted, "weak key tcId {}", t.id());
        }
        t.check(accepted);
    });
}

#[test]
fn x25519_over_curve_twist_and_zero_518() {
    vectors("x25519", 518, |t| {
        let shared = x25519_dalek::x25519(
            t.bytes("private").try_into().unwrap(),
            t.bytes("public").try_into().unwrap(),
        );
        assert_eq!(shared.as_slice(), t.bytes("shared"), "tcId {}", t.id());
        let low_order = t.test["flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x == "ZeroSharedSecret");
        assert_eq!(low_order, shared == [0; 32]);
        t.check(!low_order);
    });
}

fn aead(t: &Case<'_>, extended: bool) {
    let key = t.bytes("key");
    let iv = t.bytes("iv");
    let msg = t.bytes("msg");
    let aad = t.bytes("aad");
    let mut wire = t.bytes("ct");
    wire.extend(t.bytes("tag"));
    macro_rules! check {
        ($cipher:ty,$nonce:ty) => {{
            let Ok(nonce) = <$nonce>::try_from(&iv[..]) else {
                return t.check(false);
            };
            let Ok(cipher) = <$cipher>::new_from_slice(&key) else {
                return t.check(false);
            };
            let opened = cipher.decrypt(
                &nonce,
                Payload {
                    msg: &wire,
                    aad: &aad,
                },
            );
            t.check(opened.is_ok());
            if let Ok(text) = opened {
                assert_eq!(text, msg);
                assert_eq!(
                    cipher
                        .encrypt(
                            &nonce,
                            Payload {
                                msg: &msg,
                                aad: &aad
                            }
                        )
                        .unwrap(),
                    wire
                );
            }
        }};
    }
    if extended {
        check!(XChaCha20Poly1305, XNonce)
    } else {
        check!(ChaCha20Poly1305, Nonce)
    }
}
#[test]
fn xchacha20_poly1305_315() {
    vectors("xchacha20_poly1305", 315, |t| aead(t, true));
}
#[test]
fn chacha20_poly1305_325() {
    vectors("chacha20_poly1305", 325, |t| aead(t, false));
}

#[test]
fn hkdf_sha256_86() {
    vectors("hkdf_sha256", 86, |t| {
        let mut okm = vec![0u8; t.test["size"].as_u64().unwrap() as usize];
        let hk = hkdf::Hkdf::<Sha256>::new(Some(&t.bytes("salt")), &t.bytes("ikm"));
        let res = hk.expand(&t.bytes("info"), &mut okm);
        t.check(res.is_ok());
        if res.is_ok() {
            assert_eq!(okm, t.bytes("okm"));
        }
    });
}
#[test]
fn hmac_sha256_and_sha512_348() {
    macro_rules! run {
        ($file:literal,$hash:ty) => {
            vectors($file, 174, |t| {
                let mut mac = Hmac::<$hash>::new_from_slice(&t.bytes("key")).unwrap();
                mac.update(&t.bytes("msg"));
                let tag = t.bytes("tag");
                assert_eq!(t.group["tagSize"], (8 * tag.len()) as u64);
                t.check(mac.verify_truncated_left(&tag).is_ok());
            });
        };
    }
    run!("hmac_sha256", Sha256);
    run!("hmac_sha512", Sha512);
}

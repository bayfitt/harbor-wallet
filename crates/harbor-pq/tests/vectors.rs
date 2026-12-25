//! ML-KEM tests adapted from Private Reader (MIT), see qa/pq/PRIVATE-READER-LICENSE.
//! Published deterministic test inputs only. See scripts/check-pq.sh.
//! These functions and test keys never enter the production broker.
#![forbid(unsafe_code)]
// The ACVP fixtures include expanded keys. The broker only uses seeds.
#![allow(deprecated)]
use ml_kem::{
    ExpandedKeyEncoding, FromSeed, MlKem768, Seed,
    kem::{Decapsulate, KeyExport, TryKeyInit},
    ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey, ExpandedDecapsulationKey},
};
use serde_json::Value;
use std::{env, fs, path::PathBuf};

fn load(name: &str) -> Value {
    let path = PathBuf::from(env::var_os("HARBOR_KATS").unwrap()).join(format!("{name}.json"));
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}
fn hexfield(v: &Value, name: &str) -> Vec<u8> {
    hex::decode(v[name].as_str().unwrap()).unwrap()
}
fn cases(file: &str, expected: usize, mut verify: impl FnMut(&Value, &Value)) {
    let root = load(file);
    let mut n = 0;
    for group in root["testGroups"].as_array().unwrap() {
        if group["parameterSet"]
            .as_str()
            .is_some_and(|s| !matches!(s, "ML-KEM-768" | "ML-DSA-65"))
        {
            continue;
        }
        for case in group["tests"].as_array().unwrap() {
            verify(group, case);
            n += 1;
        }
    }
    assert_eq!(n, expected, "{file} count");
    eprintln!("{file}: {n} vectors passed");
}

fn keygen(seed: &[u8], v: &Value) {
    let (dk, ek) = MlKem768::from_seed(&Seed::try_from(seed).unwrap());
    assert_eq!(ek.to_bytes().as_slice(), hexfield(v, "ek"));
    assert_eq!(dk.to_expanded_bytes().as_slice(), hexfield(v, "dk"));
}

fn encaps(ek: &EncapsulationKey, v: &Value, name: &str) {
    let m = hexfield(v, "m").as_slice().try_into().unwrap();
    let (ct, ss) = ek.encapsulate_deterministic(&m);
    assert_eq!(ct.as_slice(), hexfield(v, "c"));
    assert_eq!(ss.as_slice(), hexfield(v, name));
}

fn expanded(v: &Value) -> Option<DecapsulationKey> {
    let key = ExpandedDecapsulationKey::try_from(hexfield(v, "dk").as_slice()).ok()?;
    DecapsulationKey::from_expanded(&key).ok()
}

#[test]
#[ignore = "run scripts/check-pq.sh for pinned vectors"]
fn mlkem768_acvp() {
    cases("keyGen", 25, |_, v| {
        keygen(&[hexfield(v, "d"), hexfield(v, "z")].concat(), v)
    });
    cases("encapDecap", 35, |g, v| {
        match g["function"].as_str().unwrap() {
            "encapsulation" => encaps(
                &EncapsulationKey::new_from_slice(&hexfield(v, "ek")).unwrap(),
                v,
                "k",
            ),
            "decapsulation" => {
                let ct = Ciphertext::try_from(hexfield(v, "c").as_slice()).unwrap();
                assert_eq!(
                    expanded(g).unwrap().decapsulate(&ct).as_slice(),
                    hexfield(v, "k")
                );
            }
            _ => panic!("unexpected ACVP function"),
        }
    });
}

#[test]
#[ignore = "run scripts/check-pq.sh for pinned vectors"]
fn mlkem768_wycheproof() {
    cases("mlkem_768_keygen_seed_test", 100, |_, v| {
        assert_eq!(v["result"], "valid");
        keygen(&hexfield(v, "seed"), v);
    });
    cases(
        "mlkem_768_encaps_test",
        265,
        |_, v| match EncapsulationKey::new_from_slice(&hexfield(v, "ek")) {
            Ok(ek) => {
                assert_eq!(v["result"], "valid");
                encaps(&ek, v, "K");
            }
            Err(_) => assert_eq!(v["result"], "invalid"),
        },
    );
    for (file, n) in [
        ("mlkem_768_test", 201),
        ("mlkem_768_semi_expanded_decaps_test", 9),
    ] {
        cases(file, n, |_, v| {
            let dk = if let Some(seed) = v["seed"].as_str() {
                Seed::try_from(hex::decode(seed).unwrap().as_slice())
                    .ok()
                    .map(|seed| MlKem768::from_seed(&seed).0)
            } else {
                expanded(v)
            };
            let c = Ciphertext::try_from(hexfield(v, "c").as_slice());
            if let (Some(dk), Ok(c)) = (dk, c) {
                assert_eq!(v["result"], "valid");
                assert_eq!(
                    dk.encapsulation_key().to_bytes().as_slice(),
                    hexfield(v, "ek")
                );
                assert_eq!(dk.decapsulate(&c).as_slice(), hexfield(v, "K"));
            } else {
                assert_eq!(v["result"], "invalid");
            }
        });
    }
}

use ml_dsa::{ExpandedSigningKey, Keypair, MlDsa65, Signature, SigningKey, VerifyingKey};

fn dsa_verify(pk: &[u8], sig: &[u8], m: &[u8], ctx: Option<&[u8]>) -> bool {
    let Ok(encoded) = pk.try_into() else {
        return false;
    };
    let Ok(signature) = sig.try_into() else {
        return false;
    };
    let Some(signature) = Signature::<MlDsa65>::decode(signature) else {
        return false;
    };
    let key = VerifyingKey::<MlDsa65>::decode(encoded);
    match ctx {
        Some(c) => key.verify_with_context(m, c, &signature),
        None => key.verify_internal(m, &signature),
    }
}

#[test]
#[ignore = "run scripts/check-pq.sh for pinned vectors"]
fn ml_dsa_65_acvp() {
    cases("dsa-keyGen", 25, |_, v| {
        let key =
            SigningKey::<MlDsa65>::from_seed(hexfield(v, "seed").as_slice().try_into().unwrap());
        assert_eq!(key.verifying_key().encode().as_slice(), hexfield(v, "pk"));
        assert_eq!(
            key.expanded_key().to_expanded().as_slice(),
            hexfield(v, "sk")
        );
    });
    cases("dsa-sigGen", 20, |g, v| {
        let expanded = hexfield(v, "sk");
        let key =
            ExpandedSigningKey::<MlDsa65>::from_expanded(expanded.as_slice().try_into().unwrap());
        let rnd = if g["deterministic"] == true {
            vec![0u8; 32]
        } else {
            hexfield(v, "rnd")
        };
        let sig = key.sign_internal(
            &[hexfield(v, "message").as_slice()],
            rnd.as_slice().try_into().unwrap(),
        );
        assert_eq!(sig.encode().as_slice(), hexfield(v, "signature"));
    });
    cases("dsa-sigVer", 15, |g, v| {
        let result = dsa_verify(
            &hexfield(g, "pk"),
            &hexfield(v, "signature"),
            &hexfield(v, "message"),
            None,
        );
        assert_eq!(v["testPassed"], result, "case {}", v["tcId"]);
    });
}

// Only the seed form is accepted by Harbor. Validate the test-only legacy
// expanded format before feeding it to the low-level ACVP harness. FIPS 204
// Table 1: ML-DSA-65 has eta=4, l=5, k=6, two coefficients per byte.
fn expanded_dsa(key: &[u8]) -> Option<ExpandedSigningKey<MlDsa65>> {
    let encoded = key.try_into().ok()?;
    if key[128..128 + (5 + 6) * 128]
        .iter()
        .any(|b| b & 15 > 8 || b >> 4 > 8)
    {
        return None;
    }
    Some(ExpandedSigningKey::<MlDsa65>::from_expanded(encoded))
}

#[test]
#[ignore = "run scripts/check-pq.sh for pinned vectors"]
fn ml_dsa_65_wycheproof() {
    let ctx = |v: &Value| {
        v["ctx"]
            .as_str()
            .map(|s| hex::decode(s).unwrap())
            .unwrap_or_default()
    };
    cases("mldsa_65_verify_test", 210, |g, v| {
        let result = dsa_verify(
            &hexfield(g, "publicKey"),
            &hexfield(v, "sig"),
            &hexfield(v, "msg"),
            Some(&ctx(v)),
        );
        assert_eq!(v["result"] == "valid", result, "case {}", v["tcId"]);
    });
    for (file, n) in [
        ("mldsa_65_sign_seed_test", 105),
        ("mldsa_65_sign_noseed_test", 78),
    ] {
        cases(file, n, |g, v| {
            let key = if g["privateSeed"].is_string() {
                let seed = hexfield(g, "privateSeed");
                seed.as_slice()
                    .try_into()
                    .ok()
                    .map(ExpandedSigningKey::<MlDsa65>::from_seed)
            } else {
                expanded_dsa(&hexfield(g, "privateKey"))
            };
            let sig = key
                .and_then(|k| {
                    if v["msg"].is_null() {
                        let mu = hexfield(v, "mu");
                        Some(k.sign_mu_deterministic(mu.as_slice().try_into().unwrap()))
                    } else {
                        let msg = hexfield(v, "msg");
                        let ctx = ctx(v);
                        if v["rnd"].is_string() {
                            let rnd = hexfield(v, "rnd");
                            let prefix = [0, u8::try_from(ctx.len()).unwrap()];
                            Some(k.sign_internal(
                                &[&prefix, &ctx, &msg],
                                rnd.as_slice().try_into().unwrap(),
                            ))
                        } else {
                            k.sign_deterministic(&msg, &ctx).ok()
                        }
                    }
                })
                .map(|s| s.encode().to_vec());
            if let Some(sig) = sig {
                assert_eq!(v["result"], "valid", "case {}", v["tcId"]);
                assert_eq!(sig, hexfield(v, "sig"));
            } else {
                assert_eq!(v["result"], "invalid", "case {}", v["tcId"]);
            }
        });
    }
}

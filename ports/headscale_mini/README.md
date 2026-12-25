# Headscale mini wire crates

This directory ports three Rust crates from the Private Reader public source export into Harbor. The upstream crate files are copied verbatim except for the narrow Harbor-specific endpoint methods below and their tests. The export has no Git metadata, so the SHA-256 values below identify the exact upstream files before these local deltas.

## Provenance and license

Crate source root: `headscale_mini/` in the adjacent Private Reader public-source export.

All three crate manifests declare `license = "MIT"`. `LICENSE` is copied verbatim from the parent Private Reader export's `LICENSE` (SHA-256 `4d78f9ce8ca011d330d7c6466cd422e1a75e84349430a0bb9c70821f7317b4a7`).

### Upstream source SHA-256

| File | SHA-256 |
| --- | --- |
| `control-proto/Cargo.toml` | `65d0eabd7f9be505d452090df99310a99993a6516f177eddaf4116b38f4152cd` |
| `control-proto/src/admin.rs` | `c84e854a60c4d01527539c745db8c3ec53640db8bfceea17b65b88b3755ab313` |
| `control-proto/src/hub_frame.rs` | `55069dc9258cbaea779a3c216e1f4d27b5b4b7cea6e9a2846f24dd9f5ce0aba0` |
| `control-proto/src/lib.rs` | `fa39963ba77200b6dbc71ac8eb794ebcd1433ec3fb720154d4103d1aa3dafa7e` |
| `control-proto/src/punch.rs` | `48a56c9fdb80fcfec7a9a247463ac02e9f2370044048e81979f7a97b4b144701` |
| `control-proto/src/relay.rs` | `6da779f670880ba857421d0f1b588c9cd1af5d121a4422d16b8df5b835e67acd` |
| `control-proto/src/stun.rs` | `68619f81bde3bc3e267f1ae70dededd27432be707467766f1023f6b01f2f622d` |
| `control-proto/src/update.rs` | `fc455091645510dafe4cf4f7d5296af8b14c199cafadbedbb636f5a98f78af50` |
| `control-proto/src/update/proofs.rs` | `914c32795b646a421bd8ff8bfed37425588f958d05d5d8d8ffa529cb34de061f` |
| `peer-wire/Cargo.toml` | `d8950fdc35e75a87c9f9abf34990da889028e8506825447bdaeab7f4c6ae8ea4` |
| `peer-wire/src/lib.rs` | `d304d97861474891c19125d9158ccb316b28b278c251e112e5dd5638efb9ad55` |
| `reader-kem/Cargo.toml` | `357ef6e9544ff5ae0276c9c9fd72ca963be5e548c932248e399bb5e3a6a02c54` |
| `reader-kem/src/lib.rs` | `22fa512dbf1c316eaad215af943c65571c6f8d0ca07de465f4ecddca85dc843b` |
| `reader-kem/tests/handshake.rs` | `f1d8f4319ae361818d28fc4065e53457d5c78883d63ee5c3443266b930e1b593` |
| `reader-kem/tests/vectors.rs` | `e51c9f5f594f32de15a758b7cf9a298ef421ed9b540ce0b717358059ba7585a8` |

## Harbor endpoint deltas

There are two narrow API deltas; the signed wire format is unchanged.

1. `control-proto/src/lib.rs` adds `EndpointLease::check_at`. It shares the original time, identity, and assigned-address validation, then requires exact equality between the signed endpoint and the expected socket. It rejects unspecified, multicast, IPv4 broadcast, and ports below 1024. The original `EndpointLease::check` still requires port 51820.
2. `reader-kem/src/lib.rs` adds `Offer::finish_at` and `VerifiedOffer::respond_at`, routed through the same validation and KEM paths as `finish` and `respond`. These methods call `check_at` before KEM work. The original methods retain their port 51820 check; cached restore and the wire format are unchanged.

## Tests in the source packages

All tests are inline or in the crate's `tests` directory. No operational private keys, configuration, or external vector JSON files are included; tests use synthetic identities. The deterministic vector tests are ignored by default and read public fixtures from `READER_KATS`; they do not fetch data. The source export's pinned vector manifest is `headscale_mini/tests/crypto/vectors.sha256`.

`control-proto`:

- `commands_are_scoped_to_hub_time_and_operator`
- `exact_framing_and_lengths`
- `malformed_headers_and_ambiguous_destinations`
- `no_lan_cgnat_or_reserved_destinations`
- `frame_bounds_and_offer_binding`
- `relay_auth_is_signed_and_bound_to_one_challenge_and_hub`
- `wireguard_frame_gate_rejects_short_long_and_non_wireguard_payloads`
- `binding_request_round_trip_checks_fingerprint`
- `ipv4_and_ipv6_xor_mapped_round_trip`
- `response_fingerprint_is_optional_but_checked_when_present`
- `rejects_wrong_transaction_unknown_required_and_malformed_offsets`
- `expired_wrong_signer_old_boot_and_replay_cannot_change_table`
- `original_check_remains_pinned_to_port_51820`
- `check_at_requires_the_exact_address_and_port`
- `check_at_rejects_unsafe_addresses_and_privileged_ports`
- `check_at_preserves_time_and_identity_validation_on_alternate_ports`

`peer-wire`:

- `encodes_empty_and_all_supported_tables_under_datagram_limit`
- `receiver_replaces_only_after_complete_valid_table`
- `verifies_mac_before_postcard_decode_and_rejects_wrong_challenge`
- `rejects_duplicate_keys_ips_and_reserved_addresses`
- `data_plane_allows_only_known_peer_to_hub_and_back`

`reader-kem`:

- `signed_invite_rejection_is_bound_to_one_offer_and_request`
- `signed_mobile_paths_are_bound_to_one_fresh_offer`
- `signed_route_survives_sealing_and_rejects_tampering_or_cross_lease_reuse`
- `key_substitution_and_cross_session_replies_fail`
- `authenticated_lease_ciphertext_nonce_and_tag_are_bound`
- `device_cache_rejects_stale_substituted_and_corrupt_data`
- `harbor_endpoint_is_exactly_bound_at_both_offer_ends`
- `respond_at_and_original_offer_apis_enforce_their_endpoint_policy`
- `cached_restore_keeps_the_original_port_51820_policy`
- Ignored public-vector tests: `mlkem768_acvp`, `mlkem768_wycheproof`, `dalek_wycheproof`, and `xwing_known_answers_and_noncontributory`.

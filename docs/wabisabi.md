# Opt-in WabiSabi credential client

`wabisabi-client` implements the WalletWasabi WabiSabi v1 credential proof
protocol in Rust. It has no networking, coordinator discovery, signer, wallet
key handling, or broadcast path. `Coordinator::default()` is blank. An explicit
coordinator must be a credential-free HTTPS origin with no path, query, or
fragment; the crate does not resolve or contact it.

The implementation is pinned to managed WalletWasabi/NWabiSabi revision
`852affa5b8acc70a59617ad3ced0ea78aecfc947` (MIT; notice in
`crates/wabisabi-client/fixtures`). The supported credential operations are:

- Zero issuance: exactly two requests, no presentations, empty range
  commitments, and two zero-knowledge proofs.
- Credential reissuance: exactly two presentations and two requested
  credentials. One requested amount may be provided; the client pads the
  second request with zero as the upstream client does.
- Presentation-only registration: exactly two presentations, no requested
  credentials, negative delta, two show proofs plus the balance proof, and an
  empty issuer response.

`Client` configures one issuer parameter set and one exclusive credential
upper bound (for example, amount sats or virtual-size units). The range proof
width is limited to 51 bits; values must be below the configured upper bound.
The PascalCase credential JSON codecs cap input at 1 MiB and check credential
counts and proof dimensions before cryptographic verification. Responses are
verified against the retained request transcript before credentials are
returned. `RequestKind::Null` and `RequestKind::Real` describe the supported
credential proof shapes; they do not validate an HTTP route or a complete
coordinator message.

## Roles and signing boundary

`AliceRequest` and `BobRequest` are local outbound message groupings for the
integrating application. They are not WalletWasabi HTTP endpoint DTOs or a
complete coordinator transport codec. Input ownership proofs, round-specific
coordinator metadata, reply decoding, timeouts, and network retries belong to
the transport integration. `RoundState::for_round` binds a local phase tracker
to one bounded round ID and permits only the ordered input-registration,
connection-confirmation, output-registration, and signing progression (or
blame termination).

`SigningReview::inspect` parses the exact unsigned transaction bytes with the
workspace's bounded structural parser. It rejects witness or scriptSig data,
checks complete ordered prevouts, duplicate inputs, money range, fee limits,
reviewed outputs, and one wallet-owned input. The fee-rate check uses unsigned
bytes as a lower bound on final virtual size, so it errs toward a higher fee
rate. Review authorization binds the HTTPS origin, round ID, conventional txid,
exact unsigned-byte SHA256 and length, owned outpoint and input index, fee, and
final-size limits. `AliceRequest::sign_transaction` consumes that authorization
to construct a bounded outbound message; the permission itself is not
serialized. `matches_unsigned_transaction` and `permits_final_vsize` are for
the signer boundary. They do not execute Bitcoin Script, validate a sighash,
or create a signature; a signer must recheck the exact bytes, scripts, witness,
and final size before releasing a signature.

## Validation and limits

- `cargo test --offline -p wabisabi-client` checks generator bytes, official
  credential/range-proof vectors, request and response JSON bounds, malformed
  proof dimensions, duplicate credentials, tampered issuance proofs,
  coordinator-origin validation, phase transitions, byte-bound signing
  permissions, and a three-step managed-issuer interoperability session.
- The interop fixture compares Rust-generated request DTOs with the pinned
  WalletWasabi client and feeds the Rust-generated proofs to the pinned managed
  `CredentialIssuer`. That issuer verifies bootstrap issuance, input
  registration, and presentation-only registration; the final credential
  balance is zero. `qa/wabisabi/Generator.cs` is test tooling only and uses
  upstream managed classes. It does not call NWabiSabi's C library or contact a
  coordinator.
- Reproducing that fixture is staged because each Rust request requires the
  prior managed issuer response. See `qa/wabisabi/README.md`. The normal Rust
  test run uses checked-in response data and needs no .NET runtime or network.
- This is not a complete CoinJoin client. The crate does not encode/decode the
  full coordinator API, enforce all Alice/Bob service policy, verify input
  ownership, implement the coordinator's anonymity or denial-of-service
  defenses, or decide whether an output is private. The signing review does not
  validate scripts or make coordinator-supplied prevouts trustworthy. No live
  coordinator, real wallet, or funds are used in QA.

Primary references: [pinned WabiSabi protocol overview](https://github.com/WalletWasabi/WabiSabi/blob/852affa5b8acc70a59617ad3ced0ea78aecfc947/protocol.md), the [WabiSabi paper](https://eprint.iacr.org/2021/206), and [pinned NWabiSabi source](https://github.com/WalletWasabi/NWabiSabi/tree/852affa5b8acc70a59617ad3ced0ea78aecfc947/csharp/WabiSabi).

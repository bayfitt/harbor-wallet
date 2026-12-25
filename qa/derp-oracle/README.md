# DERP v2 Go interoperability oracle

This standalone QA program runs the upstream Tailscale Go DERP client against
the Rust relay, then the Rust client against the upstream Go DERP server. Both
temporary listeners bind only to `127.0.0.1` on OS-assigned ports. The keys are
fixed test vectors and must never be reused outside this harness.

Run from the repository root with Rust/Cargo and Go available:

```sh
./qa/derp-oracle/run.sh
```

The first direction checks Go's `/derp` HTTP upgrade, encrypted `ClientInfo`,
encrypted `ServerInfo`, and ping/pong against `Relay::accept`. The second checks
the same handshake and ping/pong from `Client::connect` against Tailscale's
`derpserver.Handler`. The Rust helpers are separate Cargo packages under this
QA directory, outside the workspace's `crates/*` members. The Go source is a
QA-only module pinned to `tailscale.com v1.104.4`; dependencies are fetched by
Go as needed and are not vendored or referenced by the Rust crate.

The streams in this oracle use clear HTTP only on loopback to isolate the DERP
protocol. Production callers must pass an already TLS-protected or otherwise
authenticated stream. The crate itself has no socket listener, TLS stack, or
deployment command.

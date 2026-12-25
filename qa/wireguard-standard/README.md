# Standard WireGuard interoperability check

This local QA uses upstream `wireguard-go` as an independent WireGuard
implementation. It starts a userspace WireGuard responder on loopback with its
userspace IP stack and a synthetic TCP echo service on the active build's
Bitcoin P2P port. The Rust client sends ordinary WireGuard UDP datagrams to that
local endpoint, completes the handshake, and transfers one TCP request/response
through the one-host route.

Run `qa/wireguard-standard/run.sh` from a Rust workspace environment with the
offline Cargo cache available. The Go build is also offline (`GOPROXY=off`); no
public peer, external service, host route, or kernel WireGuard interface is
used. The helper is QA-only and is not a product dependency.

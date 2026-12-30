# Harbor wallet firmware core

This is an experimental `no_std` crate for a future Harbor-compatible hardware signer.
It implements a bounded parser for Harbor's canonical wallet unlock QR text:

```text
harbor-unlock:v1:<32 lowercase hexadecimal characters>
```

The suffix is 32 lowercase ASCII hex bytes encoding 16 random bytes. The parser preserves
those exact 32 ASCII bytes because Harbor's existing v1 password KDF consumes the ASCII
form. It accepts a mutable camera frame and clears that frame whether parsing succeeds or
fails. The password type redacts `Debug` output and zeroizes its bytes on drop.

The crate also provides an HWDK v1 device-local envelope using Argon2id (19,456 KiB,
two passes, one lane) and XChaCha20-Poly1305. This is separate from Harbor phone-local
NWSE v1, whose 64 MiB Argon2id workspace does not fit the planned P4's 32 MiB PSRAM.
The firmware must supply a suitable allocator, and callers must provide fresh salt and
nonce bytes from an approved P4 entropy source. HWDK has not received independent
security review or physical-board timing and memory validation.

This crate does not provision a seed or key on device, persist envelopes, define backup
or recovery, parse PSBTs, sign, draw a QR code, or talk to an ESP32 peripheral. The exact
board/runtime is still not in this checkout, so there is no board target or HAL. An unlock
QR and HWDK envelope do not by themselves define a secure signing policy.

The crate is MIT-licensed as part of the existing Harbor repository. Secure Boot and eFuse
provisioning are intentionally outside this development-stage component.

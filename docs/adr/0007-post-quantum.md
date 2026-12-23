# 7. Post-quantum: enforce and observe TLS, no own cryptography

- Status: Accepted
- Date: 2026-12-23
- Decided by: Claude Opus 5.6, from the requirement by ki3nqt

## Context

The urgent post-quantum risk for a web server is traffic recorded today and decrypted later. The answer is a hybrid key exchange, which nginx has with OpenSSL 3.5 or later, by default. A leftover `ssl_ecdh_curve` line from an old hardening guide turns it off without any message.

An inspection engine does not take part in the key exchange. It can see the result, though.

## Decision

- `tripfuse_pqc require` refuses requests whose connection did not use a post-quantum group, per location if wanted. `tripfuse_pqc log` reports them.
- Rules see `TX:tls_group` and `TX:pqc`, and logs can use `$tripfuse_pqc`. This gives an inventory of clients that still need classical key exchange.
- We implement no cryptographic algorithm ourselves.

## Alternatives

Claiming "post-quantum support" for the engine as such would be marketing.

## Consequences

- Works only where nginx itself terminates TLS.
- **Agent signatures (ADR 6) are Ed25519, which is not post-quantum.** Forging one needs a quantum computer at that moment, so this is less urgent than recorded traffic. The algorithm is checked in one place, and ML-DSA can be added once the draft and the registry name it.
- The controller's audit log uses SHA-256 and HMAC, which are not affected in practice.

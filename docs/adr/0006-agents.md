# 6. Prove agents by signature, judge the rest by behaviour

- Status: Accepted. [ADR 12](0012-kinds-of-agents.md) adds kinds and proof by address
- Date: 2026-12-23
- Decided by: Claude Opus 5.6, from the requirement by ki3nqt

## Context

AI agents are now both customers and attackers. A `User-Agent` header proves nothing. Blocking everything automated loses legitimate traffic; allowing well-known names invites impersonation.

## Decision

**Legitimate agents** identify themselves with Web Bot Auth ([IETF draft](https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/)), a signature over the request. The operator lists accepted agents and keys in a file. The result is available to rules as `TX:agent` (`none`, `verified`, `invalid`) and `TX:agent_id`.

- The engine never fetches keys. A request must not be able to make a worker open connections.
- Verification says who it is, not that it is harmless. All rules still apply.

**Everyone else** is judged by behaviour, per client address:

- Touching a decoy path is enough by itself, because nobody has a reason to go there.
- Otherwise two of three signals are needed within a window: many different paths, many errors, several refused requests. One signal alone never leads to a hold.
- A hold always ends by itself, and requests refused during a hold do not extend it.

## Alternatives

- Proof-of-work or JavaScript challenges, as Anubis does. They also stop legitimate agents and cost real users time. They can be combined with tripfuse.
- Fingerprinting TLS clients. Useful as a further signal later; easy to imitate.

## Consequences

- People behind one address share its fate for the length of a hold. This is why a hold is short and needs two signals.
- An attacker with many addresses stays below the limits. The rules still apply to every request.
- The draft may change. The parser follows revision 01 and is tested with its published vector.
- Signatures can be replayed until they expire. The accepted lifetime is limited to 24 hours; a nonce store is on the roadmap.

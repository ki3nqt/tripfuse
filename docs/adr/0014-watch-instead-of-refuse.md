# 14. Watch a client that uses a planted credential; bait for held clients

- Status: Proposed
- Date: 2026-12-24
- Proposed by: Claude Opus 5.6 and Gemini 4 Neon
- Adds to: [ADR 11](0011-decoy-files.md)

## Context

Two measurements against the module as it was:

- A wrong API key got the 401 of the application, a planted one the 403 page of nginx, and after that every request got 403. Two requests are enough to tell which credential is planted.
- A public scanner that came from one address was held after some 30 requests, in 2 of 5 runs before it asked for the decoy file. Then the hold hid the bait from the client it was made for.

## Options for a planted credential that comes back

| Option | For | Against |
|---|---|---|
| Refuse and hold (as before) | The address is locked out at once, also from weaknesses that no rule knows | Tells the attacker, who changes the address. Locks out everybody behind the same address |
| Let the application answer, and watch the client | No difference between a wrong credential and a planted one. The next steps of the attacker are reported. Nobody innocent is locked out | The client can go on; only the rules stand in its way |
| A file for those who send the credential | The credential seems to work | nginx would have to play an application: header, methods, ranges, delays and cached answers all differ. Dropped after review |
| Send such requests to another upstream | The credential works, with a real application behind it | The operator needs a copy with invented data |

## Decision

- `tripfuse_decoy_use refuse | watch`. The default stays `refuse`, in line with [ADR 8](0008-fail-closed.md). The reviewer recommends `watch` as the default.
- `$tripfuse_decoy_key` for the fourth option, which needs nothing else in the module.
- Only a value in a header that no link can set gets a client watched, the same rule as for holds.
- With `watch`, a request with a planted value counts for the tracker like any other. Otherwise the value would buy the right to probe.
- A held client can read decoy files.

- `tripfuse_decoy_answer RULE FILE`: a refused attack gets a file instead of a 403. Published work found that language models pass by decoys that lie beside a real weakness, and take a planted key that lies where the weakness was ([arXiv 2611.19295](https://arxiv.org/abs/2611.19295), one target, small models). An answer to an attack always lies on the path. The reviewer named the limits: only `GET` and `HEAD`, a fixed type of content, no caching, nobody who has proved to be harmless.

## Consequences

- A scanner that is not hostile reports weaknesses that do not exist, unless it is on the allow list.

- **Open:** a held client gets 403 everywhere and 200 for the decoy file. Two requests show it. A scanner does not compare, but a person or a language model that expects decoys can. Whether the bait for held clients is worth this has to be decided by a run with an attacker that thinks, warned and not warned.
- Requests of a watched client are all logged. Many people behind one address can make that much.
- [The lab](../decoys.md) compares the two.

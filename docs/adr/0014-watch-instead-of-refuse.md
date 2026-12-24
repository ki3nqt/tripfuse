# 14. Watch a client that uses a planted credential; bait for held clients

- Status: Accepted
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

- `tripfuse_decoy_use refuse | watch`. The default stays `refuse`, in line with [ADR 8](0008-fail-closed.md): it has to be safe where nobody reads the events. The reviewer recommended `watch`; the owner decided for `refuse`. See [below](#which-one-to-use).
- `$tripfuse_decoy_key` for the fourth option, which needs nothing else in the module.
- Holds need a value in one of three headers that no link can set. Watching first needed the same. Since the change after `5717d5c` it needs less, because planted passwords are mostly tried at a login form and watching harms nobody: a value in the body, in any other header, or in Basic credentials if nothing in the request looks like a browser. Not enough are the URL, headers that repeat it (`Host` is one: a link can choose the subdomain), cookies, and requests that another site has sent. What remains is a page that takes text from a link and sends it on in a body: it gets its visitor watched, and nobody refused.
- With `watch`, a request with a planted value counts for the tracker like any other. Otherwise the value would buy the right to probe.
- A held client can read decoy files.

- `tripfuse_decoy_answer RULE FILE`: a refused attack gets a file instead of a 403. Published work found that language models pass by decoys that lie beside a real weakness, and take a planted key that lies where the weakness was ([arXiv 2611.19295](https://arxiv.org/abs/2611.19295), one target, small models). An answer to an attack always lies on the path. The reviewer named the limits: only `GET` and `HEAD`, a fixed type of content, no caching, nobody who has proved to be harmless.

## Which one to use

| Situation | `refuse` | `watch` |
|---|---|---|
| A simple program that keeps its address | Locked out | Goes on, and is reported |
| An attacker who changes the address when answers differ | Not stopped, and lost from sight | Not stopped, and still in sight |
| An attacker who changes the address at every step | Each use is refused | Each use is reported, the other steps are not |
| Others behind the same address | Locked out for the time in `hold=` | Not affected, but their requests are logged |
| Nobody reads the events | Still does something | Close to useless |
| The application | Never sees the planted value | Sees it, and may count a failed login |

Use `watch` if all of this is true:

1. The events reach a system that raises an alarm for `decoy_credential` and `watched`.
2. Somebody, or something, can end a session or block a client within minutes.
3. No decoy file names a real account, which the application could lock.

Do not use both for one API: two places with different answers show again which credential is planted.

The advantage of `watch` was measured with a script of ours, not with real attackers. Look at the default again when there are events from a real site.

## Consequences

- A scanner that is not hostile reports weaknesses that do not exist, unless it is on the allow list.

- **Open:** a held client gets 403 everywhere and 200 for the decoy file. Two requests show it. A scanner does not compare, but a person or a language model that expects decoys can. The bait stays, because without it a scanner from one address finds the file in 3 of 10 runs instead of 10 ([the lab](../decoys.md#results)). What the clue costs with an attacker that thinks is not measured.
- Requests of a watched client are all logged. Many people behind one address can make that much.
- [The lab](../decoys.md) compares the two.

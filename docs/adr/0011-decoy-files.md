# 11. Decoy files with planted credentials, the same for every client

- Status: Accepted
- Date: 2026-12-23
- Decided by: ki3nqt (one set of credentials for all clients); Claude Opus 5.6 and Gemini 4 Neon (the rest)
- Adds to: [ADR 6](0006-agents.md)

## Context

A decoy path that answers 404 shows that somebody probes, and nothing else. A decoy file with a credential in it shows more: whoever uses the credential has read the file, from whatever address it comes. Published work on attackers driven by language models ([prior art](../prior-art.md#deceiving-automated-attackers)) says what to expect: decoys detect, they do not prevent; an attacker who is told about decoys recognises static or contradictory ones; and a legitimate agent may take the bait too.

## Decision

- **Every client gets the same values.** They are derived from a secret of the installation. An earlier design made a value for each client, which would have named the reader exactly, but anybody who loads the file from two addresses would see which parts are bait.
- **The operator writes the files.** The engine only fills in values. This repository is public, so any wording that comes with it would mark every installation. The sample in `examples/decoys/` is there to be rewritten.
- **Reading does not lead to a hold, using does.** A 403 right after the download would tell the client what the file is for. Paths in `tripfuse_decoy`, without content, hold at once as before.
- **Rules see the path of a decoy as `/`.** A rule against `/.env` would refuse the download. All other rules apply, so an attack in the query of a decoy gets the same 403 as anywhere else. The answer has the headers of a static file.
- **A request with a planted value is always refused, but the sender is held only if nobody else can have made it send the value.** Everyone can read the file, so everyone can put a value in a link or a form on another site. A hold needs `Authorization` (not Basic, which a link can carry), `X-Api-Key` or `X-Auth-Token`, and no sign from the browser that the request comes from another site.
- **Readers are only named.** The last 16 addresses per file are kept in the tracker zone and the event lists up to 8. They are never held for it: the list says who could have passed the value on, not who did.
- **Declared per server, not per location**, so that a value read in one place is noticed in every other.

## Consequences

- With many readers the list says little. `.env` is asked for by every scanner on the internet; a file that only shows up after some digging says more.
- Somebody with 16 addresses can push a reader out of the list. The event of the download itself remains in the log.
- Values are found in the forms the engine decodes for the rules, and in Basic credentials. Not found: a value that was hashed, encrypted or split, one in an uploaded file, and one in a body that is not inspected.
- The secret must be kept like a key. After a change, keep the old one on a further line for as long as its values should be recognised.

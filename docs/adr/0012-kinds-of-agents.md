# 12. Keep what an agent proves apart from what it claims

- Status: Accepted
- Date: 2026-12-24
- Decided by: Claude Opus 5.6, after a design by Gemini 4 Neon
- Adds to: [ADR 6](0006-agents.md)

## Context

Operators want to treat automated clients differently: refuse crawlers that collect training data, let an assistant fetch a page for its user at a modest rate, leave tools on the API alone. Few agents sign their requests today. Many publish the networks they use, and nearly all honest ones have a name in `User-Agent`, which anybody can copy.

## Decision

- **The file of agents says what each one is for.** `kind` is a word the operator chooses. `names` are looked for in `User-Agent`, `networks` are the addresses the agent is known to use.
- **Two results instead of one.** `TX:agent_kind` is only set if a signature or an address proves it. `TX:agent_claim` is also set if the client merely says so. A mistake in the configuration should not hand out rights: the variable for granting is empty for impostors, and the one for refusing is not.
- **A name together with a network is an address proof.** An address alone is not, because others may use the same network. A name from elsewhere makes the agent `invalid`, the same as a wrong signature. Without networks and without a signature it is `claimed`.
- **No directive for policies.** Rules can refuse, and `limit_req` can slow down. It runs before inspection, so `$tripfuse_agent`, `$tripfuse_agent_kind` and `$tripfuse_agent_claim` work from the start of a request, without running any rule. If the address or the location changes afterwards, the look is repeated.
- **The rules apply to every kind.** A proven agent can still be talked into an attack by the page it reads.
- **An address counts as much as a signature** for holds: many different paths are no signal against a proven crawler. Errors and refused requests still are.

## Not built

- **Lists of names or networks in this repository.** They would be out of date soon, and an old list of networks turns real agents into impostors.
- **Looking up names in DNS or loading published lists.** A request must not make a worker open connections. A cron job can write the file.
- **Guessing kinds from headers or TLS.** A browser driven by an agent is a browser. What a client does tells more, and holds and decoys look at that.
- **Challenges in JavaScript.** See ADR 6.

## Consequences

- A crawler that does not give its name is not found this way, only by its behaviour.
- The operator has to keep the networks up to date. `agent` with the value `invalid` in the events shows when they are not.

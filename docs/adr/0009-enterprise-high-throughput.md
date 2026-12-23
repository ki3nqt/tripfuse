# 9. Aim at enterprise sites with high traffic

- Status: Accepted
- Date: 2026-12-23
- Decided by: ki3nqt (direction), Claude Opus 5.6 (how it is applied)

## Context

ADR 2 says what the engine is, not for whom. The [comparison with related projects](../prior-art.md#strengths-and-weaknesses) shows that small sites are well served by complete products with a user interface. What is hard to find is an open engine that runs existing rules inside nginx, stays fast at high traffic, and covers automated clients and post-quantum TLS.

## Decision

The target is an organisation that runs its own nginx fleet, has much traffic, and has people who operate security tools. When goals conflict, this order applies:

1. **Security of the engine itself.** No speed-up may skip a check. Known attacks on comparable engines are tested against ours.
2. **Predictable cost.** The slowest request matters more than the average, because one request blocks a worker for everybody. Report the 99th percentile and the worst case, not only requests per second.
3. **Safe operation.** Detection first, changes that can be tried on part of the traffic, and records a security team can use in its own tools.
4. **Features.**

The engine stays a component. It exports events and metrics and reads configuration files. A user interface, a rule editor and a management server are not part of it.

"Enterprise" is the target, not a claim. Until the [conditions in the roadmap](../roadmap.md#before-blocking-in-production) are met, the README keeps saying alpha and `detect`.

## Alternatives

- **A complete product with a user interface**, like BunkerWeb or SafeLine. They are years ahead there, and it would take the effort away from the engine.
- **A separate inspection service** next to nginx, like open-appsec or CrowdSec. A slow request would no longer block a worker, but each request would pay for passing data between processes, and there would be a further part that can fail. Reconsider this for large bodies only, if limits and faster parsing are not enough.
- **Machine learning in the decision.** It can find unknown attacks, but it is harder to explain and to reproduce. It can sit outside and read our events.

## Consequences

- Work on cost per request, structured events and metrics comes before new detection features.
- Shared state between nginx servers becomes necessary: a client held on one server is unknown to the next.
- Performance numbers need a dedicated machine. The present ones come from a virtual machine with two cores and cannot support a promise.

# Roadmap

Order is a suggestion. Take an item by opening a draft pull request.

## Now

Everything needed for a trial in detection mode is in the [plan for 0.3](plans/0.3.md): comparing body parsers with real frameworks, fuzzing, a review of the C module by a person, the official CRS test tool, a soak test and a structured log.

## Before blocking in production

The target is enterprise sites with high traffic, [ADR 9](adr/0009-enterprise-high-throughput.md). The reasons for the items are in the [list of gaps](prior-art.md#gaps). All of these have to be met:

- The plan for 0.3 is finished, including the review by a person and the trial.
- The published ModSecurity advisories are checked against our engine and module.
- `libinjectionrs` is compared with the C library on a large corpus.
- The work for one request has an upper limit that does not depend on what the client sends.
- Latency at the 99th percentile and the worst case are measured on a dedicated machine, with several workers and a real application behind nginx.

## Next

For large sites, in this order:

1. A time budget for each request; what is left of it when the time is up is refused, not passed. Then kinds of agents, then delays. Order and reasons are in the [discussion](discussions/2026-12-23-agents-lists-decoys.md).
2. Metrics: requests, decisions, rule hits, inspection time, tracker use.
3. Try a new or changed rule in detection mode while the others block, and block for a share of the traffic only.
4. Packages for common nginx versions.
5. Holds shared between servers. The controller could distribute them, reading the structured events of 0.3.

Also:

- Replay protection and key directory tool for Web Bot Auth, as a separate program that updates the key file.
- Measured comparison with `zentinel-modsec`.
- NAXSI: `if:` conditions, `IgnoreIP`, whitelisting of internal rules.

## Later

- Check JSON bodies against an OpenAPI description. GraphQL and gRPC.
- Persistent collections in shared memory.
- HTTP/3 tests, WebSocket messages.
- ML-DSA for agent signatures once it is specified.
- TLS fingerprint as a further behaviour signal.

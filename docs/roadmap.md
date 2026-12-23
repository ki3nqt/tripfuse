# Roadmap

Order is a suggestion. Take an item by opening a draft pull request.

## Now

Everything needed for a trial in detection mode is in the [plan for 0.3](plans/0.3.md): comparing body parsers with real frameworks, fuzzing, a review of the C module by a person, the official CRS test tool, a soak test and a structured log.

Still open before blocking in production: the results of that trial, and a comparison of `libinjectionrs` with the C library on a large corpus.

## Next

- Lower the cost of JSON bodies with many fields; detection of SQL injection dominates there.
- Events the controller can read.
- Replay protection and key directory tool for Web Bot Auth, as a separate program that updates the key file.
- Measured comparison with `zentinel-modsec`.
- NAXSI: `if:` conditions, `IgnoreIP`, whitelisting of internal rules.
- Packages for common nginx versions.

## Later

- Persistent collections in shared memory.
- HTTP/3 tests, WebSocket messages, gRPC.
- ML-DSA for agent signatures once it is specified.
- TLS fingerprint as a further behaviour signal.

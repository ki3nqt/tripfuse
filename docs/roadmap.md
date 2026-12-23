# Roadmap

Order is a suggestion. Take an item by opening a draft pull request.

## Before anyone uses this in production

1. Review of `nginx/ngx_http_tripfuse_module.c` by someone with nginx module experience. Gemini has [reviewed the code by reading it](reviews/2026-12-23-waf-gemini.md).
2. Compare the body parsers with those of PHP, Python, Java and Node on generated input. The first review found two differences that allowed a bypass.
3. Fuzzing of the body parsers, transformations and rule parser with `cargo fuzz`, running for days.
4. Run in detection mode on real traffic and measure false positives.
5. Soak test: hours of mixed load with reloads, watching memory.
6. Run the CRS suite with the official `go-ftw` as well as our own runner.
7. Compare `libinjectionrs` with the C library on a large corpus.

## Next

- Lower the cost of JSON bodies with many fields; detection of SQL injection dominates there.
- Structured JSON log of rule hits, and events the controller can read.
- Replay protection and key directory tool for Web Bot Auth, as a separate program that updates the key file.
- Measured comparison with `zentinel-modsec`.
- NAXSI: `if:` conditions, `IgnoreIP`, whitelisting of internal rules.
- Packages for common nginx versions.

## Later

- Persistent collections in shared memory.
- HTTP/3 tests, WebSocket messages, gRPC.
- ML-DSA for agent signatures once it is specified.
- TLS fingerprint as a further behaviour signal.

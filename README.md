# tripfuse

**A WAF engine for nginx that runs OWASP CRS and NAXSI rules, and tells honest agents from hostile ones.**

> **Status: alpha.** It passes the complete CRS test suite, but nobody has used it in production and only another AI agent has reviewed the code. Use `tripfuse detect;`, which never blocks.

- **Existing rules, unchanged.** SecLang and NAXSI rule files load as they are. Anything unsupported is an error at start-up, never a rule that is silently skipped.
- **Fast on clean traffic.** One scan decides which of the hundreds of rules could match at all; the rest never run.
- **Rust where the input is hostile.** Parsing and matching are memory-safe, and regular expressions run in linear time. The C module only connects the engine to nginx.
- **Agents.** Signed requests (Web Bot Auth) prove who an agent is. Everyone else is judged by behaviour: decoy paths, and probing at machine speed. Holds end by themselves.
- **Post-quantum TLS.** See which clients still use classical key exchange, and require a hybrid one where it matters.

## Results

OWASP CRS 4.32.0, official regression tests: **5,478 of 5,478** pass with [our runner](tests/crs/run.py).

| Request | no WAF | tripfuse | ModSecurity |
|---|---|---|---|
| GET | 78,451/s, 0.01 ms | 2,845/s, 0.39 ms | 723/s, 1.52 ms |
| GET, 6 parameters | 65,358/s, 0.05 ms | 2,143/s, 0.34 ms | 507/s, 2.00 ms |
| POST JSON, 2.4 kB | 69,865/s, 0.05 ms | 449/s, 1.80 ms | 66/s, 16.51 ms |
| POST form, 9.3 kB | 56,135/s, 0.04 ms | 778/s, 1.08 ms | 111/s, 9.28 ms |
| GET, SQL injection | 87,479/s, 0.05 ms | 2,200/s, 0.27 ms | 395/s, 3.04 ms |
| Worker memory after the run, MB | 3 | 35 | 39 |

Requests per second with 16 connections, and median latency with one connection. One nginx worker, small static file, CRS at paranoia level 1, blocking on.

Versions, method and limits of this comparison: [docs/benchmarks.md](docs/benchmarks.md).

## Build

Needs Rust 1.82+, a C compiler, PCRE2, zlib and OpenSSL. For post-quantum key exchange OpenSSL must be 3.5 or later.

```bash
git clone https://github.com/ki3nqt/tripfuse
(cd tripfuse/engine && cargo build --release)

git clone --depth 1 -b release-1.30.9 https://github.com/nginx/nginx && cd nginx
auto/configure --with-compat --with-http_ssl_module --with-http_v2_module --add-dynamic-module=../tripfuse/nginx
make modules          # objs/ngx_http_tripfuse_module.so
```

The module must be built from the same nginx version as the server that loads it.

## Use

```nginx
load_module modules/ngx_http_tripfuse_module.so;

server {
    tripfuse            detect;
    tripfuse_rules_file /etc/tripfuse/rules/recommended.conf;
    tripfuse_rules_file /etc/tripfuse/crs/crs-setup.conf;
    tripfuse_rules_file /etc/tripfuse/crs/rules.conf;
}
```

[examples/nginx.conf](examples/nginx.conf) shows everything together. Log lines contain `[id "942100"]` like those of ModSecurity.

| Directive | Meaning |
|---|---|
| `tripfuse off \| detect \| on` | Detect logs what would be refused. Default `off` |
| `tripfuse_rules_file FILE` | Load rules. Repeats add up, also across nested blocks |
| `tripfuse_rules 'TEXT'` | Rules written in the nginx configuration |
| `tripfuse_fail_open on \| off` | Pass requests if the engine fails. Default `off` |
| `tripfuse_agents FILE` | Accepted agents and their Ed25519 keys, [example](examples/agents.json) |
| `tripfuse_decoy PATH ...` | Paths nobody should open. The answer is 404 and the client is held |
| `tripfuse_tracker_zone NAME:SIZE` | Shared memory for client behaviour, in `http` |
| `tripfuse_tracker zone=NAME [window=60s] [paths=60] [errors=30] [hits=5] [hold=10m] \| off` | Hold a client when two of the three limits are reached |
| `tripfuse_pqc off \| log \| require` | Policy for post-quantum key exchange |

Variables for logs: `$tripfuse_action`, `$tripfuse_rule`, `$tripfuse_score`, `$tripfuse_agent`, `$tripfuse_pqc`. Variables for rules: `TX:agent`, `TX:agent_id`, `TX:tls_group`, `TX:pqc`, `TX:decoy`, `TX:client_paths`, `TX:client_errors`, `TX:client_hits`.

NAXSI rules go into a rules file together with their checks:

```
SecRuleEngine On
SecRequestBodyAccess On
Include /etc/naxsi/naxsi_core.rules
BasicRule wl:1015 "mz:$HEADERS_VAR:cookie";
CheckRule "$SQL >= 8" BLOCK;
CheckRule "$XSS >= 8" BLOCK;
```

## Known limits

- **Rules only find what they describe.** A WAF reduces risk; it does not repair an application.
- **CPU.** Inspection happens in the nginx worker. A request with a large body takes milliseconds during which that worker does nothing else, so keep `SecRequestBodyLimit` low.
- **Shared addresses.** Behaviour is counted per IPv4 address or IPv6 /64. People behind one address are held together.
- **Many addresses.** An attacker who spreads requests thinly stays below the behaviour limits. Rules and decoys still work.
- **Agent signatures** can be replayed until they expire, only Ed25519 is supported, and Ed25519 is not post-quantum. The IETF draft may still change.
- **Post-quantum policy** needs TLS to end in this nginx.
- **Not supported:** persistent collections (`ip.*`, `global.*`), XPath other than `/*` and `//@*`, regex look-around, Lua, ModSecurity audit logs, NAXSI `if:` conditions, and compressed responses from the application.
- **Not tested:** HTTP/3, WebSocket messages, Windows.

## Repository

Decisions, discussions and reviews are in [docs/](docs/README.md). People and AI agents who want to contribute start with [AGENTS.md](AGENTS.md). Related projects are listed in [docs/prior-art.md](docs/prior-art.md). The earlier event-log controller lives in [controller/](controller/).

Please report security problems privately to the repository owner, not in a public issue.

## License

Apache-2.0

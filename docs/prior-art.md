# Related projects

Looked at on 2026-12-23. Descriptions come from the projects' own pages unless a measurement is named. Check the state of a project before relying on this list.

## Inspection engines and rule sets

| Project | What it is | What it means for us |
|---|---|---|
| [OWASP CRS](https://github.com/coreruleset/coreruleset) | The standard rule set, Apache-2.0, with more than 5,000 tests | Our main rule source and our compatibility test |
| [ModSecurity](https://github.com/owasp-modsecurity/ModSecurity) and its [nginx connector](https://github.com/owasp-modsecurity/ModSecurity-nginx) | The reference engine, C++ | Baseline for benchmarks. Its Unicode mapping table is used in `engine/src/bestfit.rs` |
| [Coraza](https://github.com/corazawaf/coraza) | SecLang engine in Go; the CRS project reports that it passes the whole v4 suite | Best second opinion on SecLang semantics |
| [NAXSI](https://github.com/wargio/naxsi) (active fork) | nginx module with score-based rules, GPL-3.0 | Second rule format. Behaviour compared, no code used |
| [zentinel-modsec](https://codeberg.org/zentinelproxy/zentinel-modsec) | SecLang engine in Rust, Apache-2.0 | Closest relative. Candidate for sharing work, see ADR 3 |
| [waflz](https://github.com/Edgio/waflz) | C++ engine for many ModSecurity profiles side by side | Ideas for many tenants in one process |
| [ngx_waf](https://github.com/ADD-SP/ngx_waf) | nginx module with lists, CC protection and libmodsecurity | Directive design |
| [lua-resty-waf](https://github.com/p0pr0ck5/lua-resty-waf) | Rule engine in Lua for OpenResty | Historical |

## Complete products

| Project | What it is | What it means for us |
|---|---|---|
| [BunkerWeb](https://github.com/bunkerity/bunkerweb) | Hardened nginx distribution with ModSecurity and CRS | Possible place to integrate the module |
| [open-appsec](https://github.com/openappsec/openappsec) | Machine-learning protection by Check Point with an nginx attachment | Different approach to unknown attacks |
| [SafeLine](https://github.com/chaitin/SafeLine) | Protective reverse proxy on nginx with semantic analysis, GPL-3.0 | Comparison for detection quality |
| [CrowdSec](https://github.com/crowdsecurity/crowdsec) | Shared reputation and request inspection | Source of block lists; its timed decisions resemble our holds |

## Bots and agents

| Project | What it is | What it means for us |
|---|---|---|
| [Web Bot Auth](https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/) | IETF draft for signed agent requests | Implemented, ADR 6 |
| [Anubis](https://github.com/TecharoHQ/anubis) | Proof-of-work gate in front of a site | Can run beside tripfuse |
| [go-away](https://git.gammaspectra.live/git/go-away) | Challenge proxy with softer methods | Same |
| Nepenthes | Tarpit of endless pages for crawlers | Decoys share the idea; we answer 404 and spend nothing on it |

## Strengths and weaknesses

From the projects' own documents and repositories on 2026-12-23. We have only measured ModSecurity and compared decisions with NAXSI; nothing else here was run by us.

| Project | Strong at | Weak at, for a large nginx site |
|---|---|---|
| ModSecurity 3.0.19 with connector 1.0.6 | Reference for SecLang, widest use, active. Two releases in December 2026 fixed a large number of [advisories](https://modsecurity.org/blog/) | Cost per request, see [benchmarks](benchmarks.md). C++ parses hostile input inside the worker. The advisories include rule bypasses, crashes and memory exhaustion |
| Coraza with [coraza-nginx](https://github.com/corazawaf/coraza-nginx) | Memory-safe Go, SecLang and CRS, active, packages for Ubuntu, connector CI with fuzzing and sanitizers | A Go runtime in every nginx worker. The library has to be loaded after the fork, because Go threads do not survive it |
| NAXSI fork | Small and light, strict by design | Needs whitelists for each application, own rule format, one active maintainer, GPL-3.0 |
| zentinel-modsec | Rust without `unsafe`, published CRS result (97.7% of runnable cases, rule matching at paranoia level 4) and benchmark method | No nginx module that we found. Unsupported directives are logged and skipped, where we refuse to load |
| open-appsec | Learns normal traffic, so it does not depend on signatures alone. NGINX, Kong, APISIX and Envoy; Kubernetes | Separate agent process. The model recommended for production is a separate download under its own licence. Decisions are harder to explain |
| BunkerWeb | Complete: user interface, Docker, Swarm, Kubernetes, plugins | Uses ModSecurity (or Coraza by plugin), so it has the same cost per request. AGPL-3.0, some features only in the paid version |
| SafeLine | Easy to run, bot challenges, rate limits, user interface | Mainly a reverse proxy of its own, with plugins for ingress-nginx and Kong. GPL-3.0, paid edition. We could not verify what the editions include or how it clusters |
| CrowdSec | Shared reputation, decisions distributed to many servers, runs CRS through Coraza | nginx asks a separate service through Lua. By default requests pass if that service fails |
| [F5's commercial module for NGINX](https://docs.nginx.com/waf/fundamentals/technical-specifications/) | Widest feature list: maintained signatures and threat campaigns, bot signatures, GraphQL, gRPC, JWT, data masking, staged signatures | Commercial, for NGINX Plus and its ingress controller. Closed source, so it cannot be examined |

No other project in this list documents Web Bot Auth or a policy for post-quantum key exchange in the pages we read. That is not proof that they lack it.

## Gaps

What an enterprise site needs and tripfuse does not have yet. **A** blocks production use, **B** blocks use on a large fleet, **C** limits which applications can be protected.

| | Gap | Evidence | Who shows how |
|---|---|---|---|
| A | No review by a person, no fuzzing, no long run | [Plan for 0.3](plans/0.3.md), packages 2, 3 and 5 | Coraza connector: fuzzing and sanitizers in CI |
| A | Known attacks on other engines not tried on ours | The ModSecurity advisories are mostly about bodies and transformations, where our own two bypasses were too. Passing all CRS tests does not cover them | ModSecurity advisories |
| A | False positives on real traffic unknown | No trial yet | - |
| A | One large request blocks a worker | Up to 550 ms for 1.5 MB, 1.8 ms for 2.4 kB of JSON, [benchmarks](benchmarks.md) | Separate process: open-appsec, CrowdSec |
| B | No structured events, no metrics | Only error log lines and five variables | F5, CrowdSec |
| B | All or nothing when rules change | `detect` or `on` per location, nothing per rule or share of traffic | F5: staged signatures |
| B | Holds and counters end at one server | Shared memory of one nginx | CrowdSec: distributed decisions |
| B | Must be built from source for each nginx version | No packages | Coraza connector: Ubuntu packages |
| B | Numbers from two shared cores | [Benchmarks](benchmarks.md) | - |
| C | No check against an API description, no GraphQL or gRPC | JSON is only read as arguments | F5 |
| C | No JWT checks, no data masking in responses | Not supported | F5 |
| C | HTTP/3 and WebSocket messages not tested, compressed responses not read | README, known limits | - |

What sets tripfuse apart, to be kept: rules from two formats load unchanged or not at all, one scan for all rules, agents proven by signature, decoys and holds that end, and a policy for post-quantum key exchange. Being faster than ModSecurity alone is not special, zentinel-modsec reports that too.

## Building blocks

[ngx-rust](https://github.com/nginx/ngx-rust) (nginx modules in Rust), [libinjection](https://github.com/libinjection/libinjection) and its Rust port [libinjectionrs](https://crates.io/crates/libinjectionrs), [regex](https://github.com/rust-lang/regex) and [aho-corasick](https://github.com/BurntSushi/aho-corasick), [go-ftw](https://github.com/coreruleset/go-ftw) and [albedo](https://github.com/coreruleset/albedo) (CRS test tools).

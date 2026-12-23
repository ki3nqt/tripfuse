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

## Building blocks

[ngx-rust](https://github.com/nginx/ngx-rust) (nginx modules in Rust), [libinjection](https://github.com/libinjection/libinjection) and its Rust port [libinjectionrs](https://crates.io/crates/libinjectionrs), [regex](https://github.com/rust-lang/regex) and [aho-corasick](https://github.com/BurntSushi/aho-corasick), [go-ftw](https://github.com/coreruleset/go-ftw) and [albedo](https://github.com/coreruleset/albedo) (CRS test tools).

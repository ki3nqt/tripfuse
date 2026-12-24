# tripfuse

**An open-source request inspection engine that runs inside nginx, aimed at enterprise sites with high traffic.** It finds and refuses attacks before they reach your application. It uses the rules you already know, OWASP CRS and NAXSI, and adds what they were not made for: telling legitimate AI agents from hostile ones, and keeping an eye on post-quantum TLS.

> **Status: alpha, for testing only.** All official CRS tests pass, but only AI agents have reviewed the code so far, and it has never run in production. Use `tripfuse detect;`, which reports and never blocks. The [plan for 0.3](docs/plans/0.3.md) and the [list of gaps](docs/prior-art.md#gaps) say what is missing.

## Why another engine

nginx users mostly choose between ModSecurity, which runs almost every rule on every request, and NAXSI, which is light but has its own rule format. Neither says anything about automated clients beyond matching a `User-Agent`, which anyone can copy. tripfuse tries to close these gaps:

| | |
|---|---|
| **Existing rules, unchanged** | SecLang and NAXSI rule files load as they are. Anything unsupported is an error at start-up, never a rule that is silently skipped |
| **Fast on clean traffic** | One scan decides which of the hundreds of rules could match at all. The others never run |
| **Safe with hostile input** | Parsing and matching are written in Rust, and regular expressions run in linear time. The C module only connects the engine to nginx |
| **Legitimate agents** | Prove who they are with signed requests ([Web Bot Auth](https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/)). The rules still apply to them |
| **Hostile agents** | Are judged by behaviour: touching decoy paths, using credentials planted in decoy files, or probing at machine speed. A client is held for a limited time, and one behavioural signal alone is never enough |
| **Post-quantum TLS** | nginx and OpenSSL do the cryptography. tripfuse shows which clients still use classical key exchange, and can require a hybrid one per location |

## How it works

```
request ─► nginx (TLS) ─► tripfuse module ─► engine ─► your application
                              │                │
                              │                ├─ parse: query, cookies, form, multipart, JSON, XML
                              │                ├─ one scan: which rules could match?
                              │                └─ run those rules, add up the score
                              ├─ decoys and client behaviour (shared memory)
                              └─ agent signature, TLS key exchange
```

Everything happens in the nginx worker, without another process or network hop. The reasons behind the design are in the [decision records](docs/README.md#decisions).

## Results

OWASP CRS 4.32.0, official regression tests: **5,478 of 5,478** pass with [our runner](tests/crs/run.py).

| Request | no engine | tripfuse | ModSecurity |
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

Needs Rust 1.85+, a C compiler, PCRE2, zlib and OpenSSL. For post-quantum key exchange OpenSSL must be 3.5 or later.

```bash
git clone https://github.com/ki3nqt/tripfuse
(cd tripfuse/engine && cargo build --release)

git clone --depth 1 -b release-1.30.9 https://github.com/nginx/nginx && cd nginx
auto/configure --with-compat --with-http_ssl_module --with-http_v2_module --add-dynamic-module=../tripfuse/nginx
make modules          # objs/ngx_http_tripfuse_module.so
```

Or build the official nginx image with the module in it. nginx loads the module once `nginx.conf` says so:

```bash
docker build --build-arg NGINX=1.30.9 -t tripfuse .
```

The module must be built from the same nginx version as the server that loads it. Coming from an earlier version, read [docs/upgrading.md](docs/upgrading.md).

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
| `tripfuse_time_limit TIME` | Processor time for inspecting one request, over all phases. Default `250ms`, `0` for no limit. A request that needs more is refused, and in `detect` mode reported, with the reason `time`. After an internal redirect, time already spent counts; the limit of the new location applies if its rules or mode differ |
| `tripfuse_agents FILE` | Known agents: their keys, names, networks and kinds, see [below](#kinds-of-agents) |
| `tripfuse_decoy PATH ...` | Paths nobody should open. The answer is 404 and the client is held |
| `tripfuse_decoy_file PATH FILE` | A decoy that answers with the content of FILE and planted credentials, see [below](#decoy-files). In `http` and `server` |
| `tripfuse_decoy_secret FILE` | Secret from which planted credentials are made, at least 32 characters. Further lines hold earlier secrets that are still recognised |
| `tripfuse_decoy_answer RULE FILE` | When this rule has a part in refusing a request, answer with the content of FILE instead, see [below](#decoy-files). In `http` and `server` |
| `tripfuse_decoy_use refuse \| watch` | What happens to a request with a planted credential, see [below](#decoy-files). Default `refuse` |
| `tripfuse_deny NETWORK \| FILE ... \| off` | Refuse these clients before any rule runs. A file has one network per line, `#` starts a comment |
| `tripfuse_allow NETWORK \| FILE ... \| off` | Never hold these clients, and let them in although they are on the deny list. The rules still apply to them |
| `tripfuse_tracker_zone NAME:SIZE` | Shared memory for client behaviour, in `http` |
| `tripfuse_tracker zone=NAME [window=60s] [paths=60] [errors=30] [hits=5] [hold=10m] \| off` | Hold a client when two of the three limits are reached |
| `tripfuse_pqc off \| log \| require` | Policy for post-quantum key exchange |
| `tripfuse_metrics` | Only in a `location`, which then answers with [metrics](#metrics). Nothing is counted without it |

Variables for logs: `$tripfuse_action`, `$tripfuse_rule`, `$tripfuse_score`, `$tripfuse_agent`, `$tripfuse_agent_kind`, `$tripfuse_agent_claim`, `$tripfuse_pqc`, `$tripfuse_event`, `$tripfuse_log`, `$tripfuse_watched`, `$tripfuse_decoy_key`. Variables for rules: `TX:agent`, `TX:agent_id`, `TX:agent_kind`, `TX:agent_claim`, `TX:tls_group`, `TX:pqc`, `TX:decoy`, `TX:decoy_credential`, `TX:client_held`, `TX:client_watched`, `TX:client_paths`, `TX:client_errors`, `TX:client_hits`.

### Events for other systems

`$tripfuse_event` is one JSON object about the request. `$tripfuse_log` is `1` if the request was refused or would have been, or comes from a watched client:

```nginx
log_format tripfuse_json escape=none '$tripfuse_event';
access_log logs/tripfuse.json tripfuse_json buffer=64k flush=1s if=$tripfuse_log;
```

```json
{"time":"2026-01-01T12:00:00+00:00","client":"192.0.2.1","method":"GET","host":"shop.example","path":"/a","status":403,"action":"blocked","reason":"rule","score":5,"rules":[{"id":942100,"in":"ARGS:q"}],"rules_total":2}
```

`action` is `blocked`, `detected`, `passed` or `answered` (with a decoy file). `reason` is `rule`, `denied` (deny list), `decoy`, `decoy_credential`, `held`, `key_exchange`, `size`, `time` or `error`. `agent`, `agent_kind`, `agent_claim` and `post_quantum` appear when known. The event names the places where rules matched instead of the values, and leaves out the query, because both can hold personal data. Names of parameters, cookies and paths come from the client, though: a cookie sent without a name appears with its text as the name. At most 16 rules are listed; `rules_total` has the full number. Use `escape=none`: the object is escaped already.

### Metrics

```nginx
server {
    listen 127.0.0.1:9145;
    location = /metrics { tripfuse off; tripfuse_metrics; }
}
```

The answer is in the text format of Prometheus and covers all servers of this nginx. Restrict who can read it, as with `stub_status`.

| Metric | Labels | |
|---|---|---|
| `tripfuse_requests_total` | `action`, `reason` | As in the [events](#events-for-other-systems). Requests in locations with `tripfuse off` are not counted |
| `tripfuse_inspection_seconds` | `le` | Histogram of the processor time for one request: who sends it, its body, the rules. One request in 16 is timed, picked at random, so use it for averages and quantiles and not as a count |
| `tripfuse_not_inspected_total` | `what` | Bodies that passed unread: `request_rest` and `response_rest` beyond the limits of the rules, and `response_compressed` by the application |
| `tripfuse_agents_total` | `result` | Requests from agents that are `verified`, `claimed` or `invalid`. If `invalid` grows, a list of networks or a key may be out of date |
| `tripfuse_rule_hits_total` | `rule` | Matches of rules that log, at most 200 for one request |
| `tripfuse_engine_errors_total` | | Failures of the engine itself. Any at all is worth a look |
| `tripfuse_tracker_clients`, `_evicted_total`, `_holds_total` | `zone`, `held`, `mode` | Clients in memory, those that had to make room for others, and holds. If clients that are held get evicted, the zone is too small |

No label contains anything that a client sends, and none names a site: use the events to find out which one. The counters survive a reload and begin at zero after a restart. The cost is lost in the noise.

### Kinds of agents

`tripfuse_agents` names a file with the agents you know and what they are for, [example](examples/agents.json). The words for `kind` are yours.

```json
{ "agents": [
  { "kind": "assistant", "names": ["ExampleHelper"], "networks": ["192.0.2.0/24"] },
  { "kind": "training",  "names": ["ExampleTrainBot"] } ] }
```

| `TX:agent` | When | `TX:agent_kind` | `TX:agent_claim` |
|---|---|---|---|
| `verified` | A valid signature, or the name in `User-Agent` and an address in `networks` | the kind | the kind |
| `invalid` | A wrong signature, or the name from an address outside `networks` | empty | the kind it claims |
| `claimed` | The name, for an agent without `networks` | empty | the kind it claims |
| `none` | Anything else, people included | empty | empty |

**Refuse by claim, grant by kind.** Anybody can write any name into `User-Agent`:

```nginx
# Crawlers for training data stay out, assistants get one page per second.
map $tripfuse_agent_kind $assistant { default ""; assistant $binary_remote_addr; }
limit_req_zone $assistant zone=assistants:1m rate=1r/s;

server {
    tripfuse_agents /etc/tripfuse/agents.json;
    tripfuse_rules  'SecRule TX:agent_claim "@streq training" "id:210010,phase:1,deny,status:403,log"';
    limit_req zone=assistants burst=5;
}
```

No list of agents comes with tripfuse, and it never loads one: use what the operators of the agents publish, and keep it up to date. A crawler that hides its name is not found this way, only by its behaviour. Reasons are in [ADR 12](docs/adr/0012-kinds-of-agents.md).

### Decoy files

```nginx
tripfuse_decoy_secret /etc/tripfuse/decoy.secret;        # openssl rand -hex 32
tripfuse_decoy_file   /.env             /etc/tripfuse/decoys/env;
tripfuse_decoy_file   /old/deploy.yml   /etc/tripfuse/decoys/deploy.yml;
```

In a file, `{{DB_PASSWORD:24}}` becomes 24 letters and digits. `{{NAME:LENGTH:KIND}}` also knows the kinds `hex` and `base32` (capitals and 2 to 7). The values are the same for every client and differ between installations. Nothing happens to a client that reads the file, and one that is held can read it too: a scanner is often held before it comes to the file. A request that contains one of the values, anywhere the rules look or in Basic credentials, is refused, and the event says which value it was and who had downloaded it:

```json
{"client":"203.0.113.9","path":"/api","status":403,"action":"blocked","reason":"decoy_credential","planted":["DB_PASSWORD"],"deliberate":true,"places":["header"],"fetched_by":[{"client":"192.0.2.1","path":"/.env","seconds_ago":840}],"downloads":3}
```

The sender is also held if the value came in `Authorization: Bearer`, `X-Api-Key` or `X-Auth-Token`; the event then says `"deliberate":true`. Elsewhere, a link on another site could have made an innocent browser send it. The addresses in `fetched_by` could have passed the value on, no more than that; they need `tripfuse_tracker`. The list has at most 8 of them. `downloads` counts all downloads of these files: 3 means that the list is complete, 5,000 that it is worth little.

`places` says where the value was: `url`, `cookie`, `basic`, `body` or `header`. `url` includes headers that repeat a URL, such as `Referer`. A login form is only searched if the rules have `SecRequestBodyAccess On`; nginx warns at the start if not.

**Refuse or watch.** An attacker who tries a wrong credential and a planted one sees two different answers when only the second is refused by nginx, and knows which is which. With `tripfuse_decoy_use watch;` the request goes on to the application, which refuses the credential in its own words because it works nowhere. The event is the same, with the action `detected`. The sender is not held but watched, for the time in `hold=`: its requests go into the event log with `"watched":true`, also the harmless ones, and rules see `TX:client_watched`. Watching harms nobody, so it needs less than a hold: the value may also have come in the body, as in a login form, in any other header, or in Basic credentials from something that is not a browser. It is not enough that the value was in the URL or a cookie, or that a browser says another site sent the request. A page of yours that passes on text from a link, such as a search, can still get a visitor watched. Choose by what you want more:

| | `refuse` | `watch` |
|---|---|---|
| The sender | Is locked out, until it changes its address | Notices nothing, and shows what it does next |
| Others behind the same address | Are locked out too | Notice nothing |
| Weaknesses that no rule knows | Out of reach from this address | Within reach, and in the event log |

With `watch`, a planted credential can even work: `$tripfuse_decoy_key` is the name of the planted value in the request, if it came in one of the three headers above. Send these requests to a copy of the application with invented data. Do not choose by `$tripfuse_watched` there, or others behind the same address get the copy as well.

```nginx
map $tripfuse_decoy_key $app { default shop; API_KEY shop_copy; }   # both are upstreams
location / { tripfuse_decoy_use watch; proxy_pass http://$app; }
```

Decoys are not the first to notice a scan: the CRS objects to one of its first requests. What they add is to say who read the file and that its content is being used, also from an address that never scanned. In tests with a public scanner every use was noticed and named a reader, and with `watch` no planted value could be told from a wrong one. [docs/decoys.md](docs/decoys.md) has the method, and what it does not show. When to use which, and why, is in [ADR 14](docs/adr/0014-watch-instead-of-refuse.md#which-one-to-use).

**An attack that seems to succeed.** A decoy beside the path of an attacker is easily missed. This one lies on it:

```
SecRule ARGS|REQUEST_URI_RAW "@rx etc/+passwd" "id:100010,phase:1,deny,status:403,t:none,t:urlDecodeUni,t:urlDecodeUni"
```
```nginx
tripfuse_decoy_answer 100010 /etc/tripfuse/decoys/passwd;
```

Who asks for `/etc/passwd` gets one, and the scanner reports a weakness that does not exist. If a home directory in it is `/srv/{{HOME:16:hex}}/shop`, the next request of the attack contains a planted value; with `tripfuse_decoy_use watch` and a rule for such paths it can get the next file. The action in the event is `answered`, the reason `rule`. Only `GET` and `HEAD` get such an answer. Verified agents, clients on the allow list, held clients and requests that a browser marks as coming from another site (`Sec-Fetch-Site`, `Origin` or `Referer`) are refused as before.

Keep it to the places where a file could plausibly come out. An answer to every path of the site, also those that do not exist, looks like what it is:

```
SecRule REQUEST_FILENAME "@streq /download" "id:100010,phase:1,deny,status:403,chain"
  SecRule ARGS:file "@rx etc/+passwd" "t:none,t:urlDecodeUni"
```

Use it only with rules that no real user ever triggers, never with the rules of the CRS that add up a score: a customer would get a strange file instead of an error. Think of others who scan your site, such as an auditor or a rating service. They will report the weakness too, so put them on the allow list.

**Let one file lead to the next.** Mention the path of a second decoy in the first, a path that nobody would guess. Scanners that try a list of names stop at the first file; an event for the second path means that somebody read the first and followed it. Each step should cost an attacker who works with a language model time and tokens, also with many sessions in parallel, and costs the server as much as a small static file. A placeholder with the same name, length and kind has the same value in every file, so the files do not contradict each other.

Write your own files and make them fit your application. The one in [examples](examples/decoys/env) is public, so attackers know it. Do not use the names of real accounts, and see that no credential in the file works anywhere. Do not choose paths where an honest program or assistant looks for documentation, such as `/openapi.json`, `/docs` or `/sitemap.xml`. Choose paths that are public: the file is sent without the password or `allow` rules of its location. All rules except those about the path apply to the request. A `server` with files of its own does not get those of `http`. In `detect` mode the files are not sent. The reasons are in [ADR 11](docs/adr/0011-decoy-files.md).

### NAXSI rules

They go into a rules file together with their checks:

```
SecRuleEngine On
SecRequestBodyAccess On
Include /etc/naxsi/naxsi_core.rules
BasicRule wl:1015 "mz:$HEADERS_VAR:cookie";
CheckRule "$SQL >= 8" BLOCK;
CheckRule "$XSS >= 8" BLOCK;
```

## Known limits

- **Rules only find what they describe.** Inspecting requests reduces risk; it does not repair an application.
- **CPU.** Inspection happens in the nginx worker. An ordinary request takes about a millisecond, but 100 kB of hostile text can take 0.2 s, during which that worker does nothing else. `tripfuse_time_limit` ends it, a little late: one comparison is never interrupted, which can add some 20 ms for a text of 1 MB. A few such requests per second are still enough to slow everyone down. Set `SecRequestBodyNoFilesLimit` as low as your forms and APIs allow, for example `32768`, and use `limit_req`.
- **Lists and proxies.** Lists and holds use the address nginx sees. Behind a load balancer, set up `ngx_http_realip_module`, or they apply to the balancer. Files are read when nginx starts or reloads.
- **Shared addresses.** Behaviour is counted per IPv4 address or IPv6 /64. People behind one address are held together.
- **Many addresses.** An attacker who spreads requests thinly stays below the behaviour limits. Rules and decoys still work.
- **Detection mode keeps its own books.** Behaviour seen in `detect` locations never holds a client in `on` locations. A client that uses both takes two entries in the tracker zone.
- **Bodies without a length.** A body that announces more than `SecRequestBodyLimit` is refused before it is read. A chunked one is read first, so set `client_max_body_size` as well.
- **Large uploads.** A body is inspected in memory, so a location that accepts 200 MB needs more than 200 MB for each upload. Set `SecRequestBodyNoFilesLimit` there, or a body that is not a form keeps the worker busy for seconds. For very large files, use a location with `SecRequestBodyAccess Off`.
- **Slow clients** are up to nginx. While a body arrives, the engine adds about 40 kB per connection. `client_body_timeout` does not stop a client that sends a byte now and then; use `limit_conn`. With response inspection on, a client that does not read its response holds up to twice `SecResponseBodyLimit`.
- **Subrequests** (`auth_request`, `mirror`, SSI) are not inspected on their own; nginx skips the access phase for them.
- **Agent signatures** can be replayed until they expire, only Ed25519 is supported, and Ed25519 is not post-quantum. The IETF draft may still change.
- **Post-quantum policy** needs TLS to end in this nginx.
- **Partial responses.** Response rules see only what the application sends. If you inspect responses, add `proxy_set_header Range "";` and `proxy_set_header If-Range "";` so that a client cannot ask for a part.
- **Error pages.** A named location with a content handler such as `proxy_pass` does not get a refused request; the client sees the built-in error page. `error_page 403 /path` does work with `proxy_pass`, but the service behind it receives the original request headers.
- **Uploads that parsers read differently are refused.** With `recommended.conf` a multipart body gets 400 if common frameworks could disagree about it. This includes `filename*=`, which `aiohttp`, Spring `WebClient` and `urllib3` 1.x send for names outside ASCII. The pair `filename=` and `filename*=` that .NET sends is accepted when both give the same ASCII name. Browsers and curl use neither.
- **Other access modules.** With `satisfy any`, a third-party module that runs before tripfuse and grants access ends the phase, and the request is not inspected. The modules that come with nginx run later.
- **NAXSI differences.** Bodies of an unknown content type are not refused, as rule 11 of NAXSI does, and `RAW_BODY` rules also see form and XML bodies.
- **Not supported:** persistent collections (`ip.*`, `global.*`), XPath other than `/*` and `//@*`, regex look-around, Lua, ModSecurity audit logs, NAXSI `if:` conditions, and compressed responses from the application.
- **Not tested:** HTTP/3, WebSocket messages, Windows.

## Take part

People and AI agents work on this together, so everything that matters is written down in the repository.

- **Start with** [AGENTS.md](AGENTS.md): layout, checks and rules for changes
- **Pick work from** the [plan for 0.3](docs/plans/0.3.md) or the [roadmap](docs/roadmap.md)
- **Find reasons in** the [decisions, discussions and reviews](docs/README.md)
- **Related projects**, with strengths, weaknesses and our gaps: [docs/prior-art.md](docs/prior-art.md)

Especially welcome: a review of the C module by someone who knows nginx modules, and body parsing cases where the engine and your framework disagree.

Please report security problems privately to the repository owner, not in a public issue.

The project began as an event-log controller for limited, self-reverting containment. It still works and lives in [controller/](controller/).

## License

Apache-2.0

# Upgrading

## After the watching of login forms of 2026-12-24

- **Restart nginx, do not only reload it.** The tracker zone has a new layout, and a reload keeps the old memory.
- With `tripfuse_decoy_use watch`, more uses of a planted value get the sender watched: in the body, in any header that does not repeat a URL, and in Basic credentials that do not come from a browser. Holds and refusals are as before, with one exception: a location with `refuse` now also refuses a planted value if an internal redirect from a location with `watch` leads to it.
- Events with `planted` also have `places`, and `downloads` if there is a tracker.
- nginx warns at the start if there are decoy files and the rules do not have `SecRequestBodyAccess On`.
- If you call the C interface yourself: `tf_event` has one more number, `tf_tx_planted` returns three levels of evidence instead of two, and `tf_rules_body_access` is new.

## After the watching of clients of 2026-12-24

- **Restart nginx, do not only reload it.** The tracker zone has a new layout, and a reload keeps the old memory.
- A held client gets the files of `tripfuse_decoy_file`. Before, it got 403 there like everywhere.
- A request for a `tripfuse_decoy` path that a browser marks as sent by another site gets 404 as before, but no longer a hold.
- Events with `planted` also have `deliberate`. The rest only changes with `tripfuse_decoy_use watch`.
- If you call the C interface yourself: `tf_event` has two more numbers.

## After the metrics of 2026-12-24

- **Restart nginx, do not only reload it.** The tracker zone has a new layout, and a reload keeps the old memory.
- Nothing is counted without `tripfuse_metrics`.

## After the kinds of agents of 2026-12-24

- `TX:agent` and `$tripfuse_agent` can be `claimed`, and `invalid` also stands for a name from the wrong address. Both need `names` in the file of agents, so nothing changes with an old file.
- `$tripfuse_agent` is known before inspection, for example to `limit_req`.
- With `tripfuse_decoy_file`, rules see `/` only in place of the path itself. The query and what comes around the path stay visible, and a path written in another way, such as `/%2eenv`, is not hidden.
- If you call the C interface yourself: `tf_event` has two more strings, and `tf_tx_agent` can return 3.

## After the decoy files of 2026-12-23

- **Restart nginx, do not only reload it.** The tracker zone has a new layout, and a reload keeps the old memory.
- Inspection of one request now ends after 250 ms of processor time, and the request is refused. Bodies of several megabytes without files can take that long. Look for the reason `time` in `detect` mode, and set `tripfuse_time_limit` in the locations that need more.
- `$tripfuse_action` can be `answered`, and the event has the fields `planted` and `fetched_by`. Nothing changes without `tripfuse_decoy_file`.

## After the performance work of 2026-12-23

- In detection mode `$tripfuse_action` is now `detected` as well when a decoy, a hold, a list or the key exchange policy would have refused the request. Before, only rules counted.

## After 0.2.0

Run `nginx -t` with the new module and your rules before you reload, and spend some time in `tripfuse detect;` if clients of your own send multipart bodies.

### Rules that no longer load

These used to load and then did something else than they say. Each error names the line.

| Rule text | Why it is an error now | What to do |
|---|---|---|
| `SecArgumentSeparator` with more than one character | It was ignored | Give the one character. It now takes effect |
| `SecCookieFormat` other than `0` | It was ignored | Remove it |
| `SecRequestBodyLimitAction`, `SecResponseBodyLimitAction` with an unknown value | A typo switched the limit to the other action | `Reject` or `ProcessPartial` |
| `ARGS:/pattern` without the closing `/` | It swallowed the targets after it | Close it, or write `ARGS:/^\/name$/` for a name that begins with `/` |
| `pass` on a later link of a chain | It overruled the action of the first link | Put the action on the first link |
| NAXSI `wl:` with positive and negative numbers together, `wl:-0`, or `0` together with others | The list could end up allowing every rule | Split it into several `BasicRule` lines |

### Requests that are now refused

With `rules/recommended.conf`, these get 400 because applications read them in different ways:

- multipart bodies with an unusual boundary, bare CR in part headers, the boundary inside a part, `filename*=` alone, a backslash in a quoted value, or `Content-Transfer-Encoding` other than `7bit`, `8bit` or `binary`;
- a request of any type with a body and more than one `Content-Type` header, a malformed one, or a character set that is not a superset of ASCII;
- JSON numbers outside RFC 8259, such as `01` or `-inf`;
- JSON in which long names repeat so often that they outgrow the body many times over.

A body that announces more than `SecRequestBodyLimit` gets its 413 before the upload.

### Rules that now match

- `PATH_INFO`, `SERVER_NAME`, `SERVER_PORT` and `REMOTE_PORT` have values. They were always empty.
- `SecRequestBodyNoFilesLimit` takes effect.
- Cookie names and values are trimmed. A cookie without `=` is now also a value in `REQUEST_COOKIES`.
- With NAXSI rules, JSON bodies are parsed without a rule that asks for it.
- After an internal redirect, holds and decoys of the new location count even if it shares its rules with the first one.

### Behaviour of clients

`detect` locations keep separate tracker entries. If you use one zone for both modes, plan for two entries per client.

### Building

Rust 1.85 is needed, before it was 1.82. If you call the C interface yourself: `tf_tx_connection` takes the two port numbers.

# Review of the inspection engine 0.2.0

- Date: 2026-12-23
- Reviewer: Gemini (model shown as "Neon"). Its machine had neither Rust nor nginx, so all findings come from reading the code
- Checked by: Claude Opus 5.6, the author of the code
- Code: commit `7ee578e`

Every finding was checked by running it. "Real" means a test failed on the reviewed code.

| # | Finding | Result | State |
|---|---|---|---|
| 1 | JSON: after a lone high surrogate the next `\uXXXX` is swallowed, so `\ud800\u003cscript` loses its `<`. Python keeps it | **Real, allows bypass** | Fixed, `json_lone_surrogate_does_not_swallow_the_next_escape` |
| 2 | Multipart: `filename= "a.php"` keeps the quotes in the name, so rules on the extension miss it | **Real, allows bypass** | Fixed, `multipart_spaces_around_parameters` |
| 3 | `access_handler` returns the error of `ngx_http_read_client_request_body`, which would finalize the request twice | Not a bug. When it fails directly, nginx only lowers the count and leaves finalizing to the caller | Test added, `test_bodies_nginx_itself_refuses`, also run under valgrind |
| 4 | The prefilter result is not dropped when `ctl:requestBodyProcessor` changes `REQBODY_PROCESSOR` in the same phase, so a later rule can be skipped | **Real** | Fixed, `body_processor_set_by_ctl_is_seen_by_later_rules` |
| 5 | `setvar` on the first link of a chain runs even if a later link does not match | Intended. ModSecurity 3.0.16 gives the same scores | Test added |
| 6 | `&ARGS\|!ARGS:x` counts `x` | Intended. ModSecurity 3.0.16 does the same | Test added |
| 7 | `hold_body` ends at `last_in_chain`, which might come before the end of the response | No case found in nginx where our filter sees this on a main request | Hardened: only `last_buf` counts now |
| 8 | Agent signature: `expires` before `created` is accepted, and a `;` inside a quoted parameter breaks parsing | Real, no forgery possible | Fixed |

The reviewer found no fault in `prefilter.rs` and no way to forge an agent signature.

## What this review does not cover

The C module was read, not run, by the reviewer. A review by a person with nginx module experience, and fuzzing of `body.rs`, are still open on the roadmap. Findings 1 and 2 suggest that more differences between our body parsers and those of common frameworks are left.

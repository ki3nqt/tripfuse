# Review of the nginx module: do refusals stay in force?

- Date: 2026-12-23
- Reviewer: Claude Opus 5.6, in a session separate from the author's
- Code: commit `f136e54`, `nginx/ngx_http_tripfuse_module.c`
- **Still needed:** the fixes were written by the reviewer, so somebody else has to review them

The question was whether nginx configuration around the module can undo what the module decides. Two of the findings follow the advisories that [ModSecurity-nginx](https://github.com/owasp-modsecurity/ModSecurity-nginx/security/advisories) published in December 2026. Every finding was reproduced in nginx 1.30.9.

| # | Finding | State |
|---|---|---|
| 1 | With `satisfy any`, a refusal with 401 or 403 was overruled by `allow` or a valid password. The request reached the application while `$tripfuse_action` said `blocked`. Rules, holds and `tripfuse_pqc require` were affected | Fixed, `test_satisfy_any_does_not_overrule_a_refusal` |
| 2 | With `error_page 403 @name` and `proxy_pass` in that location, the refused request was passed on with its URI, arguments and body | Fixed, `test_refused_request_is_not_passed_on_by_an_error_page` |
| 3 | After an internal redirect (`try_files`, `index`, `X-Accel-Redirect`) the policy of the first location stayed in force. Rules, `tripfuse on` and `tripfuse_pqc require` of the target location were ignored | Fixed, `test_redirect_into_a_stricter_location` |
| 4 | A `Range` header reaches the application, so response rules see only the part the client chose | Open. Workaround in the README under known limits |

## How the fixes work

1. The access handler finishes a refused request itself instead of returning the status to nginx.
2. While the error page of a refused request is being produced, a named location that has a content handler is not entered.
3. If the target location has other rules or another mode, the first transaction is logged and closed and a new one starts. Locations that share rules and mode still inspect a request once.

## Not covered

The other ModSecurity advisories of December 2026, most of them about body parsers and transformations, have not been compared with `engine/`.

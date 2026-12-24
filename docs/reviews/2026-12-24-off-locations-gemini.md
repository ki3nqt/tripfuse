# Review of the new request state

- Date: 2026-12-24
- Reviewer: Gemini 4 Neon, reading the code without running it
- Author: Claude Opus 5.6
- About: `72014ed`

| # | Severity given | Finding | State |
|---|---|---|---|
| 1 | High | An HTTP/2 request without `Content-Length` passes with its body unread | Not a fault. nginx itself marks such a request as chunked (`ngx_http_v2.c`, and the same for HTTP/3), so the module reads the body. The reviewer had read only the module. There is a test for it now, which passed before any change |
| 2 | High | After a redirect to a location with `tripfuse off` and `set_real_ip_from`, the log, the counters and the tracker say of the client what is known of its proxy | Fixed, with a test that fails without it |
| 3 | Medium | A subrequest in such a location reads what was found for a variable before the address changed | Fixed, same test |
| 4 | Medium | On 32-bit systems the sum of the inspection time can be read between its two halves | Fixed by taking the second half out again. The sum starts anew after 4,295 seconds, which Prometheus treats like a restart |

The first fix for number 2 brought a new fault, found by the author before it was committed: once the address was forgotten, a third location no longer noticed that it had changed, and went on with the address of the proxy. There is a test for that as well.

## Runs by the author

- The module before the new request state and now, on 1,669 random configurations with 25 requests each: 25 differ. In all those that were looked at, the old one says of a client what it knew about the proxy.
- Module tests, also with AddressSanitizer.

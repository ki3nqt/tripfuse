# Review of the fixes after the first joint assessment

- Date: 2026-12-23
- Author of the changes: Claude Opus 5.6
- Reviewer: Gemini (`gemini-4-neon-high`), by reading the code only
- Code: `b6d94cd` against `67be8e3`
- **Still needed:** the fixes for this review were written by the author and have not been reviewed again

The reviewer found a serious mistake in the changes themselves (finding 1). Everything below was checked by the author before it was changed.

| # | Severity | Finding | State |
|---|---|---|---|
| 1 | Critical | Accepting the file name pair of .NET erased other doubts about the same header | Fixed, `multipart_that_applications_read_differently_is_noticed` |
| 2 | High | The word `boundary` inside another parameter was taken for the parameter | Fixed, `content_types_with_two_readings_of_the_boundary_are_refused` |
| 3 | High | A body over `SecRequestBodyNoFilesLimit` was invisible to rules other than `REQBODY_ERROR` | Fixed: it stays in `REQUEST_BODY`. No 413, because ModSecurity 3 also reports an error only |
| 4 | High | Content-Type was compared by its beginning, and its charset not always checked | Fixed, `doubtful_content_types_are_body_errors` |
| 5 | High | An error page with an engine of its own hid a probe from the tracker | Fixed, `test_error_page_with_an_engine_of_its_own_does_not_hide_a_probe`. The proposed early return was not used: `error_page 404 = @fallback` may lead to an application with stricter rules |
| 6 | Medium | Control characters were trimmed from names like blanks | Fixed, `cookie_names_keep_what_is_not_a_blank` |
| 7 | Medium | Extreme limits overflowed | Fixed |
| 8 | Medium | Two forms of an unclosed regex selector still loaded | Fixed, `what_cannot_work_as_written_is_a_load_error` |
| 9 | Low | Three or more backslashes before a quote were misread | Fixed, `quotes_in_actions_keep_blanks_and_end_after_an_escaped_backslash` |
| 10 | Low | The .NET pair was refused for names with blanks | Fixed, `ordinary_uploads_are_well_formed` |
| 11 | Low | Bodies were copied before being refused for their size | Fixed |
| 12 | Low | `benchmarks.md` did not mention the closed loop | Fixed |
| 13 | Low | A unit test did not compare with the prefilter switched off | Fixed: all SecLang tests now run both ways |

## Runs by the author afterwards

nginx 1.30.9 on a laptop with four cores, everything on one machine.

- **Memory errors:** nginx and the module built with AddressSanitizer: 151,000 mutated HTTP/1 requests and 450,000 HTTP/2 streams with resets and unfinished bodies gave no report and no crash. The Rust library itself was not instrumented.
- **Engine:** 147,000 mutated transactions with CRS: no panic. The slowest took 0.36 s; the cost of SQL injection detection is on the [roadmap](../roadmap.md).

These are short runs. The 24 hours of fuzzing and the soak test in the [plan for 0.3](../plans/0.3.md) are still open.

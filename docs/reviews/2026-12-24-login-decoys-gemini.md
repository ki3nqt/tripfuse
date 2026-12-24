# Planted passwords at a login form, two rounds with Gemini

- Date: 2026-12-24
- About: the change after `5717d5c`, first the design, then the code
- By: Gemini 4 Neon (reading only), answers and tests by Claude Opus 5.6

| Finding | What became of it |
|---|---|
| A value in the URL hides the same value in the body, and the request counts as a link | Fixed. Texts are searched once for each place, and the body can add to what the URL showed. Test |
| Custom headers, such as `X-Shop-Token`, are not counted | Fixed. Test |
| Basic credentials come from links, and a browser repeats them with every request | Watched only if nothing looks like a browser. Test |
| `Referer: http://shop@evil.test/` passes for our own site | Fixed. Test |
| `Host` counted as a header that no link can set: `<img src="http://VALUE.evil.test/">` got a visitor watched | Fixed before it was committed. Test |
| `X-Shop-Token: v1/VALUE` was taken for a URL | Fixed. Test |
| After an internal redirect from `watch` to `refuse`, nothing was refused | Fixed. It was there before this change. Test |
| The table that counts downloads fills up when the secret changes | The oldest entry makes room |
| Nobody looks into login forms without `SecRequestBodyAccess On` | nginx warns. Test |
| Remember readers in a Bloom filter of 256 bits for each file | Not done. After a few hundred readers it says yes for everybody |
| No bait for held clients, because 403 everywhere and 200 there gives it away | Measured afterwards, and not done: from one address the scanner then reports the file in 3 of 10 runs instead of 10, see [the lab](../decoys.md#results). That it is a clue remains true, see [ADR 14](../adr/0014-watch-instead-of-refuse.md#consequences) |

Checked after the fixes: module suite, also with AddressSanitizer; 5,478 of 5,478 CRS tests. Random configurations with 25 requests each, compared with `5717d5c`:

- 2,133 without `tripfuse_decoy_use`: no answer differs. In one, detection mode now also reports the hold that a planted value would have led to after an internal redirect.
- 1,848 with `watch` in a third of the places: apart from the marks of watched clients, 10 differ. In three an answer does, 403 instead of 200, each time where a location with `watch` leads to one with `refuse`. Most others count one more client, the watched one, or report a hold in detection mode. One event had a different list of downloads; it did not come back when the same configurations ran again, so probably two downloads of about the same second changed places.

# libinjectionrs, patched

A copy of [libinjectionrs](https://github.com/saarw/libinjectionrs) 0.1.1 as published on crates.io, BSD-3-Clause, see [LICENSE](LICENSE). It finds SQL injection and cross-site scripting the way the C library libinjection does.

Results are the same as those of the original; `engine/tests/injection.rs` compares the two. What differs:

- **Work per byte is bounded.** A word is looked up only as far as the longest keyword reaches, and the look-up comes before the search for the end of the word. In the original, text made of short keywords and dots took time that grew with the square of its length or faster. Offered to the original as [pull request 3](https://github.com/saarw/libinjectionrs/pull/3).
- **Attribute and tag names** lose their null bytes once, not again for each of the 300 names they are compared with.
- **Keyword look-up** uses a hash table built at compile time, without allocation. The original searches 9,353 sorted strings.
- **Joining words** such as `UNION ALL` first looks at their first letters and copies nothing on the heap. The original builds and looks up the joined text again each time folding starts over, which for some texts is after every byte.
- Build script, tests and two unused dependencies are left out.

Drop this copy when a release of the original has these changes.

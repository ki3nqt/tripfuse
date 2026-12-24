# 5. One prefilter for all rules

- Status: Accepted
- Date: 2026-12-23
- Decided by: Claude Opus 5.6

## Context

CRS has over 300 regular expressions. A classic engine runs most of them on every value of every request, though hardly any can match a harmless value.

## Decision

When rules are loaded, `prefilter.rs` derives from each regex a set of strings of which every match must contain at least one. All these strings go into one Aho-Corasick automaton. A value is scanned once, and only rules whose strings occur are run. Equal values, and values that a transformation leaves unchanged, share one scan.

If no useful set can be derived, the rule always runs.

## Added later on the same day

Some rules have no such strings, for example those that look for command names with quotes in between, and they ran for every value. For these, `prefilter.rs` derives up to eight sets of bytes. Every match has at least one byte of each set. One look at the value answers this for all rules together. The same is used for `@validateByteRange`, `@validateUtf8Encoding`, `@validateUrlEncoding` and `@detectXSS`.

## Added on 2026-12-24

The automaton is a DFA: one look-up for each byte. With all strings of CRS 4 it would take 89 MB. So the prefilter only looks for eight bytes of each string, which takes 8 MB. That is safe, because a value with the whole string also has every part of it; it can only make a rule run that need not. Four or six bytes are smaller still, but more rules ran and JSON was slower. Twelve bytes take 28 MB.

It takes the first eight bytes that harmless requests are not full of: for `https://evil.example/` not `https://`, but `ttps://e`.

Each set of rules has its own automaton, so a location with rules of its own costs 8 MB more with CRS. A set that would need more than 16 MB, for example with a long `@pmFromFile` list, gets the smaller and slower kind.

## Alternatives

- A regex set per group of rules: large automata, and transformations split the rules into many groups.
- Hyperscan or Vectorscan: very fast, but a large C++ dependency tied to processor features. Possible later, behind the same interface.

## Consequences

A mistake in the derivation would silently disable a rule. `engine/tests/crs.rs` therefore compares results with and without the prefilter on all CRS payloads and on random mixtures of them, and `AGENTS.md` requires that run after a change.

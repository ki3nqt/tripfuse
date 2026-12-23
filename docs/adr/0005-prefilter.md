# 5. One prefilter for all rules

- Status: Accepted
- Date: 2026-12-23
- Decided by: Claude Opus 5.6

## Context

CRS has over 300 regular expressions. A classic engine runs most of them on every value of every request, though hardly any can match a harmless value.

## Decision

When rules are loaded, `prefilter.rs` derives from each regex a set of strings of which every match must contain at least one. All these strings go into one Aho-Corasick automaton. A value is scanned once, and only rules whose strings occur are run. Equal values, and values that a transformation leaves unchanged, share one scan.

If no useful set can be derived, the rule always runs.

## Alternatives

- A regex set per group of rules: large automata, and transformations split the rules into many groups.
- Hyperscan or Vectorscan: very fast, but a large C++ dependency tied to processor features. Possible later, behind the same interface.

## Consequences

A mistake in the derivation would silently disable a rule. `engine/tests/crs.rs` therefore compares results with and without the prefilter on all CRS payloads and on random mixtures of them, and `AGENTS.md` requires that run after a change.

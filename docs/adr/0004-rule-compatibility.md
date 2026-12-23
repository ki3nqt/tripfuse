# 4. Run existing rule sets unchanged

- Status: Accepted
- Date: 2026-12-23
- Decided by: ki3nqt (requirement), Claude Opus 5.6

## Context

The value of an inspection engine is mostly in its rules, and those exist: OWASP CRS in SecLang, and the NAXSI rules.

## Decision

- SecLang and NAXSI rules load from their original files. Both compile to the same internal form.
- Anything not implemented is an error when nginx starts, with file and line. The exception is persistent collections (`initcol`, `ip.*`), which give a warning: CRS uses them only in one optional rule.
- The measure of compatibility is the official CRS regression suite, which has to pass completely. For NAXSI it is agreement with the real module on the same payloads.
- Where ModSecurity 2 and 3 differ, the CRS tests decide.

## Alternatives

A rule language of our own would be cleaner and would start with no rules.

## Consequences

We inherit the oddities of SecLang. Log lines keep the `[id "942100"]` form, so existing log tools work.

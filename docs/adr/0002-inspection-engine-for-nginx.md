# 2. Become a request inspection engine for nginx

- Status: Accepted
- Date: 2026-12-23
- Decided by: ki3nqt

## Context

tripfuse began as a Python controller that reads event logs and applies limited, self-reverting containment. Its weak point is delay: events reach it after the fact. The requirements for the new direction are to cope with post-quantum cryptography and with both hostile and legitimate AI agents, to be fast, stable and secure, and to work with nginx and existing open-source rule sets.

nginx users have two established engines. NAXSI was archived by its original authors in 2023 and is continued by one maintainer in a fork. ModSecurity is maintained by OWASP, but the CRS project advises testing its nginx connector because of historical gaps. Coraza passes the CRS tests and is written in Go, which does not embed well in nginx worker processes.

## Decision

Build a request inspection engine that runs inside nginx. Keep the ideas that made tripfuse different: decoys, several independent signals before acting on behaviour, and holds that expire by themselves.

The Python controller moves to `controller/` and keeps working. It may later consume the events of the module.

## Alternatives

- Contribute to ModSecurity or NAXSI. Worth doing for bugs, but neither can take the engine design in ADR 5 without a rewrite.
- A reverse proxy in front of nginx. Easier to write, but adds a hop and a second TLS and HTTP configuration.

## Consequences

The project now sits in the request path, where a bug can stop a site or let an attack through. Tests against the official CRS suite and a real nginx are therefore part of every change.

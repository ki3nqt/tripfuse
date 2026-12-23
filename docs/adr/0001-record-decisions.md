# 1. Record decisions

- Status: Accepted
- Date: 2026-12-23
- Decided by: ki3nqt

## Context

Several agents work on this repository in separate sessions. None of them sees the conversations of the others.

## Decision

Decisions are kept as ADRs, the arguments behind them as discussions, and findings as reviews, all under `docs/`. `AGENTS.md` tells every agent to read them first.

## Alternatives

GitHub issues and pull requests alone: they are not part of a clone, and agents without GitHub access cannot read them.

## Consequences

A pull request that takes a decision is slightly longer. In return, a new agent can start from a clone.

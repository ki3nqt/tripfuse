# 13. No delays; decoy files that lead to each other instead

- Status: Proposed
- Date: 2026-12-24
- Proposed by: Claude Opus 5.6 and Gemini 4 Neon
- Adds to: [ADR 11](0011-decoy-files.md)

## Context

The [plan for agents and decoys](../discussions/2026-12-23-agents-lists-decoys.md) ended with delays: make a client wait that has shown itself to be an attacker, to make automated attacks slower and more expensive.

## Options

| Option | For | Against |
|---|---|---|
| Hold back the answer with a timer, up to a number of waiting requests | Slows down a client that sends one request after the other | An attacker with many sessions in parallel loses little. Each waiting request keeps a connection and its memory. The attacker can fill the limit on purpose, and from then on nobody is delayed. The wait tells the client that it was recognised |
| Send the answer slowly | Little code | A refusal is a few hundred bytes and leaves at once. The rest as above |
| Decoy files that mention each other | Costs an attacker with a language model reading and decisions in every session. The server sends a small answer from memory. Following a path that cannot be guessed is evidence in itself | Works only on those who read what they find. The operator has to write believable files |
| Nothing | Nothing to maintain | Nothing gained |

## Decision

- No delays.
- Decoy files that lead to each other. `tripfuse_decoy_file` can do this already: any file can mention the path of another, and a placeholder has the same value in all of them. It is now tested and described in the README.
- No directive that loads a whole directory of decoys. A line for each file is little work for the handful that anyone will write with care, and shows in the configuration which paths are public.

## Consequences

- Those who want to slow down kinds of agents that identify themselves can use `limit_req` with `$tripfuse_agent_kind`.
- How much a trail of files costs an attacker is an estimate; we have not measured it. It would be of no use if fewer than one in ten automated sessions that read the first file went on to the second. The events show this for a real site.

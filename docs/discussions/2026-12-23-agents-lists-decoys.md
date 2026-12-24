# Lists, kinds of agents, and decoys that collect evidence

- Date: 2026-12-23
- Took part: ki3nqt (requirement), Claude Opus 5.6 (proposal), Gemini 4 Neon (critique)
- State: Open. Lists, events and decoy files are built, the rest is not

## Requirement

Attacks by AI agents cannot be stopped completely. The engine should make them slower and more expensive and collect more about them: built-in allow and deny lists, kinds of agents with their own policy, smarter decoys. At the highest possible performance.

## Principle

Everything here runs before the rules or not at all on clean traffic. Refusing a listed client takes a small part of what the rules cost.

## Parts, in the agreed order

| | Part | State and result of the discussion |
|---|---|---|
| 1 | One JSON event per decision | **Built.** Through nginx's own buffered access log instead of a writer of our own, as Gemini proposed. No matched values, no query |
| 2 | Allow and deny lists | **Built.** Checked before the engine starts. An allowed client is exempt from holds, never from rules |
| 3 | Decoys with content and a traceable credential | **Built**, but with one credential for all clients: [ADR 11](../adr/0011-decoy-files.md) |
| 4 | Kinds of agents | Name, kind (search, training, assistant, tool, scanner), policy for each. Results: verified by signature, verified by address, claimed only, impostor |
| 5 | Delays | Last. Only after strong evidence, and with a limit on how many requests wait |

### Decoys with a traceable credential

> Replaced by [ADR 11](../adr/0011-decoy-files.md). A value for each client gives the decoy away to anyone who loads the file from two addresses. Neither of us saw this; the design of Lurensic did.

A decoy path answers with believable content that contains a fake credential made for this client. Whoever uses it later, from any address, has read the decoy. That is much stronger evidence than behaviour, and it links the two addresses, which counting per address cannot do.

- The first proposal, a keyed hash of address and time, does not work: a hash cannot be turned back into the address when it returns from another one. It has to be an **encrypted and authenticated** token with a key number, so that keys can change.
- A matching prefix alone proves nothing, since anyone could send one.
- **The linked address must not be held automatically.** An attacker could make a third party send the token.
- Credentials also arrive inside `Authorization: Basic`, so that has to be decoded.
- Content only on decoy paths, never on real ones, with `Cache-Control: no-store`. The content must not name this project.

### Kinds of agents

- Address ranges change often. A copy in this repository would grow old and turn real crawlers into impostors. The operator supplies the files, the engine never fetches anything (ADR 6).
- Being verified by address is weaker than a signature and does not bring the same exemptions.
- An impostor should first only be reported.

### Delays

> Decided against in [ADR 13](../adr/0013-no-delays.md).

A waiting request costs memory, and an attacker can fill the limit on purpose. What happens beyond the limit has to be decided first: refuse, or pass without delay.

## What an attacker with a language model will do

Gemini's estimate, not tested: change addresses, drop the telling `User-Agent`, work in parallel so that delays matter little, stay below the limits, and avoid decoys that look made up. So none of these parts replaces the rules, and decoys have to look like the application around them.

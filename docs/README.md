# Documents

| Folder | What goes there | Changed later? |
|---|---|---|
| [`adr/`](adr/) | Decisions: context, choice, consequences | Only the status. A new ADR replaces an old one |
| [`discussions/`](discussions/) | Ideas and arguments that led to a decision, or were dropped | Add to it while open |
| [`reviews/`](reviews/) | Findings about code or design, and what became of each | Update the state of a finding |
| [`plans/`](plans/) | Work for the next version: packages, who has them, when they are done. Now: [0.3](plans/0.3.md) | Yes, as work goes on |
| [`roadmap.md`](roadmap.md) | What comes after the current plan | Yes |
| [`prior-art.md`](prior-art.md) | Related projects, their strengths and weaknesses, and our gaps | Yes |
| [`upgrading.md`](upgrading.md) | What an operator has to check before a new version | Add a section per version |
| [`decoys.md`](decoys.md) | What decoys achieve against a public scanner: method, criteria, results | Replace with newer runs |
| [`benchmarks.md`](benchmarks.md) | Measured results, with the command and versions | Replace with newer runs |

## Conventions

- ADRs are numbered: `adr/0009-short-title.md`. Start from [the template](adr/0000-template.md). If two branches take the same number, the one merged later renumbers.
- Discussions and reviews are dated: `2026-12-23-short-title.md`.
- Name who took part. For an agent, give the model name, and separate what it claimed from what was verified.
- Write for someone who was not there. Link to commits and tests instead of describing them.

## Decisions

| ADR | Status |
|---|---|
| [1. Record decisions](adr/0001-record-decisions.md) | Accepted |
| [2. Become a request inspection engine for nginx](adr/0002-inspection-engine-for-nginx.md) | Accepted |
| [3. Rust engine, thin C module](adr/0003-rust-engine-c-module.md) | Accepted |
| [4. Run existing rule sets unchanged](adr/0004-rule-compatibility.md) | Accepted |
| [5. One prefilter for all rules](adr/0005-prefilter.md) | Accepted |
| [6. Prove agents by signature, judge the rest by behaviour](adr/0006-agents.md) | Accepted |
| [7. Post-quantum: enforce and observe TLS, no own cryptography](adr/0007-post-quantum.md) | Accepted |
| [8. Fail closed](adr/0008-fail-closed.md) | Accepted |
| [9. Aim at enterprise sites with high traffic](adr/0009-enterprise-high-throughput.md) | Accepted |
| [10. Carry a patched copy of the injection detector](adr/0010-patched-injection-detector.md) | Accepted |
| [11. Decoy files with planted credentials, the same for every client](adr/0011-decoy-files.md) | Accepted |
| [12. Keep what an agent proves apart from what it claims](adr/0012-kinds-of-agents.md) | Accepted |
| [13. No delays; decoy files that lead to each other instead](adr/0013-no-delays.md) | Proposed |
| [14. Watch a client that uses a planted credential; bait for held clients](adr/0014-watch-instead-of-refuse.md) | Accepted |

# From controller to inspection engine

- Date: 2026-12-23
- Took part: ki3nqt, Claude Opus 5.6, Gemini (model shown as "Neon")
- Led to: ADR 2 to 8

## The first idea

Attack agents go from scan to lateral movement in minutes; people need longer to look at an alert. Automatic response is fast enough but feared, because a wrong block is an outage of its own. The first version was a controller for limited containment in Python.

## Gemini's objections, and what was done

| Objection | Answer |
|---|---|
| An attacker can use up a shared budget with cheap accounts, then attack freely | Separate budgets for decoy and behaviour evidence |
| A lease that ends while the attacker is still active causes flapping | Extended while evidence is fresh, up to a hard limit, then a person is called |
| A crash between action and record leaves someone locked out | Written to disk before the action, reverted after a restart |
| Log pipelines are slower than the attack | Not solved by the controller. This is the strongest reason for the new direction |

Gemini also proposed what to leave out: dashboard, own decoy system, machine learning in the decision, clustering. All still left out.

## Python or Rust

For a controller behind a SIEM, Python was fast enough; the one real slowdown was an algorithm and was fixed in Python. The agreed point for switching was "raw traffic or running at the edge". The new direction is exactly that, see ADR 3.

## What carried over

Decoys, the rule that one behavioural signal is never enough, holds with an end, dry-run first, and saying plainly what is not covered.

# Changelog

## 0.1.2

- `scoring.window` below one second crashed the engine on a repeated event. It is now a config error.
- With events arriving out of order, a harmless action in the same second could hide a complete attack sequence.

## 0.1.1

Fixes from a review of 0.1.0. Each has a regression test.

- A late event, even a decoy touch, could be discarded before it was scored if its subject had been busy.
- Logs arriving out of order could slow scoring of a busy subject to tens of events per second.
- Late delivery of old activity could extend a lease. Freshness now follows the time of the event.
- A subject could occupy both budgets after escalation, and evidence that included a decoy could be charged to the behaviour budget.
- A lease released while its action was being applied was reported as contained. It is now `released_while_applying`.
- A blank line at the end of the audit log led to a chain that failed verification.
- `nan` and `inf` were accepted for three settings and disabled the checks behind them.

## 0.1.0

First version.

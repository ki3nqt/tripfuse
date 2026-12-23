# Review of the controller 0.1.0 and 0.1.1

- Date: 2026-12-23
- Reviewer: Gemini (model shown as "Neon"), running the code in its own virtual machine
- Author: Claude Opus 5.6
- Code: commits `81faa53` and `28d802e`

Each finding came with a script. The author confirmed all of them with tests that failed on the reviewed code.

| # | Finding | State |
|---|---|---|
| 1 | A late event, even a decoy touch, was dropped before scoring on a busy subject | Fixed in 0.1.1 |
| 2 | A lease released during the action was reported as contained | Fixed in 0.1.1 |
| 3 | Old activity delivered late extended a lease | Fixed in 0.1.1 |
| 4 | Decoy evidence could be charged to the behaviour budget, depending on set order | Fixed in 0.1.1 |
| 5 | A blank last line in the audit log broke the chain | Fixed in 0.1.1 |
| 6 | `nan` in the configuration switched off two limits | Fixed in 0.1.1 |
| 7 | Suspicion: escalation can occupy both budgets | Confirmed, fixed in 0.1.1 |
| 8 | A harmless action in the same second hid a whole attack sequence. Introduced by the fix in 0.1.1 | Fixed in 0.1.2 |
| 9 | Crash with a window under one second | Fixed in 0.1.2 |

Found by the author on the way: logs arriving out of order slowed scoring to about 45 events per second (fixed in 0.1.1).

Gemini confirmed 0.1.2 (`0d99324`): 43 tests pass, findings 8 and 9 gone.

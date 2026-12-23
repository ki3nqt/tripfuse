# tripfuse controller

**Bounded, self-reverting containment for attacks that move at machine speed.**

An attacker driving AI agents can go from first scan to lateral movement in minutes or less. A human analyst often needs longer than that just to open the ticket. Automatic response closes the gap, but teams hesitate to enable it because a wrong block can cause an outage of its own.

tripfuse is a small controller for that decision. It reads normalised events, and when the evidence is strong it applies a containment step that is limited, logged, and undone automatically unless the attack continues.

> **Status: alpha.** Dry-run is the default. Replay your own logs before you consider enforcing anything.

## Try it

Python 3.11+ on Linux or macOS, no dependencies.

```bash
git clone https://github.com/ki3nqt/tripfuse && cd tripfuse/controller
export PYTHONPATH=src
python3 -m tripfuse replay examples/attack.jsonl
python3 -m unittest discover -s tests
```

`replay` shows what would have happened on a recorded log. It never contains anything.

## How it decides

| Signal | What it measures | Points |
|---|---|---|
| Decoy | A credential, file or host nobody has a reason to touch | 70 for the actor, 40 for the host |
| Tempo | *Different* actions within 10 s: three, or four and more | 20 or 40 |
| Progression | ATT&CK tactics advancing in order within 120 s, three or more | 30 to 50 |

An alert needs 40 points and containment needs 70. So a decoy touch is enough by itself, while tempo or progression alone only alerts. A fast but repetitive job, such as a CI runner, scores nothing. Hosts are never contained on behaviour alone, because shared machines mix many people's activity.

## What keeps it safe

- **Dry-run by default.** Enforcement needs a config setting, a webhook and a secret.
- **Leases.** Containment expires after 15 minutes. Fresh suspicious activity extends it, up to a hard limit of 2 hours, after which it is reverted and `needs_human` is raised.
- **Least intrusive first.** Step-up authentication comes before suspension. The next step needs new evidence after the first one.
- **Separate budgets.** Decoy hits and behavioural hits draw on different limits, so noisy decoy-free activity cannot use up the capacity reserved for strong evidence. Restarting does not refill a budget.
- **Crash safety.** Each lease is written to disk before the action is attempted. After a crash or timeout, anything that may be in force is reverted.
- **Human override.** `tripfuse release` ends a lease and leaves the subject alone for an hour.
- **Audit log.** Records are hash-chained, and `tripfuse verify` finds the first altered line.

## Running it

```bash
export TRIPFUSE_WEBHOOK_SECRET=...   # needed for enforcement
export TRIPFUSE_AUDIT_KEY=...        # optional: makes the audit chain an HMAC
python3 -m tripfuse run --config examples/config.toml --input /var/log/events.jsonl
python3 -m tripfuse leases
python3 -m tripfuse release <lease-id>     # or --all
python3 -m tripfuse verify tripfuse-state/audit.jsonl
```

### Events

One JSON object per line:

```json
{"event_time": "2026-01-10T03:00:14Z", "actor": "j.doe", "host": "db-02", "action": "read_file", "tactic": "collection", "target": "backup-admin.kdbx", "canary": true}
```

`event_time`, `actor`, `host` and `action` are required. `tactic` is an ATT&CK tactic name such as `lateral-movement`; set it only on activity your detections consider relevant. tripfuse does not create decoys. Set `canary` from tools such as OpenCanary or Canarytokens.

### Webhook

tripfuse sends `apply` and `revert` requests, and your receiver translates them for your identity provider, EDR or firewall. The receiver must:

- check `X-Tripfuse-Signature`, the HMAC-SHA256 of the body
- be idempotent; extending a lease sends `apply` again with a later `expires_at`
- answer 2xx only when the change has been made
- expire the containment itself at `expires_at`, in case tripfuse is down

## Known limits

- **Slow attackers.** Someone who spaces actions out and touches no decoy causes an alert at most. Decoys are the answer, so place them well.
- **Log delay.** tripfuse is only as fast as the pipeline feeding it. Events older than 15 minutes are ignored.
- **Trusted input.** Anyone who can write to the event log can trigger containment of someone else. Budgets and the allowlist limit the damage; they do not prevent it.
- **Framing.** An attacker may trick a user into touching a decoy. This is why the first step is mild.
- **Decoy budget.** An attacker holding many accounts can still use it up by touching decoys with each one.
- **Audit truncation.** Removing records from the end is only detectable if you keep the head hash elsewhere (`verify --expect-head`).
- **Restarts.** Scores are kept in memory and the input is followed from its end, so events written while tripfuse is down are missed unless you use `--from-start`.
- **Scale.** One process. In synthetic tests, about 15,000 events per second spread over many subjects, but under 1,000 when they all belong to one very busy subject and arrive out of order. Feed it detections and filtered activity, not raw logs.

## Related projects

[OpenCanary](https://github.com/thinkst/opencanary) provides decoys, [Falco](https://github.com/falcosecurity/falco) provides runtime detections, and [Wazuh](https://github.com/wazuh/wazuh) and [CrowdSec](https://github.com/crowdsecurity/crowdsec) both detect and respond with timed blocks. tripfuse is meant to sit behind tools like these as an independent controller for budgets, extension, escalation and recovery.

## License

Apache-2.0

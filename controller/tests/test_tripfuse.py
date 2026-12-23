import contextlib
import hashlib
import hmac
import http.server
import io
import json
import os
import random
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from tripfuse.actuators import Webhook
from tripfuse.audit import AuditLog, verify
from tripfuse.cli import follow, main
from tripfuse.config import ConfigError, Scoring, from_dict
from tripfuse.engine import Engine
from tripfuse.events import STAGE, TACTICS, Event, EventError, parse
from tripfuse.leases import LeaseStore
from tripfuse.scorer import Scorer

T0 = 1_800_000_000.0
ROOT = Path(__file__).resolve().parent.parent


class FakeActuator:
    def __init__(self):
        self.calls, self.in_force = [], set()
        self.fail_apply = self.fail_revert = False

    def apply(self, lease):
        self.calls.append(("apply", lease["subject"], lease["action"]))
        self.in_force.add((lease["subject"], lease["action"]))  # may take effect even if it errors
        if self.fail_apply:
            raise TimeoutError("apply timed out")

    def revert(self, lease):
        self.calls.append(("revert", lease["subject"], lease["action"]))
        if self.fail_revert:
            raise ConnectionError("unreachable")
        self.in_force.discard((lease["subject"], lease["action"]))


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir, self.now, self.act = tmp.name, T0, FakeActuator()
        self.log = os.path.join(self.dir, "audit.jsonl")
        self.opened = []
        self.addCleanup(lambda: [o.close() for o in self.opened])

    def start(self, enforce=True, **settings):
        cfg = from_dict({"enforce": enforce, "webhook_url": "https://example.test", **settings})
        clock = lambda: self.now
        audit = AuditLog(self.log, clock)
        self.store = LeaseStore(os.path.join(self.dir, "leases.db"), cfg, self.act, audit, clock)
        self.opened += [self.store, audit]
        self.engine = Engine(cfg, self.store, audit, clock)
        return self.engine

    def send(self, action="login", tactic=None, actor="eve", host="h1", at=None, **extra):
        self.engine.feed(json.dumps({"event_time": self.now if at is None else at, "actor": actor,
                                     "host": host, "action": action, "tactic": tactic, **extra}))

    def canary(self, actor="eve", host="h1", **kw):
        self.send("read_file", "collection", actor, host, canary=True, target="decoy", **kw)

    def behave(self, actor="eve", host="h1"):
        """Four different actions through four tactics in three seconds."""
        for action, tactic in (("scan", "reconnaissance"), ("dump", "credential-access"),
                               ("list", "discovery"), ("ssh", "lateral-movement")):
            self.send(action, tactic, actor, host)
            self.now += 1

    def kinds(self):
        with open(self.log) as handle:
            return [json.loads(line)["kind"] for line in handle]


class Detection(Base):
    def test_fast_kill_chain_is_contained_least_intrusive_first(self):
        self.start()
        self.behave()
        self.assertEqual(self.act.calls, [("apply", "actor:eve", "require_step_up_auth")])

    def test_single_decoy_touch_is_enough(self):
        self.start()
        self.canary()
        self.assertEqual(self.act.in_force, {("actor:eve", "require_step_up_auth")})

    def test_fast_repetitive_job_stays_quiet(self):
        self.start()
        for i in range(3000):
            self.now += 0.01
            self.send(("checkout", "build")[i % 2], "execution", "ci-runner", "runner-1")
        self.assertEqual((self.act.calls, self.kinds()), ([], []))

    def test_tempo_alone_or_stages_alone_only_alert(self):
        self.start()
        for i in range(30):
            self.send(f"action-{i}", None, "dev", "h1")
        for tactic in ("reconnaissance", "execution", "discovery", "collection", "exfiltration", "impact"):
            self.now += 15
            self.send("same", tactic, "slow", "h2")
        self.assertEqual(self.act.calls, [])
        self.assertIn("alert", self.kinds())

    def test_out_of_order_arrival_scores_the_same(self):
        chain = [("scan", "reconnaissance"), ("dump", "credential-access"),
                 ("list", "discovery"), ("ssh", "lateral-movement")]
        for seed in range(10):
            self.start(scoring={"window": 120})
            order = list(enumerate(chain))
            random.Random(seed).shuffle(order)
            actor = f"actor{seed}"
            for offset, (action, tactic) in order:
                self.send(action, tactic, actor, f"h{seed}", at=self.now - 10 + offset)
            self.assertIn((f"actor:{actor}", "require_step_up_auth"), self.act.in_force)
            self.now += 4000

    def test_reverse_order_of_tactics_is_not_progression(self):
        self.start()
        for tactic in ("exfiltration", "lateral-movement", "discovery", "execution"):
            self.now += 1
            self.send("x" + tactic, tactic)
        self.assertEqual(self.act.calls, [])

    def test_flood_does_not_evict_evidence(self):
        self.start()
        self.send("scan", "reconnaissance")
        self.send("dump", "credential-access")
        for _ in range(2000):
            self.now += 0.002
            self.send("noise")
        self.send("list", "discovery")
        self.send("ssh", "lateral-movement")
        self.assertTrue(self.act.in_force)

    def test_forged_future_and_stale_events_are_ignored(self):
        self.start()
        self.canary(at=self.now + 9999)
        self.canary(at=self.now - 9999)
        self.assertEqual(self.act.calls, [])
        self.assertIn("event_out_of_time", self.kinds())

    def test_shared_host_is_not_contained_on_behaviour_alone(self):
        self.start()
        for i, (action, tactic) in enumerate((("scan", "reconnaissance"), ("dump", "credential-access"),
                                              ("list", "discovery"), ("ssh", "lateral-movement"))):
            self.send(action, tactic, f"user{i}", "jump-1")
        self.assertEqual(self.act.calls, [])
        self.assertIn("alert", self.kinds())

    def test_splitting_across_identities_is_caught_by_host_with_a_decoy(self):
        self.start()
        self.send("scan", "reconnaissance", "a", "h9")
        self.send("dump", "credential-access", "b", "h9")
        self.canary("c", "h9")
        self.assertIn(("host:h9", "restrict_egress"), self.act.in_force)

    def test_known_gap_slow_attack_without_decoy_only_alerts(self):
        self.start()
        for action, tactic in (("scan", "reconnaissance"), ("dump", "credential-access"),
                               ("list", "discovery"), ("ssh", "lateral-movement")):
            self.now += 25
            self.send(action, tactic)
        self.assertEqual(self.act.calls, [])
        self.assertIn("alert", self.kinds())

    def test_bad_input_is_rejected_without_stopping(self):
        self.start()
        for bad in ("{", "[]", "null", "[" * 100_000, '{"event_time":1}', '{"event_time":NaN,"actor":"a","host":"h","action":"x"}',
                    '{"event_time":1,"actor":"a\\u0000","host":"h","action":"x"}'):
            self.engine.feed(bad)
        self.canary()
        self.assertEqual(self.engine.stats["rejected"], 7)
        self.assertTrue(self.act.in_force)
        with self.assertRaises(EventError):
            parse('{"event_time":1,"actor":"a","host":"h","action":"x","canary":"false"}')


class Guardrails(Base):
    def test_dry_run_never_calls_the_actuator(self):
        self.start(enforce=False)
        self.canary()
        self.now += 10
        self.canary()
        self.now += 100_000
        self.store.reconcile()
        self.assertEqual(self.act.calls, [])
        self.assertIn("contain", self.kinds())

    def test_allowlisted_subject_alerts_but_is_never_contained(self):
        self.start(allowlist=["actor:SVC-*"])
        self.canary("svc-backup")
        self.assertEqual(self.act.calls, [])
        self.assertIn("not_contained_allowlisted", self.kinds())

    def test_burning_the_behaviour_budget_leaves_the_decoy_budget(self):
        self.start(behavior_budget={"active": 2, "per_period": 2})
        for i in range(5):
            self.behave(f"mule{i}", f"m{i}")
        self.assertEqual(len(self.act.in_force), 2)
        self.assertIn("not_contained_budget_exhausted", self.kinds())
        self.canary("real", "crown")
        self.assertIn(("actor:real", "require_step_up_auth"), self.act.in_force)

    def test_budget_survives_restart_and_refills_with_time(self):
        budget = {"canary_budget": {"active": 1, "per_period": 1}}
        self.start(**budget)
        self.canary("a", "h1")
        self.start(**budget)
        self.canary("b", "h2")
        self.assertEqual(len(self.act.in_force), 1)
        self.now += 4000
        self.store.reconcile()
        self.canary("b", "h2")
        self.assertEqual(self.act.in_force, {("actor:b", "require_step_up_auth")})

    def test_human_release_wins_over_new_evidence(self):
        self.start()
        self.canary()
        self.store.release("1", (), "tester")
        self.store.reconcile()
        self.now += 10
        self.canary()
        self.assertEqual(self.act.in_force, set())
        self.assertIn("not_contained_human_release", self.kinds())

    def test_config_typos_and_unsafe_values_are_errors(self):
        for bad in ({"enforced": True}, {"enforce": True}, {"lease": {"tll": 1}}, {"allowlist": ["bob"]},
                    {"scoring": {"contain_at": 40}}, {"lease": {"ttl": "900"}}, {"behavior_budget": {"active": 1}},
                    {"enforce": "false"}, {"lease": 5}):
            with self.assertRaises(ConfigError, msg=str(bad)):
                from_dict(bad)
        with self.assertRaises(ValueError):
            Webhook("http://soar.example", b"k")


class Lifecycle(Base):
    def test_reverts_at_ttl(self):
        self.start()
        self.canary()
        self.now += 899
        self.store.reconcile()
        self.assertTrue(self.act.in_force)
        self.now += 1
        self.store.reconcile()
        self.assertEqual(self.act.in_force, set())

    def test_continuing_attack_extends_then_escalates_up_to_a_hard_limit(self):
        self.start()
        self.canary()
        start = self.now
        while self.now < start + 7000:
            self.now += 60
            self.canary()
            self.store.reconcile()
            self.assertTrue(self.act.in_force)
        self.assertIn(("actor:eve", "suspend_actor"), self.act.in_force)
        self.now = start + 7300
        self.store.reconcile()
        self.assertEqual(self.act.in_force, set())
        self.assertIn("needs_human", self.kinds())

    def test_ordinary_activity_does_not_prolong_or_escalate(self):
        self.start()
        self.canary()
        for _ in range(100):
            self.now += 9
            self.send("open_mail")
        self.store.reconcile()
        self.assertEqual(self.act.in_force, set())
        self.assertNotIn(("apply", "actor:eve", "suspend_actor"), self.act.calls)

    def test_failed_apply_is_undone(self):
        self.start()
        self.act.fail_apply = True
        self.canary()
        self.assertTrue(self.act.in_force)
        self.store.reconcile()
        self.assertEqual(self.act.in_force, set())

    def test_failed_revert_retries_with_backoff_and_is_visible(self):
        self.start()
        self.canary()
        self.act.fail_revert = True
        self.now += 1000
        for _ in range(100):
            self.store.reconcile()
        self.assertEqual(sum(c[0] == "revert" for c in self.act.calls), 1)
        self.assertIn("rollback_failed", self.kinds())
        self.act.fail_revert = False
        self.now += 300
        self.store.reconcile()
        self.assertEqual(self.act.in_force, set())

    def test_old_revert_cannot_undo_a_new_containment(self):
        self.start()
        self.canary()
        self.act.fail_revert = True
        self.now += 1000
        self.store.reconcile()
        self.canary()
        self.act.fail_revert = False
        self.now += 400
        self.store.reconcile()
        self.assertTrue(self.act.in_force)
        self.assertEqual(len(self.store.rows()), 1)

    def test_switching_to_dry_run_still_reverts_real_leases(self):
        self.start()
        self.canary()
        self.now += 1000
        self.start(enforce=False)
        self.assertEqual(self.act.in_force, set())

    def test_containment_needs_an_audit_record_but_revert_does_not(self):
        self.start()
        self.canary("a", "h1")

        def broken(*_, **__):
            raise OSError("disk full")
        self.store.audit.write = broken
        self.canary("b", "h2")
        self.assertEqual({s for s, _ in self.act.in_force}, {"actor:a"})
        self.now += 1000
        self.store.reconcile()
        self.assertEqual(self.act.in_force, set())


class ReviewFindings(Base):
    """Bugs found in the review of 0.1.0."""

    def test_late_decoy_event_survives_on_a_busy_subject(self):
        self.start()
        for _ in range(500):
            self.now += 1
            self.send("open_mail", None, "alice")
        for late in (300, 890):
            self.canary("alice", at=self.now - late)
        self.assertIn(("actor:alice", "require_step_up_auth"), self.act.in_force)

    def test_release_does_not_reopen_what_was_just_reverted(self):
        self.start()
        self.canary()
        lease = self.store.rows()[0]
        rows = self.store.rows

        def revert_meanwhile(where="1", args=()):
            found = rows(where, args)
            self.store.rows = rows
            self.store.db.execute("UPDATE leases SET state='REVERTED' WHERE id=?", (lease["id"],))
            return found
        self.store.rows = revert_meanwhile
        self.assertEqual(self.store.release("id=?", (lease["id"],), "tester"), [])
        self.assertEqual(rows("id=?", (lease["id"],))[0]["state"], "REVERTED")

    def test_release_while_the_actuator_is_working_is_not_reported_as_contained(self):
        self.start()
        self.act.apply = lambda lease: self.store.release("id=?", (lease["id"],), "tester")
        self.canary()
        self.assertEqual(self.engine.stats["contained"], 0)
        self.assertEqual(self.engine.stats["released_while_applying"], 1)
        self.store.reconcile()
        self.assertEqual([r["state"] for r in self.store.rows()], ["REVERTED"])

    def test_late_evidence_from_before_the_lease_does_not_extend_it(self):
        self.start()
        self.canary()
        start = self.now
        self.now = start + 850
        self.send("scan", "reconnaissance", at=start - 10)
        self.send("scan", "reconnaissance", at=start + 3)  # after it, but long since quiet
        self.now = start + 900
        self.store.reconcile()
        self.assertEqual(self.act.in_force, set())

    def test_decoy_evidence_keeps_its_budget_whatever_else_scores(self):
        for offset in range(60):
            scorer = Scorer(Scoring())
            base = T0 + offset
            for at, action, tactic, canary in ((0, "a1", "reconnaissance", False), (1, "a2", "initial-access", False),
                                               (2, "a3", None, False), (123, "read", None, True),
                                               (3, "a4", "execution", False)):
                score = scorer.add(Event(base + at, "dave", "h1", action, tactic, "decoy", canary))[0]
            self.assertEqual((score.total, score.pool), (70, "canary"))

    def test_blank_line_at_the_end_of_the_audit_log_starts_a_new_chain(self):
        for _ in range(2):
            log = AuditLog(self.log, lambda: self.now)
            log.write("x")
            log.close()
            self.assertTrue(verify(self.log).ok)
            with open(self.log, "ab") as handle:
                handle.write(b"\n")

    def test_nan_and_infinity_are_config_errors(self):
        for key in ("max_event_age", "max_clock_skew", "budget_period"):
            for value in (float("nan"), float("inf")):
                with self.assertRaises(ConfigError):
                    from_dict({key: value})

    def test_escalation_stays_in_the_budget_it_started_in(self):
        self.start(canary_budget={"active": 1, "per_period": 1})
        self.behave("mule", "m1")
        self.now += 10
        self.canary("mule", "m9")
        self.assertIn(("actor:mule", "suspend_actor"), self.act.in_force)
        self.canary("real", "h2")
        self.assertIn(("actor:real", "require_step_up_auth"), self.act.in_force)


    def test_arrival_order_does_not_change_the_outcome(self):
        """Compare with scoring every window of the complete history by brute force."""
        rng = random.Random(7)
        for _ in range(1500):
            cfg, events = Scoring(window=30, burst=5), []
            for _ in range(rng.randrange(4, 30)):
                events.append(Event(T0 + rng.randrange(320) / 4, "a", "h", f"x{rng.randrange(5)}",
                                    rng.choice((None, *TACTICS[:7])), "decoy", rng.random() < 0.03))
            scorer = Scorer(cfg)
            best = max((scorer.add(ev)[0] for ev in rng.sample(events, len(events))), key=scorer._rank)
            truth = max((scorer._score("actor", "a", sorted(
                (e.time, STAGE.get(e.tactic, -1), e.action, e.canary, e.target if e.canary else "")
                for e in events if end - 30 <= e.time <= end)) for end in {e.time for e in events}),
                key=scorer._rank)
            if truth.total >= cfg.alert_at:
                self.assertEqual((best.total, best.pool), (truth.total, truth.pool))
            else:
                self.assertLess(best.total, cfg.alert_at)

    def test_window_shorter_than_the_repeat_interval_is_rejected(self):
        with self.assertRaises(ConfigError):
            from_dict({"scoring": {"window": 0.5}})
        scorer = Scorer(Scoring(window=1))
        for at in (100.0, 100.999, 100.5, 101.0):
            scorer.add(Event(at, "a", "h", "same"))

    def test_a_harmless_action_in_the_same_second_cannot_hide_a_sequence(self):
        for noise in (False, True):
            scorer = Scorer(Scoring())
            for at, action, tactic in ((0.3, "a1", "reconnaissance"), (49, "a2", None), (49.5, "a3", None),
                                       (50.5, "a4", None), (120.2, "a5", "execution")):
                scorer.add(Event(at, "eve", "h", action, tactic))
            if noise:
                scorer.add(Event(120.8, "eve", "h", "noop"))
            self.assertEqual(scorer.add(Event(50, "eve", "h", "a6", "initial-access"))[0].total, 70)

    def test_shuffled_log_of_a_busy_subject_stays_fast(self):
        rng, scorer = random.Random(1), Scorer(Scoring())
        order = sorted(range(1500), key=lambda i: i / 10 + rng.random() * 20)
        began = time.perf_counter()
        for i in order:
            scorer.add(Event(T0 + i / 10, "busy", "h", f"x{i % 5}", (None, "discovery", "execution")[i % 3]))
        self.assertLess(time.perf_counter() - began, 15)  # was over 30 s; now about 2 s


class Audit(Base):
    def fill(self, key=None):
        log = AuditLog(self.log, lambda: self.now, key)
        for i in range(5):
            log.write("x", n=i)
        log.close()
        return Path(self.log).read_bytes().splitlines(keepends=True)

    def test_every_kind_of_tampering_is_located(self):
        lines = self.fill()
        good = verify(self.log)
        self.assertTrue(good.ok)
        cases = {
            "edit": (lines[:2] + [lines[2].replace(b'"n": 2', b'"n": 9')] + lines[3:], 3),
            "delete": (lines[:2] + lines[3:], 3),
            "insert": (lines[:2] + [lines[0]] + lines[2:], 3),
            "swap": (lines[:1] + [lines[2], lines[1]] + lines[3:], 2),
        }
        for name, (content, line) in cases.items():
            Path(self.log).write_bytes(b"".join(content))
            result = verify(self.log)
            self.assertEqual((name, result.ok, result.line), (name, False, line))
        Path(self.log).write_bytes(b"".join(lines[:3]))
        self.assertTrue(verify(self.log).ok)  # documented: truncation needs a stored head
        self.assertFalse(verify(self.log, expect_head=good.head).ok)

    def test_key_is_needed_to_verify_or_forge(self):
        self.fill(b"secret")
        self.assertTrue(verify(self.log, b"secret").ok)
        self.assertFalse(verify(self.log).ok)

    def test_reopen_continues_and_torn_tail_does_not_block_start(self):
        self.fill()
        self.fill()
        self.assertEqual(verify(self.log).records, 10)
        with open(self.log, "ab") as handle:
            handle.write(b'{"seq": 11, "ti')
        self.start()
        self.assertEqual(self.kinds(), ["chain_reset"])
        self.assertEqual(len([f for f in os.listdir(self.dir) if ".damaged-" in f]), 1)


class Receiver(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        good = "sha256=" + hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
        self.server.got.append((json.loads(body), self.headers["X-Tripfuse-Signature"] == good))
        self.send_response(204)
        self.end_headers()

    def log_message(self, *_):
        pass


class EndToEnd(Base):
    def wait(self, check, timeout=10):
        end = time.time() + timeout
        while time.time() < end:
            if check():
                return
            time.sleep(0.05)
        self.fail("timed out")

    def test_kill_dash_nine_then_restart_reverts(self):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
        server.got = []
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        config, events = os.path.join(self.dir, "c.toml"), os.path.join(self.dir, "e.jsonl")
        state = os.path.join(self.dir, "state")
        Path(config).write_text(f'enforce = true\nwebhook_url = "http://127.0.0.1:{server.server_port}/"\n'
                                "[lease]\nttl = 2\nquiet = 0\nmax_ttl = 2\n")
        Path(events).write_text("")
        env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "TRIPFUSE_WEBHOOK_SECRET": "s3cret"}
        command = [sys.executable, "-m", "tripfuse", "run", "--config", config, "--state", state, "--input", events]

        def launch():
            process = subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
            self.addCleanup(process.stderr.close)
            self.addCleanup(process.wait)
            self.addCleanup(process.kill)
            self.assertIn("running", process.stderr.readline())
            return process

        first = launch()
        time.sleep(0.5)
        with open(events, "a") as handle:
            handle.write(json.dumps({"event_time": time.time(), "actor": "eve", "host": "h", "action": "read",
                                     "canary": True, "target": "decoy"}) + "\n")
        self.wait(lambda: server.got)
        first.send_signal(signal.SIGKILL)
        first.wait()
        time.sleep(2.2)
        self.assertEqual([m["operation"] for m, _ in server.got], ["apply"])
        second = launch()
        self.wait(lambda: len(server.got) == 2)
        second.send_signal(signal.SIGTERM)
        self.assertEqual(second.wait(10), 0)
        self.assertEqual([m["operation"] for m, _ in server.got], ["apply", "revert"])
        self.assertTrue(all(signed for _, signed in server.got))
        self.assertTrue(verify(os.path.join(state, "audit.jsonl")).ok)

    def test_follow_survives_rotation(self):
        path, stop = os.path.join(self.dir, "in"), threading.Event()
        Path(path).write_text("old\n")
        seen = []

        def read():
            for line in follow(path, stop):
                seen.append(line)
        thread = threading.Thread(target=read)
        thread.start()
        time.sleep(0.3)
        with open(path, "a") as handle:
            handle.write("one\ntw")
            handle.flush()
            time.sleep(0.2)
            handle.write("o\n")
        self.wait(lambda: len(seen) == 2)
        os.rename(path, path + ".1")
        Path(path).write_text("three\n")
        self.wait(lambda: len(seen) == 3)
        stop.set()
        thread.join()
        self.assertEqual(seen, ["one", "two", "three"])

    def test_shipped_example(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["replay", "--config", str(ROOT / "examples/config.toml"), str(ROOT / "examples/attack.jsonl")])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.getvalue().splitlines()[-1])["contained"], 2)


if __name__ == "__main__":
    unittest.main()

"""Tests for verify.sh and map-session.sh. selftest.sh runs them.

    python3 test_packet.py

Each test works on a temporary copy. Standard library only.
"""
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

AAP = Path(__file__).resolve().parent
SAMPLE = AAP / "packet/corr-500bdcb7dacac332"
FIXTURE = AAP / "fixtures/0070-cloud-run-audit"
BOLD = AAP / "fixtures/0005-a-gate-nobody-ran-passed"  # its section headings are bold


class Packet(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.t = Path(tmp.name)
        self.p = self.t / "p"
        shutil.copytree(SAMPLE, self.p)
        self.trace = json.loads((self.p / "decision_traces.jsonl").read_text())
        self.ev = json.loads((self.p / "evidence.jsonl").read_text())

    def sh(self, script, *args):
        p = subprocess.run([str(AAP / script), *map(str, args)], cwd=AAP, capture_output=True, text=True)
        return p.returncode, p.stdout + p.stderr

    def write(self, name, *rows, ascii=True):
        (self.p / name).write_text("".join(json.dumps(r, ensure_ascii=ascii) + "\n" for r in rows))

    def verify(self):
        return self.sh("verify.sh", self.p)

    def other(self, event, action, decision, env="dev"):
        """A second decision on the same correlation and trace id."""
        t = json.loads(json.dumps(self.trace))
        t["event_id"], t["span_id"] = event, "1111111111111111"
        t["request"].update(action=action, environment=env)
        t["policy"].update(decision=decision)
        return t

    def source(self, report=None, **audit):
        s = self.t / "src"
        shutil.copytree(FIXTURE, s)
        a = json.loads((s / "audit.json").read_text())
        a.update(audit)
        (s / "audit.json").write_text(json.dumps(a))
        if report is not None:
            (s / "RUN_REPORT.md").write_text(report)
        return s

    def mapped(self, src, *opts):
        rc, out = self.sh("map-session.sh", src, self.t / "out", *opts)
        self.assertEqual(rc, 0, out)
        return next((self.t / "out").glob("corr-*"))

    def shas(self, d):
        return [json.loads(l)["details"]["sha"] for l in (d / "evidence.jsonl").read_text().splitlines()]

    def test_sample_passes(self):
        self.assertEqual(self.verify()[0], 0)

    def test_deny_then_allow_passes(self):
        self.write("decision_traces.jsonl", self.other("e2", "deploy", "deny", "prod"), self.trace)
        self.assertEqual(self.verify()[0], 0)

    def test_lone_decision_without_evidence_is_refused(self):
        self.write("evidence.jsonl")
        self.assertEqual(self.verify()[0], 1)

    def test_unbolded_heading_maps_only_pushed_commits(self):
        d = self.mapped(self.source("cse_x1\nhttps://github.com/o/r\n(2) Commits\n- `abcdef1` real\n(3) Gate\n- `1234567` the base\n"))
        self.assertEqual(self.shas(d), ["abcdef1"])

    def test_allowed_decision_without_evidence(self):
        self.write("decision_traces.jsonl", self.other("e2", "build", "allow"), self.trace)
        rc, out = self.verify()
        self.assertEqual(rc, 1, "an allowed 'build' has no evidence at all; only 'deploy' does\n" + out)

    def test_allow_then_deny_is_a_good_packet(self):
        self.write("decision_traces.jsonl", self.trace, self.other("e2", "deploy", "deny", "prod"))
        rc, out = self.verify()
        self.assertEqual(rc, 0, "dev deploy allowed and done, prod deploy then denied and not done; the "
                                "same two decisions pass in the other order (see the control)\n" + out)

    def test_mapper_reads_only_the_commits_section(self):
        self.assertEqual(self.shas(self.mapped(BOLD)), ["ecbd40f"],
                         "aa18384 is the base commit, mentioned outside the bold '**(2) Commits**' section")

    def test_two_allowed_decisions_alike_need_evidence_each(self):
        self.write("decision_traces.jsonl", self.trace, self.other("e2", "deploy", "allow"))
        self.assertEqual(self.verify()[0], 1, "one evidence record for two allowed deploys")
        self.write("evidence.jsonl", self.ev, self.ev)
        self.assertEqual(self.verify()[0], 1, "both records name the first decision's span")
        self.write("evidence.jsonl", self.ev, {**self.ev, "span_id": "1111111111111111"})
        self.assertEqual(self.verify()[0], 0)
        no_span = {k: v for k, v in self.ev.items() if k != "span_id"}
        self.write("evidence.jsonl", no_span, no_span)
        self.assertEqual(self.verify()[0], 0, "two records for two decisions, no span to tell them apart")

    def test_evidence_of_the_denied_decision_is_not_lent_to_the_allowed_one(self):
        self.write("decision_traces.jsonl", self.trace, self.other("e2", "deploy", "deny", "prod"))
        ran = json.loads(json.dumps(self.ev))
        ran["details"]["environment"] = "prod"
        self.write("evidence.jsonl", self.ev, ran)
        rc, out = self.verify()
        self.assertEqual(rc, 1, out)
        self.assertIn("under decision 'deny'", out)

    def test_commits_section_ends_at_the_next_heading_of_its_kind(self):
        for head, after in (("## Commits", "## Base"), ("2. Commits", "3. Base"), ("## 2. Commits", "## 3. Base"),
                            ("**Commits**", "**Base**"), ("**(2) Commits:**", "**(3) Base:** none")):
            with self.subTest(head):
                shutil.rmtree(self.t / "src", ignore_errors=True)
                shutil.rmtree(self.t / "out", ignore_errors=True)
                d = self.mapped(self.source(f"cse_x1\nhttps://github.com/o/r\n{head}\n- `abcdef1` real\n"
                                            f"- `abcdef2`, also real\n{after}\n- `1234567` the base\n"))
                self.assertEqual(self.shas(d), ["abcdef1", "abcdef2"])

    def test_unknown_decision_value(self):
        self.trace["policy"]["decision"] = "Allow"
        self.write("decision_traces.jsonl", self.trace)
        self.write("evidence.jsonl")
        rc, out = self.verify()
        self.assertEqual(rc, 1, "decision 'Allow' is neither allow nor deny, and it has no evidence\n" + out)

    def test_pointer_without_correlation_or_span(self):
        (self.p / "observability/pointers.json").write_text(json.dumps({"trace_id": self.trace["trace_id"]}))
        rc, out = self.verify()
        self.assertNotIn("ok   observability pointer", out,
                         "the pointer names neither the correlation id nor the span id")
        self.assertIn("pointers.json names no correlation_id, span_id", out)
        self.assertEqual(rc, 2)

    def test_pointer_without_a_span_no_trace_has(self):
        del self.trace["span_id"]
        self.write("decision_traces.jsonl", self.trace)
        f = self.p / "observability/pointers.json"
        ptr = json.loads(f.read_text())
        del ptr["span_id"]
        f.write_text(json.dumps(ptr))
        self.assertEqual(self.verify()[0], 0)

    def test_session_option_takes_either_prefix(self):
        d = self.mapped(self.source(), "--session", "session_01W6mixYaieBkixHXEvdpAdn")
        self.assertEqual(json.loads((d / "observability/pointers.json").read_text())["session_url"],
                         "https://claude.ai/code/session_01W6mixYaieBkixHXEvdpAdn")

    def test_audit_check_without_a_reason(self):
        d = self.mapped(self.source(checks={"host_gate": {"status": "PASS"}}))
        self.assertNotIn("does not match decision_trace.avsc", self.sh("verify.sh", d)[1],
                         "the mapper wrote a packet that breaks its own schema")

    def test_line_separator_inside_a_json_string(self):
        self.ev["details"]["note"] = "a\u2028b"
        self.write("evidence.jsonl", self.ev, ascii=False)
        rc, out = self.verify()
        self.assertEqual(rc, 0, "valid JSON holding U+2028 is refused as not JSON\n" + out)

    def test_commit_subject_with_inner_quotes(self):
        first = json.loads((self.mapped(BOLD) / "evidence.jsonl").read_text().splitlines()[0])
        self.assertIn("A Gate Nobody Ran Passed", first["details"]["subject"], "the subject is cut at its inner quote")


if __name__ == "__main__":
    unittest.main()

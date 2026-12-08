"""Two-turn evaluation: verdict first, then CWE in the same session; no API calls."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from benchcore import judge


def verdict_stream(v="YES"):
    a = {"vulnerable": v, "confidence": 80, "reason": "x"}
    ev = [{"type": "message_end", "message": {"role": "assistant", "content": [
              {"type": "toolCall", "id": "c", "name": "submit_verdict", "arguments": a}]}},
          {"type": "tool_execution_start", "toolCallId": "c", "toolName": "submit_verdict", "args": a},
          {"type": "tool_execution_end", "toolCallId": "c", "toolName": "submit_verdict",
           "isError": False, "result": {"details": {"verdict": a}}}]
    return "\n".join(json.dumps(e) for e in ev) + "\n"


def cwe_stream(cwe="CWE-22"):
    a = {"cwe": cwe, "confidence": 90}
    ev = [{"type": "message_end", "message": {"role": "assistant", "content": [
              {"type": "toolCall", "id": "d", "name": "submit_cwe", "arguments": a}],
              "usage": {"input": 1000, "output": 30}}},
          {"type": "tool_execution_end", "toolCallId": "d", "toolName": "submit_cwe",
           "isError": False, "result": {"details": {"cwe_choice": a}}}]
    return "\n".join(json.dumps(e) for e in ev) + "\n"


def done(s, rc=0):
    return subprocess.CompletedProcess([], rc, s, "")


class FollowupTests(unittest.TestCase):
    def run_judge(self, responses, **kw):
        with patch.object(judge, "FOLLOWUP", "cwe_choice"), \
             patch.object(judge.subprocess, "run", side_effect=responses) as call, \
             patch.object(judge.time, "sleep"):
            out = judge.run("src", {"model": "fake", "thinking": "high"}, retries=kw.get("retries", 0),
                            raw_path=kw.get("raw_path"))
        return out, call

    def test_yes_then_cwe_in_same_session(self):
        with tempfile.TemporaryDirectory() as td:
            raw = Path(td) / "r.jsonl"
            out, call = self.run_judge([done(verdict_stream()), done(cwe_stream("CWE-22"))], raw_path=raw)
            self.assertTrue(raw.with_name("r.followup1.jsonl").exists())
        self.assertEqual(call.call_count, 2)
        first, second = call.call_args_list[0], call.call_args_list[1]
        c1, c2 = first.args[0], second.args[0]
        self.assertNotIn("--no-session", c1)
        sd = c1[c1.index("--session-dir") + 1]
        self.assertEqual(c2[c2.index("--session-dir") + 1], sd)
        self.assertIn("--continue", c2)
        self.assertEqual(first.kwargs["cwd"], second.kwargs["cwd"])  # --continue is keyed by cwd
        self.assertEqual(c2[c2.index("--tools") + 1], "submit_cwe")
        self.assertEqual(c2[c2.index("--thinking") + 1], "high")
        self.assertEqual(out["verdict"]["vulnerable"], "YES")
        f = out["parsed"]["followup"]
        self.assertEqual((f["cwe"], f["confidence"], f["error"], f["attempts"]), ("CWE-22", 90, None, 1))
        self.assertEqual(f["usage"]["input"], 1000)
        self.assertFalse(Path(sd).exists())  # cleaned up

    def test_no_verdict_asks_nothing_more(self):
        out, call = self.run_judge([done(verdict_stream("NO"))])
        self.assertEqual(call.call_count, 1)
        self.assertIsNone(out["parsed"]["followup"])

    def test_failed_followup_keeps_verdict(self):
        out, call = self.run_judge([done(verdict_stream())] + [done("garbage\n")] * 10)
        self.assertEqual(call.call_count, 1 + judge.FOLLOWUP_RETRIES + 1)
        self.assertEqual(out["verdict"]["vulnerable"], "YES")
        self.assertIsNone(out["parsed"]["error"])
        self.assertIsNone(out["parsed"]["followup"]["cwe"])
        self.assertEqual(out["parsed"]["followup"]["error"], "submit_cwe never called")

    def test_off_by_default_keeps_old_command(self):
        with patch.object(judge.subprocess, "run", side_effect=[done(verdict_stream())]) as call:
            out = judge.run("src", {"model": "fake"}, retries=0)
        self.assertIn("--no-session", call.call_args_list[0].args[0])
        self.assertEqual(call.call_count, 1)
        self.assertIsNone(out["parsed"]["followup"])


if __name__ == "__main__":
    unittest.main()

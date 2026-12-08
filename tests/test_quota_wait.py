"""429 usage limits must not use up retries; no API calls."""
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from benchcore import judge


def quota_stream(code):
    msg = {"role": "assistant", "content": [], "stopReason": "error",
           "errorMessage": f'429: {{"code":"{code}","message":"Usage limit reached for 5 hour."}}'}
    return json.dumps({"type": "message_end", "message": msg}) + "\n"


def good_stream():
    args = {"vulnerable": "NO", "confidence": 80, "reason": "x"}
    ev = [{"type": "message_end", "message": {"role": "assistant", "content": [
              {"type": "toolCall", "id": "c", "name": "submit_verdict", "arguments": args}]}},
          {"type": "tool_execution_start", "toolCallId": "c", "toolName": "submit_verdict", "args": args},
          {"type": "tool_execution_end", "toolCallId": "c", "toolName": "submit_verdict",
           "isError": False, "result": {"details": {"verdict": args}}}]
    return "\n".join(json.dumps(e) for e in ev) + "\n"


def done(s):
    return subprocess.CompletedProcess([], 0, s, "")


class QuotaTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {"BENCH_QUOTA_WAIT_STEP": "300", "BENCH_QUOTA_WAIT_MAX": "1200"})
        self.env.start()

    def tearDown(self):
        self.env.stop()

    def test_code_parsing(self):
        self.assertEqual(judge.quota_code('429: {"code":"1308","message":"x"}'), "1308")
        self.assertIsNone(judge.quota_code("pi exited with status 1: boom"))
        self.assertIsNone(judge.quota_code(None))

    def test_5h_limit_waits_without_using_retries(self):
        seq = [done(quota_stream("1308"))] * 3 + [done(good_stream())]
        with tempfile.TemporaryDirectory() as td:
            raw = Path(td) / "r.jsonl"
            with patch.object(judge.subprocess, "run", side_effect=seq) as call, \
                 patch.object(judge.time, "sleep") as sl:
                out = judge.run("src", {"model": "fake"}, retries=0, raw_path=raw)
            self.assertEqual(call.call_count, 4)
            self.assertIsNone(out["parsed"]["error"])
            self.assertEqual(out["verdict"]["vulnerable"], "NO")
            self.assertEqual(out["parsed"]["attempts"], 1)
            self.assertEqual(out["parsed"]["calls"], 4)
            self.assertEqual(out["parsed"]["quota_waited"], 900)
            self.assertEqual([c.args[0] for c in sl.call_args_list], [300, 300, 300])
            self.assertTrue(raw.with_name("r.attempt4.jsonl").exists())

    def test_wait_is_capped_then_retries_resume(self):
        seq = [done(quota_stream("1308"))] * 20
        with patch.object(judge.subprocess, "run", side_effect=seq) as call, patch.object(judge.time, "sleep"):
            out = judge.run("src", {"model": "fake"}, retries=2)
        # 4 waits (1200/300) + 3 counted attempts
        self.assertEqual(call.call_count, 7)
        self.assertEqual(out["parsed"]["error_type"], "quota")
        self.assertEqual(out["parsed"]["attempts"], 3)

    def test_weekly_and_balance_stop_immediately(self):
        for code in ("1310", "1113"):
            with patch.object(judge.subprocess, "run", side_effect=[done(quota_stream(code))] * 5) as call, \
                 patch.object(judge.time, "sleep") as sl:
                out = judge.run("src", {"model": "fake"}, retries=10)
            self.assertEqual(call.call_count, 1)
            sl.assert_not_called()
            self.assertEqual(out["parsed"]["error_type"], "quota")

    def test_ordinary_errors_keep_old_retry_behaviour(self):
        seq = [done("not json\n")] * 3
        with patch.object(judge.subprocess, "run", side_effect=seq) as call, patch.object(judge.time, "sleep") as sl:
            out = judge.run("src", {"model": "fake"}, retries=2)
        self.assertEqual(call.call_count, 3)
        self.assertEqual([c.args[0] for c in sl.call_args_list], [2, 4])
        self.assertEqual(out["parsed"]["quota_waited"], 0)


if __name__ == "__main__":
    unittest.main()

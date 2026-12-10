"""run_shell path (execution arm): tool-set validation and event parsing."""
import json
import unittest

import test_pipeline
from benchcore import judge


class ExecToolTests(unittest.TestCase):
    def test_exec_tool_set_allowed(self):
        self.assertEqual(judge.effective_tools(["submit_verdict", "run_shell"]), ["submit_verdict", "run_shell"])
        with self.assertRaises(ValueError):
            judge.effective_tools(["run_shell"])
        with self.assertRaises(ValueError):
            judge.effective_tools(["submit_verdict", "run_shell", "check_assignment"])

    def test_exec_calls_are_counted_not_flagged(self):
        events = []
        for i, cmd in enumerate(("gcc code.c -o a", "./a 00")):
            events += [
                {"type": "tool_execution_start", "toolName": "run_shell", "toolCallId": f"x{i}", "args": {"command": cmd}},
                {"type": "tool_execution_end", "toolCallId": f"x{i}", "toolName": "run_shell", "isError": False,
                 "result": {"content": [{"type": "text", "text": "\n[exit 0]"}]}},
            ]
        stream = "\n".join(json.dumps(e) for e in events)
        stream += "\n" + test_pipeline.tool_stream({"vulnerable": "YES", "confidence": 90, "reason": "r"})
        parsed = judge.parse_json_stream(stream)
        self.assertIsNone(parsed["verdict_error"])
        self.assertEqual(parsed["verdict"]["vulnerable"], "YES")
        self.assertEqual(parsed["exec_calls"], 2)
        self.assertEqual(parsed["check_calls"], 0)
        self.assertEqual(parsed["tool_calls"], 3)

    def test_plain_runs_report_zero_exec_calls(self):
        parsed = judge.parse_json_stream(test_pipeline.tool_stream({"vulnerable": "NO", "confidence": 50, "reason": "r"}))
        self.assertEqual(parsed["exec_calls"], 0)


if __name__ == "__main__":
    unittest.main()

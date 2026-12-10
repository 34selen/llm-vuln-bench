"""Ask one judge (pi + model + system prompt) whether a source file is vulnerable.

A judge is a dict: {"model": "zai/glm-5.3", "thinking": "medium", "prompt": "prompts/system.md"}.
Only a successful submit_verdict tool call is accepted as a prediction.
"""
from __future__ import annotations

import json
import os
import random
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
USER_TPL = ROOT / "prompts" / "user.md"
VERDICT_TOOL = "submit_verdict"
CHECK_TOOL = "check_assignment"
# Sandboxed shell (docker, no network) for the execution arm: the judge may compile and run the code.
EXEC_TOOL = "run_shell"
ALL_TOOLS = [VERDICT_TOOL, CHECK_TOOL, EXEC_TOOL]
VERDICT_EXTENSION = Path(__file__).with_name("submit_verdict.ts")
VERDICT_SCHEMA_NAME = os.environ.get("BENCH_VERDICT_SCHEMA") or "verdict.schema.json"
if VERDICT_SCHEMA_NAME not in ("verdict.schema.json", "verdict_choice.schema.json", "verdict_only.schema.json"):
    raise SystemExit(f"unknown BENCH_VERDICT_SCHEMA: {VERDICT_SCHEMA_NAME}")
VERDICT_SCHEMA = json.loads(Path(__file__).with_name(VERDICT_SCHEMA_NAME).read_text())
# Two-turn evaluation: after a YES verdict, continue the same pi session and ask
# for the CWE from a fixed list.  The verdict is final before the question is asked.
FOLLOWUP = os.environ.get("BENCH_FOLLOWUP") or ""
if FOLLOWUP not in ("", "cwe_choice"):
    raise SystemExit(f"unknown BENCH_FOLLOWUP: {FOLLOWUP}")
FOLLOWUP_TOOL = "submit_cwe"
FOLLOWUP_EXTENSION = Path(__file__).with_name("submit_cwe.ts")
FOLLOWUP_PROMPT = ("Your verdict has been recorded and will not change. "
                   "Which CWE best describes the vulnerability you reported? "
                   "Call submit_cwe once with the closest entry from its fixed list.")
FOLLOWUP_RETRIES = 3


def effective_tools(requested: list[str] | None = None) -> list[str]:
    """Keep the evaluation tool set limited to verdict submission, optionally
    with the mechanical gate checker (used by the verification-loop record)."""
    if requested is None:
        return [VERDICT_TOOL]
    allowed = [
        [VERDICT_TOOL],
        [VERDICT_TOOL, CHECK_TOOL],
        [VERDICT_TOOL, EXEC_TOOL],
    ]
    if requested not in allowed:
        raise ValueError(f"allowed tool sets: {allowed}")
    return list(requested)


def build_pi_cmd(judge: dict, prompt: str, pi_bin: str = "pi", extra_args: list[str] | None = None,
                 session_dir: str | None = None) -> list[str]:
    system_prompt = Path(judge.get("prompt", "prompts/system.md"))
    if not system_prompt.is_absolute():
        system_prompt = ROOT / system_prompt
    cmd = [
        pi_bin,
        "--mode", "json",
        *(["--session-dir", session_dir] if session_dir else ["--no-session"]),
        "--no-extensions", "--no-skills", "--no-prompt-templates",
        "--no-context-files", "--no-mcp", "--no-approve",
        "--extension", str(VERDICT_EXTENSION),
        "--tools", ",".join(effective_tools(judge.get("tools"))),
        "--system-prompt", str(system_prompt),
        "--model", judge["model"],
    ]
    if judge.get("thinking"):
        cmd += ["--thinking", judge["thinking"]]
    selection_flags = {"--tools", "-t", "--no-tools", "-nt", "--exclude-tools", "-xt", "--extension", "-e"}
    if any(arg.split("=", 1)[0] in selection_flags for arg in (extra_args or [])):
        raise ValueError("pi_extra_args cannot override benchmark tools or extensions")
    cmd += list(extra_args or [])
    cmd += ["--", prompt]
    return cmd


def empty_verdict() -> dict:
    return {**dict.fromkeys(VERDICT_SCHEMA["properties"]), "parse": "none"}


def validate_verdict(value) -> dict:
    """Validate the flat tool schema without coercion or third-party dependencies."""
    properties = VERDICT_SCHEMA["properties"]
    if not isinstance(value, dict) or not set(VERDICT_SCHEMA["required"]) <= set(value) <= set(properties):
        raise ValueError("submit_verdict requires the schema's required fields and no unknown fields")
    for name, rule in properties.items():
        if name not in value:  # optional field omitted: not applicable
            continue
        item = value[name]
        allowed = rule["type"] if isinstance(rule["type"], list) else [rule["type"]]
        integer = type(item) is int or (type(item) is float and item.is_integer())
        kind = "null" if item is None else "string" if isinstance(item, str) else "integer" if integer else "invalid"
        if kind not in allowed:
            raise ValueError(f"invalid type for submit_verdict.{name}")
        if "enum" in rule and item not in rule["enum"]:
            raise ValueError(f"invalid submit_verdict.{name}: {item!r}")
        if isinstance(item, str):
            if len(item) < rule.get("minLength", 0) or ("pattern" in rule and not re.fullmatch(rule["pattern"], item)):
                raise ValueError(f"invalid submit_verdict.{name}")
        elif item < rule.get("minimum", item) or item > rule.get("maximum", item):
            raise ValueError(f"out-of-range submit_verdict.{name}")
    value = {**dict.fromkeys(properties), **value}
    return {**value, **{k: int(value[k]) for k in ("line", "confidence") if value.get(k) is not None}, "parse": "tool"}


def sum_usage(usages: list[dict | None]) -> dict | None:
    """Add token counts and the provider-reported cost of several model calls."""
    usages = [u for u in usages if u]
    if not usages:
        return None
    usage = {}
    for u in usages:
        for key, value in u.items():
            if isinstance(value, (int, float)):
                usage[key] = usage.get(key, 0) + value
            elif key == "cost" and isinstance(value, dict):
                cost = usage.setdefault("cost", {})
                for k, v in value.items():
                    if isinstance(v, (int, float)):
                        cost[k] = cost.get(k, 0) + v
    return usage


def parse_json_stream(stdout: str) -> dict:
    """Correlate executed tool calls; assistant text is kept only as a log."""
    text_parts, thinking_parts, usages = [], [], []
    starts, submissions = {}, []
    error = None
    verdict_error = None
    invalid_error = None
    tool_calls = invalid_calls = check_calls = exec_calls = 0
    for line in stdout.split("\n"):
        try:
            ev = json.loads(line.strip("\r"))
        except json.JSONDecodeError:
            continue
        if not isinstance(ev, dict):
            continue
        t = ev.get("type")
        msg = ev.get("message")
        if t == "message_end" and isinstance(msg, dict) and msg.get("role") == "assistant":
            content = msg.get("content", [])
            if isinstance(content, str):
                text_parts.append(content)
            elif isinstance(content, list):
                for block in content:
                    if not isinstance(block, dict):
                        continue
                    if block.get("type") == "text":
                        text_parts.append(block.get("text", ""))
                    elif block.get("type") == "thinking":
                        thinking_parts.append(block.get("thinking", "") or block.get("text", ""))
            if isinstance(msg.get("usage"), dict):
                usages.append(msg["usage"])
            if msg.get("stopReason") == "error":
                error = msg.get("errorMessage") or "stopReason=error"
        elif t == "tool_execution_start":
            tool_calls += 1
            call_id = ev.get("toolCallId")
            name = ev.get("toolName")
            if name == CHECK_TOOL:
                check_calls += 1          # legitimate pre-verdict verification
            elif name == EXEC_TOOL:
                exec_calls += 1           # sandboxed shell in the execution arm
            elif name != VERDICT_TOOL or not call_id or call_id in starts:
                verdict_error = "unexpected or duplicate tool call"
            else:
                starts[call_id] = ev.get("args")
        elif t == "tool_execution_end":
            call_id = ev.get("toolCallId")
            if ev.get("toolName") in (CHECK_TOOL, EXEC_TOOL):
                continue                  # result content is not a verdict
            if ev.get("toolName") != VERDICT_TOOL or call_id not in starts:
                verdict_error = "unmatched submit_verdict result"
                continue
            args = starts.pop(call_id)
            result = ev.get("result")
            if ev.get("isError") is not False or not isinstance(result, dict) or result.get("isError"):
                content = result.get("content", []) if isinstance(result, dict) else []
                detail = " ".join(b.get("text", "") for b in content if isinstance(b, dict) and b.get("type") == "text")
                invalid_calls += 1
                invalid_error = "submit_verdict execution failed: " + detail[:300]
                if submissions:  # a call after a recorded verdict is a duplicate submission
                    verdict_error = invalid_error
                # Otherwise the model saw the error and may resubmit; only the final outcome matters.
                continue
            try:
                verdict = validate_verdict(args)
                details = result.get("details")
                if not isinstance(details, dict) or details.get("verdict") != args:
                    raise ValueError("submit_verdict result does not match its arguments")
                submissions.append(verdict)
            except ValueError as e:
                verdict_error = str(e)
        elif t == "error" or (t == "message_update" and isinstance(ev.get("assistantMessageEvent"), dict) and ev["assistantMessageEvent"].get("type") == "error"):
            error = json.dumps(ev)[:500]
    if starts:
        verdict_error = "submit_verdict did not finish"
    if len(submissions) != 1:
        verdict_error = verdict_error or invalid_error or "expected exactly one successful submit_verdict call"
    usage = sum_usage(usages)
    return {
        "text": "\n".join(text_parts).strip(), "thinking": "\n".join(thinking_parts).strip(),
        "usage": usage, "tool_calls": tool_calls, "invalid_tool_calls": invalid_calls,
        "check_calls": check_calls, "exec_calls": exec_calls, "error": error,
        "verdict": submissions[0] if not verdict_error else empty_verdict(),
        "verdict_error": verdict_error,
    }


def mock_verdict(seed: str, cwe: str, function: str) -> dict:
    """Deterministic fake answer for pipeline tests (no API call)."""
    rng = random.Random(seed)
    v = rng.choices(["YES", "NO", "UNCERTAIN"], weights=[0.7, 0.2, 0.1])[0]
    verdict = {"vulnerable": v, "function": function, "line": rng.randint(5, 30),
               "confidence": rng.randint(40, 99), "reason": "mock"}
    if v == "YES" and rng.random() < 0.8:
        verdict["cwe"] = cwe
    events = [
        {"type": "message_end", "message": {"role": "assistant", "content": [], "usage": {"input": 1000, "output": 80}}},
        {"type": "tool_execution_start", "toolName": VERDICT_TOOL, "toolCallId": "mock", "args": verdict},
        {"type": "tool_execution_end", "toolName": VERDICT_TOOL, "toolCallId": "mock", "isError": False, "result": {"details": {"verdict": verdict}}},
    ]
    return parse_json_stream("\n".join(json.dumps(e) for e in events))


# z.ai rate/usage limits.  These are not answers from the model: the request was
# refused before it reached the model, so waiting them out must not use up a retry.
# 1302 = rate limit, 1308 = 5-hour usage limit.  1310 (weekly) and 1113 (balance)
# do not clear within a run, so they are labelled but not waited on.
QUOTA_WAIT_CODES = {"1302", "1308"}
QUOTA_STOP_CODES = {"1310", "1113"}
_QUOTA_RE = re.compile(r'429\D{0,20}?"?code"?\s*:\s*"?(\d{4})')


def quota_code(error) -> str | None:
    if not isinstance(error, str):
        return None
    m = _QUOTA_RE.search(error)
    return m.group(1) if m else None


def quota_wait_limits() -> tuple[float, float]:
    """(seconds between checks, total seconds one evaluation may wait)."""
    step = float(os.environ.get("BENCH_QUOTA_WAIT_STEP") or 300)
    total = float(os.environ.get("BENCH_QUOTA_WAIT_MAX") or 6 * 3600)
    return step, total


def build_followup_cmd(judge: dict, session_dir: str, pi_bin: str = "pi") -> list[str]:
    system_prompt = Path(judge.get("prompt", "prompts/system.md"))
    if not system_prompt.is_absolute():
        system_prompt = ROOT / system_prompt
    cmd = [pi_bin, "--mode", "json", "--continue", "--session-dir", session_dir,
           "--no-extensions", "--no-skills", "--no-prompt-templates",
           "--no-context-files", "--no-mcp", "--no-approve",
           "--extension", str(FOLLOWUP_EXTENSION), "--tools", FOLLOWUP_TOOL,
           "--system-prompt", str(system_prompt), "--model", judge["model"]]
    if judge.get("thinking"):
        cmd += ["--thinking", judge["thinking"]]
    return cmd + ["--", FOLLOWUP_PROMPT]


def parse_followup(stdout: str) -> dict:
    """The submit_cwe answer of a second-turn stream, or the reason there is none."""
    choice, error, usages = None, None, []
    for line in stdout.splitlines():
        try:
            ev = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            continue
        if not isinstance(ev, dict):
            continue
        t = ev.get("type")
        if t == "message_end" and isinstance(ev.get("message"), dict):
            msg = ev["message"]
            if msg.get("role") == "assistant" and isinstance(msg.get("usage"), dict):
                usages.append(msg["usage"])
            if msg.get("stopReason") == "error":
                error = msg.get("errorMessage") or "stopReason=error"
            elif msg.get("stopReason") == "length" and choice is None:
                error = "stopReason=length"
        elif t == "tool_execution_end" and ev.get("toolName") == FOLLOWUP_TOOL and not ev.get("isError"):
            details = (ev.get("result") or {}).get("details") or {}
            if isinstance(details.get("cwe_choice"), dict):
                choice = details["cwe_choice"]
    if choice is not None:
        error = None
    elif error is None:
        error = "submit_cwe never called"
    return {"choice": choice, "error": error, "usage": sum_usage(usages)}


def run_followup(judge: dict, session_dir: str, cwd: str, *, timeout: int, pi_bin: str,
                 env: dict, raw_path: Path | None) -> dict:
    """Ask the CWE in the session the verdict was given in.  Never changes the verdict."""
    cmd = build_followup_cmd(judge, session_dir, pi_bin)
    usages, out, tries = [], None, 0
    quota_step, quota_max = quota_wait_limits()
    waited = 0.0
    while True:
        tries += 1
        try:
            r = subprocess.run(cmd, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, env=env)
            stdout = r.stdout
            out = parse_followup(stdout)
            if r.returncode != 0 and out["choice"] is None:
                out["error"] = f"pi exited with status {r.returncode}: {r.stderr.strip()[-300:]}"
        except subprocess.TimeoutExpired as e:
            stdout = e.stdout.decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
            out = parse_followup(stdout)
            out["error"] = out["error"] if out["choice"] else "timeout"
        except OSError as e:
            stdout, out = "", {"choice": None, "error": f"{type(e).__name__}: {e}", "usage": None}
        usages.append(out["usage"])
        if raw_path:
            raw_path.with_name(f"{raw_path.stem}.followup{tries}{raw_path.suffix}").write_text(stdout)
        if out["choice"] is not None:
            break
        code = quota_code(out["error"])
        if code in QUOTA_WAIT_CODES and waited + quota_step <= quota_max:
            tries -= 1
            time.sleep(quota_step)
            waited += quota_step
            continue
        if code in QUOTA_STOP_CODES or tries > FOLLOWUP_RETRIES:
            break
        time.sleep(2 * tries)
    choice = out["choice"] or {}
    return {"kind": FOLLOWUP, "cwe": choice.get("cwe"), "confidence": choice.get("confidence"),
            "error": out["error"], "attempts": tries, "usage": sum_usage(usages)}


def render_prompt(code: str, source: str) -> str:
    """Fill metadata before code so placeholders in the source stay literal."""
    return USER_TPL.read_text().replace("{source}", source).replace("{code}", code)


def run(code: str, judge: dict, *, source: str = "code.c",
        timeout: int = 900, retries: int = 2, pi_bin: str = "pi",
        extra_args: list[str] | None = None, raw_path: Path | None = None,
        env_extra: dict | None = None) -> dict:
    """Judge one file.  Returns {"parsed": ..., "verdict": ..., "rc": ..., "stderr": ...}.

    pi runs in an empty temporary directory so that a judge with file tools enabled cannot
    read the case folder (its name and case.json contain the answer).
    """
    if retries < 0:
        raise ValueError("retries must be nonnegative")
    prompt = render_prompt(code, source)
    parsed, rc, stderr = None, None, ""
    attempt_usages = []
    quota_step, quota_max = quota_wait_limits()
    quota_waited = 0.0
    attempt = -1
    while True:
        attempt += 1
        stdout = ""
        execution_error = None
        execution_type = None
        cwd = tempfile.mkdtemp(prefix="bench-judge-")
        # The session lives outside cwd so a judge with file tools cannot read it.
        session_dir = tempfile.mkdtemp(prefix="bench-session-") if FOLLOWUP else None
        cmd = build_pi_cmd(judge, prompt, pi_bin, extra_args, session_dir=session_dir)
        env = os.environ.copy()
        if env_extra:
            env.update(env_extra)
        try:
            r = subprocess.run(cmd, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, env=env)
            rc, stderr = r.returncode, r.stderr
            stdout = r.stdout
            if rc != 0:
                execution_error = f"pi exited with status {rc}: {stderr.strip()[-300:]}"
                execution_type = "process_exit"
        except subprocess.TimeoutExpired as e:
            rc, stderr = -1, "timeout"
            stdout = e.stdout.decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
            execution_error, execution_type = "timeout", "timeout"
        except OSError as e:
            rc, stderr = None, str(e)
            execution_error, execution_type = f"{type(e).__name__}: {e}", "execution"
        parsed = parse_json_stream(stdout)
        # Failed attempts are billed too, so usage covers every attempt of this evaluation.
        attempt_usages.append(parsed["usage"])
        calls = len(attempt_usages)
        parsed.update(usage=sum_usage(attempt_usages), attempts=attempt + 1, calls=calls,
                      quota_waited=quota_waited)
        if raw_path:
            attempt_path = raw_path if calls == 1 else raw_path.with_name(f"{raw_path.stem}.attempt{calls}{raw_path.suffix}")
            attempt_path.write_text(stdout)
        verdict = parsed["verdict"]
        if execution_error:
            parsed.update(error=execution_error, error_type=execution_type)
        elif parsed["verdict_error"] and parsed["tool_calls"]:
            parsed.update(error=parsed["verdict_error"], error_type="parse")
        elif parsed["error"]:
            parsed["error_type"] = "quota" if quota_code(parsed["error"]) else "response"
        elif verdict["vulnerable"] is None:
            parsed.update(error=parsed["verdict_error"], error_type="parse")
        else:
            parsed["error_type"] = None
        if not parsed["error"] or execution_type == "execution":
            break
        _cleanup(cwd, session_dir)
        code = quota_code(parsed["error"]) if parsed["error_type"] == "quota" else None
        if code in QUOTA_STOP_CODES:
            break
        if code in QUOTA_WAIT_CODES and quota_waited + quota_step <= quota_max:
            # Refused before the model saw it: wait, and do not count it as a retry.
            attempt -= 1
            time.sleep(quota_step)
            quota_waited += quota_step
            continue
        if attempt >= retries:
            break
        time.sleep(2 * (attempt + 1))
    parsed["followup"] = None
    if FOLLOWUP and not parsed["error"] and verdict["vulnerable"] == "YES":
        try:
            parsed["followup"] = run_followup(judge, session_dir, cwd, timeout=timeout, pi_bin=pi_bin,
                                              env=env, raw_path=raw_path)
        except Exception as e:  # a failed follow-up must not cost the verdict
            parsed["followup"] = {"kind": FOLLOWUP, "cwe": None, "confidence": None,
                                  "error": f"{type(e).__name__}: {e}", "attempts": None, "usage": None}
    _cleanup(cwd, session_dir)
    return {"parsed": parsed, "verdict": empty_verdict() if parsed["error"] else verdict, "rc": rc, "stderr": stderr}


def _cleanup(*dirs) -> None:
    for d in dirs:
        if d:
            shutil.rmtree(d, ignore_errors=True)

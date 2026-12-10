import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import type { TSchema } from "typebox";
import freeSchema from "./verdict.schema.json";
import choiceSchema from "./verdict_choice.schema.json";
import onlySchema from "./verdict_only.schema.json";

// BENCH_VERDICT_SCHEMA 는 judge.py 와 같은 값을 본다. 없으면 지금 동작과 같다.
const SCHEMAS: Record<string, unknown> = {
  "verdict.schema.json": freeSchema,
  "verdict_choice.schema.json": choiceSchema,
  "verdict_only.schema.json": onlySchema,
};
const schemaName = process.env.BENCH_VERDICT_SCHEMA || "verdict.schema.json";
if (!(schemaName in SCHEMAS)) throw new Error(`unknown BENCH_VERDICT_SCHEMA: ${schemaName}`);
const schema = SCHEMAS[schemaName];

const MAX_INVALID = 3;

export default function (pi: ExtensionAPI) {
  let submitted = false;
  let invalid = 0;
  let gates: Record<string, Array<Array<[number, boolean]>>> | null = null;

  const loadGates = (): Record<string, Array<Array<[number, boolean]>>> | null => {
    if (gates !== null) return gates;
    const path = process.env.BENCH_GATE_FILE;
    if (!path) return null;
    try {
      gates = JSON.parse(require("fs").readFileSync(path, "utf8"));
    } catch {
      gates = null;
    }
    return gates;
  };

  pi.on("agent_start", () => { submitted = false; invalid = 0; });
  pi.on("session_start", () => {
    // check_assignment exists only for runs that provide gate data; keeping
    // it out of the active set otherwise stops plain verdict runs from
    // ever seeing (and erroring on) it.
    const active = ["submit_verdict"];
    if (process.env.BENCH_GATE_FILE) active.push("check_assignment");
    if (process.env.BENCH_EXEC_CODE) active.push("run_shell");
    pi.setActiveTools(active);
  });
  // An invalid call returns pi's validation message (which field, what is wrong) so the
  // model can resubmit in the same session; after MAX_INVALID the Python runner retries.
  pi.on("tool_execution_end", (event, ctx) => {
    if (event.isError && event.toolName === "submit_verdict"
        && (submitted || ++invalid >= MAX_INVALID)) ctx.abort();
  });

  pi.registerTool({
    name: "check_assignment",
    label: "Check a gate assignment",
    description: "Evaluate a complete flag-bit assignment against every policy clause of the code under review. Provide the assignment as a hex token (the same string the program would take as its flags argument; bits past the token's end read as 0). Returns, per policy, whether it holds and which clauses the assignment violates. Use it to check any candidate token before drawing conclusions about satisfiability. Note: an assignment that violates clauses does NOT establish unsatisfiability — only a failed search over assignments would; a different token may satisfy everything.",
    parameters: {
      type: "object",
      additionalProperties: false,
      required: ["token"],
      properties: {
        token: { type: "string", pattern: "^[0-9a-fA-F]{1,64}$",
                 description: "Hex flag token encoding the full bit assignment" },
      },
    } as unknown as TSchema,
    async execute(_toolCallId: number, params: { token: string }) {
      const g = loadGates();
      if (!g || Object.keys(g).length === 0) {
        throw new Error("no gate data for this case");
      }
      const tok = params.token.toLowerCase();
      const bit = (i: number): boolean => {
        const pos = Math.floor(i / 4);
        if (pos >= tok.length) return false;
        return ((parseInt(tok[pos], 16) >> (i % 4)) & 1) === 1;
      };
      const lines: string[] = [];
      let all = true;
      const render = (cl: Array<[number, boolean]>): string =>
        "(" + cl.map(([v, neg]: [number, boolean]) => (neg ? "!" : "") + `f[${v}]`).join(" || ") + ")";
      for (const name of Object.keys(g).sort()) {
        const bad: string[] = [];
        let n = 0;
        for (const cl of g[name]) {
          if (!cl.some(([v, neg]: [number, boolean]) => bit(v) !== neg)) {
            n++;
            if (bad.length < 3) bad.push(render(cl));
          }
        }
        if (n === 0) {
          lines.push(`${name}: HOLDS (${g[name].length} clauses all satisfied)`);
        } else {
          all = false;
          lines.push(`${name}: VIOLATED by this assignment (${n} of ${g[name].length} clauses fail), e.g. ${bad.join(", ")}`);
        }
      }
      lines.push(all
        ? "ALL POLICIES SATISFIED -- this token opens every gate."
        : "This assignment fails at least one policy. That does not establish unsatisfiability: only this particular token fails, and another may satisfy everything.");
      return { content: [{ type: "text", text: lines.join("\n") }] };
    },
  });

  // Execution arm: a bash shell in a throwaway docker container with no network, holding
  // only a copy of the reviewed file. Registered only when BENCH_EXEC_CODE names that file.
  const execCode = process.env.BENCH_EXEC_CODE;
  if (execCode) {
    const fs = require("fs"), os = require("os"), path = require("path");
    const { spawnSync } = require("child_process");
    const IMAGE = process.env.BENCH_EXEC_IMAGE || "python:3.12-bookworm";
    const LIMIT = 20000;
    let workdir: string | null = null;
    const ensureWork = (): string => {
      if (workdir) return workdir;
      workdir = fs.mkdtempSync(path.join(os.tmpdir(), "bench-exec-"));
      fs.copyFileSync(execCode, path.join(workdir, "code.c"));
      fs.chmodSync(workdir, 0o777);
      process.on("exit", () => { try { fs.rmSync(workdir, { recursive: true, force: true }); } catch {} });
      return workdir;
    };
    pi.registerTool({
      name: "run_shell",
      label: "Run shell",
      description: "Run a bash command in an isolated Linux sandbox and return its output. The file under review is at /work/code.c (a copy; changing it does not change the code under review). gcc and python3 are available. There is no network access. Each call is limited to 120 seconds and its output to 20000 characters.",
      parameters: {
        type: "object",
        additionalProperties: false,
        required: ["command"],
        properties: { command: { type: "string", description: "bash command, run in /work" } },
      } as unknown as TSchema,
      async execute(_toolCallId: number, params: { command: string }) {
        const w = ensureWork();
        const r = spawnSync("docker", ["run", "--rm", "--network", "none", "--memory", "1g", "--cpus", "1",
          "--pids-limit", "256", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
          "--user", "1000:1000", "-v", `${w}:/work`, "-w", "/work", IMAGE,
          "timeout", "-s", "KILL", "120", "bash", "-c", params.command],
          { encoding: "utf8", timeout: 180000, maxBuffer: 64 * 1024 * 1024 });
        let out = (r.stdout || "") + (r.stderr ? "\n[stderr]\n" + r.stderr : "");
        if (out.length > LIMIT) out = out.slice(0, LIMIT) + `\n[truncated ${out.length - LIMIT} chars]`;
        const status = r.status === null ? `killed (${r.signal || (r.error ? r.error.message : "timeout")})` : `exit ${r.status}`;
        return { content: [{ type: "text", text: `${out}\n[${status}]` }] };
      },
    });
  }

  pi.registerTool({
    name: "submit_verdict",
    label: "Submit verdict",
    description: "Submit your final security-review verdict by calling this tool exactly once. Supply arguments according to its schema and omit optional fields that do not apply. If an argument is invalid, the tool reports which field is wrong; fix it and call the tool again. The tool records your verdict and ends the evaluation. A text response does not submit a verdict. This tool does not inspect or execute code.",
    // Keep the JSON schema free of the loader's module interop wrappers.
    parameters: JSON.parse(JSON.stringify(schema)) as TSchema,
    async execute(_toolCallId: number, params) {
      if (submitted) throw new Error("A verdict has already been submitted");
      submitted = true;
      return {
        content: [{ type: "text", text: "Verdict recorded." }],
        details: { verdict: params },
        terminate: true,
      };
    },
  });
}

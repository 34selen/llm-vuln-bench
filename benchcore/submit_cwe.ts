import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import type { TSchema } from "typebox";
import schema from "./followup_cwe.schema.json";

// Second turn of a two-turn evaluation: the verdict is already recorded in the
// first turn, so this tool can only add a CWE label; it cannot change the verdict.
const MAX_INVALID = 3;

export default function (pi: ExtensionAPI) {
  let submitted = false;
  let invalid = 0;
  pi.on("agent_start", () => { submitted = false; invalid = 0; });
  pi.on("session_start", () => { pi.setActiveTools(["submit_cwe"]); });
  pi.on("tool_execution_end", (event, ctx) => {
    if (event.isError && event.toolName === "submit_cwe"
        && (submitted || ++invalid >= MAX_INVALID)) ctx.abort();
  });
  pi.registerTool({
    name: "submit_cwe",
    label: "Submit CWE",
    description: "Submit the CWE of the vulnerability you reported, by calling this tool exactly once with one entry from the fixed list. Your verdict is already recorded and does not change. A text response does not submit an answer.",
    parameters: JSON.parse(JSON.stringify(schema)) as TSchema,
    async execute(_toolCallId: number, params) {
      if (submitted) throw new Error("A CWE has already been submitted");
      submitted = true;
      return {
        content: [{ type: "text", text: "CWE recorded." }],
        details: { cwe_choice: params },
        terminate: true,
      };
    },
  });
}

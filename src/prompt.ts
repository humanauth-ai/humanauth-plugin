// What the agent says about why it is asking — the optional "Agent says"
// block on the approver's card.
//
// Off by default (`agent_context`). When on:
//
//   task     the user's latest prompt in this session, recorded by the
//            UserPromptSubmit hook. It is the person's own words, not the
//            model's, but it still leaves the machine, which is why this is
//            opt-in.
//   reason   the tool call's own `description` field (Bash has one). This IS
//            the model's prose. It is shown as commentary beside the plan and
//            is never used to decide what runs or what needs approval.
//   task id  a short id for (session, prompt number), so the approver sees
//            "Request 3 for this task".
//
// Everything is cleaned before it is stored or sent: whitespace collapsed,
// credentials masked, deceptive characters written out as ⟨U+XXXX⟩, clipped
// to the platform's limits.

import { createHash } from "node:crypto";
import { DECEPTIVE_CHARS, maskSecrets, type AgentContextFields, type HookInput } from "./plan.js";
import { loadSession, recordPrompt, type SessionState } from "./session.js";

/** Platform limits (CONTENT_LIMITS.max_agent_task_chars / max_agent_reason_chars). */
export const TASK_LIMIT = 500;
export const REASON_LIMIT = 1000;

export interface PromptHookInput {
  session_id?: unknown;
  hook_event_name?: unknown;
  prompt?: unknown;
}

/** Collapse whitespace, mask credentials, make deceptive characters visible, clip to `limit` characters. */
export function cleanText(text: string, limit: number): string {
  const collapsed = text.replace(/\s+/g, " ").trim();
  const { masked } = maskSecrets(collapsed);
  const visible = masked.replace(
    new RegExp(DECEPTIVE_CHARS.source, "g"),
    (ch) => `⟨U+${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}⟩`,
  );
  // Characters as a person counts them (and as the platform does), so an
  // emoji is not cut in half.
  const chars = [...visible];
  return chars.length > limit ? chars.slice(0, limit - 1).join("") + "…" : visible;
}

/** UserPromptSubmit: store the cleaned prompt for the session. Does nothing unless `agent_context` is on. */
export function rememberPrompt(input: PromptHookInput, cfg: { agentContext?: boolean; dataDir: string }): SessionState | null {
  if (!cfg.agentContext) return null;
  if (typeof input.session_id !== "string" || input.session_id.length === 0) return null;
  if (typeof input.prompt !== "string") return null;
  const text = cleanText(input.prompt, TASK_LIMIT);
  if (text === "") return null;
  return recordPrompt(cfg.dataDir, loadSession(cfg.dataDir, input.session_id), text);
}

/** The plan's agent fields for this tool call, or undefined when there is nothing to say. */
export function agentContextFor(input: HookInput, session: SessionState | undefined): AgentContextFields | undefined {
  const fields: AgentContextFields = {};
  if (session?.prompt) {
    fields.task = session.prompt.text;
    const sid = createHash("sha256").update(session.session).digest("hex").slice(0, 16);
    fields.taskId = `s_${sid}:${session.prompt.index}`;
  }
  const ti = input.tool_input;
  if (ti !== null && typeof ti === "object" && !Array.isArray(ti)) {
    const d = (ti as Record<string, unknown>).description;
    if (typeof d === "string") {
      const reason = cleanText(d, REASON_LIMIT);
      if (reason !== "") fields.reason = reason;
    }
  }
  return fields.task || fields.reason ? fields : undefined;
}

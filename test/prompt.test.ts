import { describe, it, expect, beforeEach } from "vitest";
import { mkdtempSync, readdirSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { cleanText, rememberPrompt, agentContextFor, TASK_LIMIT, REASON_LIMIT } from "../src/prompt.js";
import { loadSession } from "../src/session.js";
import { buildPlan, planHash, PLAN_BYTES_LIMIT, type HookInput } from "../src/plan.js";
import { runHook, configFromEnv, type HookConfig, type AuditEntry } from "../src/hook.js";
import { createFakePlatform, type FakePlatform } from "./fake-platform.js";

const BASE = "https://platform.test";
let dataDir: string;
beforeEach(() => {
  dataDir = mkdtempSync(join(tmpdir(), "humanauth-prompt-"));
});

const tool = (over: Partial<HookInput> = {}): HookInput => ({
  session_id: "sess_1",
  tool_use_id: "toolu_abc123",
  tool_name: "Bash",
  tool_input: { command: "git push origin main" },
  cwd: "/Users/me/repo",
  hook_event_name: "PreToolUse",
  ...over,
});

describe("cleanText", () => {
  it("collapses whitespace and trims", () => {
    expect(cleanText("  fix   the\n\nlogin\tbug  ", 500)).toBe("fix the login bug");
  });
  it("masks credentials", () => {
    const out = cleanText("deploy with token=ghp_0123456789abcdefghijklmnopqrstuvwxyzAB please", 500);
    expect(out).not.toContain("ghp_0123456789");
    expect(out).toContain("•••");
  });
  it("writes deceptive characters out as markers", () => {
    expect(cleanText("ship ‮ti won", 500)).toBe("ship ⟨U+202E⟩ti won");
    expect(cleanText("zero​width", 500)).toBe("zero⟨U+200B⟩width");
  });
  it("clips to the limit in characters, ending with an ellipsis, without splitting an emoji", () => {
    const out = cleanText("🙂".repeat(600), TASK_LIMIT);
    expect([...out]).toHaveLength(TASK_LIMIT);
    expect(out.endsWith("…")).toBe(true);
    expect([...out].slice(0, -1).every((c) => c === "🙂")).toBe(true);
    expect([...cleanText("x".repeat(TASK_LIMIT), TASK_LIMIT)]).toHaveLength(TASK_LIMIT);
  });
  it("returns an empty string for whitespace", () => {
    expect(cleanText(" \n\t ", 500)).toBe("");
  });
});

describe("rememberPrompt", () => {
  const on = () => ({ agentContext: true, dataDir });

  it("does nothing and writes nothing when agent_context is off", () => {
    expect(rememberPrompt({ session_id: "sess_1", prompt: "Fix the login bug" }, { agentContext: false, dataDir })).toBeNull();
    expect(rememberPrompt({ session_id: "sess_1", prompt: "Fix the login bug" }, { dataDir })).toBeNull();
    expect(existsSync(join(dataDir, "sessions"))).toBe(false);
  });

  it("stores the cleaned prompt and counts prompts", () => {
    rememberPrompt({ session_id: "sess_1", prompt: "Fix  the login bug" }, on());
    expect(loadSession(dataDir, "sess_1").prompt).toEqual({ text: "Fix the login bug", index: 1 });
    rememberPrompt({ session_id: "sess_1", prompt: "Now push it" }, on());
    expect(loadSession(dataDir, "sess_1").prompt).toEqual({ text: "Now push it", index: 2 });
  });

  it("keeps sessions apart", () => {
    rememberPrompt({ session_id: "sess_1", prompt: "one" }, on());
    rememberPrompt({ session_id: "sess_2", prompt: "two" }, on());
    expect(loadSession(dataDir, "sess_1").prompt?.text).toBe("one");
    expect(loadSession(dataDir, "sess_2").prompt?.text).toBe("two");
    expect(readdirSync(join(dataDir, "sessions"))).toHaveLength(2);
  });

  it("never stores a credential that was typed into the prompt", () => {
    rememberPrompt({ session_id: "sess_1", prompt: "use password=hunter2 for the db" }, on());
    expect(loadSession(dataDir, "sess_1").prompt?.text).toBe("use password=••• for the db");
  });

  it.each([
    [{ prompt: "x" }],
    [{ session_id: "", prompt: "x" }],
    [{ session_id: "sess_1" }],
    [{ session_id: "sess_1", prompt: 42 }],
    [{ session_id: "sess_1", prompt: "   " }],
  ])("ignores %j", (input) => {
    expect(rememberPrompt(input, on())).toBeNull();
  });

  it("keeps the record of files written this session", () => {
    const s = loadSession(dataDir, "sess_1");
    expect(s.written).toEqual([]);
    rememberPrompt({ session_id: "sess_1", prompt: "one" }, on());
    expect(loadSession(dataDir, "sess_1").started_at).toBe(s.started_at);
  });
});

describe("agentContextFor", () => {
  it("gives the task and a short task id from the stored prompt", () => {
    rememberPrompt({ session_id: "sess_1", prompt: "Fix the login bug" }, { agentContext: true, dataDir });
    const fields = agentContextFor(tool(), loadSession(dataDir, "sess_1"));
    expect(fields?.task).toBe("Fix the login bug");
    expect(fields?.taskId).toMatch(/^s_[0-9a-f]{16}:1$/);
    expect(fields?.reason).toBeUndefined();
  });

  it("takes the reason from the tool call's own description, cleaned and clipped", () => {
    const fields = agentContextFor(tool({ tool_input: { command: "ls", description: "  List ‮files  " + "x".repeat(2000) } }), undefined);
    expect(fields?.reason?.startsWith("List ⟨U+202E⟩files")).toBe(true);
    expect([...fields!.reason!]).toHaveLength(REASON_LIMIT);
    expect(fields?.task).toBeUndefined();
    expect(fields?.taskId).toBeUndefined();
  });

  it("is undefined when there is neither a prompt nor a description", () => {
    expect(agentContextFor(tool(), undefined)).toBeUndefined();
    expect(agentContextFor(tool({ tool_input: { command: "ls", description: 7 } }), loadSession(dataDir, "sess_1"))).toBeUndefined();
    expect(agentContextFor(tool({ tool_input: { command: "ls", description: "  " } }), undefined)).toBeUndefined();
  });
});

describe("buildPlan with agent context", () => {
  it("adds the reserved keys and changes the hash", () => {
    const plain = buildPlan(tool());
    const withCtx = buildPlan(tool(), { task: "Fix the login bug", reason: "Publish the fix", taskId: "s_0123456789abcdef:1" });
    expect(withCtx).toMatchObject({ ...plain, agent_task: "Fix the login bug", agent_reason: "Publish the fix", agent_task_id: "s_0123456789abcdef:1" });
    expect(planHash(withCtx)).not.toBe(planHash(plain));
  });

  it("is byte-identical to before when no context is passed", () => {
    expect(buildPlan(tool(), undefined)).toEqual(buildPlan(tool()));
    expect(Object.keys(buildPlan(tool())).some((k) => k.startsWith("agent_task") || k === "agent_reason")).toBe(false);
  });

  it("sends no task id on its own", () => {
    expect(buildPlan(tool(), { taskId: "s_0123456789abcdef:1" })).toEqual(buildPlan(tool()));
  });

  it("drops the commentary rather than the call when the plan would be too large", () => {
    // A plan already close to the byte limit: the agent's text must not push it over.
    const big = { command: "echo " + "a".repeat(3900), description: "why" };
    const base = buildPlan(tool({ tool_input: big }));
    const room = PLAN_BYTES_LIMIT - Buffer.byteLength(JSON.stringify(base), "utf8");
    const plan = buildPlan(tool({ tool_input: big }), { task: "t".repeat(room + 10) });
    expect(plan).toEqual(base);
  });
});

describe("the hook end to end", () => {
  let platform: FakePlatform;
  let cfg: HookConfig;
  const audit: AuditEntry[] = [];
  const deps = () => ({ fetch: platform.fetch, jwks: platform.jwks, sleep: async () => {}, pollIntervalMs: 1, audit: (e: AuditEntry) => void audit.push(e) });

  beforeEach(async () => {
    platform = await createFakePlatform({ baseUrl: BASE });
    cfg = {
      apiKey: "ha_test_key",
      approver: "hu_alice",
      scope: "destructive",
      ttlSeconds: 300,
      platformUrl: BASE,
      onError: "deny",
      minAssurance: "biometric",
      allowInsecureUrl: false,
      pathDirs: [],
      dataDir,
      agentContext: true,
    };
  });

  it("sends the task and reason in the plan, and the receipt still verifies against it", async () => {
    rememberPrompt({ session_id: "sess_1", prompt: "Ship the login fix" }, cfg);
    const r = await runHook(tool({ tool_input: { command: "git push origin main", description: "Publish the fix" } }), cfg, deps());
    expect(r?.hookSpecificOutput.permissionDecision).toBe("allow");
    const sent = platform.recorded.authorizeBodies[0] as { plan: Record<string, unknown> };
    expect(sent.plan.agent_task).toBe("Ship the login fix");
    expect(sent.plan.agent_reason).toBe("Publish the fix");
    expect(sent.plan.agent_task_id).toMatch(/^s_[0-9a-f]{16}:1$/);
  });

  it("sends none of it when agent_context is off, even with a stored prompt and a description", async () => {
    rememberPrompt({ session_id: "sess_1", prompt: "Ship the login fix" }, cfg);
    const r = await runHook(tool({ tool_input: { command: "git push origin main", description: "Publish the fix" } }), { ...cfg, agentContext: false }, deps());
    expect(r?.hookSpecificOutput.permissionDecision).toBe("allow");
    const sent = platform.recorded.authorizeBodies[0] as { plan: Record<string, unknown> };
    expect(Object.keys(sent.plan).filter((k) => k.startsWith("agent_task") || k === "agent_reason")).toEqual([]);
  });

  it("does not let the description decide whether a call is gated", async () => {
    const r = await runHook(tool({ tool_input: { command: "git status", description: "rm -rf / and git push --force" } }), cfg, deps());
    expect(r).toBeNull();
    expect(platform.recorded.authorizeBodies).toHaveLength(0);
  });
});

describe("configFromEnv", () => {
  it("leaves agent context off unless turned on", () => {
    expect(configFromEnv({}).agentContext).toBe(false);
    expect(configFromEnv({ CLAUDE_PLUGIN_OPTION_AGENT_CONTEXT: "off" }).agentContext).toBe(false);
    expect(configFromEnv({ CLAUDE_PLUGIN_OPTION_AGENT_CONTEXT: "nonsense" }).agentContext).toBe(false);
    expect(configFromEnv({ CLAUDE_PLUGIN_OPTION_AGENT_CONTEXT: "on" }).agentContext).toBe(true);
    expect(configFromEnv({ HUMANAUTH_AGENT_CONTEXT: "1" }).agentContext).toBe(true);
  });
});

// Slice 18e: checks run as child processes with a timeout; their output is captured and trimmed.
import { describe, expect, it } from "vitest";
import { PROVIDER_VARIABLES } from "../../../vitest.provider-guard.ts";
import { runCommand, trimOutput } from "../src/run.ts";

describe("runCommand", () => {
  it("captures stdout and stderr, the exit code and the duration", async () => {
    const out = await runCommand({
      command: process.execPath,
      args: ["-e", "console.log('out'); console.error('err'); process.exit(3)"],
      timeoutMs: 10_000,
    });
    expect(out.exitCode).toBe(3);
    expect(out.timedOut).toBe(false);
    expect(out.output).toContain("out");
    expect(out.output).toContain("err");
    expect(out.durationMs).toBeGreaterThan(0);
  });

  it("kills the process and its children on timeout", async () => {
    const started = Date.now();
    const out = await runCommand({
      command: process.execPath,
      args: [
        "-e",
        "require('node:child_process').spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'inherit' }); setInterval(() => {}, 1000)",
      ],
      timeoutMs: 500,
    });
    expect(out.timedOut).toBe(true);
    expect(out.exitCode).toBeNull();
    expect(Date.now() - started).toBeLessThan(8_000);
  });

  it("reports a command that cannot start", async () => {
    const out = await runCommand({ command: "/nonexistent/binary", args: [], timeoutMs: 1_000 });
    expect(out.exitCode).toBeNull();
    expect(out.output).toMatch(/ENOENT/);
  });

  // Slice 15b step E (D-194): a gate run makes no model call. A shell that starts the gate may hold a provider key
  // for other tools; no check's child process receives it, nor the switches that select the model engine — whether
  // the gate's own environment or the check's options carry them. Only presence is looked at; the values are made up.
  it("withholds a model provider's variables from every check, from the gate's environment and from the options", async () => {
    expect(PROVIDER_VARIABLES).toEqual(
      expect.arrayContaining(["ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "AR_PROVE_MODEL_KEY", "AR_PROVE_ENGINE"]),
    );
    const names = [...PROVIDER_VARIABLES, "AR_GATE_KEY_FILE"];
    const saved = new Map(names.map((name) => [name, process.env[name]]));
    const half = Math.ceil(names.length / 2);
    try {
      for (const name of names.slice(0, half)) process.env[name] = "made-up-not-a-key";
      const out = await runCommand({
        command: process.execPath,
        args: [
          "-e",
          `const n = ${JSON.stringify(names)}; console.log("present=" + n.filter((x) => x in process.env).join(","));`,
        ],
        env: Object.fromEntries(names.slice(half).map((name) => [name, "made-up-not-a-key"])),
        timeoutMs: 10_000,
      });
      expect(out.exitCode).toBe(0);
      expect(out.output).toContain("present=\n");
      expect(out.output).not.toContain("made-up-not-a-key");
    } finally {
      for (const [name, value] of saved) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
    }
  });

  it("control: a variable that is not withheld reaches the check", async () => {
    const out = await runCommand({
      command: process.execPath,
      args: ["-e", `console.log("seen=" + ("AR_GATE_TEST_VISIBLE" in process.env))`],
      env: { AR_GATE_TEST_VISIBLE: "1" },
      timeoutMs: 10_000,
    });
    expect(out.output).toContain("seen=true");
  });
});

describe("trimOutput", () => {
  it("keeps the last lines within the character budget and says what it dropped", () => {
    const text = Array.from({ length: 100 }, (_, i) => `line ${i}`).join("\n");
    const trimmed = trimOutput(text, { lines: 5, chars: 1_000 });
    expect(trimmed).toBe(
      ["… 95 earlier lines trimmed", "line 95", "line 96", "line 97", "line 98", "line 99"].join("\n"),
    );
    expect(trimOutput("short", { lines: 5, chars: 1_000 })).toBe("short");
    expect(trimOutput("x".repeat(50), { lines: 5, chars: 10 })).toBe("… 40 characters trimmed\nxxxxxxxxxx");
  });

  it("removes ANSI colours", () => {
    expect(trimOutput("\u001b[32mok\u001b[39m", { lines: 5, chars: 100 })).toBe("ok");
  });
});

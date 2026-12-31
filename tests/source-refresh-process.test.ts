import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join, resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

const directories: string[] = [];
const source = resolve("tools/refresh-sources.ts");
const versions = { "@mdn/browser-compat-data": "1.0.0", "web-features": "2.0.0" };

function fixture(responses: Record<string, unknown>) {
  const root = mkdtempSync(join(tmpdir(), "controlcurrent-refresh-process-"));
  directories.push(root);
  const repo = join(root, "repo"),
    bin = join(root, "bin"),
    callsPath = join(root, "calls.jsonl"),
    output = join(root, "output.txt");
  mkdirSync(repo);
  mkdirSync(bin);
  const git = (...args: string[]) => execFileSync("git", args, { cwd: repo, encoding: "utf8" });
  writeFileSync(join(repo, "package.json"), JSON.stringify({ dependencies: versions }));
  git("init", "--quiet");
  git("add", "package.json");
  git(
    "-c",
    "user.name=Fixture",
    "-c",
    "user.email=fixture@example.invalid",
    "-c",
    "commit.gpgsign=false",
    "commit",
    "--quiet",
    "-m",
    "Fixture base"
  );
  writeFileSync(
    join(bin, "npm"),
    `#!/usr/bin/env node
const fs = require("node:fs");
const args = process.argv.slice(2);
fs.appendFileSync(process.env.SOURCE_FIXTURE_CALLS, JSON.stringify(args) + "\\n");
if (args[0] === "view") {
  console.log(JSON.stringify(JSON.parse(process.env.SOURCE_FIXTURE_RESPONSES)[args[1]]));
} else if (args[0] === "install") {
  const pkg = JSON.parse(fs.readFileSync("package.json", "utf8"));
  for (const spec of args.slice(-2)) {
    const separator = spec.lastIndexOf("@");
    pkg.dependencies[spec.slice(0, separator)] = spec.slice(separator + 1);
  }
  fs.writeFileSync("package.json", JSON.stringify(pkg));
} else if (args[0] === "run" && ["source-update:preview", "generate"].includes(args[1])) {
  console.log("Synthetic source command completed.");
} else {
  process.exitCode = 1;
}
`,
    { mode: 0o755 }
  );
  const run = () =>
    spawnSync(process.execPath, [source], {
      cwd: repo,
      encoding: "utf8",
      timeout: 10_000,
      env: {
        ...process.env,
        PATH: `${bin}${delimiter}${process.env.PATH ?? ""}`,
        SOURCE_FIXTURE_CALLS: callsPath,
        SOURCE_FIXTURE_RESPONSES: JSON.stringify(responses),
        GITHUB_OUTPUT: output
      }
    });
  const calls = (): string[][] =>
    existsSync(callsPath)
      ? readFileSync(callsPath, "utf8")
          .trim()
          .split("\n")
          .map((line) => JSON.parse(line) as string[])
      : [];
  return { repo, git, output, calls, run };
}

afterEach(() => {
  for (const path of directories.splice(0)) rmSync(path, { recursive: true, force: true });
});

describe("source refresh process", () => {
  it.each([false, true])("accepts one exact registry release with array output %s", (array) => {
    const f = fixture(
      Object.fromEntries(
        Object.entries(versions).map(([name, version]) => [name, array ? [version] : version])
      )
    );
    const result = f.run();
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain("Browser source packages are already current.");
    expect(readFileSync(f.output, "utf8")).toBe("changed=false\n");
    expect(f.git("status", "--porcelain=v1")).toBe("");
    expect(f.calls()).toEqual(
      Object.keys(versions).map((name) => ["view", name, "dist-tags.latest", "--json"])
    );
  });

  it.each([
    { value: [] },
    { value: ["1.0.0", "1.0.1"] },
    { value: ["1.0.0-beta.1"] },
    { value: "^1.0.0" },
    { value: null },
    { value: { version: "1.0.0" } }
  ])("rejects ambiguous or non-release metadata before changing files: %j", ({ value }) => {
    const f = fixture({ ...versions, "@mdn/browser-compat-data": value });
    const result = f.run();
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("Source release is not a stable exact version.");
    expect(f.git("status", "--porcelain=v1")).toBe("");
    expect(f.calls()).toEqual([["view", "@mdn/browser-compat-data", "dist-tags.latest", "--json"]]);
    expect(existsSync(f.output)).toBe(false);
  });

  it("refuses existing edits before any package-manager command", () => {
    const f = fixture(versions);
    writeFileSync(join(f.repo, "local.txt"), "Existing work");
    const result = f.run();
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("Source refresh requires a clean checkout.");
    expect(f.calls()).toEqual([]);
    expect(readFileSync(join(f.repo, "local.txt"), "utf8")).toBe("Existing work");
  });

  it("installs only exact source versions without scripts before preview and generation", () => {
    const f = fixture({ "@mdn/browser-compat-data": ["1.0.1"], "web-features": ["2.0.0"] });
    const result = f.run();
    expect(result.status, result.stderr).toBe(0);
    expect(readFileSync(f.output, "utf8")).toBe("changed=true\n");
    expect(f.calls()[2]).toEqual([
      "install",
      "--save-exact",
      "--ignore-scripts",
      "--no-audit",
      "--no-fund",
      "@mdn/browser-compat-data@1.0.1",
      "web-features@2.0.0"
    ]);
    expect(
      f
        .calls()
        .slice(3)
        .map((args) => args.slice(0, 2))
    ).toEqual([
      ["run", "source-update:preview"],
      ["run", "generate"]
    ]);
    expect(JSON.parse(readFileSync(join(f.repo, "package.json"), "utf8"))).toEqual({
      dependencies: { ...versions, "@mdn/browser-compat-data": "1.0.1" }
    });
  });
});

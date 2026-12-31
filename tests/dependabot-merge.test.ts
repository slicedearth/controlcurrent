import { describe, expect, it, vi } from "vitest";
import {
  compatibleUpdate,
  dependencyReady,
  mergeDependency,
  pinnedActionChange,
  routineLock,
  routineManifest
} from "../tools/dependabot-merge";

const base = "a".repeat(40),
  head = "b".repeat(40),
  root = "/repos/slicedearth/controlcurrent";
const manifest = {
  name: "fixture",
  version: "1.0.0",
  dependencies: { example: "1.2.0" },
  devDependencies: {},
  scripts: { test: "vitest run" }
};
const updated = { ...manifest, dependencies: { example: "1.3.1" } };
const lock = (version: string, pkg: unknown = manifest) => ({
  name: "fixture",
  version: "1.0.0",
  lockfileVersion: 3,
  packages: {
    "": pkg,
    "node_modules/example": {
      version,
      license: "MIT",
      resolved: `https://registry.npmjs.org/example/-/example-${version}.tgz`,
      integrity: `sha512-${"a".repeat(86)}==`
    }
  }
});
function fixture() {
  const pr = {
    number: 17,
    state: "open",
    draft: false,
    mergeable: true,
    mergeable_state: "clean",
    commits: 1,
    changed_files: 2,
    user: { login: "dependabot[bot]", type: "Bot" },
    labels: [],
    head: {
      sha: head,
      ref: "dependabot/npm_and_yarn/example-1.3.1",
      repo: { full_name: "slicedearth/controlcurrent" }
    },
    base: { sha: base, ref: "main", repo: { full_name: "slicedearth/controlcurrent" } }
  };
  const data = new Map<string, unknown>([
    [`${root}/git/ref/heads/main`, { object: { sha: base } }],
    [`${root}/pulls/17`, pr],
    [
      `${root}/commits/${head}`,
      {
        sha: head,
        author: { login: "dependabot[bot]" },
        committer: { login: "web-flow" },
        commit: { verification: { verified: true } },
        parents: [{ sha: base }],
        files: [
          { filename: "package.json", status: "modified" },
          { filename: "package-lock.json", status: "modified" }
        ]
      }
    ],
    [
      `${root}/commits/${head}/check-runs?per_page=100`,
      { total_count: 1, check_runs: [{ status: "completed", conclusion: "success" }] }
    ],
    [`${root}/pulls/17/reviews?per_page=100`, []]
  ]);
  for (const [name, before, after] of [
    ["package.json", manifest, updated],
    ["package-lock.json", lock("1.2.0"), lock("1.3.1", updated)]
  ] as const) {
    for (const [sha, value] of [
      [base, before],
      [head, after]
    ] as const) {
      const contents = JSON.stringify(value);
      data.set(`${root}/contents/${name}?ref=${sha}`, {
        encoding: "base64",
        content: Buffer.from(contents).toString("base64"),
        size: Buffer.byteLength(contents)
      });
    }
  }
  for (const [id, file, names] of [
    [1, "ci.yml", ["verify", "browser"]],
    [2, "codeql.yml", ["analyse"]],
    [3, "dependency-review.yml", ["review"]]
  ] as const) {
    data.set(
      `${root}/actions/workflows/${file}/runs?event=pull_request&head_sha=${head}&per_page=30`,
      {
        total_count: 1,
        workflow_runs: [
          {
            id,
            run_attempt: 2,
            head_sha: head,
            event: "pull_request",
            path: `.github/workflows/${file}`,
            head_repository: { full_name: "slicedearth/controlcurrent" },
            status: "completed",
            conclusion: "success"
          }
        ]
      }
    );
    data.set(`${root}/actions/runs/${String(id)}/attempts/2/jobs?per_page=100`, {
      total_count: names.length,
      jobs: names.map((name) => ({ name, status: "completed", conclusion: "success" }))
    });
  }
  const read = vi.fn((path: string) => Promise.resolve(structuredClone(data.get(path))));
  const merge = vi.fn(() => Promise.resolve({ merged: true }));
  return { data, pr, read, merge };
}

describe("routine dependency merge policy", () => {
  it.each([
    ["1.2.3", "1.3.0", true],
    ["1.2.3", "1.2.4", true],
    ["1.2.3", "2.0.0", false],
    ["0.2.1", "0.3.0", false],
    ["1.2.3", "1.2.2", false],
    ["1.2.3", "^1.2.4", false],
    ["1.2.3", "1.3.0-beta.1", false]
  ])("classifies %s to %s", (before, after, expected) =>
    expect(compatibleUpdate(before, after)).toBe(expected)
  );
  it("accepts ordinary version changes but holds scripts, new declarations and trust packages", () => {
    expect(routineManifest(manifest, updated)).toBe(true);
    expect(routineManifest(manifest, { ...updated, scripts: { test: "another command" } })).toBe(
      false
    );
    expect(
      routineManifest(manifest, {
        ...updated,
        dependencies: { ...updated.dependencies, added: "1.0.0" }
      })
    ).toBe(false);
    for (const name of ["@mdn/browser-compat-data", "web-features", "@sigstore/tuf"]) {
      expect(
        routineManifest(
          { ...manifest, dependencies: { [name]: "1.0.0" } },
          { ...manifest, dependencies: { [name]: "1.0.1" } }
        )
      ).toBe(false);
    }
  });
  it("retains lock origins, licences, scripts and compatibility", () => {
    const after = lock("1.3.1", updated);
    expect(routineLock(lock("1.2.0"), after)).toBe(true);
    for (const change of [
      { resolved: "https://example.invalid/package.tgz" },
      { license: "unreviewed" },
      { hasInstallScript: true },
      { link: true },
      { version: "2.0.0" }
    ]) {
      const next = structuredClone(after);
      Object.assign(next.packages["node_modules/example"], change);
      expect(routineLock(lock("1.2.0"), next)).toBe(false);
    }
  });
  it("accepts only complete same-action, same-major immutable pin changes", () => {
    const file = {
      filename: ".github/workflows/ci.yml",
      status: "modified",
      additions: 1,
      deletions: 1,
      changes: 2,
      patch: `@@ -1 +1 @@\n-      - uses: actions/checkout@${base} # v7.0.0\n+      - uses: actions/checkout@${head} # v7.0.1`
    };
    expect(pinnedActionChange(file)).toBe(true);
    for (const change of [
      { patch: file.patch.replace("v7.0.1", "v8.0.0") },
      { patch: file.patch.replace(`@${head}`, "@main") },
      { changes: 3 },
      {
        patch: file.patch.replace("+      - uses: actions/checkout", "+      - uses: other/action")
      },
      { patch: file.patch + "\n+      run: extra-command", additions: 2, changes: 3 }
    ])
      expect(pinnedActionChange({ ...file, ...change })).toBe(false);
  });
  it("uses current signed bot commits, complete latest attempts and exact-head squash merges", async () => {
    const f = fixture();
    await expect(mergeDependency(17, f.read, f.merge, false)).resolves.toBe(true);
    expect(f.merge).toHaveBeenCalledExactlyOnceWith(17, head);
    expect(f.read.mock.calls.filter(([path]) => path.endsWith("/git/ref/heads/main"))).toHaveLength(
      2
    );
  });
  it("never writes in dry-run mode", async () => {
    const f = fixture();
    await expect(mergeDependency(17, f.read, f.merge, true)).resolves.toBe(true);
    expect(f.merge).not.toHaveBeenCalled();
  });
  it.each([
    { draft: true },
    { mergeable_state: "behind" },
    { commits: 2 },
    { changed_files: 3 },
    { labels: [{ name: "do-not-merge" }] },
    { user: { login: "someone", type: "User" } }
  ])("holds ineligible pull metadata %j", async (change) => {
    const f = fixture();
    Object.assign(f.pr, change);
    await expect(mergeDependency(17, f.read, f.merge, false)).resolves.toBe(false);
    expect(f.merge).not.toHaveBeenCalled();
  });
  it.each(["queued", "in_progress", "failure", "cancelled", "skipped"])(
    "does not use old success when a newer run is %s",
    async (state) => {
      const f = fixture(),
        key = `${root}/actions/workflows/ci.yml/runs?event=pull_request&head_sha=${head}&per_page=30`;
      const original = f.data.get(key) as {
        total_count: number;
        workflow_runs: Record<string, unknown>[];
      };
      original.total_count = 2;
      original.workflow_runs.push({
        ...original.workflow_runs[0],
        id: 4,
        status: ["queued", "in_progress"].includes(state) ? state : "completed",
        conclusion: ["queued", "in_progress"].includes(state) ? null : state
      });
      await expect(mergeDependency(17, f.read, f.merge, false)).resolves.toBe(false);
      expect(f.merge).not.toHaveBeenCalled();
    }
  );
  it.each([
    [],
    [{ name: "browser", status: "completed", conclusion: "skipped" }],
    [{ name: "verify", status: "completed", conclusion: "success" }]
  ])("requires every named successful job", async (...jobs) => {
    const f = fixture();
    f.data.set(`${root}/actions/runs/1/attempts/2/jobs?per_page=100`, {
      total_count: jobs.length,
      jobs
    });
    await expect(dependencyReady(17, f.read)).resolves.toBeUndefined();
  });
  it("refuses truncated results, review objections and failing extra checks", async () => {
    const f = fixture();
    f.data.set(`${root}/commits/${head}/check-runs?per_page=100`, {
      total_count: 2,
      check_runs: []
    });
    await expect(dependencyReady(17, f.read)).rejects.toThrow(/Incomplete/u);
    const g = fixture();
    g.data.set(`${root}/pulls/17/reviews?per_page=100`, [{ state: "CHANGES_REQUESTED" }]);
    await expect(dependencyReady(17, g.read)).resolves.toBeUndefined();
    const h = fixture();
    h.data.set(`${root}/commits/${head}/check-runs?per_page=100`, {
      total_count: 1,
      check_runs: [{ status: "completed", conclusion: "failure" }]
    });
    await expect(dependencyReady(17, h.read)).resolves.toBeUndefined();
  });
  it("rechecks both head and base before any write", async () => {
    for (const changeHead of [true, false]) {
      const f = fixture();
      let calls = 0;
      const read = async (path: string) => {
        const data = await f.read(path);
        if (path === `${root}/${changeHead ? "pulls/17" : "git/ref/heads/main"}` && ++calls === 2)
          return changeHead
            ? { ...f.pr, head: { ...f.pr.head, sha: "c".repeat(40) } }
            : { object: { sha: "c".repeat(40) } };
        return data;
      };
      await expect(mergeDependency(17, read, f.merge, false)).resolves.toBe(false);
      expect(f.merge).not.toHaveBeenCalled();
    }
  });
});

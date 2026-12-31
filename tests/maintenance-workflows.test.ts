import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { auditDependencyMergeWorkflow, auditSourceRefreshWorkflow } from "../src/repository-audit";

describe("maintenance workflow boundaries", () => {
  it("keeps the merge policy on trusted main with a separate scoped token", () => {
    const source = readFileSync(".github/workflows/dependabot-merge.yml", "utf8");
    expect(() => auditDependencyMergeWorkflow(source)).not.toThrow();
    for (const changed of [
      source.replace("ref: ${{ github.sha }}", "ref: ${{ github.event.workflow_run.head_sha }}"),
      source.replace("DEPENDENCY_AUTOMERGE == 'true'", "DEPENDENCY_AUTOMERGE != 'false'"),
      source + "\n      - run: npm ci\n",
      source.replace("      contents: read", "      contents: write"),
      source.replace("default: true", "default: false")
    ])
      expect(() => auditDependencyMergeWorkflow(changed)).toThrow(/auto-merge/u);
  });
  it("keeps all dependency execution away from source proposal credentials", () => {
    const source = readFileSync(".github/workflows/source-review.yml", "utf8");
    expect(() => auditSourceRefreshWorkflow(source)).not.toThrow();
    for (const changed of [
      source.replace("run: npm run verify", "run: npm run build"),
      source.replace("run: npm audit signatures", "run: npm --version"),
      source.replace("run: npm run source:update", "run: echo ${{ secrets.TEST_TOKEN }}"),
      source + "\n      - run: npm ci\n",
      source.replace("source-update-transfer.ts restore", "other-script.ts restore")
    ])
      expect(() => auditSourceRefreshWorkflow(changed)).toThrow(/Source refresh/u);
  });
  it("groups routine updates and keeps source regeneration and compatibility holds explicit", () => {
    const source = readFileSync(".github/dependabot.yml", "utf8");
    expect(source).toContain("production-minor-and-patch");
    expect(source).toContain("development-minor-and-patch");
    expect(source).toContain("actions-minor-and-patch");
    expect(source).toContain('dependency-name: "@mdn/browser-compat-data"');
    expect(source).toContain("dependency-name: web-features");
    expect(source).toContain("dependency-name: typescript");
    expect(source).toContain('dependency-name: "@types/node"');
    expect(source).not.toContain("/tools/npm-toolchain");
  });
});

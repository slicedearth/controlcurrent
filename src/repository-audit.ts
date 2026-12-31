export const MAX_PUBLIC_JSON_FILE_BYTES = 2 * 1_024 * 1_024;
export const MAX_PUBLIC_JSON_TOTAL_BYTES = 5 * 1_024 * 1_024;
export const MAX_WORKFLOW_BYTES = 128 * 1_024;

export const ALLOWED_PUBLIC_DATA_FILES = new Set([
  "data/change-events.json",
  "data/selected-bcd.json",
  "data/wpt-snapshot.json",
  "data/source-history.json"
]);

export const ALLOWED_SYNTHETIC_EXAMPLE_FILES = new Set([
  "examples/collector-manifest.example.json",
  "examples/evidence-bundle.example.json",
  "examples/evidence-policy.json",
  "examples/headers.example.json",
  "examples/policy-profile.json",
  "examples/scope-inventory.json"
]);

export const ALLOWED_PUBLIC_SCHEMA_FILES = new Set([
  "public/schemas/browser-policy-evaluation.schema.json",
  "public/schemas/browser-policy-profile.schema.json",
  "public/schemas/decision-packet.schema.json",
  "public/schemas/evidence-policy-evaluation.schema.json",
  "public/schemas/evidence-policy-profile.schema.json",
  "public/schemas/index.json",
  "public/schemas/reduced-evidence-report.schema.json"
]);

const prohibitedBasenames = new Set([
  "controlcurrent-collected-evidence.json",
  "controlcurrent-profile.json",
  "controlcurrent-plan-comparison.json",
  "controlcurrent-engineering-report.md",
  "controlcurrent-policy.json",
  "controlcurrent-decision-report.html",
  "controlcurrent-decision-packet.json",
  "source-review.json",
  "controlcurrent-evidence-report.json",
  "controlcurrent-evidence-comparison.json",
  "report.json",
  "statement.json",
  "sigstore-bundle.json",
  "evidence-policy-evaluation.json"
]);

const prohibitedJsonPatterns = [
  /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/iu,
  /\b(?:api|access|auth|secret)[_-]?key["']?\s*[:=]\s*["'][^"']{8,}/iu,
  /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/u,
  /\b(?:sk|ghp|github_pat)_[A-Za-z0-9_]{20,}\b/u,
  /https?:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?/iu,
  /\b10\.(?:\d{1,3}\.){2}\d{1,3}\b/u,
  /\b192\.168\.(?:\d{1,3}\.)\d{1,3}\b/u,
  /\b172\.(?:1[6-9]|2\d|3[01])\.(?:\d{1,3}\.)\d{1,3}\b/u
];

function basename(path: string): string {
  return path.split("/").at(-1) ?? path;
}

export function auditRepositoryPaths(files: readonly string[]): void {
  for (const file of files) {
    if (prohibitedBasenames.has(basename(file))) {
      throw new Error(`${file} is a local evidence or profile export and must not be tracked.`);
    }
    if (file.startsWith("data/") && !ALLOWED_PUBLIC_DATA_FILES.has(file)) {
      throw new Error(`${file} is not an approved public data file.`);
    }
    if (file.startsWith("examples/") && !ALLOWED_SYNTHETIC_EXAMPLE_FILES.has(file)) {
      throw new Error(`${file} is not an approved synthetic example file.`);
    }
    if (file.startsWith("public/schemas/") && !ALLOWED_PUBLIC_SCHEMA_FILES.has(file)) {
      throw new Error(`${file} is not an approved public JSON Schema file.`);
    }
  }
}

export function auditPublicJson(file: string, contents: string, bytes: number): void {
  if (bytes > MAX_PUBLIC_JSON_FILE_BYTES) {
    throw new Error(`${file} exceeds the public JSON file bound.`);
  }
  JSON.parse(contents);
  for (const pattern of prohibitedJsonPatterns) {
    if (pattern.test(contents)) {
      throw new Error(`${file} matches prohibited public JSON content.`);
    }
  }
}

export function auditPublicJsonTotal(bytes: number): void {
  if (bytes > MAX_PUBLIC_JSON_TOTAL_BYTES) {
    throw new Error("Approved public JSON exceeds the aggregate size bound.");
  }
}

export function auditWorkflow(file: string, contents: string, bytes: number): void {
  if (bytes > MAX_WORKFLOW_BYTES) {
    throw new Error(`${file} exceeds the workflow file bound.`);
  }
  if (/^\s*pull_request_target\s*:/mu.test(contents)) {
    throw new Error(`${file} uses the privileged pull_request_target trigger.`);
  }
  if (/\bself-hosted\b/u.test(contents)) {
    throw new Error(`${file} uses a self-hosted runner.`);
  }
  if (/^\s*permissions:\s*write-all\s*$/mu.test(contents)) {
    throw new Error(`${file} grants write-all permissions.`);
  }

  for (const match of contents.matchAll(/^\s*(?:-\s*)?uses:\s*([^\s#]+)(?:\s+#\s*(.+))?$/gmu)) {
    const reference = match[1];
    if (!reference || reference.startsWith("./")) continue;
    const at = reference.lastIndexOf("@");
    const revision = at === -1 ? "" : reference.slice(at + 1);
    if (!/^[a-f0-9]{40}$/u.test(revision)) {
      throw new Error(`${file} uses an action that is not pinned to a full commit SHA.`);
    }
    if (!/^v\d+\.\d+\.\d+(?:\s|$)/u.test(match[2] ?? "")) {
      throw new Error(`${file} is missing a reviewed version comment for ${reference}.`);
    }
  }
}

function workflowJob(contents: string, name: string): string {
  const jobsIndex = contents.indexOf("\njobs:\n");
  if (jobsIndex === -1) throw new Error("Workflow has no jobs block.");
  const jobs = contents.slice(jobsIndex + 1);
  const matches = [...jobs.matchAll(/^ {2}([A-Za-z0-9_-]+):\s*$/gmu)];
  const current = matches.findIndex((match) => match[1] === name);
  if (current === -1) throw new Error(`Workflow has no ${name} job.`);
  const start = matches[current]?.index ?? 0;
  const end = matches[current + 1]?.index ?? jobs.length;
  return jobs.slice(start, end);
}

export function auditPagesWorkflow(contents: string): void {
  const build = workflowJob(contents, "build");
  const deploy = workflowJob(contents, "deploy");

  if (!/^\s{6}CONTROLCURRENT_DEPLOY_TARGET:\s*github-pages\s*$/mu.test(build)) {
    throw new Error("The Pages build must select the explicit github-pages deployment target.");
  }
  if (!/^\s{6}contents:\s*read\s*$/mu.test(build)) {
    throw new Error("The Pages build job must retain read-only repository access.");
  }
  if (!/^\s{6}pages:\s*read\s*$/mu.test(build)) {
    throw new Error("The Pages build job must limit Pages access to read.");
  }
  if (/^\s{6}(?:pages|id-token):\s*write\s*$/mu.test(build)) {
    throw new Error("The Pages build job must not receive deployment credentials.");
  }
  if (!/^\s{6}pages:\s*write\s*$/mu.test(deploy)) {
    throw new Error("The Pages deploy job requires pages: write.");
  }
  if (!/^\s{6}id-token:\s*write\s*$/mu.test(deploy)) {
    throw new Error("The Pages deploy job requires id-token: write.");
  }
  if (/^\s{6}contents:\s*write\s*$/mu.test(deploy)) {
    throw new Error("The Pages deploy job must not receive repository write access.");
  }

  if (/^ {2}workflow_run:\s*$/mu.test(contents)) {
    const requiredTriggerFragments = [
      "workflows:\n      - CI",
      "types:\n      - completed",
      "branches:\n      - main"
    ];
    if (requiredTriggerFragments.some((fragment) => !contents.includes(fragment))) {
      throw new Error("The Pages workflow_run trigger must follow completed CI runs on main.");
    }
    const requiredBuildGuards = [
      "github.event.workflow_run.conclusion == 'success'",
      "github.event.workflow_run.event == 'push'",
      "github.event.workflow_run.head_branch == 'main'"
    ];
    if (requiredBuildGuards.some((guard) => !build.includes(guard))) {
      throw new Error("The Pages build must accept only successful main push CI runs.");
    }
    if (!build.includes("github.event.workflow_run.head_sha || github.sha")) {
      throw new Error("The Pages build must check out the exact commit verified by CI.");
    }
  }
}

export function auditCiWorkflow(contents: string): void {
  const verify = workflowJob(contents, "verify");
  const browser = workflowJob(contents, "browser");

  if (!verify.includes("npm audit --audit-level=high")) {
    throw new Error("CI must audit all locked dependencies at high severity.");
  }
  if (verify.includes("npm audit --omit=dev")) {
    throw new Error("CI must not exclude build and development dependencies from its audit.");
  }
  if (!/^ {4}needs:\s*verify\s*$/mu.test(browser)) {
    throw new Error("The browser job must run only after the main verification job succeeds.");
  }
  if (!/^\s*(?:-\s*)?run:\s*npm run test:e2e:install:ci\s*$/mu.test(browser)) {
    throw new Error("The browser job must install the locked browser and system dependencies.");
  }
  if (!/^\s*(?:-\s*)?run:\s*npm run test:e2e\s*$/mu.test(browser)) {
    throw new Error("The browser job must run the browser and accessibility test suite.");
  }
}

export function auditSourceUpdateWorkflow(contents: string): void {
  const inspect = workflowJob(contents, "inspect");
  const required = [
    "permissions:\n  contents: read",
    '--prefix "$RUNNER_TEMP/controlcurrent-source-preview"',
    "--package-lock=false",
    "--ignore-scripts",
    "--no-audit",
    "--no-fund",
    "npm run source-update:preview --",
    '>> "$GITHUB_STEP_SUMMARY"'
  ];
  if (required.some((fragment) => !contents.includes(fragment))) {
    throw new Error(
      "The source update preview must remain read-only, temporary, script-disabled, and summary-only."
    );
  }
  if (/\b(?:git\s+(?:add|commit|push)|gh\s+(?:pr|issue|release)|npm\s+publish)\b/u.test(inspect)) {
    throw new Error("The source update preview must not mutate a remote or publish a package.");
  }
}

export function auditDependencyMergeWorkflow(contents: string): void {
  const merge = workflowJob(contents, "merge");
  const required = [
    "permissions: {}",
    "DEPENDENCY_AUTOMERGE == 'true'",
    "github.ref == 'refs/heads/main'",
    "github.event.workflow_run.event == 'pull_request'",
    "github.event.workflow_run.actor.login == 'dependabot[bot]'",
    "github.event.workflow_run.head_repository.full_name == github.repository",
    "ref: ${{ github.sha }}",
    "persist-credentials: false",
    "tools/dependabot-merge.ts",
    "default: true",
    "permission-contents: write",
    "steps.app.outputs.token || github.token"
  ];
  if (
    required.some((part) => !contents.includes(part)) ||
    /^\s+(?:contents|pull-requests):\s*write\s*$/mu.test(merge) ||
    /\bnpm\s+(?:ci|install|run)\b/u.test(merge) ||
    /ref:\s*\$\{\{\s*github.event\./u.test(merge)
  ) {
    throw new Error(
      "Dependency auto-merge must run trusted metadata-only policy with explicit opt-in and scoped app credentials."
    );
  }
}

export function auditSourceRefreshWorkflow(contents: string): void {
  const prepare = workflowJob(contents, "prepare"),
    propose = workflowJob(contents, "propose");
  if (
    !contents.includes("permissions:\n  contents: read") ||
    /secrets\.|(?:contents|pull-requests|pages|id-token):\s*write/u.test(prepare) ||
    !prepare.includes("npm run source:update") ||
    !prepare.includes("npm run verify") ||
    !prepare.includes("npm audit --audit-level=high") ||
    !prepare.includes("npm audit signatures") ||
    !prepare.includes("npm run test:e2e") ||
    !prepare.includes("source-update-transfer.ts pack") ||
    !propose.includes("needs: prepare") ||
    !propose.includes("ref: ${{ github.sha }}") ||
    !propose.includes("source-update-transfer.ts restore") ||
    !propose.includes("branch: maintenance/browser-sources") ||
    !propose.includes("source-update-${{ github.run_id }}-${{ github.run_attempt }}") ||
    /\bnpm\s+(?:ci|install|run)\b/u.test(propose)
  ) {
    throw new Error(
      "Source refresh must separate read-only verification from bounded data-only PR publication."
    );
  }
}

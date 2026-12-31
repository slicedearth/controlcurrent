import { execFile } from "node:child_process";
import { realpathSync } from "node:fs";
import { promisify } from "node:util";
import { pathToFileURL } from "node:url";

const run = promisify(execFile);
const REPOSITORY = "slicedearth/controlcurrent";
const ROOT = `/repos/${REPOSITORY}`;
const SHA = /^[a-f0-9]{40}$/u;
const REQUIRED = [
  { file: "ci.yml", jobs: ["verify", "browser"] },
  { file: "codeql.yml", jobs: ["analyse"] },
  { file: "dependency-review.yml", jobs: ["review"] }
];
const MANUAL_PACKAGES = new Set([
  "@mdn/browser-compat-data",
  "web-features",
  "@sigstore/bundle",
  "@sigstore/protobuf-specs",
  "@sigstore/tuf",
  "@sigstore/verify"
]);
type ObjectValue = Record<string, unknown>;
export type ReadMetadata = (path: string) => Promise<unknown>;
export type MergePull = (number: number, sha: string) => Promise<unknown>;

function object(value: unknown): ObjectValue {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw new Error("Incomplete dependency metadata.");
  return value as ObjectValue;
}

function list(value: unknown, maximum = 100): ObjectValue[] {
  if (!Array.isArray(value) || value.length > maximum)
    throw new Error("Dependency metadata exceeds its bound.");
  return value.map(object);
}

function complete(value: unknown, key: string, maximum: number): ObjectValue[] {
  const data = object(value);
  const rows = list(data[key], maximum);
  if (data.total_count !== rows.length) throw new Error("Incomplete dependency results.");
  return rows;
}

function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object")
    return `{${Object.entries(value)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([key, item]) => `${JSON.stringify(key)}:${canonical(item)}`)
      .join(",")}}`;
  if (value === undefined) return "undefined";
  return JSON.stringify(value);
}

export function compatibleUpdate(before: unknown, after: unknown): boolean {
  if (typeof before !== "string" || typeof after !== "string") return false;
  const parse = (value: string) =>
    /^\d+\.\d+\.\d+$/u.test(value) ? value.split(".").map(Number) : [];
  const a = parse(before),
    b = parse(after);
  if (a.length !== 3 || b.length !== 3 || [...a, ...b].some((v) => !Number.isSafeInteger(v)))
    return false;
  return (
    a[0] === b[0] &&
    (a[0] !== 0 || a[1] === b[1]) &&
    ((b[1] ?? -1) > (a[1] ?? -1) || (b[1] === a[1] && (b[2] ?? -1) >= (a[2] ?? -1)))
  );
}

/** Only version changes within existing dependency declarations can be routine updates. */
export function routineManifest(before: unknown, after: unknown): boolean {
  const a = structuredClone(object(before)),
    b = structuredClone(object(after));
  for (const group of ["dependencies", "devDependencies"]) {
    const oldDependencies = object(a[group]),
      newDependencies = object(b[group]);
    if (
      canonical(Object.keys(oldDependencies).sort()) !==
      canonical(Object.keys(newDependencies).sort())
    )
      return false;
    for (const [name, version] of Object.entries(newDependencies)) {
      if (version === oldDependencies[name]) continue;
      if (MANUAL_PACKAGES.has(name) || !compatibleUpdate(oldDependencies[name], version))
        return false;
    }
  }
  delete a.dependencies;
  delete a.devDependencies;
  delete b.dependencies;
  delete b.devDependencies;
  return canonical(a) === canonical(b);
}

/** Lockfile-only updates retain registry origins, licence terms and script permissions. */
export function routineLock(before: unknown, after: unknown): boolean {
  const a = object(before),
    b = object(after);
  if (
    a.lockfileVersion !== 3 ||
    b.lockfileVersion !== 3 ||
    a.name !== b.name ||
    a.version !== b.version
  )
    return false;
  const oldPackages = object(a.packages),
    newPackages = object(b.packages);
  if (Object.keys(newPackages).length > 1500 || !routineManifest(oldPackages[""], newPackages[""]))
    return false;
  for (const [path, raw] of Object.entries(newPackages)) {
    if (!path) continue;
    const current = object(raw),
      previous = oldPackages[path] ? object(oldPackages[path]) : undefined;
    if (canonical(current) === canonical(previous)) continue;
    if (
      !/^node_modules\/(?:@[a-z0-9._-]+\/)?[a-z0-9._/-]+$/u.test(path) ||
      path.includes("..") ||
      current.link ||
      current.inBundle ||
      typeof current.resolved !== "string" ||
      !/^https:\/\/registry\.npmjs\.org\/(?:@[a-z0-9._-]+\/)?[a-z0-9._-]+\/-\/[a-z0-9._-]+\.tgz$/u.test(
        current.resolved
      ) ||
      typeof current.integrity !== "string" ||
      !/^sha512-[A-Za-z0-9+/]{86}==$/u.test(current.integrity)
    )
      return false;
    if (
      current.hasInstallScript &&
      (!previous || previous.version !== current.version || !previous.hasInstallScript)
    )
      return false;
    if (
      !previous ||
      current.license !== previous.license ||
      !compatibleUpdate(previous.version, current.version)
    )
      return false;
    if (
      [...MANUAL_PACKAGES].some((name) => path.endsWith(`node_modules/${name}`)) &&
      previous.version !== current.version
    )
      return false;
  }
  return true;
}

export function pinnedActionChange(input: unknown): boolean {
  const file = object(input);
  if (
    file.status !== "modified" ||
    typeof file.filename !== "string" ||
    !/^\.github\/workflows\/[a-z0-9-]+\.yml$/u.test(file.filename) ||
    typeof file.patch !== "string" ||
    typeof file.additions !== "number" ||
    file.additions < 1 ||
    file.additions !== file.deletions
  )
    return false;
  const lines = file.patch.split("\n").filter((line) => /^[+-]/u.test(line));
  if (lines.length !== file.changes) return false;
  const pins = lines.map((line) =>
    /^([+-])( +(?:- )?uses: [A-Za-z0-9_./-]+)@([a-f0-9]{40}) # v(\d+\.\d+\.\d+)(?: .*)?$/u.exec(
      line
    )
  );
  if (pins.some((pin) => !pin)) return false;
  const oldPins = pins.filter((pin) => pin?.[1] === "-");
  const newPins = pins.filter((pin) => pin?.[1] === "+");
  return (
    oldPins.length === newPins.length &&
    oldPins.every(
      (old, i) =>
        old?.[2] === newPins[i]?.[2] &&
        old?.[3] !== newPins[i]?.[3] &&
        compatibleUpdate(old?.[4], newPins[i]?.[4])
    )
  );
}

async function jsonFile(read: ReadMetadata, path: string, sha: string): Promise<unknown> {
  const data = object(await read(`${ROOT}/contents/${path}?ref=${sha}`));
  if (
    data.encoding !== "base64" ||
    typeof data.content !== "string" ||
    data.content.length > 1024 * 1024 ||
    typeof data.size !== "number" ||
    data.size > 768 * 1024
  )
    throw new Error("Invalid dependency file.");
  const decoded = Buffer.from(data.content, "base64");
  if (decoded.length !== data.size) throw new Error("Incomplete dependency file.");
  return JSON.parse(decoded.toString("utf8")) as unknown;
}

function eligiblePull(pr: ObjectValue, number: number, sha: string, base: string): boolean {
  const head = object(pr.head),
    target = object(pr.base);
  return (
    pr.number === number &&
    pr.state === "open" &&
    pr.draft === false &&
    pr.mergeable === true &&
    pr.mergeable_state === "clean" &&
    pr.commits === 1 &&
    object(pr.user).login === "dependabot[bot]" &&
    object(pr.user).type === "Bot" &&
    head.sha === sha &&
    object(head.repo).full_name === REPOSITORY &&
    target.ref === "main" &&
    target.sha === base &&
    object(target.repo).full_name === REPOSITORY &&
    /^dependabot\/(npm_and_yarn|github_actions)\//u.test(String(head.ref)) &&
    !list(pr.labels).some((label) =>
      ["do-not-merge", "manual-review"].includes(String(label.name).toLowerCase())
    )
  );
}

export async function dependencyReady(
  number: number,
  read: ReadMetadata
): Promise<string | undefined> {
  if (!Number.isSafeInteger(number) || number < 1) throw new Error("Invalid pull request.");
  const reference = object(await read(`${ROOT}/git/ref/heads/main`));
  const base = String(object(reference.object).sha);
  const pr = object(await read(`${ROOT}/pulls/${String(number)}`));
  const sha = String(object(pr.head).sha);
  if (!SHA.test(base) || !SHA.test(sha) || !eligiblePull(pr, number, sha, base)) return;
  const commit = object(await read(`${ROOT}/commits/${sha}`));
  const parents = list(commit.parents),
    details = object(commit.commit),
    files = list(commit.files);
  if (
    commit.sha !== sha ||
    object(commit.author).login !== "dependabot[bot]" ||
    object(commit.committer).login !== "web-flow" ||
    object(details.verification).verified !== true ||
    parents.length !== 1 ||
    parents[0]?.sha !== base ||
    files.length === 0 ||
    pr.changed_files !== files.length
  )
    return;
  for (const file of files) {
    if (file.status !== "modified") return;
    if (file.filename === "package.json" || file.filename === "package-lock.json") {
      const before = await jsonFile(read, file.filename, base),
        after = await jsonFile(read, file.filename, sha);
      if (
        !(file.filename === "package.json"
          ? routineManifest(before, after)
          : routineLock(before, after))
      )
        return;
    } else if (!pinnedActionChange(file)) return;
  }
  for (const workflow of REQUIRED) {
    const runs = complete(
      await read(
        `${ROOT}/actions/workflows/${workflow.file}/runs?event=pull_request&head_sha=${sha}&per_page=30`
      ),
      "workflow_runs",
      30
    );
    if (
      runs.some(
        (item) =>
          item.head_sha !== sha ||
          item.event !== "pull_request" ||
          item.path !== `.github/workflows/${workflow.file}` ||
          object(item.head_repository).full_name !== REPOSITORY ||
          !Number.isSafeInteger(item.id) ||
          !Number.isSafeInteger(item.run_attempt) ||
          Number(item.id) < 1 ||
          Number(item.run_attempt) < 1
      )
    )
      return;
    const latest = runs.sort((a, b) => Number(b.id) - Number(a.id))[0];
    if (latest?.status !== "completed" || latest.conclusion !== "success") return;
    const jobs = complete(
      await read(
        `${ROOT}/actions/runs/${String(latest.id)}/attempts/${String(latest.run_attempt)}/jobs?per_page=100`
      ),
      "jobs",
      100
    );
    if (
      workflow.jobs.some((name) => {
        const matching = jobs.filter((job) => job.name === name);
        return (
          matching.length !== 1 ||
          matching[0]?.status !== "completed" ||
          matching[0].conclusion !== "success"
        );
      })
    )
      return;
  }
  const checks = complete(
    await read(`${ROOT}/commits/${sha}/check-runs?per_page=100`),
    "check_runs",
    100
  );
  if (
    !checks.length ||
    checks.some(
      (check) =>
        check.status !== "completed" ||
        !["success", "neutral", "skipped"].includes(String(check.conclusion))
    )
  )
    return;
  const reviews = list(await read(`${ROOT}/pulls/${String(number)}/reviews?per_page=100`));
  if (reviews.length >= 100 || reviews.some((review) => review.state === "CHANGES_REQUESTED"))
    return;
  const current = object(await read(`${ROOT}/pulls/${String(number)}`));
  const main = object(await read(`${ROOT}/git/ref/heads/main`));
  if (!eligiblePull(current, number, sha, base) || object(main.object).sha !== base) return;
  return sha;
}

export async function mergeDependency(
  number: number,
  read: ReadMetadata,
  merge: MergePull,
  dryRun: boolean
): Promise<boolean> {
  const sha = await dependencyReady(number, read);
  if (!sha) return false;
  if (!dryRun) {
    const result = object(await merge(number, sha));
    if (result.merged !== true) throw new Error("Dependency merge was not completed.");
  }
  return true;
}

async function api(path: string, args: string[] = []): Promise<unknown> {
  if (!path.startsWith(`${ROOT}/`) || /[\r\n]/u.test(path))
    throw new Error("Unexpected dependency API path.");
  const result = await run("gh", ["api", path, ...args], {
    timeout: 30_000,
    maxBuffer: 2 * 1024 * 1024
  });
  return JSON.parse(result.stdout) as unknown;
}

async function main(): Promise<void> {
  if (
    process.env.GITHUB_REPOSITORY !== REPOSITORY ||
    process.env.GITHUB_REF !== "refs/heads/main" ||
    !process.env.GH_TOKEN ||
    !["true", "false"].includes(process.env.DRY_RUN ?? "")
  )
    throw new Error("Invalid maintenance context.");
  const current = object(await api(`${ROOT}/git/ref/heads/main`));
  if (object(current.object).sha !== process.env.GITHUB_SHA) {
    throw new Error("The trusted merge policy is no longer current main.");
  }
  const pulls = list(await api(`${ROOT}/pulls?state=open&base=main&per_page=100`));
  if (pulls.length >= 100) throw new Error("Pull request list is incomplete.");
  for (const pull of pulls) {
    if (object(pull.user).login !== "dependabot[bot]") continue;
    const number = Number(pull.number);
    const accepted = await mergeDependency(
      number,
      api,
      (id, sha) =>
        api(`${ROOT}/pulls/${String(id)}/merge`, [
          "--method",
          "PUT",
          "-f",
          `sha=${sha}`,
          "-f",
          "merge_method=squash"
        ]),
      process.env.DRY_RUN !== "false"
    );
    console.log(
      `Dependency update #${String(number)}: ${accepted ? (process.env.DRY_RUN === "true" ? "eligible (dry run)" : "merged") : "held for review or checks"}.`
    );
    // Strictly current bases serialise merges; let other branches rebase and rerun CI.
    if (accepted && process.env.DRY_RUN === "false") break;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  main().catch(() => {
    console.error(
      "Dependency automation stopped; inspect the current pull requests and required checks."
    );
    process.exitCode = 1;
  });
}

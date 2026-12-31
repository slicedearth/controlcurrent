import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  appendFileSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  writeFileSync
} from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

export const SOURCE_UPDATE_FILES = [
  "package.json",
  "package-lock.json",
  "data/selected-bcd.json",
  "data/change-events.json",
  "data/source-history.json"
] as const;
const MAX_BYTES = 2 * 1024 * 1024;
const PACKAGES = ["@mdn/browser-compat-data", "web-features"] as const;
type JsonObject = Record<string, unknown>;
function object(input: unknown): JsonObject {
  if (!input || typeof input !== "object" || Array.isArray(input))
    throw new Error("Invalid source update metadata.");
  return input as JsonObject;
}
function canonical(input: unknown): string {
  if (Array.isArray(input)) return `[${input.map(canonical).join(",")}]`;
  if (input && typeof input === "object")
    return `{${Object.entries(input)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([key, value]) => `${JSON.stringify(key)}:${canonical(value)}`)
      .join(",")}}`;
  if (input === undefined) return "undefined";
  return JSON.stringify(input);
}
function boundedFile(path: string): Buffer {
  const info = lstatSync(path);
  if (!info.isFile() || info.isSymbolicLink() || info.size > MAX_BYTES)
    throw new Error("Source update file is not a bounded regular file.");
  const contents = readFileSync(path);
  if (contents.length > MAX_BYTES) throw new Error("Source update file exceeds its bound.");
  return contents;
}
const digest = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");

/** Source refreshes cannot quietly change scripts, other dependencies or the rest of the lock. */
export function validateSourcePackages(
  before: unknown,
  after: unknown,
  oldLockInput: unknown,
  newLockInput: unknown
): void {
  const a = structuredClone(object(before)),
    b = structuredClone(object(after));
  for (const name of PACKAGES) {
    const version = object(b.dependencies)[name];
    if (typeof version !== "string" || !/^\d+\.\d+\.\d+$/u.test(version))
      throw new Error("Source versions must be exact releases.");
    object(a.dependencies)[name] = version;
  }
  if (canonical(a) !== canonical(b))
    throw new Error("Source refresh changed another manifest field.");
  const oldLock = structuredClone(object(oldLockInput)),
    newLock = object(newLockInput);
  const oldPackages = object(oldLock.packages),
    newPackages = object(newLock.packages);
  for (const name of PACKAGES) {
    const key = `node_modules/${name}`;
    const entry = object(newPackages[key]);
    const previous = object(oldPackages[key]);
    const dependencies = object(b.dependencies);
    if (
      entry.version !== dependencies[name] ||
      entry.license !== previous.license ||
      entry.hasInstallScript ||
      entry.link ||
      canonical(entry.dependencies ?? {}) !== canonical(previous.dependencies ?? {}) ||
      typeof entry.integrity !== "string" ||
      !/^sha512-[A-Za-z0-9+/]{86}==$/u.test(entry.integrity) ||
      entry.resolved !==
        `https://registry.npmjs.org/${name}/-/${name.slice(name.lastIndexOf("/") + 1)}-${String(entry.version)}.tgz`
    ) {
      throw new Error("Source package origin, licence, scripts or dependency contract changed.");
    }
    oldPackages[key] = entry;
    object(object(oldPackages[""]).dependencies)[name] = dependencies[name];
  }
  if (canonical(oldLock) !== canonical(newLock))
    throw new Error("Source refresh changed an unrelated locked dependency.");
}

export function transferSourceUpdate(
  mode: "pack" | "restore",
  directory: string,
  root = process.cwd()
): boolean {
  const git = (...args: string[]) =>
    execFileSync("git", args, { cwd: root, encoding: "utf8", maxBuffer: 4 * MAX_BYTES }).trim();
  const sha = git("rev-parse", "HEAD");
  if (!/^[a-f0-9]{40}$/u.test(sha)) throw new Error("Invalid source base commit.");
  const changed = git("diff", "--name-only", "HEAD").split("\n").filter(Boolean);
  if (
    git("ls-files", "--others", "--exclude-standard") ||
    changed.some(
      (path) => !SOURCE_UPDATE_FILES.includes(path as (typeof SOURCE_UPDATE_FILES)[number])
    )
  ) {
    throw new Error("Source refresh contains unrelated work.");
  }
  if (mode === "restore" && changed.length)
    throw new Error("Source publication requires a clean checkout.");
  if (mode === "pack" && !changed.length) return false;
  const incoming = new Map<string, Buffer>();
  if (mode === "pack") {
    for (const path of SOURCE_UPDATE_FILES) incoming.set(path, boundedFile(resolve(root, path)));
  } else {
    const metadata = object(
      JSON.parse(boundedFile(resolve(directory, "manifest.json")).toString("utf8"))
    );
    const files = object(metadata.files);
    if (
      metadata.schemaVersion !== 1 ||
      metadata.baseSha !== sha ||
      canonical(Object.keys(files).sort()) !== canonical([...SOURCE_UPDATE_FILES].sort())
    ) {
      throw new Error("Source update does not match this base and file set.");
    }
    for (const [index, path] of SOURCE_UPDATE_FILES.entries()) {
      const bytes = boundedFile(resolve(directory, `${String(index)}.json`));
      if (files[path] !== digest(bytes)) throw new Error("Source update digest mismatch.");
      incoming.set(path, bytes);
    }
  }
  const contents = (path: string): Buffer => {
    const bytes = incoming.get(path);
    if (!bytes) throw new Error("Missing source update file.");
    return bytes;
  };
  const json = (path: string) => JSON.parse(contents(path).toString("utf8")) as unknown;
  validateSourcePackages(
    JSON.parse(git("show", "HEAD:package.json")),
    json("package.json"),
    JSON.parse(git("show", "HEAD:package-lock.json")),
    json("package-lock.json")
  );
  const versions = object(object(json("package.json")).dependencies);
  const snapshot = object(json("data/selected-bcd.json"));
  if (
    snapshot.bcdVersion !== versions[PACKAGES[0]] ||
    snapshot.webFeaturesVersion !== versions[PACKAGES[1]]
  ) {
    throw new Error("Selected source identity does not match the updated packages.");
  }
  for (const path of SOURCE_UPDATE_FILES) json(path);
  if (mode === "pack") {
    mkdirSync(directory, { recursive: true });
    const files: Record<string, string> = {};
    for (const [index, path] of SOURCE_UPDATE_FILES.entries()) {
      const bytes = contents(path);
      writeFileSync(resolve(directory, `${String(index)}.json`), bytes, { flag: "wx" });
      files[path] = digest(bytes);
    }
    writeFileSync(
      resolve(directory, "manifest.json"),
      JSON.stringify({ schemaVersion: 1, baseSha: sha, files }),
      { flag: "wx" }
    );
  } else {
    for (const path of SOURCE_UPDATE_FILES) writeFileSync(resolve(root, path), contents(path));
  }
  return true;
}

if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  const mode = process.argv[2],
    directory = process.argv[3];
  if ((mode !== "pack" && mode !== "restore") || !directory)
    throw new Error("Use pack or restore with a transfer directory.");
  const changed = transferSourceUpdate(mode, resolve(directory));
  if (process.env.GITHUB_OUTPUT)
    appendFileSync(process.env.GITHUB_OUTPUT, `changed=${String(changed)}\n`);
  console.log(
    changed
      ? "Validated the bounded browser-source update."
      : "Browser source packages are already current."
  );
}

import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  SOURCE_UPDATE_FILES,
  transferSourceUpdate,
  validateSourcePackages
} from "../tools/source-update-transfer";

const directories: string[] = [];
const manifest = (version: string) => ({
  name: "fixture",
  version: "1.0.0",
  dependencies: { "@mdn/browser-compat-data": version, "web-features": "3.0.0" },
  scripts: { test: "test" }
});
const lock = (version: string) => ({
  name: "fixture",
  version: "1.0.0",
  lockfileVersion: 3,
  packages: {
    "": manifest(version),
    "node_modules/@mdn/browser-compat-data": {
      version,
      license: "CC0-1.0",
      integrity: `sha512-${"a".repeat(86)}==`,
      resolved: `https://registry.npmjs.org/@mdn/browser-compat-data/-/browser-compat-data-${version}.tgz`
    },
    "node_modules/web-features": {
      version: "3.0.0",
      license: "Apache-2.0",
      integrity: `sha512-${"b".repeat(86)}==`,
      resolved: "https://registry.npmjs.org/web-features/-/web-features-3.0.0.tgz"
    }
  }
});
function fixture() {
  const root = mkdtempSync(join(tmpdir(), "controlcurrent-source-transfer-"));
  directories.push(root);
  const git = (...args: string[]) => execFileSync("git", args, { cwd: root, encoding: "utf8" });
  git("init", "--quiet");
  mkdirSync(join(root, "data"));
  const update = (version: string) => {
    for (const [path, value] of Object.entries({
      "package.json": manifest(version),
      "package-lock.json": lock(version),
      "data/selected-bcd.json": { bcdVersion: version, webFeaturesVersion: "3.0.0" },
      "data/change-events.json": [],
      "data/source-history.json": { entries: [] }
    }))
      writeFileSync(join(root, path), JSON.stringify(value));
  };
  update("8.1.1");
  git("add", "--", ...SOURCE_UPDATE_FILES);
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
  const packet = mkdtempSync(join(tmpdir(), "controlcurrent-source-packet-"));
  directories.push(packet);
  return { root, git, update, packet };
}
afterEach(() => {
  for (const path of directories.splice(0)) rmSync(path, { recursive: true, force: true });
});

describe("browser-source update transfer", () => {
  it("accepts only the two exact source package updates", () => {
    expect(() =>
      validateSourcePackages(manifest("8.1.1"), manifest("8.1.2"), lock("8.1.1"), lock("8.1.2"))
    ).not.toThrow();
    expect(() =>
      validateSourcePackages(
        manifest("8.1.1"),
        { ...manifest("8.1.2"), scripts: { test: "changed" } },
        lock("8.1.1"),
        lock("8.1.2")
      )
    ).toThrow(/manifest/u);
    const changed = lock("8.1.2");
    changed.packages["node_modules/web-features"].license = "changed";
    expect(() =>
      validateSourcePackages(manifest("8.1.1"), manifest("8.1.2"), lock("8.1.1"), changed)
    ).toThrow(/licence/u);
  });
  it("holds new scripts, dependencies, ranges, origins and unrelated lock changes", () => {
    for (const change of [
      { hasInstallScript: true },
      { dependencies: { new: "1.0.0" } },
      { resolved: "https://example.invalid/data.tgz" },
      { version: "^8.1.2" }
    ]) {
      const changed = lock("8.1.2");
      Object.assign(changed.packages["node_modules/@mdn/browser-compat-data"], change);
      expect(() =>
        validateSourcePackages(manifest("8.1.1"), manifest("8.1.2"), lock("8.1.1"), changed)
      ).toThrow();
    }
    expect(() =>
      validateSourcePackages(manifest("8.1.1"), manifest("8.1.2"), lock("8.1.1"), {
        ...lock("8.1.2"),
        extra: true
      })
    ).toThrow(/unrelated/u);
  });
  it("does nothing when the source versions and retained data are unchanged", () => {
    const f = fixture();
    expect(transferSourceUpdate("pack", f.packet, f.root)).toBe(false);
  });
  it("round-trips only the complete validated files onto their original base", () => {
    const f = fixture();
    f.update("8.1.2");
    expect(transferSourceUpdate("pack", f.packet, f.root)).toBe(true);
    f.update("8.1.1");
    expect(transferSourceUpdate("restore", f.packet, f.root)).toBe(true);
    expect(JSON.parse(readFileSync(join(f.root, "data/selected-bcd.json"), "utf8"))).toMatchObject({
      bcdVersion: "8.1.2"
    });
  });
  it("rejects unrelated working changes and refuses to replace a dirty destination", () => {
    const f = fixture();
    f.update("8.1.2");
    writeFileSync(join(f.root, "extra.txt"), "Unrelated work");
    expect(() => transferSourceUpdate("pack", f.packet, f.root)).toThrow(/unrelated/u);
    rmSync(join(f.root, "extra.txt"));
    transferSourceUpdate("pack", f.packet, f.root);
    expect(() => transferSourceUpdate("restore", f.packet, f.root)).toThrow(/clean checkout/u);
  });
  it("rejects missing, corrupted and wrong-base transfers before writing any destination", () => {
    for (const mode of ["missing", "corrupted", "wrong base"]) {
      const f = fixture();
      f.update("8.1.2");
      transferSourceUpdate("pack", f.packet, f.root);
      f.update("8.1.1");
      if (mode === "missing") rmSync(join(f.packet, "4.json"));
      if (mode === "corrupted") writeFileSync(join(f.packet, "4.json"), "{}");
      if (mode === "wrong base") {
        const path = join(f.packet, "manifest.json"),
          packet = JSON.parse(readFileSync(path, "utf8")) as { baseSha: string };
        packet.baseSha = "c".repeat(40);
        writeFileSync(path, JSON.stringify(packet));
      }
      expect(() => transferSourceUpdate("restore", f.packet, f.root)).toThrow();
      expect(JSON.parse(readFileSync(join(f.root, "package.json"), "utf8"))).toEqual(
        manifest("8.1.1")
      );
    }
  });
});

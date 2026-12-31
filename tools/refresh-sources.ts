import { execFileSync } from "node:child_process";
import { appendFileSync, readFileSync } from "node:fs";

const run = (command: string, args: string[]) =>
  execFileSync(command, args, {
    encoding: "utf8",
    timeout: 180_000,
    maxBuffer: 2 * 1024 * 1024
  });
if (run("git", ["status", "--porcelain=v1"]).trim())
  throw new Error("Source refresh requires a clean checkout.");
const manifest = JSON.parse(readFileSync("package.json", "utf8")) as {
  dependencies: Record<string, string>;
};
const names = ["@mdn/browser-compat-data", "web-features"];
const packages = names.map((name) => {
  const response: unknown = JSON.parse(run("npm", ["view", name, "dist-tags.latest", "--json"]));
  const version: unknown =
    Array.isArray(response) && response.length === 1 ? response[0] : response;
  if (typeof version !== "string" || !/^\d+\.\d+\.\d+$/u.test(version))
    throw new Error("Source release is not a stable exact version.");
  return { name, version };
});
if (packages.every(({ name, version }) => manifest.dependencies[name] === version)) {
  console.log("Browser source packages are already current.");
} else {
  process.stdout.write(
    run("npm", [
      "install",
      "--save-exact",
      "--ignore-scripts",
      "--no-audit",
      "--no-fund",
      ...packages.map(({ name, version }) => `${name}@${version}`)
    ])
  );
  process.stdout.write(
    run("npm", [
      "run",
      "source-update:preview",
      "--",
      "--bcd-package",
      "node_modules/@mdn/browser-compat-data/package.json",
      "--bcd-data",
      "node_modules/@mdn/browser-compat-data/data.json",
      "--web-features-package",
      "node_modules/web-features/package.json",
      "--web-features-data",
      "node_modules/web-features/data.json"
    ])
  );
  process.stdout.write(run("npm", ["run", "generate"]));
}

if (process.env.GITHUB_OUTPUT) {
  const changed = run("git", ["status", "--porcelain=v1"]).trim().length > 0;
  appendFileSync(process.env.GITHUB_OUTPUT, `changed=${String(changed)}\n`);
}

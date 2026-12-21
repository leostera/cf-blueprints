// Checks all Spock specs under `./specs` and `./blueprints/*/specs`.
import { existsSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";

const root = resolve(import.meta.dirname, "..");

function hasSpockFiles(dir: string): boolean {
  if (!existsSync(dir)) return false;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (hasSpockFiles(join(dir, entry.name))) return true;
    } else if (entry.name.endsWith(".spock")) {
      return true;
    }
  }
  return false;
}

const specDirs: string[] = [];
const rootSpecs = join(root, "specs");
if (hasSpockFiles(rootSpecs)) {
  specDirs.push(rootSpecs);
}

const blueprintsDir = join(root, "blueprints");
if (existsSync(blueprintsDir)) {
  for (const entry of readdirSync(blueprintsDir, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const bpSpecs = join(blueprintsDir, entry.name, "specs");
    if (hasSpockFiles(bpSpecs)) {
      specDirs.push(bpSpecs);
    }
  }
}

if (specDirs.length === 0) {
  process.stdout.write("specs:check: no .spock files found yet.\n");
  process.exit(0);
}

const home = process.env["HOME"] ?? "";
const envPath = `${home}/.pi/agent/bin:${process.env["PATH"] ?? ""}`;

for (const dir of specDirs) {
  const result = spawnSync("spock", ["check", dir], {
    stdio: "inherit",
    env: { ...process.env, PATH: envPath },
  });
  if (result.error !== undefined) {
    process.stderr.write(`specs:check: failed to run spock: ${result.error.message}\n`);
    process.exit(1);
  }
  if (result.status !== 0) {
    process.exit(result.status ?? 1);
  }
}

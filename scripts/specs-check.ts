// Checks all Spock specs under `./specs` and `./blueprints/*/specs`:
// 1. Verifies every `.spock` file contains at least one failing bug model (`expect = ...`).
// 2. Runs `spock check` on each specs directory.
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { spawnSync } from "node:child_process";

const root = resolve(import.meta.dirname, "..");

function collectSpockFiles(dir: string): string[] {
  if (!existsSync(dir)) return [];
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...collectSpockFiles(full));
    } else if (entry.name.endsWith(".spock")) {
      out.push(full);
    }
  }
  return out;
}

const specDirs: string[] = [];
const allSpockFiles: string[] = [];

const rootSpecs = join(root, "specs");
const rootFiles = collectSpockFiles(rootSpecs);
if (rootFiles.length > 0) {
  specDirs.push(rootSpecs);
  allSpockFiles.push(...rootFiles);
}

const blueprintsDir = join(root, "blueprints");
if (existsSync(blueprintsDir)) {
  for (const entry of readdirSync(blueprintsDir, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const bpSpecs = join(blueprintsDir, entry.name, "specs");
    const bpFiles = collectSpockFiles(bpSpecs);
    if (bpFiles.length > 0) {
      specDirs.push(bpSpecs);
      allSpockFiles.push(...bpFiles);
    }
  }
}

if (specDirs.length === 0) {
  process.stdout.write("specs:check: no .spock files found yet.\n");
  process.exit(0);
}

for (const file of allSpockFiles) {
  const source = readFileSync(file, "utf8");
  if (!/\bexpect\s*=/.test(source)) {
    process.stderr.write(
      `specs:check: ${relative(root, file)} must include at least one failing bug model (\`expect = ...\`).\n`,
    );
    process.exit(1);
  }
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

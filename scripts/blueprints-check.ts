// Verifies every real blueprint under `./blueprints/*`:
// 1. Ensures package.json has zero `workspace:` dependencies (blueprints are copied verbatim standalone).
// 2. Runs each blueprint's `check` script (`typecheck`, `test`, `specs:check`, `specs:test`, `semguard:check`).
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";

const root = resolve(import.meta.dirname, "..");
const blueprintsDir = join(root, "blueprints");

if (!existsSync(blueprintsDir)) {
  process.stdout.write("blueprints:check: no blueprints/ directory yet.\n");
  process.exit(0);
}

const entries = readdirSync(blueprintsDir, { withFileTypes: true })
  .filter((e) => e.isDirectory() && !e.name.startsWith("."))
  .sort((a, b) => a.name.localeCompare(b.name));

for (const entry of entries) {
  const dir = join(blueprintsDir, entry.name);
  const pkgPath = join(dir, "package.json");
  if (!existsSync(pkgPath)) continue;

  const pkgText = readFileSync(pkgPath, "utf8");
  if (pkgText.includes("workspace:")) {
    process.stderr.write(
      `blueprints:check: ${entry.name}/package.json must not contain "workspace:" dependencies (blueprints are copied verbatim standalone).\n`,
    );
    process.exit(1);
  }

  process.stdout.write(`\n=== Checking blueprint: ${entry.name} ===\n`);
  const result = spawnSync("bun", ["run", "check"], {
    cwd: dir,
    stdio: "inherit",
    env: process.env,
  });
  if (result.error !== undefined) {
    process.stderr.write(`blueprints:check: failed to run bun for ${entry.name}: ${result.error.message}\n`);
    process.exit(1);
  }
  if (result.status !== 0) {
    process.exit(result.status ?? 1);
  }
}

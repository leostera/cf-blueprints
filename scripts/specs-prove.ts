// Runs unbounded SMT inductive proofs (`bun run specs:prove`) across every blueprint under `./blueprints/*`.
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";

const root = resolve(import.meta.dirname, "..");
const blueprintsDir = join(root, "blueprints");

if (!existsSync(blueprintsDir)) {
  process.stdout.write("specs:prove: no blueprints/ directory found.\n");
  process.exit(0);
}

const entries = readdirSync(blueprintsDir, { withFileTypes: true })
  .filter((e) => e.isDirectory() && !e.name.startsWith("."))
  .sort((a, b) => a.name.localeCompare(b.name));

let provedCount = 0;

for (const entry of entries) {
  const dir = join(blueprintsDir, entry.name);
  const pkgPath = join(dir, "package.json");
  if (!existsSync(pkgPath)) continue;

  const parsed: unknown = JSON.parse(readFileSync(pkgPath, "utf8"));
  const scripts =
    typeof parsed === "object" && parsed !== null && "scripts" in parsed
      ? parsed.scripts
      : undefined;
  const hasProve =
    typeof scripts === "object" &&
    scripts !== null &&
    "specs:prove" in scripts &&
    typeof scripts["specs:prove"] === "string" &&
    scripts["specs:prove"].length > 0;
  if (!hasProve) {
    process.stderr.write(`specs:prove: blueprint ${entry.name} is missing a "specs:prove" script.\n`);
    process.exit(1);
  }

  process.stdout.write(`\n=== Proving blueprint specs (Z3): ${entry.name} ===\n`);
  const result = spawnSync("bun", ["run", "specs:prove"], {
    cwd: dir,
    stdio: "inherit",
    env: process.env,
  });
  if (result.error !== undefined) {
    process.stderr.write(`specs:prove: failed to run bun for ${entry.name}: ${result.error.message}\n`);
    process.exit(1);
  }
  if (result.status !== 0) {
    process.exit(result.status ?? 1);
  }
  provedCount += 1;
}

process.stdout.write(`\nspecs:prove: proved ${provedCount} blueprint(s) with zero CTIs.\n`);

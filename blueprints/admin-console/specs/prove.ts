#!/usr/bin/env bun
/**
 * Runs unbounded inductive SMT proofs (`spock prove --solver z3`) for every positive
 * `proof_fixed` (or fallback `fixed`) model in `specs/*.spock`.
 */

import { readdirSync, readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { homedir } from "node:os";
import { join, resolve } from "node:path";

const specsDir = resolve(import.meta.dirname);
const specFiles = readdirSync(specsDir)
  .filter((name) => name.endsWith(".spock"))
  .sort((a, b) => a.localeCompare(b));

if (specFiles.length === 0) {
  throw new Error(`No .spock files found in ${specsDir}`);
}

const agentBin = join(homedir(), ".pi", "agent", "bin");
const envPath = `${agentBin}:${process.env["PATH"] ?? ""}`;

let proved = 0;
for (const fileName of specFiles) {
  const fullPath = join(specsDir, fileName);
  const source = readFileSync(fullPath, "utf8");
  const modelName = /^model\s+proof_fixed\s*\{/m.test(source) ? "proof_fixed" : "fixed";

  const result = spawnSync(
    "spock",
    ["prove", fullPath, "--model", modelName, "--solver", "z3"],
    {
      stdio: "inherit",
      env: { ...process.env, PATH: envPath },
    },
  );

  if (result.error !== undefined) {
    throw new Error(`Failed to execute spock prove on ${fileName}: ${result.error.message}`);
  }
  if (result.status !== 0) {
    process.exitCode = result.status ?? 1;
    throw new Error(`spock prove failed for ${fileName} (model ${modelName})`);
  }
  proved += 1;
}

process.stdout.write(`spock prove: ${proved}/${specFiles.length} specs proved inductively with z3.\n`);

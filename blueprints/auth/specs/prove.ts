#!/usr/bin/env bun
/**
 * Runs unbounded inductive SMT proofs (`spock prove --solver z3`) for every positive
 * model (`proof_fixed*` when present, otherwise `fixed*`) across `specs/*.spock`.
 */

import { spawnSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const specsDir = dirname(fileURLToPath(import.meta.url));
const specFiles = readdirSync(specsDir)
  .filter((name) => name.endsWith(".spock"))
  .sort((a, b) => a.localeCompare(b));

const solver = "z3";
const homeDir = process.env["HOME"] ?? "";
const currentPath = process.env["PATH"] ?? "";
const envPath = homeDir.length > 0 ? `${homeDir}/.pi/agent/bin:${currentPath}` : currentPath;

let provedModels = 0;

for (const file of specFiles) {
  const fullPath = join(specsDir, file);
  const source = readFileSync(fullPath, "utf8");
  const fixedModels = [...source.matchAll(/^model\s+(fixed[A-Za-z0-9_]*)\s*\{/gm)]
    .map((m) => m[1])
    .filter((name): name is string => typeof name === "string");

  for (const baseModel of fixedModels) {
    const proofCandidate = `proof_${baseModel}`;
    const hasProofModel = new RegExp(`^model\\s+${proofCandidate}\\s*\\{`, "m").test(source);
    const targetModel = hasProofModel ? proofCandidate : baseModel;

    const proc = spawnSync(
      "spock",
      ["prove", fullPath, "--model", targetModel, "--solver", solver],
      {
        env: { ...process.env, PATH: envPath },
        stdio: "inherit",
      },
    );
    if (proc.error !== undefined) {
      throw proc.error;
    }
    if (proc.status !== 0) {
      throw new Error(
        `spock prove failed for ${file} (${targetModel}) with exit code ${String(proc.status)}`,
      );
    }
    provedModels += 1;
  }
}

if (provedModels === 0) {
  throw new Error("No fixed / proof_fixed models found in specs/*.spock");
}

process.stdout.write(`Proved ${provedModels} model(s) inductively with ${solver}.\n`);

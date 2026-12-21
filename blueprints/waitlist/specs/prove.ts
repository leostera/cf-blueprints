#!/usr/bin/env bun
/**
 * Runs unbounded inductive SMT proofs (`spock prove --solver z3`) on every
 * positive `proof_fixed` / `fixed` model across `specs/*.spock`.
 */

import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";

const specsDir = resolve(import.meta.dirname);
const solver = process.env["SPOCK_SOLVER"] ?? "z3";
const home = process.env["HOME"] ?? "";
const envPath = `${home}/.pi/agent/bin:${process.env["PATH"] ?? ""}`;

const spockFiles = readdirSync(specsDir)
  .filter((name) => name.endsWith(".spock"))
  .sort((a, b) => a.localeCompare(b));

if (spockFiles.length === 0) {
  throw new Error("specs:prove: no .spock files found in specs/");
}

let provedScopes = 0;

for (const filename of spockFiles) {
  const fullPath = join(specsDir, filename);
  const source = readFileSync(fullPath, "utf8");

  const fixedModels: string[] = [];
  const fixedPattern = /^model\s+(fixed[A-Za-z0-9_]*)\s*\{/gm;
  for (const match of source.matchAll(fixedPattern)) {
    const modelName = match[1];
    if (modelName !== undefined) fixedModels.push(modelName);
  }

  if (fixedModels.length === 0) {
    throw new Error(`specs:prove: no fixed model found in specs/${filename}`);
  }

  for (const modelName of fixedModels) {
    const candidateProof = `proof_${modelName}`;
    const hasProofModel = new RegExp(`^model\\s+${candidateProof}\\s*\\{`, "m").test(source);
    const targetModel = hasProofModel ? candidateProof : modelName;

    const result = spawnSync(
      "spock",
      ["prove", fullPath, "--model", targetModel, "--solver", solver],
      {
        stdio: "inherit",
        env: { ...process.env, PATH: envPath },
      },
    );
    if (result.error !== undefined) {
      throw new Error(`specs:prove: failed to run spock: ${result.error.message}`);
    }
    if (result.status !== 0) {
      throw new Error(
        `specs:prove: spock prove failed for specs/${filename} (${targetModel}) with exit code ${String(result.status)}`,
      );
    }
    provedScopes += 1;
  }
}

process.stdout.write(
  `specs:prove: proved ${provedScopes} positive model scope(s) inductively with ${solver}.\n`,
);

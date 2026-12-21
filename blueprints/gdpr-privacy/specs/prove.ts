#!/usr/bin/env bun
/**
 * Runs unbounded inductive SMT proofs (`spock prove --solver z3`) across every
 * positive `proof_fixed*` / `fixed*` model in `specs/*.spock` without running
 * negative `bug_*` counterexample models.
 */

import { spawnSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";

const SPECS_DIR = resolve(import.meta.dirname);
const SOLVER = process.env["SPOCK_SOLVER"] ?? "z3";
const PATH_SEP = process.platform === "win32" ? ";" : ":";
const AGENT_BIN = join(homedir(), ".pi", "agent", "bin");
const ENV_PATH = `${AGENT_BIN}${PATH_SEP}${process.env["PATH"] ?? ""}`;

function runProofs(): number {
  const specFiles = readdirSync(SPECS_DIR)
    .filter((name) => name.endsWith(".spock"))
    .sort((a, b) => a.localeCompare(b));

  if (specFiles.length === 0) {
    process.stderr.write("No .spock files found in specs/\n");
    return 1;
  }

  let provedModels = 0;

  for (const file of specFiles) {
    const fullPath = join(SPECS_DIR, file);
    const source = readFileSync(fullPath, "utf8");

    const fixedModels: string[] = [];
    const allModels = new Set<string>();
    for (const match of source.matchAll(/^model\s+([A-Za-z0-9_]+)\s*\{/gm)) {
      const name = match[1];
      if (name === undefined) continue;
      allModels.add(name);
      if (name.startsWith("fixed")) {
        fixedModels.push(name);
      }
    }

    for (const baseModel of fixedModels) {
      const proofModel = allModels.has(`proof_${baseModel}`) ? `proof_${baseModel}` : baseModel;
      const relSpec = join("specs", file);
      const result = spawnSync(
        "spock",
        ["prove", relSpec, "--model", proofModel, "--solver", SOLVER],
        {
          stdio: "inherit",
          env: { ...process.env, PATH: ENV_PATH },
        },
      );
      if (result.error !== undefined) {
        process.stderr.write(`Failed to execute spock: ${result.error.message}\n`);
        return 1;
      }
      if (result.status !== 0) {
        return result.status ?? 1;
      }
      provedModels += 1;
    }
  }

  if (provedModels === 0) {
    process.stderr.write("No fixed / proof_fixed models found to prove.\n");
    return 1;
  }

  process.stdout.write(`Proved ${provedModels} positive model(s) inductively with ${SOLVER}.\n`);
  return 0;
}

process.exitCode = runProofs();

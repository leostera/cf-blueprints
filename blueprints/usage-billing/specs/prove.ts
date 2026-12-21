#!/usr/bin/env bun
/**
 * Runs unbounded inductive SMT proofs (`spock prove --solver z3`) across every
 * positive model (`proof_fixed` when declared, else `fixed`) in `specs/*.spock`.
 */

import { spawnSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const specsDir = "specs";
const solver = "z3";

const specFiles = readdirSync(specsDir)
  .filter((name) => name.endsWith(".spock"))
  .sort((a, b) => a.localeCompare(b));

if (specFiles.length === 0) {
  throw new Error(`No .spock files found in ${specsDir}`);
}

let provedModels = 0;

for (const fileName of specFiles) {
  const filePath = join(specsDir, fileName);
  const source = readFileSync(filePath, "utf8");
  const hasProofFixed = /^model\s+proof_fixed\s*\{/m.test(source);
  const hasFixed = /^model\s+fixed\s*\{/m.test(source);

  const targetModel = hasProofFixed ? "proof_fixed" : hasFixed ? "fixed" : null;
  if (targetModel === null) {
    throw new Error(`${filePath} declares neither \`model proof_fixed\` nor \`model fixed\``);
  }

  const result = spawnSync(
    "spock",
    ["prove", filePath, "--model", targetModel, "--solver", solver],
    { stdio: "inherit" },
  );

  if (result.error !== undefined) {
    throw result.error;
  }
  if (result.status !== 0) {
    throw new Error(
      `spock prove failed for ${filePath} (${targetModel}) with exit code ${String(result.status)}`,
    );
  }
  provedModels += 1;
}

process.stdout.write(
  `All ${provedModels} positive spec model(s) proved inductively with ${solver}.\n`,
);

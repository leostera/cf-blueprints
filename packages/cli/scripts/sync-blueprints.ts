// Syncs real workspace blueprints into packages/cli/blueprints/ for npm distribution.
// Uses @cf-blueprints/core's verbatim copyBlueprint so build/dev artifacts are excluded
// while .semguard/, semguard.toml, and specs/*.spock are preserved.

import { existsSync, mkdirSync, rmSync } from "node:fs";
import { join, resolve } from "node:path";
import { copyBlueprint, discoverBlueprints } from "@cf-blueprints/core";

const cliRoot = resolve(import.meta.dirname, "..");
const workspaceBlueprintsDir = resolve(cliRoot, "../../blueprints");
const bundledBlueprintsDir = join(cliRoot, "blueprints");

rmSync(bundledBlueprintsDir, { recursive: true, force: true });
mkdirSync(bundledBlueprintsDir, { recursive: true });

if (existsSync(workspaceBlueprintsDir)) {
  const discovered = discoverBlueprints(workspaceBlueprintsDir);
  for (const blueprint of discovered) {
    copyBlueprint(blueprint, join(bundledBlueprintsDir, blueprint.slug));
  }
}

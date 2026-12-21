import {
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  statSync,
} from "node:fs";
import { join, relative, resolve } from "node:path";
import type { LocalBlueprintEntry } from "./catalog.js";

/** Directory names excluded when copying a blueprint verbatim. */
export const COPY_EXCLUDE_DIRS: ReadonlySet<string> = new Set([
  "node_modules",
  ".cloudflare",
  ".wrangler",
  "dist",
  ".git",
]);

/** File names or suffixes excluded when copying a blueprint verbatim. */
export function isExcludedEntry(name: string, isDirectory: boolean): boolean {
  if (isDirectory && COPY_EXCLUDE_DIRS.has(name)) {
    return true;
  }
  if (!isDirectory && (name === ".DS_Store" || name.endsWith(".tsbuildinfo"))) {
    return true;
  }
  return false;
}

export interface CopiedBlueprint {
  readonly blueprint: LocalBlueprintEntry;
  readonly targetDir: string;
  readonly files: readonly string[];
  readonly hasSemguard: boolean;
  readonly hasSpockSpecs: boolean;
}

function assertTargetDirEmptyOrAbsent(targetDir: string): void {
  if (!existsSync(targetDir)) {
    return;
  }
  const stat = statSync(targetDir);
  if (!stat.isDirectory()) {
    throw new RangeError(`${targetDir} already exists and is not a directory`);
  }
  if (readdirSync(targetDir).length > 0) {
    throw new RangeError(`${targetDir} already exists and is not an empty directory`);
  }
}

function copyTreeVerbatim(sourceRoot: string, currentSource: string, targetRoot: string, copiedFiles: string[]): void {
  const entries = readdirSync(currentSource, { withFileTypes: true })
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

  for (const entry of entries) {
    const srcPath = join(currentSource, entry.name);
    const stat = lstatSync(srcPath);
    if (stat.isSymbolicLink()) {
      continue;
    }
    const isDir = stat.isDirectory();
    if (isExcludedEntry(entry.name, isDir)) {
      continue;
    }
    const relPath = relative(sourceRoot, srcPath);
    const destPath = join(targetRoot, relPath);
    if (isDir) {
      mkdirSync(destPath, { recursive: true });
      copyTreeVerbatim(sourceRoot, srcPath, targetRoot, copiedFiles);
    } else if (stat.isFile()) {
      mkdirSync(join(destPath, ".."), { recursive: true });
      copyFileSync(srcPath, destPath);
      copiedFiles.push(relPath.split("\\").join("/"));
    }
  }
}

/**
 * Copies a real blueprint directory verbatim into `targetDir` (no templating or string substitution).
 * Excludes `node_modules`, `.cloudflare`, `.wrangler`, `dist`, `.git`, `.DS_Store`, and `*.tsbuildinfo`.
 * Preserves `.semguard/`, `semguard.toml`, and `specs/*.spock` so guardrails and formal specs travel with the code.
 */
export function copyBlueprint(
  blueprint: LocalBlueprintEntry,
  targetDirectory: string,
): CopiedBlueprint {
  const targetDir = resolve(targetDirectory);
  const sourceDir = resolve(blueprint.dir);

  if (targetDir === sourceDir || targetDir.startsWith(`${sourceDir}/`)) {
    throw new RangeError(`Target directory ${targetDir} cannot be inside source blueprint ${sourceDir}`);
  }
  assertTargetDirEmptyOrAbsent(targetDir);

  mkdirSync(targetDir, { recursive: true });
  const copiedFiles: string[] = [];
  copyTreeVerbatim(sourceDir, sourceDir, targetDir, copiedFiles);

  const hasSemguard = copiedFiles.some(
    (file) => file === "semguard.toml" || file.startsWith(".semguard/"),
  );
  const hasSpockSpecs = copiedFiles.some(
    (file) => file.endsWith(".spock"),
  );

  return Object.freeze({
    blueprint,
    targetDir,
    files: Object.freeze(copiedFiles),
    hasSemguard,
    hasSpockSpecs,
  });
}

/**
 * Copies one or more blueprints into `targetDirectory`:
 * - Single blueprint: copied directly into `targetDirectory`
 * - Multiple blueprints: each copied into `targetDirectory/<slug>`
 */
export function copyBlueprints(
  blueprints: readonly LocalBlueprintEntry[],
  targetDirectory: string,
): readonly CopiedBlueprint[] {
  if (blueprints.length === 0) {
    throw new RangeError("At least one blueprint must be selected");
  }
  const targetDir = resolve(targetDirectory);
  assertTargetDirEmptyOrAbsent(targetDir);

  if (blueprints.length === 1) {
    const only = blueprints[0];
    if (only === undefined) {
      throw new RangeError("At least one blueprint must be selected");
    }
    return Object.freeze([copyBlueprint(only, targetDir)]);
  }

  mkdirSync(targetDir, { recursive: true });
  const results: CopiedBlueprint[] = [];
  for (const bp of blueprints) {
    results.push(copyBlueprint(bp, join(targetDir, bp.slug)));
  }
  return Object.freeze(results);
}

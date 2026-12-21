import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { basename, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import {
  EXTERNAL_BLUEPRINTS,
  PLANNED_BLUEPRINTS,
  type CatalogEntry,
  type CatalogFilter,
  type LocalBlueprintEntry,
} from "./catalog.js";
import { parseBlueprintManifest } from "./manifest.js";

export const MANIFEST_FILENAME = "blueprint.json";
export const DEFAULT_INTEGRATE_FILENAME = "INTEGRATE.md";

export interface ResolveBlueprintsDirOptions {
  /** Explicit directory override (e.g. from `--blueprints-dir`). */
  readonly explicitDir?: string;
  /** Optional `import.meta.url` of the caller package (e.g. `packages/cli/dist/cli.js`). */
  readonly fromUrl?: string | URL;
  /** Optional env map override (defaults to `process.env`). */
  readonly env?: Readonly<Record<string, string | undefined>>;
}

function isExistingDir(dir: string): boolean {
  try {
    return existsSync(dir) && statSync(dir).isDirectory();
  } catch {
    return false;
  }
}

/**
 * Locates the `blueprints/` directory containing real blueprint projects.
 *
 * Resolution order:
 * 1. Explicit `explicitDir` (`--blueprints-dir`)
 * 2. `CF_BLUEPRINTS_DIR` environment variable
 * 3. Workspace root `blueprints/` when running inside the monorepo
 * 4. Package-bundled `blueprints/` next to the installed CLI package
 */
export function resolveBlueprintsDir(options?: ResolveBlueprintsDirOptions): string | null {
  if (options?.explicitDir !== undefined) {
    const candidate = resolve(options.explicitDir);
    if (!isExistingDir(candidate)) {
      throw new RangeError(`Blueprints directory does not exist: ${candidate}`);
    }
    return candidate;
  }

  const env = options?.env ?? process.env;
  const envDir = env["CF_BLUEPRINTS_DIR"];
  if (envDir !== undefined && envDir.trim().length > 0) {
    const candidate = resolve(envDir);
    if (!isExistingDir(candidate)) {
      throw new RangeError(`CF_BLUEPRINTS_DIR does not exist: ${candidate}`);
    }
    return candidate;
  }

  const anchor = options?.fromUrl === undefined
    ? fileURLToPath(new URL(".", import.meta.url))
    : fileURLToPath(new URL(".", options.fromUrl));

  const inNodeModules = anchor.split(sep).includes("node_modules");
  const candidates = inNodeModules
    ? [
        // Published npm package bundled copy: node_modules/cf-blueprints/dist -> ../blueprints
        resolve(anchor, "../blueprints"),
      ]
    : [
        // Monorepo workspace root: packages/<pkg>/{src,dist} -> ../../../blueprints
        resolve(anchor, "../../../blueprints"),
        // Built CLI package bundled copy: packages/cli/{src,dist} -> ../blueprints
        resolve(anchor, "../blueprints"),
        // Repo root cwd fallback
        resolve(process.cwd(), "blueprints"),
      ];

  for (const candidate of candidates) {
    if (isExistingDir(candidate)) {
      return candidate;
    }
  }
  return null;
}

/**
 * Loads and validates a single blueprint directory containing `blueprint.json`
 * (and optional `INTEGRATE.md`).
 */
export function loadBlueprint(blueprintDir: string): LocalBlueprintEntry {
  const dir = resolve(blueprintDir);
  if (!isExistingDir(dir)) {
    throw new RangeError(`Blueprint directory not found: ${dir}`);
  }
  const manifestPath = join(dir, MANIFEST_FILENAME);
  if (!existsSync(manifestPath)) {
    throw new RangeError(`Blueprint directory ${dir} is missing ${MANIFEST_FILENAME}`);
  }

  let rawJson: unknown;
  try {
    rawJson = JSON.parse(readFileSync(manifestPath, "utf8"));
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new RangeError(`Failed to parse ${manifestPath}: ${message}`);
  }

  const manifest = parseBlueprintManifest(rawJson);
  const dirName = basename(dir);
  if (dirName !== manifest.slug) {
    throw new RangeError(
      `Blueprint directory name ${JSON.stringify(dirName)} does not match manifest slug ${JSON.stringify(manifest.slug)} (${manifestPath})`,
    );
  }

  const integrateRelPath = manifest.integration.file ?? DEFAULT_INTEGRATE_FILENAME;
  const integratePath = resolve(dir, integrateRelPath);
  if (!integratePath.startsWith(`${dir}/`) && integratePath !== dir) {
    throw new RangeError(`integration.file escapes blueprint directory: ${integrateRelPath}`);
  }

  let integrateDoc: string | undefined;
  if (existsSync(integratePath) && statSync(integratePath).isFile()) {
    integrateDoc = readFileSync(integratePath, "utf8").trim();
  } else if (manifest.integration.file !== undefined) {
    throw new RangeError(`Declared integration.file ${JSON.stringify(manifest.integration.file)} not found in ${dir}`);
  }

  return Object.freeze({
    kind: "local",
    status: "available",
    source: "first-party",
    slug: manifest.slug,
    name: manifest.name,
    summary: manifest.summary,
    description: manifest.description,
    category: manifest.category,
    primitives: manifest.primitives,
    dir,
    manifest,
    ...(integrateDoc === undefined ? {} : { integrateDoc }),
  });
}

/**
 * Discovers all valid real blueprints directly under `blueprintsDir` (each subdirectory with a
 * `blueprint.json`), sorted by slug.
 */
export function discoverBlueprints(blueprintsDir: string | null): readonly LocalBlueprintEntry[] {
  if (blueprintsDir === null || !isExistingDir(blueprintsDir)) {
    return Object.freeze([]);
  }

  const entries = readdirSync(blueprintsDir, { withFileTypes: true })
    .filter((entry) => entry.isDirectory() && !entry.name.startsWith("."))
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

  const seen = new Set<string>();
  const loaded: LocalBlueprintEntry[] = [];

  for (const entry of entries) {
    const subdir = join(blueprintsDir, entry.name);
    if (!existsSync(join(subdir, MANIFEST_FILENAME))) {
      continue;
    }
    const bp = loadBlueprint(subdir);
    if (seen.has(bp.slug)) {
      throw new RangeError(`Duplicate blueprint slug ${JSON.stringify(bp.slug)} in ${blueprintsDir}`);
    }
    seen.add(bp.slug);
    loaded.push(bp);
  }

  return Object.freeze(loaded);
}

/**
 * Builds the merged catalog from:
 * 1. Local real blueprints discovered from `blueprintsDir`
 * 2. External standalone units (`fatedb`, `keystonedb`, `cloudcache`)
 * 3. Planned first-party blueprints not yet superseded by a local directory
 */
export function loadCatalog(
  options?: ResolveBlueprintsDirOptions & Readonly<{ filter?: CatalogFilter }>,
): readonly CatalogEntry[] {
  const blueprintsDir = resolveBlueprintsDir(options);
  const localBlueprints = discoverBlueprints(blueprintsDir);
  const localBySlug = new Set<string>(localBlueprints.map((bp) => bp.slug));

  const combined: CatalogEntry[] = [
    ...localBlueprints,
    ...EXTERNAL_BLUEPRINTS.filter((ext) => !localBySlug.has(ext.slug)),
    ...PLANNED_BLUEPRINTS.filter((planned) => !localBySlug.has(planned.slug)),
  ];

  const filter = options?.filter;
  if (filter === undefined) {
    return Object.freeze(combined);
  }

  const includePlanned = filter.includePlanned ?? false;
  return Object.freeze(
    combined.filter((entry) => {
      if (filter.status !== undefined && entry.status !== filter.status) {
        return false;
      }
      if (filter.status === undefined && !includePlanned && entry.status === "planned") {
        return false;
      }
      if (filter.category !== undefined && entry.category !== filter.category) {
        return false;
      }
      return true;
    }),
  );
}

export function getCatalogEntry(
  slug: string,
  options?: ResolveBlueprintsDirOptions,
): CatalogEntry | undefined {
  const all = loadCatalog(options);
  return all.find((entry) => entry.slug === slug);
}

export function requireCatalogEntry(
  slug: string,
  options?: ResolveBlueprintsDirOptions,
): CatalogEntry {
  const all = loadCatalog(options);
  const found = all.find((entry) => entry.slug === slug);
  if (found !== undefined) {
    return found;
  }
  const available = all.filter((e) => e.status === "available").map((e) => e.slug);
  const hint = available.length > 0 ? ` Available: ${available.join(", ")}.` : "";
  throw new RangeError(`Unknown blueprint ${JSON.stringify(slug)}.${hint}`);
}

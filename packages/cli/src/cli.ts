import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import {
  BLUEPRINT_CATEGORIES,
  buildExternalIntegrationPayload,
  buildIntegrationInstructions,
  copyBlueprint,
  copyBlueprints,
  formatExternalIntegrationInstructions,
  formatIntegrationInstructions,
  isPlainRecord,
  loadCatalog,
  requireCatalogEntry,
  resolveBlueprintsDir,
  validateWorkerName,
  workerNameFor,
  type BlueprintCategory,
  type CatalogEntry,
  type LocalBlueprintEntry,
} from "@cf-blueprints/core";
import {
  createTerminalPrompter,
  isInteractiveTerminal,
  type Prompter,
  type SelectOption,
} from "./prompt.js";

export interface CliRuntime {
  readonly stdout: (text: string) => void;
  readonly stderr: (text: string) => void;
  readonly cwd: string;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly isTTY: boolean;
  readonly prompter: Prompter;
}

const DEFAULT_RUNTIME = (): CliRuntime => ({
  stdout: (text) => process.stdout.write(text),
  stderr: (text) => process.stderr.write(text),
  cwd: process.cwd(),
  env: process.env,
  isTTY: isInteractiveTerminal(),
  prompter: createTerminalPrompter(),
});

export function packageVersion(): string {
  const raw: unknown = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  if (!isPlainRecord(raw) || typeof raw["version"] !== "string") {
    throw new Error("package.json is missing a string version");
  }
  return raw["version"];
}

function detectHostAppName(cwd: string): string | undefined {
  const pkgPath = join(cwd, "package.json");
  if (!existsSync(pkgPath)) return undefined;
  try {
    const raw: unknown = JSON.parse(readFileSync(pkgPath, "utf8"));
    if (isPlainRecord(raw) && typeof raw["name"] === "string" && raw["name"].trim().length > 0) {
      return raw["name"].trim();
    }
  } catch {
    return undefined;
  }
  return undefined;
}

const USAGE = `Usage:
  cf-blueprints list [--all] [--category <category>] [--json]
  cf-blueprints info <slug> [--json]
  cf-blueprints create [directory] [--blocks <a,b>] [--name <worker-name>] [--dir <dir>] [--json]
  cf-blueprints add <slug> [--dir <dir>] [--name <worker-name>] [--json]

Commands:
  list    List available blueprints (pass --all to include planned first-party blueprints).
  info    Show blueprint metadata, primitives, RPC binding, env/secrets, and integration steps.
  create  Copy one or more real blueprints verbatim into a directory and emit agent integration instructions.
  add     Copy a blueprint into an existing project (or show external unit steps) and emit agent instructions.

Global options:
  --blueprints-dir <path>  Override the local blueprints directory (or set CF_BLUEPRINTS_DIR).
  --json                   Emit machine-readable JSON output.
  -h, --help               Show help.
  -v, --version            Show version.`;

function parseFlagValue(
  rest: readonly string[],
  index: number,
  flag: string,
): { value: string; nextIndex: number } | { error: string } {
  const arg = rest[index];
  if (arg === undefined) {
    return { error: `Missing value for ${flag}.` };
  }
  if (arg.startsWith(`${flag}=`)) {
    const value = arg.slice(flag.length + 1);
    if (value.length === 0) return { error: `Missing value for ${flag}.` };
    return { value, nextIndex: index };
  }
  const next = rest[index + 1];
  if (next === undefined || next.startsWith("-")) {
    return { error: `Missing value for ${flag}.` };
  }
  return { value: next, nextIndex: index + 1 };
}

function serializeCatalogEntry(entry: CatalogEntry): Record<string, unknown> {
  if (entry.kind === "local") {
    return {
      slug: entry.slug,
      name: entry.name,
      status: entry.status,
      source: entry.source,
      kind: entry.kind,
      category: entry.category,
      summary: entry.summary,
      description: entry.description,
      primitives: entry.primitives,
      manifest: entry.manifest,
      hasIntegrateDoc: entry.integrateDoc !== undefined,
    };
  }
  if (entry.kind === "external") {
    return {
      slug: entry.slug,
      name: entry.name,
      status: entry.status,
      source: entry.source,
      kind: entry.kind,
      category: entry.category,
      summary: entry.summary,
      description: entry.description,
      packageName: entry.packageName,
      repository: entry.repository,
      ...(entry.docsUrl === undefined ? {} : { docsUrl: entry.docsUrl }),
      createCommand: entry.createCommand,
      primitives: entry.primitives,
      subpaths: entry.subpaths,
      ...(entry.rpc === undefined ? {} : { rpc: entry.rpc }),
      ...(entry.env === undefined ? {} : { env: entry.env }),
      console: entry.console,
      integrationSteps: entry.integrationSteps,
    };
  }
  return {
    slug: entry.slug,
    name: entry.name,
    status: entry.status,
    source: entry.source,
    kind: entry.kind,
    category: entry.category,
    summary: entry.summary,
    description: entry.description,
    primitives: entry.primitives,
    console: entry.console,
  };
}

function pad(value: string, width: number): string {
  return value.length >= width ? value : `${value}${" ".repeat(width - value.length)}`;
}

function formatListTable(entries: readonly CatalogEntry[], plannedHiddenCount: number): string {
  if (entries.length === 0) {
    const hint = plannedHiddenCount > 0
      ? `\nRun "cf-blueprints list --all" to view ${plannedHiddenCount} planned first-party blueprints.\n`
      : "\n";
    return `No blueprints matched.${hint}`;
  }

  const rows = entries.map((e) => ({
    slug: e.slug,
    status: e.status,
    source: e.kind === "local" ? "local" : e.source,
    category: e.category,
    primitives: e.primitives.join(", "),
    summary: e.summary,
  }));

  const slugW = Math.max(4, ...rows.map((r) => r.slug.length));
  const statusW = Math.max(6, ...rows.map((r) => r.status.length));
  const sourceW = Math.max(6, ...rows.map((r) => r.source.length));
  const catW = Math.max(8, ...rows.map((r) => r.category.length));

  const lines: string[] = [
    `${pad("SLUG", slugW)}  ${pad("STATUS", statusW)}  ${pad("SOURCE", sourceW)}  ${pad("CATEGORY", catW)}  SUMMARY`,
    `${"-".repeat(slugW)}  ${"-".repeat(statusW)}  ${"-".repeat(sourceW)}  ${"-".repeat(catW)}  -------`,
  ];

  for (const row of rows) {
    lines.push(
      `${pad(row.slug, slugW)}  ${pad(row.status, statusW)}  ${pad(row.source, sourceW)}  ${pad(row.category, catW)}  ${row.summary}`,
    );
    lines.push(`${" ".repeat(slugW + statusW + sourceW + catW + 8)}primitives: ${row.primitives}`);
  }

  if (plannedHiddenCount > 0) {
    lines.push("");
    lines.push(`Run "cf-blueprints list --all" to view ${plannedHiddenCount} planned first-party blueprints.`);
  }

  return `${lines.join("\n")}\n`;
}

function formatInfo(entry: CatalogEntry): string {
  const lines: string[] = [
    `${entry.name} (${entry.slug})`,
    `Status:     ${entry.status} (${entry.kind === "local" ? "first-party local blueprint" : entry.kind === "external" ? "external standalone unit" : "planned first-party blueprint"})`,
    `Category:   ${entry.category}`,
    `Primitives: ${entry.primitives.join(", ")}`,
    "",
    entry.description,
  ];

  if (entry.kind === "local") {
    const { manifest } = entry;
    if (manifest.subpaths !== undefined && manifest.subpaths.length > 0) {
      lines.push("", `Subpaths:   ${manifest.subpaths.join(", ")}`);
    }
    if (manifest.rpc !== undefined) {
      lines.push(
        "",
        "RPC Binding:",
        `  Binding:  ${manifest.rpc.bindingName}${manifest.rpc.serviceType === undefined ? "" : ` (${manifest.rpc.serviceType})`}`,
      );
      if (manifest.rpc.entrypoint !== undefined) {
        lines.push(`  Entry:    ${manifest.rpc.entrypoint}`);
      }
      if (manifest.rpc.props !== undefined) {
        lines.push(`  Props:    ${JSON.stringify(manifest.rpc.props)}`);
      }
    }
    if (manifest.env !== undefined && manifest.env.length > 0) {
      lines.push("", "Environment & Secrets:");
      for (const item of manifest.env) {
        lines.push(`  - ${item.name} (${item.kind}, ${item.required ? "required" : "optional"}): ${item.description}`);
      }
    }
    if (manifest.console !== undefined) {
      lines.push(
        "",
        `Console:    ${manifest.console.supported ? "Supported (Cloudflare Access required)" : "Not exposed"} — ${manifest.console.description}`,
      );
    }
    lines.push("", "Scaffold:");
    lines.push(`  cf-blueprints create ./${entry.slug} --blocks ${entry.slug}`);
    lines.push(`  cf-blueprints add ${entry.slug} --dir ./units/${entry.slug}`);
    lines.push("", "Integration steps:");
    for (let i = 0; i < manifest.integration.steps.length; i += 1) {
      lines.push(`  ${i + 1}. ${manifest.integration.steps[i]}`);
    }
  } else if (entry.kind === "external") {
    lines.push("", `Package:    ${entry.packageName}`);
    lines.push(`Repository: ${entry.repository}`);
    if (entry.docsUrl !== undefined) lines.push(`Docs:       ${entry.docsUrl}`);
    lines.push(`Subpaths:   ${entry.subpaths.join(", ")}`);
    if (entry.rpc !== undefined) {
      lines.push(
        "",
        "RPC Binding:",
        `  Binding:  ${entry.rpc.bindingName}${entry.rpc.serviceType === undefined ? "" : ` (${entry.rpc.serviceType})`}`,
      );
      if (entry.rpc.props !== undefined) {
        lines.push(`  Props:    ${JSON.stringify(entry.rpc.props)}`);
      }
    }
    if (entry.env !== undefined && entry.env.length > 0) {
      lines.push("", "Environment & Secrets:");
      for (const item of entry.env) {
        lines.push(`  - ${item.name} (${item.kind}, ${item.required ? "required" : "optional"}): ${item.description}`);
      }
    }
    lines.push(
      "",
      `Console:    ${entry.console.supported ? "Supported (Cloudflare Access required)" : "None (RPC-only)"} — ${entry.console.description}`,
    );
    lines.push("", "Scaffold:");
    lines.push(`  ${entry.createCommand}`);
    lines.push(`  cf-blueprints add ${entry.slug}`);
  } else {
    lines.push(
      "",
      `Console:    ${entry.console.supported ? "Planned (Cloudflare Access required)" : "None"} — ${entry.console.description}`,
      "",
      "Status note: This blueprint is planned and not yet shipped under blueprints/.",
    );
  }

  return `${lines.join("\n")}\n`;
}

function findCategory(raw: string): BlueprintCategory | undefined {
  return BLUEPRINT_CATEGORIES.find((cat) => cat === raw);
}

async function handleList(rest: readonly string[], rt: CliRuntime): Promise<number> {
  let includeAll = false;
  let json = false;
  let category: BlueprintCategory | undefined;
  let explicitDir: string | undefined;

  for (let i = 0; i < rest.length; i += 1) {
    const arg = rest[i];
    if (arg === undefined) continue;
    if (arg === "-h" || arg === "--help") {
      rt.stdout(`${USAGE}\n`);
      return 0;
    }
    if (arg === "--all") {
      includeAll = true;
    } else if (arg === "--json") {
      json = true;
    } else if (arg === "--category" || arg.startsWith("--category=")) {
      const parsed = parseFlagValue(rest, i, "--category");
      if ("error" in parsed) {
        rt.stderr(`${parsed.error}\n`);
        return 2;
      }
      const matchedCategory = findCategory(parsed.value);
      if (matchedCategory === undefined) {
        rt.stderr(`Unknown category ${JSON.stringify(parsed.value)}. Use one of: ${BLUEPRINT_CATEGORIES.join(", ")}.\n`);
        return 2;
      }
      category = matchedCategory;
      i = parsed.nextIndex;
    } else if (arg === "--blueprints-dir" || arg.startsWith("--blueprints-dir=")) {
      const parsed = parseFlagValue(rest, i, "--blueprints-dir");
      if ("error" in parsed) {
        rt.stderr(`${parsed.error}\n`);
        return 2;
      }
      explicitDir = parsed.value;
      i = parsed.nextIndex;
    } else {
      rt.stderr(`Unexpected argument ${JSON.stringify(arg)}.\n\n${USAGE}\n`);
      return 2;
    }
  }

  const lookupOpts = {
    ...(explicitDir === undefined ? {} : { explicitDir }),
    fromUrl: import.meta.url,
    env: rt.env,
  };

  try {
    const blueprintsDir = resolveBlueprintsDir(lookupOpts);
    const allEntries = loadCatalog({
      ...lookupOpts,
      filter: {
        includePlanned: true,
        ...(category === undefined ? {} : { category }),
      },
    });
    const visible = includeAll ? allEntries : allEntries.filter((entry) => entry.status === "available");
    const plannedHiddenCount = includeAll
      ? 0
      : allEntries.filter((entry) => entry.status === "planned").length;

    if (json) {
      rt.stdout(
        `${JSON.stringify(
          {
            count: visible.length,
            blueprintsDir,
            blueprints: visible.map(serializeCatalogEntry),
          },
          null,
          2,
        )}\n`,
      );
      return 0;
    }
    rt.stdout(formatListTable(visible, plannedHiddenCount));
    return 0;
  } catch (error) {
    if (!(error instanceof RangeError)) throw error;
    rt.stderr(`cf-blueprints: ${error.message}\n`);
    return 1;
  }
}

async function handleInfo(rest: readonly string[], rt: CliRuntime): Promise<number> {
  let slug: string | undefined;
  let json = false;
  let explicitDir: string | undefined;

  for (let i = 0; i < rest.length; i += 1) {
    const arg = rest[i];
    if (arg === undefined) continue;
    if (arg === "-h" || arg === "--help") {
      rt.stdout(`${USAGE}\n`);
      return 0;
    }
    if (arg === "--json") {
      json = true;
    } else if (arg === "--blueprints-dir" || arg.startsWith("--blueprints-dir=")) {
      const parsed = parseFlagValue(rest, i, "--blueprints-dir");
      if ("error" in parsed) {
        rt.stderr(`${parsed.error}\n`);
        return 2;
      }
      explicitDir = parsed.value;
      i = parsed.nextIndex;
    } else if (!arg.startsWith("-") && slug === undefined) {
      slug = arg;
    } else {
      rt.stderr(`Unexpected argument ${JSON.stringify(arg)}.\n\n${USAGE}\n`);
      return 2;
    }
  }

  if (slug === undefined) {
    rt.stderr(`Missing <slug> argument.\n\n${USAGE}\n`);
    return 2;
  }

  try {
    const entry = requireCatalogEntry(slug, {
      ...(explicitDir === undefined ? {} : { explicitDir }),
      fromUrl: import.meta.url,
      env: rt.env,
    });
    if (json) {
      rt.stdout(`${JSON.stringify(serializeCatalogEntry(entry), null, 2)}\n`);
      return 0;
    }
    rt.stdout(formatInfo(entry));
    return 0;
  } catch (error) {
    if (!(error instanceof RangeError)) throw error;
    rt.stderr(`cf-blueprints: ${error.message}\n`);
    return 1;
  }
}

function parseBlocksArg(raw: string): string[] {
  return raw
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
}

async function handleCreate(rest: readonly string[], rt: CliRuntime): Promise<number> {
  let positionalDir: string | undefined;
  let flagDir: string | undefined;
  let name: string | undefined;
  let blocksRaw: string | undefined;
  let explicitDir: string | undefined;
  let json = false;

  for (let i = 0; i < rest.length; i += 1) {
    const arg = rest[i];
    if (arg === undefined) continue;
    if (arg === "-h" || arg === "--help") {
      rt.stdout(`${USAGE}\n`);
      return 0;
    }
    if (arg === "--json") {
      json = true;
    } else if (arg === "--blocks" || arg.startsWith("--blocks=")) {
      const parsed = parseFlagValue(rest, i, "--blocks");
      if ("error" in parsed) {
        rt.stderr(`${parsed.error}\n`);
        return 2;
      }
      blocksRaw = parsed.value;
      i = parsed.nextIndex;
    } else if (arg === "--name" || arg.startsWith("--name=")) {
      const parsed = parseFlagValue(rest, i, "--name");
      if ("error" in parsed) {
        rt.stderr(`${parsed.error}\n`);
        return 2;
      }
      name = parsed.value;
      i = parsed.nextIndex;
    } else if (arg === "--dir" || arg.startsWith("--dir=")) {
      const parsed = parseFlagValue(rest, i, "--dir");
      if ("error" in parsed) {
        rt.stderr(`${parsed.error}\n`);
        return 2;
      }
      flagDir = parsed.value;
      i = parsed.nextIndex;
    } else if (arg === "--blueprints-dir" || arg.startsWith("--blueprints-dir=")) {
      const parsed = parseFlagValue(rest, i, "--blueprints-dir");
      if ("error" in parsed) {
        rt.stderr(`${parsed.error}\n`);
        return 2;
      }
      explicitDir = parsed.value;
      i = parsed.nextIndex;
    } else if (!arg.startsWith("-") && positionalDir === undefined) {
      positionalDir = arg;
    } else {
      rt.stderr(`Unexpected argument ${JSON.stringify(arg)}.\n\n${USAGE}\n`);
      return 2;
    }
  }

  if (positionalDir !== undefined && flagDir !== undefined && positionalDir !== flagDir) {
    rt.stderr("Specify either positional [directory] or --dir <dir>, not two different paths.\n");
    return 2;
  }

  const lookupOpts = {
    ...(explicitDir === undefined ? {} : { explicitDir }),
    fromUrl: import.meta.url,
    env: rt.env,
  };

  let directory = flagDir ?? positionalDir;
  let blockSlugs = blocksRaw === undefined ? [] : parseBlocksArg(blocksRaw);

  try {
    const catalog = loadCatalog({ ...lookupOpts, filter: { includePlanned: true } });
    const localBlueprints = catalog.filter((entry): entry is LocalBlueprintEntry => entry.kind === "local");

    if (blockSlugs.length === 0) {
      if (!rt.isTTY || json) {
        rt.stderr(`Missing --blocks <slug,...> in non-interactive mode.\n\n${USAGE}\n`);
        return 2;
      }
      if (localBlueprints.length === 0) {
        rt.stderr(
          "No local copyable blueprints are available yet. Run `cf-blueprints list --all` to see external and planned blueprints.\n",
        );
        return 1;
      }
      const options: SelectOption[] = localBlueprints.map((bp) => ({
        value: bp.slug,
        label: `${bp.name} (${bp.slug})`,
        hint: bp.summary,
      }));
      const picked = await rt.prompter.multiSelect("Select blueprint(s) to copy", options);
      if (picked.length === 0) {
        rt.stderr("No blueprints selected.\n");
        return 1;
      }
      blockSlugs = [...picked];
    }

    const uniqueSlugs = [...new Set(blockSlugs)];
    const resolvedEntries = uniqueSlugs.map((slug) => requireCatalogEntry(slug, lookupOpts));

    const planned = resolvedEntries.filter((entry) => entry.kind === "planned");
    if (planned.length > 0) {
      const names = planned.map((e) => e.slug).join(", ");
      const available = catalog.filter((e) => e.status === "available").map((e) => e.slug).join(", ");
      rt.stderr(
        `cf-blueprints: blueprint(s) ${names} are planned and not yet shipped. Available: ${available || "none"}.\n`,
      );
      return 1;
    }

    const externals = resolvedEntries.filter((entry) => entry.kind === "external");
    if (externals.length > 0) {
      const lines = externals.map(
        (ext) => `"${ext.slug}" is an external unit; scaffold it directly with: ${ext.createCommand.replace("<directory>", directory ?? `./${ext.slug}`)}`,
      );
      rt.stderr(`cf-blueprints: ${lines.join("\n")}\n`);
      return 1;
    }

    if (directory === undefined) {
      if (!rt.isTTY || json) {
        rt.stderr(`Missing target directory ([directory] or --dir <dir>).\n\n${USAGE}\n`);
        return 2;
      }
      const defaultDir = uniqueSlugs.length === 1 ? `./${uniqueSlugs[0]}` : "./my-cf-blueprints";
      directory = await rt.prompter.text("Target directory", defaultDir);
      if (directory.trim().length === 0) {
        rt.stderr("Target directory cannot be empty.\n");
        return 2;
      }
    }

    const targetDir = resolve(rt.cwd, directory);
    const derivedName = workerNameFor(targetDir);

    if (name === undefined && rt.isTTY && !json) {
      const prompted = await rt.prompter.text("Desired Worker name", derivedName || "my-worker");
      if (prompted.trim().length > 0) {
        name = prompted.trim();
      }
    }

    const validatedName = name === undefined ? undefined : validateWorkerName(name);
    const localSelected = resolvedEntries.filter((entry): entry is LocalBlueprintEntry => entry.kind === "local");
    const copied = copyBlueprints(localSelected, targetDir);

    const context = {
      cwd: rt.cwd,
      ...(validatedName === undefined ? {} : { desiredName: validatedName }),
    };

    if (json) {
      const instructions = buildIntegrationInstructions(copied, context);
      rt.stdout(
        `${JSON.stringify(
          {
            targetDir,
            ...(validatedName === undefined ? {} : { name: validatedName }),
            copied: copied.map((item) => ({
              slug: item.blueprint.slug,
              targetDir: item.targetDir,
              files: item.files,
              hasSemguard: item.hasSemguard,
              hasSpockSpecs: item.hasSpockSpecs,
            })),
            instructions,
          },
          null,
          2,
        )}\n`,
      );
      return 0;
    }

    rt.stdout(formatIntegrationInstructions(copied, context));
    return 0;
  } catch (error) {
    if (!(error instanceof RangeError)) throw error;
    rt.stderr(`cf-blueprints: ${error.message}\n`);
    return 1;
  }
}

async function handleAdd(rest: readonly string[], rt: CliRuntime): Promise<number> {
  let slug: string | undefined;
  let dirArg: string | undefined;
  let name: string | undefined;
  let explicitDir: string | undefined;
  let json = false;

  for (let i = 0; i < rest.length; i += 1) {
    const arg = rest[i];
    if (arg === undefined) continue;
    if (arg === "-h" || arg === "--help") {
      rt.stdout(`${USAGE}\n`);
      return 0;
    }
    if (arg === "--json") {
      json = true;
    } else if (arg === "--dir" || arg.startsWith("--dir=")) {
      const parsed = parseFlagValue(rest, i, "--dir");
      if ("error" in parsed) {
        rt.stderr(`${parsed.error}\n`);
        return 2;
      }
      dirArg = parsed.value;
      i = parsed.nextIndex;
    } else if (arg === "--name" || arg.startsWith("--name=")) {
      const parsed = parseFlagValue(rest, i, "--name");
      if ("error" in parsed) {
        rt.stderr(`${parsed.error}\n`);
        return 2;
      }
      name = parsed.value;
      i = parsed.nextIndex;
    } else if (arg === "--blueprints-dir" || arg.startsWith("--blueprints-dir=")) {
      const parsed = parseFlagValue(rest, i, "--blueprints-dir");
      if ("error" in parsed) {
        rt.stderr(`${parsed.error}\n`);
        return 2;
      }
      explicitDir = parsed.value;
      i = parsed.nextIndex;
    } else if (!arg.startsWith("-") && slug === undefined) {
      slug = arg;
    } else {
      rt.stderr(`Unexpected argument ${JSON.stringify(arg)}.\n\n${USAGE}\n`);
      return 2;
    }
  }

  if (slug === undefined) {
    rt.stderr(`Missing <slug> argument.\n\n${USAGE}\n`);
    return 2;
  }

  try {
    const entry = requireCatalogEntry(slug, {
      ...(explicitDir === undefined ? {} : { explicitDir }),
      fromUrl: import.meta.url,
      env: rt.env,
    });

    if (entry.kind === "planned") {
      rt.stderr(
        `cf-blueprints: "${entry.slug}" is planned and not yet shipped. Run "cf-blueprints list" to see available blueprints.\n`,
      );
      return 1;
    }

    if (entry.kind === "external") {
      if (json) {
        rt.stdout(`${JSON.stringify(buildExternalIntegrationPayload(entry, dirArg), null, 2)}\n`);
        return 0;
      }
      rt.stdout(formatExternalIntegrationInstructions(entry, dirArg));
      return 0;
    }

    const validatedName = name === undefined ? undefined : validateWorkerName(name);
    const targetDir = resolve(rt.cwd, dirArg ?? `./${entry.slug}`);
    const copied = copyBlueprint(entry, targetDir);
    const hostAppName = detectHostAppName(rt.cwd);
    const context = {
      cwd: rt.cwd,
      ...(validatedName === undefined ? {} : { desiredName: validatedName }),
      ...(hostAppName === undefined ? {} : { hostAppName }),
    };

    if (json) {
      const instructions = buildIntegrationInstructions([copied], context);
      rt.stdout(
        `${JSON.stringify(
          {
            slug: entry.slug,
            targetDir: copied.targetDir,
            files: copied.files,
            hasSemguard: copied.hasSemguard,
            hasSpockSpecs: copied.hasSpockSpecs,
            instructions,
          },
          null,
          2,
        )}\n`,
      );
      return 0;
    }

    rt.stdout(formatIntegrationInstructions([copied], context));
    return 0;
  } catch (error) {
    if (!(error instanceof RangeError)) throw error;
    rt.stderr(`cf-blueprints: ${error.message}\n`);
    return 1;
  }
}

export async function main(
  argv: readonly string[],
  runtimeOverrides?: Partial<CliRuntime>,
): Promise<number> {
  const rt: CliRuntime = { ...DEFAULT_RUNTIME(), ...runtimeOverrides };
  const [command, ...rest] = argv;

  if (command === undefined || command === "-h" || command === "--help") {
    rt.stdout(`${USAGE}\n`);
    return command === undefined ? 2 : 0;
  }
  if (command === "-v" || command === "--version") {
    rt.stdout(`${packageVersion()}\n`);
    return 0;
  }

  switch (command) {
    case "list":
      return await handleList(rest, rt);
    case "info":
      return await handleInfo(rest, rt);
    case "create":
      return await handleCreate(rest, rt);
    case "add":
      return await handleAdd(rest, rt);
    default:
      rt.stderr(`Unknown command ${JSON.stringify(command)}.\n\n${USAGE}\n`);
      return 2;
  }
}

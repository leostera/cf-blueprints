import { relative } from "node:path";
import type { ExternalBlueprintEntry } from "./catalog.js";
import type { CopiedBlueprint } from "./copy.js";
import type { BlueprintEnvManifest, BlueprintRpcManifest } from "./manifest.js";

export interface IntegrationContext {
  /** Desired Worker or project name (from `--name` or derived from directory). */
  readonly desiredName?: string;
  /** Optional host app name when adding a blueprint into an existing project. */
  readonly hostAppName?: string;
  /** Working directory for relative path display (defaults to `process.cwd()`). */
  readonly cwd?: string;
}

export interface BlueprintIntegrationItem {
  readonly slug: string;
  readonly name: string;
  readonly targetDir: string;
  readonly relativeDir: string;
  readonly fileCount: number;
  readonly defaultWorkerName?: string;
  readonly desiredWorkerName?: string;
  readonly filesToCustomize: readonly string[];
  readonly rpc?: BlueprintRpcManifest;
  readonly env: readonly BlueprintEnvManifest[];
  readonly accessConsoleRequired: boolean;
  readonly hasSemguard: boolean;
  readonly hasSpockSpecs: boolean;
  readonly steps: readonly string[];
  readonly verify: readonly string[];
  readonly integrateDoc?: string;
}

export interface AgentIntegrationPayload {
  readonly kind: "local-copy";
  readonly securityInvariants: readonly string[];
  readonly blueprints: readonly BlueprintIntegrationItem[];
}

export interface ExternalIntegrationPayload {
  readonly kind: "external";
  readonly slug: string;
  readonly name: string;
  readonly packageName: string;
  readonly repository: string;
  readonly createCommand: string;
  readonly rpc?: BlueprintRpcManifest;
  readonly securityInvariants: readonly string[];
  readonly steps: readonly string[];
}

const SECURITY_INVARIANTS: readonly string[] = Object.freeze([
  "Keep `workersDev: false` and `previewUrls: false` in every `cloudflare.config.ts`.",
  "Never expose an unauthenticated `*.workers.dev` URL; use Workers RPC service bindings for app-to-unit traffic.",
  "Any console or HTTP endpoint must use a custom domain protected by Cloudflare Access (`teamDomain` + 64-hex `aud`).",
]);

function displayPath(targetDir: string, cwd: string): string {
  const rel = relative(cwd, targetDir);
  if (rel.length === 0) return ".";
  if (rel.startsWith("..")) return targetDir;
  return `./${rel}`;
}

function buildVerifyCommands(copied: CopiedBlueprint): readonly string[] {
  const base = copied.blueprint.manifest.integration.verify ?? [
    "bun install",
    "bun test",
    "bun run deploy",
  ];
  const commands = [...base];
  const hasSpockCmd = commands.some((cmd) => cmd.includes("spock") || cmd.includes("specs:check"));
  const hasSemguardCmd = commands.some((cmd) => cmd.includes("semguard"));
  if (copied.hasSpockSpecs && !hasSpockCmd) {
    commands.push("spock check specs");
  }
  if (copied.hasSemguard && !hasSemguardCmd) {
    commands.push("semguard check");
  }
  return Object.freeze(commands);
}

function formatRpcBindingExample(
  rpc: BlueprintRpcManifest,
  workerName: string,
  hostAppName?: string,
): string {
  const props = rpc.props === undefined
    ? undefined
    : Object.fromEntries(
        Object.entries(rpc.props).map(([k, v]) => [
          k,
          k === "clientId" && hostAppName !== undefined ? hostAppName : v,
        ]),
      );
  const fields: string[] = [`worker: ${JSON.stringify(workerName)}`];
  if (rpc.entrypoint !== undefined) {
    fields.push(`exportName: ${JSON.stringify(rpc.entrypoint)}`);
  }
  if (props !== undefined) {
    fields.push(`props: ${JSON.stringify(props)}`);
  }
  return `${rpc.bindingName}: bindings.worker({ ${fields.join(", ")} })`;
}

/** Builds structured, machine-readable agent integration instructions for copied blueprint(s). */
export function buildIntegrationInstructions(
  copiedList: readonly CopiedBlueprint[],
  context?: IntegrationContext,
): AgentIntegrationPayload {
  const cwd = context?.cwd ?? process.cwd();
  const multi = copiedList.length > 1;

  const blueprints: BlueprintIntegrationItem[] = copiedList.map((copied) => {
    const { manifest } = copied.blueprint;
    const desiredWorkerName = context?.desiredName === undefined
      ? undefined
      : multi
        ? `${context.desiredName}-${manifest.slug}`
        : context.desiredName;

    const filesToCustomize = manifest.integration.filesToCustomize ?? ["cloudflare.config.ts", "package.json"];

    return Object.freeze({
      slug: manifest.slug,
      name: manifest.name,
      targetDir: copied.targetDir,
      relativeDir: displayPath(copied.targetDir, cwd),
      fileCount: copied.files.length,
      ...(manifest.workerName === undefined ? {} : { defaultWorkerName: manifest.workerName }),
      ...(desiredWorkerName === undefined ? {} : { desiredWorkerName }),
      filesToCustomize: Object.freeze([...filesToCustomize]),
      ...(manifest.rpc === undefined ? {} : { rpc: manifest.rpc }),
      env: manifest.env ?? Object.freeze([]),
      accessConsoleRequired: manifest.console?.supported === true,
      hasSemguard: copied.hasSemguard,
      hasSpockSpecs: copied.hasSpockSpecs,
      steps: manifest.integration.steps,
      verify: buildVerifyCommands(copied),
      ...(copied.blueprint.integrateDoc === undefined ? {} : { integrateDoc: copied.blueprint.integrateDoc }),
    });
  });

  return Object.freeze({
    kind: "local-copy",
    securityInvariants: SECURITY_INVARIANTS,
    blueprints: Object.freeze(blueprints),
  });
}

/** Formats structured, agent-ready Markdown/text instructions printed immediately after copying blueprint(s). */
export function formatIntegrationInstructions(
  copiedList: readonly CopiedBlueprint[],
  context?: IntegrationContext,
): string {
  const payload = buildIntegrationInstructions(copiedList, context);
  const lines: string[] = [];

  const first = payload.blueprints[0];
  if (payload.blueprints.length === 1 && first !== undefined) {
    lines.push(`Copied blueprint "${first.slug}" verbatim into ${first.relativeDir} (${first.fileCount} files).`);
  } else {
    lines.push(`Copied ${payload.blueprints.length} blueprints verbatim:`);
    for (const item of payload.blueprints) {
      lines.push(`  - ${item.slug} -> ${item.relativeDir} (${item.fileCount} files)`);
    }
  }

  lines.push("");
  lines.push("=== Agent Integration Instructions ===");
  lines.push("");
  lines.push("The blueprint files were copied verbatim without templating. Adapt them to fit your project:");

  for (const item of payload.blueprints) {
    lines.push("");
    lines.push(`## ${item.name} (${item.slug}) — ${item.relativeDir}`);

    const targetWorkerName = item.desiredWorkerName ?? item.defaultWorkerName ?? item.slug;

    if (item.desiredWorkerName !== undefined && item.desiredWorkerName !== item.defaultWorkerName) {
      const from = item.defaultWorkerName === undefined ? "the default name" : `"${item.defaultWorkerName}"`;
      lines.push(`- Rename Worker/package/resources from ${from} to "${item.desiredWorkerName}" in ${item.filesToCustomize.join(", ")}.`);
    } else if (item.filesToCustomize.length > 0) {
      lines.push(`- Review and customize: ${item.filesToCustomize.join(", ")}.`);
    }

    if (item.rpc !== undefined) {
      lines.push(`- Add RPC service binding in your app's \`cloudflare.config.ts\`:`);
      lines.push(`    ${formatRpcBindingExample(item.rpc, targetWorkerName, context?.hostAppName)}`);
      if (item.rpc.serviceType !== undefined) {
        lines.push(`  Typed binding in your app's Env: \`${item.rpc.bindingName}: ${item.rpc.serviceType}\``);
      }
    }

    if (item.env.length > 0) {
      lines.push("- Configure environment bindings / secrets:");
      for (const envVar of item.env) {
        const req = envVar.required ? "required" : "optional";
        lines.push(`    - ${envVar.name} (${envVar.kind}, ${req}): ${envVar.description}`);
      }
    }

    if (item.accessConsoleRequired) {
      lines.push("- Console / HTTP surface: configure a custom domain behind Cloudflare Access (`teamDomain` + 64-hex `aud`) before deploying.");
    }

    lines.push("- Integration steps:");
    for (let i = 0; i < item.steps.length; i += 1) {
      lines.push(`    ${i + 1}. ${item.steps[i]}`);
    }

    if (item.hasSemguard || item.hasSpockSpecs) {
      const preserved: string[] = [];
      if (item.hasSemguard) preserved.push("SemGuard rules (`.semguard/`, `semguard.toml`)");
      if (item.hasSpockSpecs) preserved.push("Spock formal specs (`specs/*.spock`)");
      lines.push(`- Preserved guardrails & specs: ${preserved.join(" and ")}.`);
    }

    lines.push(`- Verify inside ${item.relativeDir}:`);
    for (const cmd of item.verify) {
      lines.push(`    ${cmd}`);
    }

    if (item.integrateDoc !== undefined && item.integrateDoc.length > 0) {
      lines.push("");
      lines.push(`### Blueprint guide (${item.relativeDir}/INTEGRATE.md)`);
      lines.push(item.integrateDoc);
    }
  }

  lines.push("");
  lines.push("## Security guardrails");
  for (const rule of payload.securityInvariants) {
    lines.push(`- ${rule}`);
  }

  return `${lines.join("\n")}\n`;
}

export function buildExternalIntegrationPayload(
  entry: ExternalBlueprintEntry,
  targetDirectory?: string,
): ExternalIntegrationPayload {
  const dirArg = targetDirectory ?? `./units/${entry.slug}`;
  return Object.freeze({
    kind: "external",
    slug: entry.slug,
    name: entry.name,
    packageName: entry.packageName,
    repository: entry.repository,
    createCommand: entry.createCommand.replace("<directory>", dirArg),
    ...(entry.rpc === undefined ? {} : { rpc: entry.rpc }),
    securityInvariants: SECURITY_INVARIANTS,
    steps: entry.integrationSteps,
  });
}

export function formatExternalIntegrationInstructions(
  entry: ExternalBlueprintEntry,
  targetDirectory?: string,
): string {
  const payload = buildExternalIntegrationPayload(entry, targetDirectory);
  const lines: string[] = [
    `${entry.name} (${entry.slug}) is an external standalone blueprint distributed via \`${entry.packageName}\`.`,
    "",
    "=== Agent Integration Instructions ===",
    "",
    `1. Scaffold the unit directly:`,
    `     ${payload.createCommand}`,
  ];
  for (let i = 0; i < payload.steps.length; i += 1) {
    lines.push(`${i + 2}. ${payload.steps[i]}`);
  }
  lines.push("");
  lines.push("Security guardrails:");
  for (const rule of payload.securityInvariants) {
    lines.push(`- ${rule}`);
  }
  lines.push("");
  lines.push(`Repository: ${entry.repository}`);
  return `${lines.join("\n")}\n`;
}

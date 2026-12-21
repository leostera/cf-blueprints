import {
  CLOUDFLARE_PRIMITIVES,
  UNIT_SUBPATHS,
  type CloudflarePrimitive,
  type UnitSubpath,
} from "./contract.js";
import {
  isPlainRecord,
  validateBindingName,
  validateBlueprintSlug,
  validateWorkerName,
  type BindingName,
  type BlueprintSlug,
  type WorkerName,
} from "./validate.js";

export const BLUEPRINT_CATEGORIES = [
  "storage",
  "cache",
  "growth",
  "auth",
  "billing",
  "compliance",
  "ops",
] as const;

export type BlueprintCategory = (typeof BLUEPRINT_CATEGORIES)[number];

export const BLUEPRINT_STATUSES = ["available", "planned"] as const;
export type BlueprintStatus = (typeof BLUEPRINT_STATUSES)[number];

export interface BlueprintRpcManifest {
  readonly bindingName: BindingName;
  readonly entrypoint?: string;
  readonly serviceType?: string;
  readonly props?: Readonly<Record<string, string | number | boolean>>;
}

export interface BlueprintEnvManifest {
  readonly name: BindingName;
  readonly kind: "secret" | "var" | "binding";
  readonly required: boolean;
  readonly description: string;
}

export interface BlueprintConsoleManifest {
  readonly supported: boolean;
  readonly accessRequired: true;
  readonly description: string;
}

export interface BlueprintIntegrationManifest {
  /** Optional relative path to a Markdown integration guide inside the blueprint directory (defaults to "INTEGRATE.md"). */
  readonly file?: string;
  /** Concrete steps for a coding agent or developer to wire the copied blueprint into a project. */
  readonly steps: readonly string[];
  /** Relative file paths inside the copied blueprint that typically need project-specific edits. */
  readonly filesToCustomize?: readonly string[];
  /** Verification commands to run after integration. */
  readonly verify?: readonly string[];
}

export interface BlueprintManifest {
  readonly schemaVersion: 1;
  readonly slug: BlueprintSlug;
  readonly name: string;
  readonly summary: string;
  readonly description: string;
  readonly category: BlueprintCategory;
  readonly primitives: readonly CloudflarePrimitive[];
  readonly subpaths?: readonly UnitSubpath[];
  readonly workerName?: WorkerName;
  readonly rpc?: BlueprintRpcManifest;
  readonly env?: readonly BlueprintEnvManifest[];
  readonly console?: BlueprintConsoleManifest;
  readonly integration: BlueprintIntegrationManifest;
}

function requireNonEmptyString(value: unknown, label: string): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new RangeError(`${label} must be a non-empty string`);
  }
  return value.trim();
}

function parseStringArray(value: unknown, label: string, options?: Readonly<{ allowEmpty?: boolean }>): readonly string[] {
  if (!Array.isArray(value)) {
    throw new RangeError(`${label} must be an array of strings`);
  }
  if (!options?.allowEmpty && value.length === 0) {
    throw new RangeError(`${label} must contain at least one item`);
  }
  const out: string[] = [];
  for (let i = 0; i < value.length; i += 1) {
    out.push(requireNonEmptyString(value[i], `${label}[${i}]`));
  }
  return Object.freeze(out);
}

function parsePrimitives(raw: unknown): readonly CloudflarePrimitive[] {
  const items = parseStringArray(raw, "primitives");
  const seen = new Set<string>();
  const out: CloudflarePrimitive[] = [];
  for (const item of items) {
    const matched = CLOUDFLARE_PRIMITIVES.find((primitive) => primitive === item);
    if (matched === undefined) {
      throw new RangeError(`Unknown Cloudflare primitive ${JSON.stringify(item)}`);
    }
    if (!seen.has(matched)) {
      seen.add(matched);
      out.push(matched);
    }
  }
  return Object.freeze(out);
}

function parseSubpaths(raw: unknown): readonly UnitSubpath[] {
  const items = parseStringArray(raw, "subpaths", { allowEmpty: true });
  const seen = new Set<string>();
  const out: UnitSubpath[] = [];
  for (const item of items) {
    const matched = UNIT_SUBPATHS.find((subpath) => subpath === item);
    if (matched === undefined) {
      throw new RangeError(`Unknown unit subpath ${JSON.stringify(item)}`);
    }
    if (!seen.has(matched)) {
      seen.add(matched);
      out.push(matched);
    }
  }
  return Object.freeze(out);
}

function parseRpc(raw: unknown): BlueprintRpcManifest {
  if (!isPlainRecord(raw)) {
    throw new RangeError("rpc must be an object");
  }
  const bindingName = validateBindingName(raw["bindingName"]);
  const entrypoint = raw["entrypoint"] === undefined ? undefined : requireNonEmptyString(raw["entrypoint"], "rpc.entrypoint");
  const serviceType = raw["serviceType"] === undefined ? undefined : requireNonEmptyString(raw["serviceType"], "rpc.serviceType");

  let props: Readonly<Record<string, string | number | boolean>> | undefined;
  if (raw["props"] !== undefined) {
    if (!isPlainRecord(raw["props"])) {
      throw new RangeError("rpc.props must be an object of primitive values");
    }
    const parsedProps: Record<string, string | number | boolean> = {};
    for (const [k, v] of Object.entries(raw["props"])) {
      if (typeof v !== "string" && typeof v !== "number" && typeof v !== "boolean") {
        throw new RangeError(`rpc.props[${JSON.stringify(k)}] must be a string, number, or boolean`);
      }
      parsedProps[k] = v;
    }
    props = Object.freeze(parsedProps);
  }

  return Object.freeze({
    bindingName,
    ...(entrypoint === undefined ? {} : { entrypoint }),
    ...(serviceType === undefined ? {} : { serviceType }),
    ...(props === undefined ? {} : { props }),
  });
}

function parseEnvList(raw: unknown): readonly BlueprintEnvManifest[] {
  if (!Array.isArray(raw)) {
    throw new RangeError("env must be an array");
  }
  const out: BlueprintEnvManifest[] = [];
  for (let i = 0; i < raw.length; i += 1) {
    const entry = raw[i];
    if (!isPlainRecord(entry)) {
      throw new RangeError(`env[${i}] must be an object`);
    }
    const name = validateBindingName(entry["name"]);
    const kind = entry["kind"];
    if (kind !== "secret" && kind !== "var" && kind !== "binding") {
      throw new RangeError(`env[${i}].kind must be "secret", "var", or "binding"`);
    }
    const required = entry["required"];
    if (typeof required !== "boolean") {
      throw new RangeError(`env[${i}].required must be a boolean`);
    }
    const description = requireNonEmptyString(entry["description"], `env[${i}].description`);
    out.push(Object.freeze({ name, kind, required, description }));
  }
  return Object.freeze(out);
}

function parseConsole(raw: unknown): BlueprintConsoleManifest {
  if (!isPlainRecord(raw)) {
    throw new RangeError("console must be an object");
  }
  const supported = raw["supported"];
  if (typeof supported !== "boolean") {
    throw new RangeError("console.supported must be a boolean");
  }
  if (raw["accessRequired"] !== true) {
    throw new RangeError("console.accessRequired must be true (all blueprint consoles must require Cloudflare Access)");
  }
  const description = requireNonEmptyString(raw["description"], "console.description");
  return Object.freeze({ supported, accessRequired: true, description });
}

function parseIntegration(raw: unknown): BlueprintIntegrationManifest {
  if (!isPlainRecord(raw)) {
    throw new RangeError("integration must be an object with { steps, filesToCustomize?, verify?, file? }");
  }
  const file = raw["file"] === undefined ? undefined : requireNonEmptyString(raw["file"], "integration.file");
  if (file !== undefined && (file.startsWith("/") || file.includes(".."))) {
    throw new RangeError(`integration.file must be a relative path inside the blueprint directory, got ${JSON.stringify(file)}`);
  }
  const steps = parseStringArray(raw["steps"], "integration.steps");
  const filesToCustomize = raw["filesToCustomize"] === undefined
    ? undefined
    : parseStringArray(raw["filesToCustomize"], "integration.filesToCustomize", { allowEmpty: true });
  const verify = raw["verify"] === undefined
    ? undefined
    : parseStringArray(raw["verify"], "integration.verify", { allowEmpty: true });

  return Object.freeze({
    ...(file === undefined ? {} : { file }),
    steps,
    ...(filesToCustomize === undefined ? {} : { filesToCustomize }),
    ...(verify === undefined ? {} : { verify }),
  });
}

/**
 * Parses and validates a `blueprint.json` manifest (parse, don't validate).
 * Throws a `RangeError` with a descriptive path when any field is invalid.
 */
export function parseBlueprintManifest(raw: unknown): BlueprintManifest {
  if (!isPlainRecord(raw)) {
    throw new RangeError("blueprint.json must be a JSON object");
  }
  if (raw["schemaVersion"] !== 1) {
    throw new RangeError(`Unsupported blueprint.json schemaVersion ${JSON.stringify(raw["schemaVersion"])}; expected 1`);
  }
  const slug = validateBlueprintSlug(raw["slug"]);
  const name = requireNonEmptyString(raw["name"], "name");
  const summary = requireNonEmptyString(raw["summary"], "summary");
  const description = requireNonEmptyString(raw["description"], "description");

  const categoryRaw = raw["category"];
  const category = typeof categoryRaw === "string"
    ? BLUEPRINT_CATEGORIES.find((cat) => cat === categoryRaw)
    : undefined;
  if (category === undefined) {
    throw new RangeError(`category must be one of: ${BLUEPRINT_CATEGORIES.join(", ")}`);
  }
  const primitives = parsePrimitives(raw["primitives"]);
  const subpaths = raw["subpaths"] === undefined ? undefined : parseSubpaths(raw["subpaths"]);
  const workerName = raw["workerName"] === undefined ? undefined : validateWorkerName(raw["workerName"]);
  const rpc = raw["rpc"] === undefined ? undefined : parseRpc(raw["rpc"]);
  const env = raw["env"] === undefined ? undefined : parseEnvList(raw["env"]);
  const consoleSpec = raw["console"] === undefined ? undefined : parseConsole(raw["console"]);
  const integration = parseIntegration(raw["integration"]);

  return Object.freeze({
    schemaVersion: 1,
    slug,
    name,
    summary,
    description,
    category,
    primitives,
    ...(subpaths === undefined ? {} : { subpaths }),
    ...(workerName === undefined ? {} : { workerName }),
    ...(rpc === undefined ? {} : { rpc }),
    ...(env === undefined ? {} : { env }),
    ...(consoleSpec === undefined ? {} : { console: consoleSpec }),
    integration,
  });
}

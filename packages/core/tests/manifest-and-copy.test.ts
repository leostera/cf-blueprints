import { afterEach, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  buildIntegrationInstructions,
  copyBlueprint,
  copyBlueprints,
  discoverBlueprints,
  formatIntegrationInstructions,
  loadBlueprint,
  loadCatalog,
  parseBlueprintManifest,
  resolveBlueprintsDir,
} from "../src/index.js";

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function writeFixtureWaitlist(rootDir: string, slug = "waitlist"): string {
  const bpDir = join(rootDir, slug);
  mkdirSync(join(bpDir, "src"), { recursive: true });
  mkdirSync(join(bpDir, "specs"), { recursive: true });
  mkdirSync(join(bpDir, ".semguard", "rules"), { recursive: true });
  // Build/dev artifacts that MUST be excluded when copying
  mkdirSync(join(bpDir, "node_modules", "dummy"), { recursive: true });
  mkdirSync(join(bpDir, ".cloudflare"), { recursive: true });
  mkdirSync(join(bpDir, ".wrangler"), { recursive: true });
  mkdirSync(join(bpDir, "dist"), { recursive: true });

  writeFileSync(
    join(bpDir, "blueprint.json"),
    `${JSON.stringify(
      {
        schemaVersion: 1,
        slug,
        name: slug === "waitlist" ? "Waitlist" : "Audit Log",
        summary: "Pre-launch waitlist with double opt-in and referrals",
        description: "Self-hosted waitlist Worker backed by SQLite Durable Objects.",
        category: "growth",
        primitives: ["workers", "durable-objects-sqlite", "service-bindings", "cloudflare-access"],
        subpaths: ["server", "cloudflare", "vite", "vitest"],
        workerName: `${slug}-service`,
        rpc: {
          bindingName: slug === "waitlist" ? "WAITLIST" : "AUDIT_LOG",
          entrypoint: "WaitlistService",
          serviceType: "Service<WaitlistService>",
          props: { clientId: "my-app" },
        },
        env: [
          {
            name: "RESEND_API_KEY",
            kind: "secret",
            required: false,
            description: "API key for outbound verification emails.",
          },
        ],
        console: {
          supported: true,
          accessRequired: true,
          description: "Access-gated waitlist admin console.",
        },
        integration: {
          filesToCustomize: ["cloudflare.config.ts", "package.json"],
          steps: [
            "Update worker name and grants in cloudflare.config.ts.",
            "Bind the Worker via bindings.worker(...) in your host app.",
          ],
          verify: ["bun install", "bun test", "cf deploy"],
        },
      },
      null,
      2,
    )}\n`,
  );

  writeFileSync(
    join(bpDir, "INTEGRATE.md"),
    `# Integrating ${slug}\n\nRename \`${slug}-service\` in \`cloudflare.config.ts\` and bind it from your app.\n`,
  );

  writeFileSync(
    join(bpDir, "package.json"),
    `${JSON.stringify({ name: `${slug}-service`, private: true, type: "module" }, null, 2)}\n`,
  );

  writeFileSync(
    join(bpDir, "cloudflare.config.ts"),
    `import { defineConfig } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

export default defineConfig({
  worker: {
    name: "${slug}-service",
    entrypoint,
    compatibilityDate: "2026-12-07",
    workersDev: false,
    previewUrls: false,
  },
});
`,
  );

  writeFileSync(join(bpDir, "src", "index.ts"), `export default { fetch: () => new Response("ok") };\n`);
  writeFileSync(join(bpDir, "semguard.toml"), `[rules]\ndir = ".semguard/rules"\ndeny = ["no-workers-dev-enabled"]\n`);
  writeFileSync(join(bpDir, ".semguard", "rules", "no-workers-dev-enabled.dl"), `% keep workersDev false\n`);
  writeFileSync(join(bpDir, "specs", `${slug}.spock`), `// formal spec\n`);

  // Excluded files
  writeFileSync(join(bpDir, "node_modules", "dummy", "index.js"), "export {};\n");
  writeFileSync(join(bpDir, ".cloudflare", "types.d.ts"), "// generated\n");
  writeFileSync(join(bpDir, ".wrangler", "state.db"), "sqlite");
  writeFileSync(join(bpDir, "dist", "out.js"), "export {};\n");
  writeFileSync(join(bpDir, "tsconfig.tsbuildinfo"), "{}");
  writeFileSync(join(bpDir, ".DS_Store"), "junk");

  return bpDir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
  }
});

describe("manifest parsing & blueprint discovery", () => {
  test("parseBlueprintManifest rejects malformed manifests", () => {
    expect(() => parseBlueprintManifest(null)).toThrow(RangeError);
    expect(() => parseBlueprintManifest({ schemaVersion: 2 })).toThrow(/schemaVersion/);
    expect(() =>
      parseBlueprintManifest({
        schemaVersion: 1,
        slug: "waitlist",
        name: "Waitlist",
        summary: "s",
        description: "d",
        category: "growth",
        primitives: ["workers"],
        console: { supported: true, accessRequired: false, description: "open" },
        integration: { steps: ["step 1"] },
      }),
    ).toThrow(/accessRequired/);
    expect(() =>
      parseBlueprintManifest({
        schemaVersion: 1,
        slug: "waitlist",
        name: "Waitlist",
        summary: "s",
        description: "d",
        category: "growth",
        primitives: ["workers"],
        integration: { file: "../escape.md", steps: ["step 1"] },
      }),
    ).toThrow(/relative path/);
  });

  test("discoverBlueprints & loadCatalog replace planned stub when real blueprint exists", () => {
    const blueprintsRoot = makeTempDir("cf-bp-root-");
    writeFixtureWaitlist(blueprintsRoot, "waitlist");

    const discovered = discoverBlueprints(blueprintsRoot);
    expect(discovered).toHaveLength(1);
    expect<string | undefined>(discovered[0]?.slug).toBe("waitlist");
    expect(discovered[0]?.integrateDoc).toContain("# Integrating waitlist");

    const catalog = loadCatalog({ explicitDir: blueprintsRoot, filter: { includePlanned: true } });
    const waitlistEntries = catalog.filter((entry) => entry.slug === "waitlist");
    expect(waitlistEntries).toHaveLength(1);
    expect(waitlistEntries[0]?.kind).toBe("local");
    expect(waitlistEntries[0]?.status).toBe("available");
  });

  test("loadBlueprint rejects directory name mismatch against slug", () => {
    const root = makeTempDir("cf-bp-mismatch-");
    const wrongDir = join(root, "wrong-name");
    mkdirSync(wrongDir, { recursive: true });
    writeFileSync(
      join(wrongDir, "blueprint.json"),
      JSON.stringify({
        schemaVersion: 1,
        slug: "waitlist",
        name: "Waitlist",
        summary: "summary",
        description: "desc",
        category: "growth",
        primitives: ["workers"],
        integration: { steps: ["step 1"] },
      }),
    );
    expect(() => loadBlueprint(wrongDir)).toThrow(/does not match manifest slug/);
  });

  test("resolveBlueprintsDir prefers explicitDir, then CF_BLUEPRINTS_DIR, and bundled dir inside node_modules", () => {
    const dirA = makeTempDir("cf-bp-a-");
    const dirB = makeTempDir("cf-bp-b-");
    expect(resolveBlueprintsDir({ explicitDir: dirA, env: { CF_BLUEPRINTS_DIR: dirB } })).toBe(dirA);
    expect(resolveBlueprintsDir({ env: { CF_BLUEPRINTS_DIR: dirB } })).toBe(dirB);

    const fakePkg = makeTempDir("cf-bp-npm-");
    const fakeDist = join(fakePkg, "node_modules", "cf-blueprints", "dist");
    const fakeBundled = join(fakePkg, "node_modules", "cf-blueprints", "blueprints");
    mkdirSync(fakeDist, { recursive: true });
    mkdirSync(fakeBundled, { recursive: true });
    mkdirSync(join(fakePkg, "blueprints"), { recursive: true });

    const resolved = resolveBlueprintsDir({
      fromUrl: new URL(`file://${join(fakeDist, "cli.js")}`),
      env: {},
    });
    expect(resolved).toBe(fakeBundled);
  });
});

describe("verbatim copy-scaffolder & agent instructions", () => {
  test("copyBlueprint copies verbatim, excludes artifacts, preserves .semguard & specs/*.spock", () => {
    const blueprintsRoot = makeTempDir("cf-bp-src-");
    const bpDir = writeFixtureWaitlist(blueprintsRoot, "waitlist");
    const bp = loadBlueprint(bpDir);

    const targetDir = join(makeTempDir("cf-bp-out-"), "my-waitlist");
    const copied = copyBlueprint(bp, targetDir);

    expect(copied.hasSemguard).toBe(true);
    expect(copied.hasSpockSpecs).toBe(true);

    // Byte-for-byte verbatim copy (no templating)
    expect(readFileSync(join(targetDir, "cloudflare.config.ts"), "utf8")).toBe(
      readFileSync(join(bpDir, "cloudflare.config.ts"), "utf8"),
    );
    expect(readFileSync(join(targetDir, "cloudflare.config.ts"), "utf8")).toContain("workersDev: false");
    expect(readFileSync(join(targetDir, "cloudflare.config.ts"), "utf8")).toContain("previewUrls: false");

    // Guardrails & formal specs preserved
    expect(existsSync(join(targetDir, "semguard.toml"))).toBe(true);
    expect(existsSync(join(targetDir, ".semguard", "rules", "no-workers-dev-enabled.dl"))).toBe(true);
    expect(existsSync(join(targetDir, "specs", "waitlist.spock"))).toBe(true);
    expect(existsSync(join(targetDir, "INTEGRATE.md"))).toBe(true);
    expect(existsSync(join(targetDir, "blueprint.json"))).toBe(true);

    // Excluded build/dev artifacts absent
    expect(existsSync(join(targetDir, "node_modules"))).toBe(false);
    expect(existsSync(join(targetDir, ".cloudflare"))).toBe(false);
    expect(existsSync(join(targetDir, ".wrangler"))).toBe(false);
    expect(existsSync(join(targetDir, "dist"))).toBe(false);
    expect(existsSync(join(targetDir, "tsconfig.tsbuildinfo"))).toBe(false);
    expect(existsSync(join(targetDir, ".DS_Store"))).toBe(false);
  });

  test("copyBlueprint refuses non-empty directories", () => {
    const blueprintsRoot = makeTempDir("cf-bp-src-");
    const bp = loadBlueprint(writeFixtureWaitlist(blueprintsRoot, "waitlist"));
    const nonEmpty = makeTempDir("cf-bp-nonempty-");
    writeFileSync(join(nonEmpty, "existing.txt"), "hi");

    expect(() => copyBlueprint(bp, nonEmpty)).toThrow(/not an empty directory/);
  });

  test("copyBlueprints copies multiple blueprints into slug subdirectories and formats agent instructions", () => {
    const blueprintsRoot = makeTempDir("cf-bp-multi-");
    const bp1 = loadBlueprint(writeFixtureWaitlist(blueprintsRoot, "waitlist"));
    const bp2 = loadBlueprint(writeFixtureWaitlist(blueprintsRoot, "audit-log"));

    const outDir = join(makeTempDir("cf-bp-multi-out-"), "stack");
    const copied = copyBlueprints([bp1, bp2], outDir);

    expect(copied).toHaveLength(2);
    expect(existsSync(join(outDir, "waitlist", "cloudflare.config.ts"))).toBe(true);
    expect(existsSync(join(outDir, "audit-log", "cloudflare.config.ts"))).toBe(true);

    const payload = buildIntegrationInstructions(copied, { desiredName: "acme", cwd: outDir });
    expect(payload.blueprints[0]?.desiredWorkerName).toBe("acme-waitlist");
    expect(payload.blueprints[1]?.desiredWorkerName).toBe("acme-audit-log");
    expect(payload.blueprints[0]?.verify).toContain("semguard check");
    expect(payload.blueprints[0]?.verify).toContain("spock check specs");

    const rendered = formatIntegrationInstructions(copied, { desiredName: "acme", cwd: outDir });
    expect(rendered).toContain("=== Agent Integration Instructions ===");
    expect(rendered).toContain("workersDev: false");
    expect(rendered).toContain("previewUrls: false");
    expect(rendered).toContain("WAITLIST: bindings.worker");
    expect(rendered).toContain("semguard check");
    expect(rendered).toContain("spock check specs");
    expect(rendered).toContain("# Integrating waitlist");
  });
});

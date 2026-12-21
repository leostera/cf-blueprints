import { afterEach, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { main, type CliRuntime } from "../src/index.js";

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function createFixtureBlueprintsDir(): string {
  const root = makeTempDir("cf-cli-blueprints-");

  for (const slug of ["waitlist", "audit-log"] as const) {
    const bpDir = join(root, slug);
    mkdirSync(join(bpDir, "src"), { recursive: true });
    mkdirSync(join(bpDir, "specs"), { recursive: true });
    mkdirSync(join(bpDir, ".semguard", "rules"), { recursive: true });
    mkdirSync(join(bpDir, "node_modules", "pkg"), { recursive: true });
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
          summary: `${slug} Cloudflare Worker unit`,
          description: `Real runnable ${slug} blueprint.`,
          category: slug === "waitlist" ? "growth" : "ops",
          primitives: ["workers", "durable-objects-sqlite", "service-bindings", "cloudflare-access"],
          workerName: `${slug}-worker`,
          rpc: {
            bindingName: slug === "waitlist" ? "WAITLIST" : "AUDIT_LOG",
            serviceType: "Service<UnitService>",
            props: { clientId: "my-app" },
          },
          console: {
            supported: true,
            accessRequired: true,
            description: "Cloudflare Access-gated console.",
          },
          integration: {
            filesToCustomize: ["cloudflare.config.ts", "package.json"],
            steps: [
              "Rename Worker in cloudflare.config.ts.",
              "Add RPC service binding in your app.",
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
      `Custom integration guide for ${slug}.\n`,
    );

    writeFileSync(
      join(bpDir, "cloudflare.config.ts"),
      `import { defineConfig } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

export default defineConfig({
  worker: {
    name: "${slug}-worker",
    entrypoint,
    compatibilityDate: "2026-12-07",
    workersDev: false,
    previewUrls: false,
  },
});
`,
    );
    writeFileSync(join(bpDir, "package.json"), `{"name":"${slug}-worker","private":true,"type":"module"}\n`);
    writeFileSync(join(bpDir, "src", "index.ts"), `export default { fetch: () => new Response("${slug}") };\n`);
    writeFileSync(join(bpDir, "semguard.toml"), `[rules]\ndir = ".semguard/rules"\n`);
    writeFileSync(join(bpDir, ".semguard", "rules", "no-workers-dev-enabled.dl"), `% rule\n`);
    writeFileSync(join(bpDir, "specs", `${slug}.spock`), `// spock spec\n`);

    // Artifacts excluded from copy
    writeFileSync(join(bpDir, "node_modules", "pkg", "index.js"), "");
    writeFileSync(join(bpDir, ".cloudflare", "types.d.ts"), "");
    writeFileSync(join(bpDir, ".wrangler", "local.db"), "");
    writeFileSync(join(bpDir, "dist", "bundle.js"), "");
  }

  return root;
}

async function runCli(
  argv: readonly string[],
  overrides?: Partial<CliRuntime>,
): Promise<{ code: number; stdout: string; stderr: string }> {
  let stdout = "";
  let stderr = "";
  const code = await main(argv, {
    stdout: (text) => {
      stdout += text;
    },
    stderr: (text) => {
      stderr += text;
    },
    isTTY: false,
    env: {},
    ...overrides,
  });
  return { code, stdout, stderr };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
  }
});

describe("cf-blueprints CLI", () => {
  test("list shows available blueprints and --all includes planned blueprints", async () => {
    const bpDir = createFixtureBlueprintsDir();

    const avail = await runCli(["list", "--blueprints-dir", bpDir, "--json"]);
    expect(avail.code).toBe(0);
    const parsedAvail: {
      count: number;
      blueprints: Array<{ slug: string; status: string; kind: string }>;
    } = JSON.parse(avail.stdout);
    expect(parsedAvail.blueprints.some((b) => b.slug === "waitlist" && b.kind === "local")).toBe(true);
    expect(parsedAvail.blueprints.some((b) => b.slug === "fatedb" && b.kind === "external")).toBe(true);
    expect(parsedAvail.blueprints.every((b) => b.status === "available")).toBe(true);

    const all = await runCli(["list", "--all", "--blueprints-dir", bpDir, "--json"]);
    expect(all.code).toBe(0);
    const parsedAll: {
      blueprints: Array<{ slug: string; status: string }>;
    } = JSON.parse(all.stdout);
    expect(parsedAll.blueprints.some((b) => b.slug === "email-auth" && b.status === "planned")).toBe(true);
  });

  test("info prints local, external, and planned details and errors on unknown slug", async () => {
    const bpDir = createFixtureBlueprintsDir();

    const localInfo = await runCli(["info", "waitlist", "--blueprints-dir", bpDir]);
    expect(localInfo.code).toBe(0);
    expect(localInfo.stdout).toContain("Waitlist (waitlist)");
    expect(localInfo.stdout).toContain("WAITLIST");

    const extInfo = await runCli(["info", "fatedb", "--blueprints-dir", bpDir, "--json"]);
    expect(extInfo.code).toBe(0);
    const parsed: { slug: string; packageName: string } = JSON.parse(extInfo.stdout);
    expect(parsed.slug).toBe("fatedb");
    expect(parsed.packageName).toBe("fatedb");

    const unknown = await runCli(["info", "does-not-exist", "--blueprints-dir", bpDir]);
    expect(unknown.code).toBe(1);
    expect(unknown.stderr).toContain("Unknown blueprint");
  });

  test("create copies blueprint verbatim, excludes build artifacts, preserves semguard & spock, and prints agent instructions", async () => {
    const bpDir = createFixtureBlueprintsDir();
    const workspace = makeTempDir("cf-cli-ws-");
    const target = join(workspace, "my-waitlist");

    const res = await runCli(
      ["create", target, "--blocks", "waitlist", "--name", "acme-waitlist", "--blueprints-dir", bpDir],
      { cwd: workspace },
    );
    expect(res.code).toBe(0);
    expect(res.stderr).toBe("");

    // Copied verbatim
    const cfConfig = readFileSync(join(target, "cloudflare.config.ts"), "utf8");
    expect(cfConfig).toContain("workersDev: false");
    expect(cfConfig).toContain("previewUrls: false");
    expect(cfConfig).toContain('name: "waitlist-worker"');

    // Guardrails & Spock preserved
    expect(existsSync(join(target, "semguard.toml"))).toBe(true);
    expect(existsSync(join(target, ".semguard", "rules", "no-workers-dev-enabled.dl"))).toBe(true);
    expect(existsSync(join(target, "specs", "waitlist.spock"))).toBe(true);

    // Excluded directories absent
    expect(existsSync(join(target, "node_modules"))).toBe(false);
    expect(existsSync(join(target, ".cloudflare"))).toBe(false);
    expect(existsSync(join(target, ".wrangler"))).toBe(false);
    expect(existsSync(join(target, "dist"))).toBe(false);

    // Agent integration instructions emitted
    expect(res.stdout).toContain("=== Agent Integration Instructions ===");
    expect(res.stdout).toContain('to "acme-waitlist"');
    expect(res.stdout).toContain('WAITLIST: bindings.worker({ worker: "acme-waitlist"');
    expect(res.stdout).toContain("semguard check");
    expect(res.stdout).toContain("spock check specs");
    expect(res.stdout).toContain("Custom integration guide for waitlist.");
  });

  test("create supports --dir, --json, and multiple --blocks", async () => {
    const bpDir = createFixtureBlueprintsDir();
    const workspace = makeTempDir("cf-cli-multi-");
    const target = join(workspace, "stack");

    const res = await runCli(
      ["create", "--dir", target, "--blocks", "waitlist,audit-log", "--name", "acme", "--blueprints-dir", bpDir, "--json"],
      { cwd: workspace },
    );
    expect(res.code).toBe(0);
    const parsed: {
      copied: Array<{ slug: string; hasSemguard: boolean; hasSpockSpecs: boolean }>;
      instructions: { kind: string; blueprints: Array<{ slug: string; desiredWorkerName: string }> };
    } = JSON.parse(res.stdout);
    expect(parsed.copied.map((c) => c.slug)).toEqual(["waitlist", "audit-log"]);
    expect(parsed.copied.every((c) => c.hasSemguard && c.hasSpockSpecs)).toBe(true);
    expect(parsed.instructions.blueprints[0]?.desiredWorkerName).toBe("acme-waitlist");
    expect(existsSync(join(target, "waitlist", "cloudflare.config.ts"))).toBe(true);
    expect(existsSync(join(target, "audit-log", "cloudflare.config.ts"))).toBe(true);
  });

  test("create interactive TTY flow prompts for blueprints, directory, and name", async () => {
    const bpDir = createFixtureBlueprintsDir();
    const workspace = makeTempDir("cf-cli-tty-");
    const target = join(workspace, "picked-waitlist");

    const res = await runCli(["create", "--blueprints-dir", bpDir], {
      cwd: workspace,
      isTTY: true,
      prompter: {
        async multiSelect() {
          return ["waitlist"];
        },
        async text(question) {
          if (question.includes("directory")) return target;
          return "tty-waitlist";
        },
      },
    });
    expect(res.code).toBe(0);
    expect(existsSync(join(target, "cloudflare.config.ts"))).toBe(true);
    expect(res.stdout).toContain('to "tty-waitlist"');
  });

  test("create refuses non-empty target dir, invalid worker names, planned blocks, and external blocks", async () => {
    const bpDir = createFixtureBlueprintsDir();
    const nonEmpty = makeTempDir("cf-cli-nonempty-");
    writeFileSync(join(nonEmpty, "README.md"), "already here");

    const nonEmptyRes = await runCli([
      "create",
      nonEmpty,
      "--blocks",
      "waitlist",
      "--blueprints-dir",
      bpDir,
    ]);
    expect(nonEmptyRes.code).toBe(1);
    expect(nonEmptyRes.stderr).toContain("not an empty directory");

    const badNameRes = await runCli([
      "create",
      join(makeTempDir("cf-cli-badname-"), "out"),
      "--blocks",
      "waitlist",
      "--name",
      "INVALID_NAME",
      "--blueprints-dir",
      bpDir,
    ]);
    expect(badNameRes.code).toBe(1);
    expect(badNameRes.stderr).toContain("not a usable Worker name");

    const plannedRes = await runCli([
      "create",
      join(makeTempDir("cf-cli-planned-"), "out"),
      "--blocks",
      "email-auth",
      "--blueprints-dir",
      bpDir,
    ]);
    expect(plannedRes.code).toBe(1);
    expect(plannedRes.stderr).toContain("planned");

    const extRes = await runCli([
      "create",
      join(makeTempDir("cf-cli-ext-"), "out"),
      "--blocks",
      "fatedb",
      "--blueprints-dir",
      bpDir,
    ]);
    expect(extRes.code).toBe(1);
    expect(extRes.stderr).toContain("bunx fatedb create");
  });

  test("add copies local blueprint into host project and prints host-tailored agent instructions", async () => {
    const bpDir = createFixtureBlueprintsDir();
    const hostProject = makeTempDir("cf-cli-host-");
    writeFileSync(join(hostProject, "package.json"), JSON.stringify({ name: "my-saas-app" }));

    const res = await runCli(
      ["add", "waitlist", "--dir", "./units/waitlist", "--blueprints-dir", bpDir],
      { cwd: hostProject },
    );
    expect(res.code).toBe(0);
    expect(existsSync(join(hostProject, "units", "waitlist", "cloudflare.config.ts"))).toBe(true);
    expect(res.stdout).toContain('props: {"clientId":"my-saas-app"}');
    expect(res.stdout).toContain("semguard check");
    expect(res.stdout).toContain("spock check specs");
  });

  test("add supports external blueprints and rejects planned blueprints", async () => {
    const bpDir = createFixtureBlueprintsDir();

    const extRes = await runCli(["add", "fatedb", "--dir", "./units/db", "--blueprints-dir", bpDir]);
    expect(extRes.code).toBe(0);
    expect(extRes.stdout).toContain("bunx fatedb create ./units/db");

    const plannedRes = await runCli(["add", "email-auth", "--blueprints-dir", bpDir]);
    expect(plannedRes.code).toBe(1);
    expect(plannedRes.stderr).toContain("planned");
  });

  test("discovers and copies the real first-party waitlist blueprint verbatim", async () => {
    const outRoot = makeTempDir("cf-cli-real-waitlist-");
    const target = join(outRoot, "acme-waitlist");

    const listRes = await runCli(["list", "--json"]);
    expect(listRes.code).toBe(0);
    const listed: { blueprints: Array<{ slug: string; status: string; kind: string }> } =
      JSON.parse(listRes.stdout);
    expect(
      listed.blueprints.some((b) => b.slug === "waitlist" && b.status === "available" && b.kind === "local"),
    ).toBe(true);

    const infoRes = await runCli(["info", "waitlist"]);
    expect(infoRes.code).toBe(0);
    expect(infoRes.stdout).toContain("Waitlist (waitlist)");
    expect(infoRes.stdout).toContain('exportName: "Waitlist"');

    const createRes = await runCli(
      ["create", "--blocks", "waitlist", "--dir", target, "--name", "acme-waitlist"],
      { cwd: outRoot },
    );
    expect(createRes.code).toBe(0);
    expect(createRes.stdout).toContain('WAITLIST: bindings.worker({ worker: "acme-waitlist", exportName: "Waitlist" })');
    expect(existsSync(join(target, "cloudflare.config.ts"))).toBe(true);
    expect(existsSync(join(target, "vite.config.ts"))).toBe(true);
    expect(existsSync(join(target, "semguard.toml"))).toBe(true);
    expect(existsSync(join(target, ".semguard", "rules", "no-workers-dev-enabled.dl"))).toBe(true);
    expect(existsSync(join(target, ".semguard", "rules", "no-spoofable-access-email-header.dl"))).toBe(true);
    expect(existsSync(join(target, ".semguard", "rules", "no-process-env-in-worker-src.dl"))).toBe(true);
    expect(existsSync(join(target, "specs", "waitlist_admission.spock"))).toBe(true);
    expect(existsSync(join(target, "specs", "waitlist_access.spock"))).toBe(true);
    expect(existsSync(join(target, "specs", "drive_waitlist.ts"))).toBe(true);
    expect(existsSync(join(target, "specs", "dst_waitlist.ts"))).toBe(true);
    expect(existsSync(join(target, "specs", "drive_access.ts"))).toBe(true);
    expect(existsSync(join(target, "node_modules"))).toBe(false);
    expect(existsSync(join(target, ".cloudflare"))).toBe(false);

    const pkgJson = readFileSync(join(target, "package.json"), "utf8");
    expect(pkgJson).not.toContain("workspace:");
  });
});

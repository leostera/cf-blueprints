import { describe, expect, test } from "bun:test";
import {
  isValidWorkerName,
  parseUnitGrants,
  safeParse,
  validateAccessConfig,
  validateBindingName,
  validateBlueprintSlug,
  validateBucketName,
  validateClientId,
  validateConsoleConfig,
  validateHostname,
  validatePackageName,
  validateWorkerName,
  workerNameFor,
} from "../src/index.js";

const VALID_AUD = "a".repeat(64);

describe("validators", () => {
  test("workerNameFor normalizes directory paths", () => {
    expect(workerNameFor("/tmp/My_App")).toBe("my-app");
    expect(workerNameFor("./hello world!!")).toBe("hello-world");
    expect(workerNameFor("./---Edge_01---")).toBe("edge-01");
  });

  test("validateWorkerName enforces Cloudflare Worker naming rules", () => {
    expect<string>(validateWorkerName("my-worker-1")).toBe("my-worker-1");
    expect<string>(validateWorkerName("a")).toBe("a");
    expect(isValidWorkerName("ok-name")).toBe(true);
    expect(isValidWorkerName("Bad_Name")).toBe(false);
    expect(() => validateWorkerName("-leading")).toThrow(RangeError);
    expect(() => validateWorkerName("trailing-")).toThrow(RangeError);
    expect(() => validateWorkerName("UPPER")).toThrow(RangeError);
    expect(() => validateWorkerName("a".repeat(64))).toThrow(RangeError);
    expect(() => validateWorkerName("a".repeat(58), { maxLength: 57 })).toThrow(RangeError);
    expect<string>(validateWorkerName("a".repeat(57), { maxLength: 57 })).toBe("a".repeat(57));
  });

  test("validateBlueprintSlug enforces kebab-case slugs", () => {
    expect<string>(validateBlueprintSlug("waitlist")).toBe("waitlist");
    expect<string>(validateBlueprintSlug("email-auth")).toBe("email-auth");
    expect<string>(validateBlueprintSlug("v2-billing")).toBe("v2-billing");
    expect(() => validateBlueprintSlug("1starts-with-digit")).toThrow(RangeError);
    expect(() => validateBlueprintSlug("double--hyphen")).toThrow(RangeError);
    expect(() => validateBlueprintSlug("trailing-")).toThrow(RangeError);
    expect(() => validateBlueprintSlug("CamelCase")).toThrow(RangeError);
  });

  test("validateBucketName, validatePackageName, validateBindingName, validateClientId", () => {
    expect<string>(validateBucketName("my-bucket-1")).toBe("my-bucket-1");
    expect(() => validateBucketName("ab")).toThrow(RangeError);

    expect<string>(validatePackageName("fatedb")).toBe("fatedb");
    expect<string>(validatePackageName("@cf-blueprints/waitlist")).toBe("@cf-blueprints/waitlist");
    expect(() => validatePackageName("Bad Package")).toThrow(RangeError);

    expect<string>(validateBindingName("WAITLIST")).toBe("WAITLIST");
    expect<string>(validateBindingName("MY_DB_1")).toBe("MY_DB_1");
    expect(() => validateBindingName("waitlist")).toThrow(RangeError);

    expect<string>(validateClientId("my-app.prod_1")).toBe("my-app.prod_1");
    expect(() => validateClientId("My App")).toThrow(RangeError);
  });

  test("validateHostname accepts custom domains and rejects workers.dev", () => {
    expect<string>(validateHostname("db.example.com")).toBe("db.example.com");
    expect(() => validateHostname("DB.Example.com")).toThrow(RangeError);
    expect(() => validateHostname("https://db.example.com")).toThrow(RangeError);
    expect(() => validateHostname("localhost")).toThrow(RangeError);
    expect(() => validateHostname("my-worker.team.workers.dev")).toThrow(/workers\.dev/);
  });

  test("validateAccessConfig and validateConsoleConfig", () => {
    const access = validateAccessConfig({
      teamDomain: "acme.cloudflareaccess.com",
      aud: VALID_AUD,
    });
    expect<string>(access.teamDomain).toBe("acme.cloudflareaccess.com");
    expect<string>(access.aud).toBe(VALID_AUD);

    expect(() =>
      validateAccessConfig({ teamDomain: "acme.example.com", aud: VALID_AUD }),
    ).toThrow(RangeError);
    expect(() =>
      validateAccessConfig({ teamDomain: "acme.cloudflareaccess.com", aud: "short" }),
    ).toThrow(RangeError);

    const consoleCfg = validateConsoleConfig({
      hostname: "admin.example.com",
      access: { teamDomain: "acme.cloudflareaccess.com", aud: VALID_AUD },
    });
    expect<string>(consoleCfg.clientId).toBe("console");
    expect<string>(consoleCfg.hostname).toBe("admin.example.com");

    expect(() =>
      validateConsoleConfig({
        hostname: "admin.team.workers.dev",
        access: { teamDomain: "acme.cloudflareaccess.com", aud: VALID_AUD },
      }),
    ).toThrow(/workers\.dev/);
  });

  test("parseUnitGrants validates clients, scopes, and allowed permissions", () => {
    const grants = parseUnitGrants(
      {
        "my-app": { "*": ["read", "write"] },
        console: { metrics: ["read"] },
      },
      ["read", "write"] as const,
    );
    expect(grants["my-app"]?.["*"]).toEqual(["read", "write"]);

    expect(() =>
      parseUnitGrants({ "my-app": { "*": ["admin"] } }, ["read", "write"] as const),
    ).toThrow(RangeError);
    expect(() => parseUnitGrants({ "Invalid Client": { "*": ["read"] } })).toThrow(RangeError);
  });

  test("safeParse wraps thrown RangeErrors", () => {
    const ok = safeParse(() => validateWorkerName("good-worker"));
    expect(ok.ok).toBe(true);
    if (ok.ok) {
      expect<string>(ok.value).toBe("good-worker");
    }

    const bad = safeParse(() => validateWorkerName("BAD WORKER"));
    expect(bad.ok).toBe(false);
  });
});

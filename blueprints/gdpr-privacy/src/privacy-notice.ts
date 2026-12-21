/**
 * Zero-JS, theme-aware, accessible HTML Privacy Policy generator.
 *
 * Extracted and generalized from `mcpfs/routes/privacy.ts`.
 * Every interpolated text field is strictly HTML-escaped and every link URL is
 * restricted to relative paths (`/`), `https://`, or `mailto:` to guarantee XSS safety.
 */

import type {
  PrivacyNoticeConfig,
  PrivacyNoticeDataCategory,
  PrivacyNoticeNavLink,
  PrivacyNoticeRetentionItem,
  PrivacyNoticeSubProcessor,
} from "./types.js";

export const DEFAULT_PRIVACY_UPDATED_DATE = "2026-04-17";

export interface PrivacyNoticeEnvVars {
  readonly PRIVACY_NOTICE_ENABLED?: string;
  readonly PRIVACY_SERVICE_NAME?: string;
  readonly PRIVACY_CONTROLLER_NAME?: string;
  readonly PRIVACY_CONTACT_EMAIL?: string;
  readonly PRIVACY_DOMAINS?: string;
  readonly PRIVACY_UPDATED_DATE?: string;
}

export function isPrivacyNoticeEnabled(env: PrivacyNoticeEnvVars): boolean {
  return env.PRIVACY_NOTICE_ENABLED?.trim().toLowerCase() === "true";
}

export function parsePrivacyNoticeConfigFromEnv(
  env: PrivacyNoticeEnvVars,
): PrivacyNoticeConfig {
  const domains =
    typeof env.PRIVACY_DOMAINS === "string" && env.PRIVACY_DOMAINS.trim().length > 0
      ? env.PRIVACY_DOMAINS.split(",")
          .map((d) => d.trim())
          .filter((d) => d.length > 0)
      : undefined;

  return {
    ...(env.PRIVACY_SERVICE_NAME !== undefined && env.PRIVACY_SERVICE_NAME.trim().length > 0
      ? { serviceName: env.PRIVACY_SERVICE_NAME.trim() }
      : {}),
    ...(env.PRIVACY_CONTROLLER_NAME !== undefined && env.PRIVACY_CONTROLLER_NAME.trim().length > 0
      ? { controllerName: env.PRIVACY_CONTROLLER_NAME.trim() }
      : {}),
    ...(env.PRIVACY_CONTACT_EMAIL !== undefined && env.PRIVACY_CONTACT_EMAIL.trim().length > 0
      ? { contactEmail: env.PRIVACY_CONTACT_EMAIL.trim() }
      : {}),
    ...(domains !== undefined && domains.length > 0 ? { domains } : {}),
    ...(env.PRIVACY_UPDATED_DATE !== undefined && env.PRIVACY_UPDATED_DATE.trim().length > 0
      ? { updatedDate: env.PRIVACY_UPDATED_DATE.trim() }
      : {}),
  };
}

const ASCII_CONTROL_CHECK = /[\u0000-\u001F\u007F]/;
const ASCII_CONTROL_GLOBAL = /[\u0000-\u001F\u007F]/g;
const STRICT_MAILTO_EMAIL_PATTERN = /^[a-z0-9._+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i;

function sanitizeText(raw: string): string {
  return raw.replace(ASCII_CONTROL_GLOBAL, " ").trim();
}

function escapeHtml(raw: string): string {
  return raw
    .replace(ASCII_CONTROL_GLOBAL, "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function sanitizeHref(raw: string, fallback = "/"): string {
  // Reject any ASCII control characters before URL parsing (WHATWG URL strips \t, \r, \n).
  if (ASCII_CONTROL_CHECK.test(raw)) {
    return fallback;
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return fallback;
  }
  if (
    trimmed.startsWith("/") &&
    !trimmed.startsWith("//") &&
    !trimmed.startsWith("/\\") &&
    !trimmed.includes("\\") &&
    !/\s/.test(trimmed)
  ) {
    return trimmed;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === "https:") {
      if (parsed.username.length > 0 || parsed.password.length > 0) {
        return fallback;
      }
      return parsed.href;
    }
    if (parsed.protocol === "mailto:") {
      const address = trimmed.slice("mailto:".length);
      if (STRICT_MAILTO_EMAIL_PATTERN.test(address)) {
        return `mailto:${address.toLowerCase()}`;
      }
      return fallback;
    }
  } catch {
    // Reject malformed URLs
  }
  return fallback;
}

const DEFAULT_NAV_LINKS: readonly PrivacyNoticeNavLink[] = [
  { label: "Home", href: "/" },
  { label: "Settings", href: "/settings" },
];

const DEFAULT_DATA_CATEGORIES: readonly PrivacyNoticeDataCategory[] = [
  {
    title: "Account identity",
    basis: "Contract — GDPR Art. 6(1)(b)",
    description:
      "Identifiers needed to authenticate you, isolate your account, and deliver the service you requested.",
  },
  {
    title: "Consent preferences",
    basis: "Consent / Legal Obligation — GDPR Art. 6(1)(a) & Art. 7",
    description:
      "Versioned records of optional processing consents you grant or withdraw, stored by cryptographic subject hash with an audit timestamp.",
  },
  {
    title: "Security & access sessions",
    basis: "Contract / Legitimate Interest — GDPR Art. 6(1)(f)",
    description:
      "Revocable hashed session tokens, creation and expiry timestamps, and abuse-prevention metadata. Raw credentials and upstream secrets are never included in data exports.",
  },
];

const DEFAULT_SUB_PROCESSORS: readonly PrivacyNoticeSubProcessor[] = [
  {
    name: "Cloudflare, Inc.",
    purpose:
      "Edge compute, isolated Durable Object storage, and encrypted transport. Transfers outside the EEA/UK are safeguarded under Cloudflare's Data Processing Addendum and Standard Contractual Clauses (SCCs).",
  },
];

const DEFAULT_RETENTION_ITEMS: readonly PrivacyNoticeRetentionItem[] = [
  {
    category: "Account & service data",
    policy:
      "Retained while your account is active and erased across all connected services when you complete an Art. 17 erasure request.",
  },
  {
    category: "Consent records",
    policy:
      "Retained while processing is active and permanently purged upon completed Art. 17 erasure.",
  },
  {
    category: "Non-PII erasure receipts",
    policy:
      "After erasure completes, only an irreversible SHA-256 subject hash, timestamps, and erased service names are retained as compliance proof — zero email addresses, names, or personal data remain.",
  },
];

export function renderPrivacyNoticeHtml(config: PrivacyNoticeConfig = {}): string {
  const serviceName = sanitizeText(config.serviceName ?? "") || "Your Service";
  const controllerName = sanitizeText(config.controllerName ?? "") || serviceName;
  const rawContactEmail = config.contactEmail?.trim() ?? "";
  const contactEmail =
    !ASCII_CONTROL_CHECK.test(rawContactEmail) &&
    STRICT_MAILTO_EMAIL_PATTERN.test(rawContactEmail)
      ? rawContactEmail.toLowerCase()
      : "privacy@example.com";
  const updatedDate = sanitizeText(config.updatedDate ?? "") || DEFAULT_PRIVACY_UPDATED_DATE;
  const sanitizedDomains = (config.domains ?? [])
    .map((d) => sanitizeText(d))
    .filter((d) => d.length > 0);
  const domains = sanitizedDomains.length > 0 ? sanitizedDomains : ["example.com"];
  const homeUrl = sanitizeHref(config.homeUrl ?? "/", "/");
  const exportPath = sanitizeHref(config.exportPath ?? "/settings", "/settings");
  const erasurePath = sanitizeHref(config.erasurePath ?? "/settings", "/settings");
  const navLinks = config.navLinks ?? DEFAULT_NAV_LINKS;
  const dataCategories = config.dataCategories ?? DEFAULT_DATA_CATEGORIES;
  const subProcessors = config.subProcessors ?? DEFAULT_SUB_PROCESSORS;
  const retentionItems = config.retentionItems ?? DEFAULT_RETENTION_ITEMS;
  const footerTagline =
    sanitizeText(config.footerTagline ?? "") || `${serviceName} · Privacy & GDPR Compliance`;

  const summary =
    sanitizeText(config.summary ?? "") ||
    `We collect the minimum personal data needed to operate ${serviceName}. We do not sell personal data or run cross-site advertising trackers. Secrets, tokens, and credentials are stripped from data exports, and you can export your data (GDPR Art. 20) or permanently erase your account (GDPR Art. 17) at any time.`;

  const domainsHtml = domains.map((d) => `<code>${escapeHtml(d)}</code>`).join(" and ");
  const navHtml = navLinks
    .map(
      (link) =>
        `<a href="${escapeHtml(sanitizeHref(link.href, "/"))}">${escapeHtml(link.label)}</a>`,
    )
    .join("\n        ");

  const categoriesHtml = dataCategories
    .map(
      (item) =>
        `        <li><strong>${escapeHtml(item.title)} (${escapeHtml(item.basis)}):</strong> ${escapeHtml(item.description)}</li>`,
    )
    .join("\n");

  const subProcessorsHtml = subProcessors
    .map(
      (item) =>
        `        <li><strong>${escapeHtml(item.name)}</strong> — ${escapeHtml(item.purpose)}</li>`,
    )
    .join("\n");

  const retentionHtml = retentionItems
    .map(
      (item) =>
        `        <li><strong>${escapeHtml(item.category)}:</strong> ${escapeHtml(item.policy)}</li>`,
    )
    .join("\n");

  const mailtoHref = escapeHtml(sanitizeHref(`mailto:${contactEmail}`, "mailto:privacy@example.com"));
  const escapedContactEmail = escapeHtml(contactEmail);
  const escapedServiceName = escapeHtml(serviceName);

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Privacy Policy — ${escapedServiceName}</title>
  <style>
    :root {
      color-scheme: light dark;
      --bg: #ffffff;
      --surface: #f7f7f8;
      --fg: #111113;
      --muted: #585862;
      --border: #e4e4e7;
      --accent: #111113;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --font: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif;
    }
    @media (prefers-color-scheme: dark) {
      :root:not([data-theme="light"]) {
        --bg: #0b0b0d;
        --surface: #141418;
        --fg: #f4f4f6;
        --muted: #a0a0ad;
        --border: #26262d;
        --accent: #f4f4f6;
      }
    }
    :root[data-theme="dark"] {
      --bg: #0b0b0d;
      --surface: #141418;
      --fg: #f4f4f6;
      --muted: #a0a0ad;
      --border: #26262d;
      --accent: #f4f4f6;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--fg);
      font-family: var(--font);
      font-size: 15px;
      line-height: 1.65;
      -webkit-font-smoothing: antialiased;
    }
    .wrap {
      max-width: 720px;
      margin: 0 auto;
      padding: 40px 20px 72px;
    }
    header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      padding-bottom: 20px;
      border-bottom: 1px solid var(--border);
      margin-bottom: 32px;
    }
    .brand {
      font-family: var(--mono);
      font-weight: 700;
      font-size: 16px;
      color: var(--fg);
      text-decoration: none;
    }
    .nav-links {
      display: flex;
      gap: 16px;
      font-size: 14px;
    }
    .nav-links a {
      color: var(--muted);
      text-decoration: none;
    }
    .nav-links a:hover { color: var(--fg); }
    h1 {
      font-size: 28px;
      line-height: 1.2;
      margin: 0 0 8px;
      letter-spacing: -0.02em;
    }
    .meta {
      color: var(--muted);
      font-size: 13px;
      margin: 0 0 28px;
    }
    h2 {
      font-size: 17px;
      margin: 28px 0 10px;
      letter-spacing: -0.01em;
    }
    p { margin: 0 0 12px; color: var(--fg); }
    ul {
      margin: 0 0 14px;
      padding-left: 20px;
    }
    li { margin: 6px 0; }
    code {
      font-family: var(--mono);
      font-size: 13px;
      background: var(--surface);
      border: 1px solid var(--border);
      padding: 1px 5px;
      border-radius: 5px;
    }
    a { color: var(--accent); }
    .callout {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 14px 16px;
      margin: 18px 0;
      font-size: 14px;
    }
    footer {
      margin-top: 44px;
      padding-top: 20px;
      border-top: 1px solid var(--border);
      color: var(--muted);
      font-size: 13px;
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 12px;
    }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <a class="brand" href="${escapeHtml(homeUrl)}">${escapedServiceName}</a>
      <nav class="nav-links" aria-label="Privacy navigation">
        ${navHtml}
      </nav>
    </header>

    <main>
      <h1>Privacy Policy</h1>
      <p class="meta">Last updated: ${escapeHtml(updatedDate)} · Applies to ${domainsHtml}</p>

      <div class="callout">
        <strong>Summary:</strong> ${escapeHtml(summary)}
      </div>

      <h2>1. Data Controller</h2>
      <p>
        <strong>${escapedServiceName}</strong> is operated by ${escapeHtml(controllerName)}
        (<code>${escapedContactEmail}</code>). For privacy questions or data subject requests, email
        <a href="${mailtoHref}">${escapedContactEmail}</a>.
      </p>

      <h2>2. Personal Data We Process &amp; Lawful Basis</h2>
      <ul>
${categoriesHtml}
      </ul>

      <h2>3. Sub-Processors &amp; International Transfers</h2>
      <ul>
${subProcessorsHtml}
      </ul>

      <h2>4. Data Retention</h2>
      <ul>
${retentionHtml}
      </ul>

      <h2>5. Your Rights (GDPR / UK GDPR)</h2>
      <p>Depending on your location, you have the right to access, rectify, export, restrict, object to processing of, or erase your personal data:</p>
      <ul>
        <li><strong>Export your data (Art. 20):</strong> Request a machine-readable, secret-free JSON export from <a href="${escapeHtml(exportPath)}">Settings</a>.</li>
        <li><strong>Erase your data (Art. 17):</strong> Permanently erase your personal data across all connected services from <a href="${escapeHtml(erasurePath)}">Settings</a> and receive a non-PII deletion receipt.</li>
        <li><strong>Other requests &amp; complaints:</strong> Email <a href="${mailtoHref}">${escapedContactEmail}</a>. You also have the right to lodge a complaint with your local data protection supervisory authority.</li>
      </ul>
    </main>

    <footer>
      <span>${escapeHtml(footerTagline)}</span>
      <a href="${mailtoHref}">${escapedContactEmail}</a>
    </footer>
  </div>
</body>
</html>
`;
}

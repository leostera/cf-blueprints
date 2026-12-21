import { WorkerEntrypoint } from "cloudflare:workers";
import {
  KeystoneRouterDO,
  KeystoneShardDO,
  openKeystone,
  type KeystoneServiceEnv,
} from "keystonedb/server";
import type { AccessEnv } from "./access.js";
import { ADMIN_TABLE, createAdminConsoleEngine } from "./console.js";
import { handleAdminHttpRequest } from "./http.js";
import type {
  AdminConsoleServiceApi,
  AdminOverview,
  AnalyticsSqlBindingLike,
  AuditEventRecord,
  DeleteSavedQueryInput,
  DeleteSavedQueryResult,
  ListAuditEventsInput,
  ListSavedQueriesInput,
  RecordAuditEventInput,
  RegisteredUnitRecord,
  RegisterUnitInput,
  SavedQueryRecord,
  SaveQueryInput,
  UnregisterUnitInput,
  UnregisterUnitResult,
  WaitlistRpcBinding,
} from "./types.js";

export { KeystoneRouterDO, KeystoneShardDO };

export type {
  AdminCapabilities,
  AdminConsoleServiceApi,
  AdminKeystoneMetrics,
  AdminOverview,
  AnalyticsRow,
  AnalyticsSqlBindingLike,
  AnalyticsSqlQueryResponse,
  AuditEventRecord,
  AuditResultStatus,
  DeleteSavedQueryInput,
  DeleteSavedQueryResult,
  ListAuditEventsInput,
  ListOrder,
  ListSavedQueriesInput,
  RecordAuditEventInput,
  RegisteredUnitRecord,
  RegisterUnitInput,
  SavedQueryRecord,
  SaveQueryInput,
  SqlQueryResult,
  UnregisterUnitInput,
  UnregisterUnitResult,
  WaitlistLeadLike,
  WaitlistLeadStatus,
  WaitlistPolicyLike,
  WaitlistPolicyPatchLike,
  WaitlistRpcBinding,
  WaitlistStatsLike,
} from "./types.js";

export {
  accessRefusalResponse,
  checkAdminAccess,
  createAccessVerifier,
  isAccessUnconfigured,
  isCrossSiteWrite,
  KeysUnavailableError,
  parseAccessConfig,
  parseAllowedEmails,
  remoteAccessKeys,
  type AccessConfig,
  type AccessDecision,
  type AccessEnv,
  type AccessRefusal,
  type CheckAdminAccessOptions,
  type JwtVerifier,
  type VerifiedJwt,
} from "./access.js";
export { ADMIN_TABLE, createAdminConsoleEngine, recordAuditEventReliable } from "./console.js";
export { handleAdminHttpRequest } from "./http.js";
export {
  handleAdminMcpRequest,
  listExposedMcpTools,
  MCP_PROTOCOL_VERSION,
  MCP_SERVER_INFO,
} from "./mcp.js";
export {
  parseReadOnlySql,
  runReadOnlySql,
  validateReadOnlySql,
  type SqlValidationResult,
  type ValidatedReadOnlySql,
} from "./sql.js";
export { CONSOLE_CSS, CONSOLE_JS, escapeHtml, renderAdminDashboardHtml } from "./view.js";

export interface AdminConsoleEnv extends KeystoneServiceEnv, AccessEnv {
  readonly WAITLIST?: WaitlistRpcBinding;
  readonly ANALYTICS_SQL?: AnalyticsSqlBindingLike;
  readonly ANALYTICS?: AnalyticsSqlBindingLike;
}

function resolveAnalyticsBinding(env: AdminConsoleEnv): AnalyticsSqlBindingLike | null {
  return env.ANALYTICS_SQL ?? env.ANALYTICS ?? null;
}

function engineForEnv(env: AdminConsoleEnv): AdminConsoleServiceApi {
  const table = openKeystone(env).open(ADMIN_TABLE);
  return createAdminConsoleEngine(table, {
    capabilities: {
      waitlistBound: env.WAITLIST !== undefined,
      analyticsBound: resolveAnalyticsBinding(env) !== null,
    },
  });
}

/**
 * Typed Workers RPC entrypoint for the Admin Console blueprint.
 *
 * Host apps bind to this entrypoint via:
 * `ADMIN: bindings.worker({ worker: "<admin-console-worker>", exportName: "AdminConsole" })`
 */
export class AdminConsole
  extends WorkerEntrypoint<AdminConsoleEnv>
  implements AdminConsoleServiceApi
{
  private engine(): AdminConsoleServiceApi {
    return engineForEnv(this.env);
  }

  recordAuditEvent(input: RecordAuditEventInput): Promise<AuditEventRecord> {
    return this.engine().recordAuditEvent(input);
  }

  listAuditEvents(input?: ListAuditEventsInput): Promise<readonly AuditEventRecord[]> {
    return this.engine().listAuditEvents(input);
  }

  saveQuery(input: SaveQueryInput): Promise<SavedQueryRecord> {
    return this.engine().saveQuery(input);
  }

  listSavedQueries(input?: ListSavedQueriesInput): Promise<readonly SavedQueryRecord[]> {
    return this.engine().listSavedQueries(input);
  }

  deleteSavedQuery(input: DeleteSavedQueryInput): Promise<DeleteSavedQueryResult> {
    return this.engine().deleteSavedQuery(input);
  }

  registerUnit(input: RegisterUnitInput): Promise<RegisteredUnitRecord> {
    return this.engine().registerUnit(input);
  }

  listUnits(input?: { readonly limit?: number }): Promise<readonly RegisteredUnitRecord[]> {
    return this.engine().listUnits(input);
  }

  unregisterUnit(input: UnregisterUnitInput): Promise<UnregisterUnitResult> {
    return this.engine().unregisterUnit(input);
  }

  getOverview(nowMs?: number): Promise<AdminOverview> {
    return this.engine().getOverview(nowMs);
  }
}

export default {
  async fetch(request: Request, env: AdminConsoleEnv): Promise<Response> {
    const engine = engineForEnv(env);
    return handleAdminHttpRequest(request, env, engine, {
      waitlist: env.WAITLIST ?? null,
      analyticsSql: resolveAnalyticsBinding(env),
    });
  },
};

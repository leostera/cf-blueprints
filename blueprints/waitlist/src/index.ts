import { WorkerEntrypoint } from "cloudflare:workers";
import {
  KeystoneRouterDO,
  KeystoneShardDO,
  openKeystone,
  type KeystoneServiceEnv,
} from "keystonedb/server";
import type { AccessEnv } from "./access.js";
import { handleOperatorHttpRequest } from "./http.js";
import { parsePolicyFromEnv, type PolicyEnvVars } from "./policy.js";
import type {
  AdmitEmailsResult,
  DeleteLeadResult,
  EvaluateSignupInput,
  EvaluateSignupResult,
  ListLeadsInput,
  PromoteNextInput,
  PromoteNextResult,
  WaitlistLeadRecord,
  WaitlistPolicy,
  WaitlistPolicyPatch,
  WaitlistServiceApi,
  WaitlistStats,
} from "./types.js";
import { createWaitlistEngine, WAITLIST_TABLE } from "./waitlist.js";

export { KeystoneRouterDO, KeystoneShardDO };

export type {
  AdmitEmailsResult,
  DeleteLeadResult,
  EvaluateSignupInput,
  EvaluateSignupResult,
  FlagshipEvaluator,
  ListLeadsInput,
  PromoteNextInput,
  PromoteNextResult,
  WaitlistDenyReason,
  WaitlistKeystoneMetrics,
  WaitlistLeadRecord,
  WaitlistLeadStatus,
  WaitlistPolicy,
  WaitlistPolicyPatch,
  WaitlistServiceApi,
  WaitlistStats,
} from "./types.js";

export { resolvePolicyWithFlags } from "./policy.js";
export { handleOperatorHttpRequest } from "./http.js";
export { createWaitlistEngine, WAITLIST_TABLE } from "./waitlist.js";

export interface WaitlistEnv extends KeystoneServiceEnv, PolicyEnvVars, AccessEnv {}

/**
 * Typed Workers RPC entrypoint for the Waitlist blueprint.
 *
 * Host apps bind to this entrypoint via:
 * `WAITLIST: bindings.worker({ worker: "<waitlist-worker>", entrypoint: "Waitlist" })`
 */
export class Waitlist extends WorkerEntrypoint<WaitlistEnv> implements WaitlistServiceApi {
  private engine(): WaitlistServiceApi {
    const table = openKeystone(this.env).open(WAITLIST_TABLE);
    const envDefaults = parsePolicyFromEnv(this.env);
    return createWaitlistEngine(table, { envDefaults });
  }

  evaluateSignup(input: EvaluateSignupInput): Promise<EvaluateSignupResult> {
    return this.engine().evaluateSignup(input);
  }

  promoteNext(input: PromoteNextInput): Promise<PromoteNextResult> {
    return this.engine().promoteNext(input);
  }

  admitEmails(emails: readonly string[], nowMs?: number): Promise<AdmitEmailsResult> {
    return this.engine().admitEmails(emails, nowMs);
  }

  listLeads(input?: ListLeadsInput): Promise<readonly WaitlistLeadRecord[]> {
    return this.engine().listLeads(input);
  }

  getStats(nowMs?: number): Promise<WaitlistStats> {
    return this.engine().getStats(nowMs);
  }

  deleteLead(email: string): Promise<DeleteLeadResult> {
    return this.engine().deleteLead(email);
  }

  getPolicy(): Promise<WaitlistPolicy> {
    return this.engine().getPolicy();
  }

  setPolicy(patch: WaitlistPolicyPatch): Promise<WaitlistPolicy> {
    return this.engine().setPolicy(patch);
  }

  override fetch(request: Request): Promise<Response> {
    return handleOperatorHttpRequest(request, this.env, this.engine());
  }
}

export default Waitlist;

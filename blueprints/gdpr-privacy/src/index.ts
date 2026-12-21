import { WorkerEntrypoint } from "cloudflare:workers";
import {
  KeystoneRouterDO,
  KeystoneShardDO,
  openKeystone,
  type KeystoneServiceEnv,
} from "keystonedb/server";
import { createGdprEngine, GDPR_TABLE } from "./gdpr.js";
import { handleGdprHttpRequest, type GdprHttpEnv } from "./http.js";
import {
  parsePrivacyNoticeConfigFromEnv,
  renderPrivacyNoticeHtml,
} from "./privacy-notice.js";
import type {
  BuildPortableExportInput,
  CompleteErasureInput,
  CompleteErasureResult,
  DsarRequestDetail,
  DsarRequestRecord,
  GdprServiceApi,
  GdprStats,
  GetConsentsInput,
  GetConsentsResult,
  GetRequestInput,
  ListRequestsInput,
  PortableDataExport,
  PrivacyNoticeConfig,
  RecordConsentInput,
  RecordConsentResult,
  RecordTargetErasedInput,
  RecordTargetErasedResult,
  StartErasureInput,
  StartErasureResult,
  VerifyReceiptInput,
  VerifyReceiptResult,
} from "./types.js";

export { KeystoneRouterDO, KeystoneShardDO };

export type {
  BuildPortableExportInput,
  CompleteErasureInput,
  CompleteErasureResult,
  ConsentEventRecord,
  ConsentRecord,
  DsarRequestDetail,
  DsarRequestKind,
  DsarRequestRecord,
  DsarRequestStatus,
  ErasureReceiptRecord,
  ErasureTargetRecord,
  ErasureTargetStatus,
  ExportedConsentSummary,
  GdprKeystoneMetrics,
  GdprServiceApi,
  GdprStats,
  GetConsentsInput,
  GetConsentsResult,
  GetRequestInput,
  ListOrder,
  ListRequestsInput,
  PortableDataExport,
  PrivacyNoticeConfig,
  PrivacyNoticeDataCategory,
  PrivacyNoticeNavLink,
  PrivacyNoticeRetentionItem,
  PrivacyNoticeSubProcessor,
  RecordConsentInput,
  RecordConsentResult,
  RecordTargetErasedInput,
  RecordTargetErasedResult,
  StartErasureInput,
  StartErasureResult,
  VerifyReceiptInput,
  VerifyReceiptResult,
} from "./types.js";

export { createGdprEngine, GDPR_TABLE } from "./gdpr.js";
export { handleGdprHttpRequest, type GdprHttpEnv } from "./http.js";
export {
  DEFAULT_PRIVACY_UPDATED_DATE,
  isPrivacyNoticeEnabled,
  parsePrivacyNoticeConfigFromEnv,
  renderPrivacyNoticeHtml,
  type PrivacyNoticeEnvVars,
} from "./privacy-notice.js";
export {
  canonicalJsonString,
  computeExportChecksum,
  findForbiddenExportKeys,
  FORBIDDEN_EXPORT_KEY_PATTERN,
  isForbiddenExportKey,
  sanitizeExportSources,
  sanitizeExportValue,
} from "./sanitize.js";

export interface GdprPrivacyEnv extends KeystoneServiceEnv, GdprHttpEnv {}

/**
 * Typed Workers RPC entrypoint for the GDPR Privacy blueprint.
 *
 * Host apps bind to this entrypoint via:
 * `GDPR: bindings.worker({ worker: "<gdpr-privacy-worker>", exportName: "GdprPrivacy" })`
 */
export class GdprPrivacy extends WorkerEntrypoint<GdprPrivacyEnv> implements GdprServiceApi {
  private engine(): GdprServiceApi {
    const table = openKeystone(this.env).open(GDPR_TABLE);
    return createGdprEngine(table);
  }

  recordConsent(input: RecordConsentInput): Promise<RecordConsentResult> {
    return this.engine().recordConsent(input);
  }

  getConsents(input: GetConsentsInput): Promise<GetConsentsResult> {
    return this.engine().getConsents(input);
  }

  buildPortableExport(input: BuildPortableExportInput): Promise<PortableDataExport> {
    return this.engine().buildPortableExport(input);
  }

  startErasure(input: StartErasureInput): Promise<StartErasureResult> {
    return this.engine().startErasure(input);
  }

  recordTargetErased(input: RecordTargetErasedInput): Promise<RecordTargetErasedResult> {
    return this.engine().recordTargetErased(input);
  }

  completeErasure(input: CompleteErasureInput): Promise<CompleteErasureResult> {
    return this.engine().completeErasure(input);
  }

  getRequest(input: GetRequestInput): Promise<DsarRequestDetail | null> {
    return this.engine().getRequest(input);
  }

  listRequests(input?: ListRequestsInput): Promise<readonly DsarRequestRecord[]> {
    return this.engine().listRequests(input);
  }

  verifyReceipt(input: VerifyReceiptInput): Promise<VerifyReceiptResult> {
    return this.engine().verifyReceipt(input);
  }

  getStats(): Promise<GdprStats> {
    return this.engine().getStats();
  }

  renderPrivacyNoticeHtml(config?: PrivacyNoticeConfig): string {
    const merged: PrivacyNoticeConfig = {
      ...parsePrivacyNoticeConfigFromEnv(this.env),
      ...config,
    };
    return renderPrivacyNoticeHtml(merged);
  }

  override fetch(request: Request): Promise<Response> {
    return handleGdprHttpRequest(request, this.env, this.engine());
  }
}

export default GdprPrivacy;

import { WorkerEntrypoint } from "cloudflare:workers";
import {
  KeystoneRouterDO,
  KeystoneShardDO,
  openKeystone,
  type KeystoneServiceEnv,
} from "keystonedb/server";
import { BILLING_TABLE, createUsageBillingEngine } from "./billing.js";
import { handleBillingHttpRequest, type BillingHttpEnv } from "./http.js";
import type {
  AccountBillingSummary,
  CheckoutSessionOutput,
  CommitReservationInput,
  CommitReservationResult,
  CreateCheckoutSessionInput,
  CreatePortalSessionInput,
  DeleteAccountInput,
  DeleteAccountResult,
  GetSummaryInput,
  GrantCreditsInput,
  GrantCreditsResult,
  LedgerEntryRecord,
  ListLedgerInput,
  PortalSessionOutput,
  ProcessStripeWebhookInput,
  ProcessStripeWebhookResult,
  ReleaseReservationInput,
  ReleaseReservationResult,
  ReserveCreditsInput,
  ReserveCreditsResult,
  SetLimitsInput,
  UsageBillingServiceApi,
} from "./types.js";

export { KeystoneRouterDO, KeystoneShardDO };

export {
  calculateUpfrontCreditPack,
  CREDIT_VALUE_MICRO_USD,
  creditsToMicroUsd,
  DEFAULT_BILLING_PLANS,
  formatCentsUsd,
  formatCredits,
  getBillingPlan,
  MAX_UPFRONT_CREDITS,
  MICRO_USD_PER_CENT,
  MIN_UPFRONT_CREDITS,
  microUsdToCents,
  type BillingPlan,
  type BillingPlanId,
  type BillingPlanKind,
  type UpfrontCreditPackQuote,
  type UpfrontDiscountPercent,
} from "./pricing.js";

export {
  computeStripeWebhookSignature,
  createStripeCheckoutSession,
  createStripePortalSession,
  DEFAULT_WEBHOOK_TOLERANCE_SEC,
  verifyStripeWebhookSignature,
  type CreateStripeCheckoutSessionParams,
  type CreateStripePortalSessionParams,
  type StripeCheckoutSessionResult,
  type StripePortalSessionResult,
} from "./stripe.js";

export { BILLING_TABLE, createUsageBillingEngine, type UsageBillingEngineOptions } from "./billing.js";
export { handleBillingHttpRequest, type BillingHttpEnv } from "./http.js";
export type {
  AccountBillingRecord,
  AccountBillingSummary,
  AutoTopUpConfig,
  BillingKeystoneMetrics,
  CheckoutSessionOutput,
  CommitDenyReason,
  CommitReservationInput,
  CommitReservationResult,
  CreateCheckoutSessionInput,
  CreatePortalSessionInput,
  DeleteAccountInput,
  DeleteAccountResult,
  GetSummaryInput,
  GrantCreditsInput,
  GrantCreditsResult,
  LedgerEntryKind,
  LedgerEntryRecord,
  ListLedgerInput,
  ListOrder,
  PortalSessionOutput,
  ProcessStripeWebhookInput,
  ProcessStripeWebhookResult,
  ReleaseDenyReason,
  ReleaseReservationInput,
  ReleaseReservationResult,
  ReservationRecord,
  ReservationStatus,
  ReserveCreditsInput,
  ReserveCreditsResult,
  ReserveDenyReason,
  SetLimitsInput,
  SubscriptionStatus,
  UsageBillingServiceApi,
} from "./types.js";

export interface UsageBillingEnv extends KeystoneServiceEnv, BillingHttpEnv {}

/**
 * Typed Workers RPC entrypoint for the Usage Billing blueprint.
 *
 * Host apps bind to this entrypoint via:
 * `BILLING: bindings.worker({ worker: "<usage-billing-worker>", exportName: "UsageBilling" })`
 */
export class UsageBilling
  extends WorkerEntrypoint<UsageBillingEnv>
  implements UsageBillingServiceApi
{
  private engine(): UsageBillingServiceApi {
    const table = openKeystone(this.env).open(BILLING_TABLE);
    const stripeSecretKey = this.env.STRIPE_SECRET_KEY;
    return createUsageBillingEngine(table, {
      ...(stripeSecretKey === undefined ? {} : { stripeSecretKey }),
    });
  }

  grantCredits(input: GrantCreditsInput): Promise<GrantCreditsResult> {
    return this.engine().grantCredits(input);
  }

  reserveCredits(input: ReserveCreditsInput): Promise<ReserveCreditsResult> {
    return this.engine().reserveCredits(input);
  }

  commitReservation(input: CommitReservationInput): Promise<CommitReservationResult> {
    return this.engine().commitReservation(input);
  }

  releaseReservation(input: ReleaseReservationInput): Promise<ReleaseReservationResult> {
    return this.engine().releaseReservation(input);
  }

  getSummary(input: GetSummaryInput): Promise<AccountBillingSummary> {
    return this.engine().getSummary(input);
  }

  listLedger(input: ListLedgerInput): Promise<readonly LedgerEntryRecord[]> {
    return this.engine().listLedger(input);
  }

  setLimits(input: SetLimitsInput): Promise<AccountBillingSummary> {
    return this.engine().setLimits(input);
  }

  createCheckoutSession(input: CreateCheckoutSessionInput): Promise<CheckoutSessionOutput> {
    return this.engine().createCheckoutSession(input);
  }

  createPortalSession(input: CreatePortalSessionInput): Promise<PortalSessionOutput> {
    return this.engine().createPortalSession(input);
  }

  processStripeWebhook(input: ProcessStripeWebhookInput): Promise<ProcessStripeWebhookResult> {
    return this.engine().processStripeWebhook(input);
  }

  deleteAccount(input: DeleteAccountInput): Promise<DeleteAccountResult> {
    return this.engine().deleteAccount(input);
  }

  override fetch(request: Request): Promise<Response> {
    return handleBillingHttpRequest(request, this.env, this.engine());
  }
}

export default UsageBilling;

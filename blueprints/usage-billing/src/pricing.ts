/**
 * Pure integer pricing & upfront credit-pack calculations (zero floating-point math).
 *
 * All monetary amounts are represented in integer micro-USD (1 USD = 1,000,000 µUSD)
 * or integer USD cents (1 cent = 10,000 µUSD), using BigInt for exact divisions.
 */

/** Base PAYG credit value in integer micro-USD: 25,000 µUSD = $0.025/cr (40 credits per $1). */
export const CREDIT_VALUE_MICRO_USD = 25_000;

/** Micro-USD per single USD cent (10,000 µUSD = $0.01). */
export const MICRO_USD_PER_CENT = 10_000;

/** Minimum upfront credit pack purchase. */
export const MIN_UPFRONT_CREDITS = 1_000;

/** Maximum single upfront credit pack order. */
export const MAX_UPFRONT_CREDITS = 10_000_000;

export type BillingPlanId =
  | "pack_1000"
  | "pack_5000"
  | "pack_10000"
  | "sub_studio_monthly";

export type BillingPlanKind = "pack" | "subscription";

export type UpfrontDiscountPercent = 10 | 15 | 20;

export interface UpfrontCreditPackQuote {
  readonly credits: number;
  /** Undiscounted base price in integer USD cents. */
  readonly basePriceCents: number;
  readonly discountPercent: UpfrontDiscountPercent;
  /** Discounted final price in integer USD cents. */
  readonly finalPriceCents: number;
  /** Effective unit price per credit in integer micro-USD (1 USD = 1,000,000). */
  readonly effectiveMicroUsdPerCredit: number;
}

export interface BillingPlan {
  readonly id: string;
  readonly kind: BillingPlanKind;
  readonly name: string;
  readonly credits: number;
  /** Final checkout price in integer USD cents. */
  readonly priceCents: number;
  /** Undiscounted base price in integer USD cents (present on discounted upfront packs). */
  readonly basePriceCents?: number;
  readonly discountPercent?: UpfrontDiscountPercent;
  readonly interval?: "month";
  readonly badge: string;
  readonly highlights: readonly string[];
}

/**
 * Converts integer micro-USD to integer USD cents with exact half-up integer rounding.
 * Throws RangeError for non-integers or negative values.
 */
export function microUsdToCents(microUsd: number): number {
  if (!Number.isSafeInteger(microUsd) || microUsd < 0) {
    throw new RangeError("microUsd must be a non-negative safe integer");
  }
  const rounded = (BigInt(microUsd) + 5_000n) / 10_000n;
  const result = Number(rounded);
  if (!Number.isSafeInteger(result)) {
    throw new RangeError("microUsdToCents overflowed safe integer range");
  }
  return result;
}

/**
 * Converts integer credits to integer micro-USD using exact integer multiplication.
 */
export function creditsToMicroUsd(
  credits: number,
  creditValueMicroUsd: number = CREDIT_VALUE_MICRO_USD,
): number {
  if (!Number.isSafeInteger(credits) || credits < 0) {
    throw new RangeError("credits must be a non-negative safe integer");
  }
  if (!Number.isSafeInteger(creditValueMicroUsd) || creditValueMicroUsd <= 0) {
    throw new RangeError("creditValueMicroUsd must be a positive safe integer");
  }
  const product = BigInt(credits) * BigInt(creditValueMicroUsd);
  if (product > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new RangeError("creditsToMicroUsd overflowed safe integer range");
  }
  return Number(product);
}

/**
 * Calculate pricing for an upfront credit purchase (>= 1,000 integer credits)
 * using 100% integer arithmetic (cents & micro-USD, zero floats):
 * - 1,000 - 4,999 credits: 10% off (22,500 µUSD/cr = $0.0225/cr)
 * - 5,000 - 9,999 credits: 15% off (21,250 µUSD/cr = $0.02125/cr)
 * - 10,000+ credits:       20% off (20,000 µUSD/cr = $0.0200/cr)
 */
export function calculateUpfrontCreditPack(
  credits: number,
  options?: { readonly creditValueMicroUsd?: number },
): UpfrontCreditPackQuote {
  if (
    typeof credits !== "number" ||
    !Number.isSafeInteger(credits) ||
    credits < MIN_UPFRONT_CREDITS
  ) {
    throw new RangeError(
      `Upfront credit purchases require an integer of at least ${MIN_UPFRONT_CREDITS} credits.`,
    );
  }
  if (credits > MAX_UPFRONT_CREDITS) {
    throw new RangeError(
      `Upfront credit purchase exceeds maximum single-order limit (${MAX_UPFRONT_CREDITS}).`,
    );
  }

  const unitMicroUsd = options?.creditValueMicroUsd ?? CREDIT_VALUE_MICRO_USD;
  if (
    !Number.isSafeInteger(unitMicroUsd) ||
    unitMicroUsd <= 0 ||
    unitMicroUsd % 100 !== 0
  ) {
    throw new RangeError(
      "creditValueMicroUsd must be a positive safe integer divisible by 100",
    );
  }

  const discountPercent: UpfrontDiscountPercent =
    credits >= 10_000 ? 20 : credits >= 5_000 ? 15 : 10;

  const baseMicroUsd = creditsToMicroUsd(credits, unitMicroUsd);
  const basePriceCents = microUsdToCents(baseMicroUsd);

  const effectiveMicroUsdBig =
    (BigInt(unitMicroUsd) * BigInt(100 - discountPercent)) / 100n;
  const effectiveMicroUsdPerCredit = Number(effectiveMicroUsdBig);
  const finalMicroUsd = creditsToMicroUsd(credits, effectiveMicroUsdPerCredit);
  const finalPriceCents = microUsdToCents(finalMicroUsd);

  return {
    credits,
    basePriceCents,
    discountPercent,
    finalPriceCents,
    effectiveMicroUsdPerCredit,
  };
}

const PACK_1000_QUOTE = calculateUpfrontCreditPack(1_000);
const PACK_5000_QUOTE = calculateUpfrontCreditPack(5_000);
const PACK_10000_QUOTE = calculateUpfrontCreditPack(10_000);

export const DEFAULT_BILLING_PLANS: readonly BillingPlan[] = [
  {
    id: "pack_1000",
    kind: "pack",
    name: "1,000 Credits Pack",
    credits: PACK_1000_QUOTE.credits,
    priceCents: PACK_1000_QUOTE.finalPriceCents,
    basePriceCents: PACK_1000_QUOTE.basePriceCents,
    discountPercent: PACK_1000_QUOTE.discountPercent,
    badge: "10% off · Never expires",
    highlights: [
      "$22.50 upfront (vs $25.00 PAYG base)",
      "10% volume discount",
      "Never expires",
    ],
  },
  {
    id: "pack_5000",
    kind: "pack",
    name: "5,000 Credits Pack",
    credits: PACK_5000_QUOTE.credits,
    priceCents: PACK_5000_QUOTE.finalPriceCents,
    basePriceCents: PACK_5000_QUOTE.basePriceCents,
    discountPercent: PACK_5000_QUOTE.discountPercent,
    badge: "Most Popular · 15% off",
    highlights: [
      "$106.25 upfront (vs $125.00 PAYG base)",
      "15% volume discount",
      "Never expires",
    ],
  },
  {
    id: "pack_10000",
    kind: "pack",
    name: "10,000 Credits Pack",
    credits: PACK_10000_QUOTE.credits,
    priceCents: PACK_10000_QUOTE.finalPriceCents,
    basePriceCents: PACK_10000_QUOTE.basePriceCents,
    discountPercent: PACK_10000_QUOTE.discountPercent,
    badge: "Best Value · 20% off",
    highlights: [
      "$200.00 upfront (vs $250.00 PAYG base)",
      "20% volume discount",
      "Never expires",
    ],
  },
  {
    id: "sub_studio_monthly",
    kind: "subscription",
    name: "PAYG Studio Subscription",
    credits: 1_000,
    priceCents: 1_900,
    interval: "month",
    badge: "$19/mo · 1,000 cr/mo included",
    highlights: [
      "1,000 credits included every month",
      "Standard PAYG metering after included credits",
      "Cancel anytime",
    ],
  },
];

export function getBillingPlan(
  planId: string,
  plans: readonly BillingPlan[] = DEFAULT_BILLING_PLANS,
): BillingPlan | null {
  if (typeof planId !== "string") return null;
  const trimmed = planId.trim();
  for (const plan of plans) {
    if (plan.id === trimmed) return plan;
  }
  return null;
}

/** Formats integer USD cents as `"$22.50"` using pure integer arithmetic. */
export function formatCentsUsd(cents: number): string {
  if (!Number.isSafeInteger(cents)) {
    throw new RangeError("cents must be a safe integer");
  }
  const negative = cents < 0;
  const absCents = negative ? -BigInt(cents) : BigInt(cents);
  const dollars = absCents / 100n;
  const remCents = absCents % 100n;
  const dollarsStr = dollars.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  const centsStr = remCents.toString().padStart(2, "0");
  return `${negative ? "-" : ""}$${dollarsStr}.${centsStr}`;
}

/** Formats an integer credit count cleanly (e.g. `"1,250 cr"`). */
export function formatCredits(credits: number): string {
  if (!Number.isSafeInteger(credits) || credits < 0) {
    throw new RangeError("credits must be a non-negative safe integer");
  }
  const formatted = String(credits).replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  return `${formatted} cr`;
}

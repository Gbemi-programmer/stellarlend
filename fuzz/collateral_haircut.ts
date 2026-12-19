/**
 * Collateral haircut: egress allow-list for price sources and a deterministic
 * fuzz sweep of the haircut invariants (issue #1975). Mirrors
 * `contracts/oracle/collateral_haircut`.
 *
 * Price fetches may reach only the host bound to an allow-listed source id.
 * URL checks reuse `assertEgressAllowed` (https only, no credentials, no
 * private, loopback or link-local hosts), so there is one egress policy in
 * the codebase.
 */
import {
  assertEgressAllowed,
  EgressDeniedError,
  type VolatilityReplayMetricsHook,
} from '../backend/src/lib/volatility_replay';

export const BPS_DENOMINATOR = 10_000n;
export const MAX_HAIRCUT_BPS = 9_000;
export const PRICE_SCALE = 10_000_000n;

export interface PriceSource {
  id: number;
  /** Exact host (optionally `host:port`) this source may be fetched from. */
  host: string;
}

export interface HaircutEgressConfig {
  sources: readonly PriceSource[];
  metrics?: VolatilityReplayMetricsHook;
}

/**
 * Validate that `url` may be fetched for `sourceId`: the source must be
 * allow-listed and the URL must point at *that source's* host, so one approved
 * source cannot be used to reach another approved host under its name.
 */
export function assertPriceSourceEgress(sourceId: number, url: string, config: HaircutEgressConfig): URL {
  const source = config.sources.find((s) => s.id === sourceId);
  if (!source) {
    config.metrics?.onEgressDenied?.(url, `source_not_allowlisted:${sourceId}`);
    throw new EgressDeniedError(url, `source_not_allowlisted:${sourceId}`);
  }
  return assertEgressAllowed(url, { allowedHosts: [source.host], metrics: config.metrics });
}

export function haircutValue(amount: bigint, price: bigint, haircutBps: number): bigint {
  if (amount < 0n || price <= 0n) throw new RangeError('amount must be >= 0 and price > 0');
  if (!Number.isInteger(haircutBps) || haircutBps < 0 || haircutBps > MAX_HAIRCUT_BPS) {
    throw new RangeError(`haircut must be 0..=${MAX_HAIRCUT_BPS} bps`);
  }
  const gross = (amount * price) / PRICE_SCALE;
  return (gross * (BPS_DENOMINATOR - BigInt(haircutBps))) / BPS_DENOMINATOR;
}

export interface HaircutFuzzReport {
  iterations: number;
  passed: boolean;
  failures: string[];
}

/** Deterministic xorshift so CI failures reproduce from the seed alone. */
function rng(seed: number): () => number {
  let x = seed >>> 0 || 1;
  return () => {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    return (x >>> 0) / 0x1_0000_0000;
  };
}

/**
 * Invariants: haircut value never exceeds gross value, is monotonic
 * (non-increasing) in the haircut and non-decreasing in the amount.
 */
export function runHaircutFuzz({ seed, iterations }: { seed: number; iterations: number }): HaircutFuzzReport {
  const next = rng(seed);
  const failures: string[] = [];
  for (let i = 0; i < iterations; i++) {
    const amount = BigInt(Math.floor(next() * 1e12));
    const price = BigInt(1 + Math.floor(next() * 1e10));
    const haircut = Math.floor(next() * (MAX_HAIRCUT_BPS + 1));
    const value = haircutValue(amount, price, haircut);
    const gross = (amount * price) / PRICE_SCALE;
    if (value < 0n || value > gross) failures.push(`bounds: amount=${amount} price=${price} haircut=${haircut}`);
    if (haircut < MAX_HAIRCUT_BPS && haircutValue(amount, price, haircut + 1) > value) {
      failures.push(`haircut monotonicity: amount=${amount} price=${price} haircut=${haircut}`);
    }
    if (haircutValue(amount + 1n, price, haircut) < value) {
      failures.push(`amount monotonicity: amount=${amount} price=${price} haircut=${haircut}`);
    }
  }
  return { iterations, passed: failures.length === 0, failures };
}

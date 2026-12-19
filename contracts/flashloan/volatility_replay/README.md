# contracts/flashloan/volatility_replay

Bounded volatility replay for the flash-loan volatility gate (issue #1976).

## Rules

Flash loans stay open only while the largest step-to-step price return in the
replayed window is at most `max_return_bps`. Every replay error keeps them
closed (fail closed). Before any arithmetic, the payload is checked against
these ceilings:

| Check | Error |
|---|---|
| declared content length > `MAX_REPLAY_BYTES` (256 samples × 24 bytes) | `ContentTooLarge` |
| declared length ≠ bytes supplied | `LengthMismatch` |
| not a whole number of 24-byte samples | `Malformed` |
| fewer than 2 samples | `TooFewSamples` |
| timestamp not strictly increasing (duplicate or reordered) | `NonMonotonicTimestamp` |
| price ≤ 0 | `InvalidPrice` |

The off-chain fetcher in `contracts/accrual/volatility_replay.ts` applies the
same idea to HTTP: it enforces the `maxBytes` ceiling that the backend's
`EgressAllowListConfig` declared but never checked. It refuses a missing or
oversized `Content-Length` before reading, aborts a body that runs past the
declared length or the ceiling, refuses a short body, and caps the sample count.

Rollback: lower the `max_return_bps` limit to pause flash loans while
investigating. The ceilings themselves need no configuration.

## Validation

```bash
cargo test --manifest-path contracts/flashloan/volatility_replay/Cargo.toml
npx vitest run contracts/accrual/volatility_replay.test.ts
```

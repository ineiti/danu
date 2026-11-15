# Known bugs

## Open

### BUG-1: Badge signatures don't bind the Badge's condition

- **Severity:** critical, allows unauthorized updates of any Flo guarded by a Badge.
- **Status:** found by reading the code, no exploit has been run.
- **Where:** `Condition::equal_link` in `flcrypto/src/access.rs:209`, called by
  `Flo::check_signature` in `flmodules/src/flo/flo.rs:1039`.

A `ConditionSignature` carries its own resolved `Condition`, including the Badge's
inner condition. For a `ConditionLink::Badge`, `equal_link` compares only the
`VersionSpec`, the Badge ID and the claimed version. `verify_cond` then checks the
signatures against the inner condition supplied by the signer. Nothing compares this
inner condition with the condition stored in the Badge's Flo.

**Forgery.** For a Flo whose writer is `Badge(Minimal(id, v))`, an attacker:

1. builds `Condition::Badge(Minimal(id, v), Badge { id, version: v, condition: Verifier(attacker) })`,
2. signs the update with their own key,
3. passes `Flo::verify`, without being a member of the Badge.

**No revocation.** A member removed from a Badge can keep signing by presenting an
older version of its condition, as long as that version still fits the `VersionSpec`.
With `Minimal(id, v)`, every version from `v` on fits.

**Fix requirements:**

- Verification resolves each Badge from the stored Badge Flo and rejects a signature
  whose inner condition differs from it. `Flo::verify` has no storage access today, so
  this check needs a resolver, or has to run in the storage layer before an upsert.
- The check applies recursively, to Badges nested in a Badge or in an `NofT`.
- The rules for a Badge that is not available locally, and for signatures made before
  a Badge update, are defined explicitly. Otherwise nodes accept different Flos.
- A regression test covers both the forged condition and the removed member.

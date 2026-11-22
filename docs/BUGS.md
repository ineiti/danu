# Known bugs

## Open

### BUG-1: Badge signatures don't bind the Badge's condition

- **Severity:** critical, allows unauthorized updates of any Flo guarded by a Badge.
- **Status:** open. Reproduced by `forged_badge_condition_is_rejected`, ignored until fixed.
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

**Agreed rule:** signatures made before a Badge update stay valid against the Badge
version they name. New writes must name the latest version the node knows.

**Fix requirements:**

- Verification runs in `RealmStorage`, for both a new Flo and a replacement. `Flo::verify`
  stays a structural check, as it has no storage access.
- The check applies recursively, to Badges nested in a Badge or in an `NofT`.
- The Badge version only grows. Today it is the data version, which resets to 0 when the
  Badge's writer changes.
- The Badge history is verifiable on its own. Only the genesis is bound by the FloID, and
  storage keeps only the latest data, so each later entry needs its own signature.
  Otherwise a node can't check a self-governed Badge it has never seen.
- Badges that govern each other are verified together, entry by entry.
- A joining node can verify a realm Flo signed through a Badge.
- Badges are not evicted while stored Flos depend on them.
- A regression test covers both the forged condition and the removed member.

**Known limit of the rule:** a removed member can still create a new version of a Flo
for a node which doesn't hold that Flo yet, so nodes can diverge until they sync.

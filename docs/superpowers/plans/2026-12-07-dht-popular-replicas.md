# DHT popular replicas Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Popular Flos get more replicas: nodes count the reads they see,
keep and fetch the Flos read often, and a `ReadFlo` travels hop by hop,
answered only with newer versions.

**Architecture:** The router gets a hop-by-hop routed message which the
storage forwards itself (`flmodules/src/dht_router`). `RealmStorage`
(`flmodules/src/dht_storage/core.rs`) keeps persisted read counts and adds
them to its eviction score; `Messages` (`flmodules/src/dht_storage/intern.rs`)
counts reads, forwards `ReadFlo` with the version already sent, and fetches
popular Flos.

**Tech Stack:** Rust, `flmodules` crate, serde_yaml, jj for version control,
devbox for all commands.

**Spec:** `docs/superpowers/specs/2026-12-07-dht-popular-replicas-design.md`

## Global Constraints

- All commands run through `devbox run -- …` unless `$DEVBOX_SHELL_ENABLED` is set.
- Always skip `web_proxy::broker::tests::test_get` (it fetches https://fledg.re and hangs).
- Constants: `MAX_COUNT = 1024`, `MAX_READS = 10_000`, `FETCH_READS = 4`, `FETCH_PAUSE = 60` syncs.
- Score of a stored Flo: `depth + (1 + reads).ilog2()`.
- `SyncFilter::MinScore` stays `(EvictionRule::Depth, min + 1)`; `RequestFloHash` / `RequestFloMetasFiltered` answers stay depth-only.
- No compatibility with the previous wire format is needed.
- Commits: one jj change per task, conventional commit message, body of one sentence, ending with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Use `jj commit -m "…"`.
- Run `cargo fmt` only on the files you touched; restore unrelated files it changes.

## Review Focus

1. A route node storing an *older* version than the one carried forwards the carried version unchanged (never lowers it) — test in Task 2.
2. A route node's answer that doesn't verify is neither stored nor emitted by the reader — test in Task 2.
3. Reads for a realm the node doesn't store are ignored without panic, and only forwarded — test in Task 4.
4. Realms persisted before this change (no `reads` field) still load — test in Task 3.
5. Long idle periods (many syncs, no reads) don't change counts — test in Task 4.

---

### Task 1: Router: messages forwarded by storage

**Files:**
- Modify: `flmodules/src/dht_router/broker.rs` (enums `DHTRouterIn`, `DHTRouterOut`)
- Modify: `flmodules/src/dht_router/intern.rs` (`ModuleMessage`, `msg_dht`, `process_node_message`, tests)

**Interfaces:**
- Produces:
  - `ModuleMessage::ClosestHop(NodeID /*orig*/, U256 /*key*/, NetworkWrapper)`
  - `DHTRouterIn::MessageClosestHop(U256 /*key*/, NetworkWrapper)`: like `MessageClosest`, but sends `ClosestHop(self, key, msg)` to the first hop.
  - `DHTRouterIn::ForwardHop(NodeID /*orig*/, NodeID /*next_hop*/, U256 /*key*/, NetworkWrapper)`: sends `ClosestHop(orig, key, msg)` to `next_hop`.
  - `DHTRouterOut::MessageHop(NodeID /*orig*/, NodeID /*last_hop*/, NodeID /*next_hop*/, U256 /*key*/, NetworkWrapper)`: emitted instead of forwarding when a `ClosestHop` arrives and a next hop exists. Without next hop, the router emits what `message_closest` emits today (`MessageDest` if `key == root`, else `MessageClosest`).

- [ ] **Step 1: Write the failing tests** in `dht_router/intern.rs` `mod tests`, setting up `Intern` like `test_depth`:
  - `closest_hop_is_not_forwarded`: deliver `InternIn::Network(RouterOut::NetworkWrapperFromNetwork(from, ClosestHop(orig, key, msg)))` for a key routed to a known node. Assert the output has exactly one `DHTRouterOut::MessageHop(orig, from, next, key, msg)` with `next != from`, and no `InternOut::Network` carrying a `ModuleMessage::Closest` or `ClosestHop`.
  - `forward_hop_sends_closest_hop`: `InternIn::DHTRouter(DHTRouterIn::ForwardHop(orig, next, key, msg))` gives one `InternOut::Network(RouterIn::NetworkWrapperToNetwork(next, w))` with `w` unwrapping to `ModuleMessage::ClosestHop(orig, key, msg)`.
  - `closest_hop_at_closest_node`: an `Intern` without other nodes receiving `ClosestHop(orig, key, msg)` from `from` emits `DHTRouterOut::MessageClosest(orig, from, key, msg)`.
- [ ] **Step 2: Run** `devbox run -- cargo test -p flmodules --lib dht_router::intern` — expected: compile errors for the missing variants.
- [ ] **Step 3: Implement** the variants and `fn message_closest_hop(&self, orig: NodeID, last_hop: NodeID, key: U256, msg: NetworkWrapper) -> Vec<InternOut>` next to `message_closest`, sharing its next-hop choice.
- [ ] **Step 4: Run** the same command plus `devbox run -- cargo check --workspace` — expected: tests pass, workspace compiles (`package/src/proxy/state.rs` already has a `_ =>` arm).
- [ ] **Step 5: Commit** `feat(dht_router): add messages forwarded hop by hop by the storage`.

### Task 2: Storage: ReadFlo hop by hop with the version sent

**Files:**
- Modify: `flmodules/src/dht_storage/intern.rs` (`MessageClosest`, `msg_dht_router`, `msg_routing`, `msg_dest`, `msg_dht_storage` `ReadFlo`, tests)

**Interfaces:**
- Consumes: Task 1 variants.
- Produces:
  - `MessageClosest::ReadFlo(RealmID, Option<FloRevision>)`: the newest version already sent to the reader.
  - `impl MessageClosest { fn to_hop(&self, key: NodeID) -> Option<InternOut> }` wrapping into `DHTRouterIn::MessageClosestHop`.
  - `fn read_route(&mut self, origin: NodeID, key: U256, rid: RealmID, sent: Option<FloRevision>) -> (Vec<InternOut>, Option<FloRevision>)`: the `FloValue` answer to `origin` if a newer version is stored, and the version to carry on. Task 4 adds counting in it.

- [ ] **Step 1: Write the failing tests** in a new `mod read_route` inside `dht_storage/intern.rs` tests (reuse `hash_sync` helpers; for two versions of one Flo use the `FloBlob` + `edit_data_signers` pattern of `core.rs` `upsert_replaces_by_version`):
  - `read_starts_hop`: `DHTStorageIn::ReadFlo(gid)` for a missing Flo emits `DHTRouterIn::MessageClosestHop(flo_id, w)` with `w` = `ReadFlo(rid, None)`.
  - `route_node_answers_and_forwards`: node storing v1 gets `DHTRouterOut::MessageHop(reader, last, next, key, ReadFlo(rid, None))` → a `DHTRouterIn::MessageDirect(reader, FloValue(v1))` and `DHTRouterIn::ForwardHop(reader, next, key, ReadFlo(rid, Some(v1)))`.
  - `route_node_same_version_only_forwards`: carried `Some(v1)`, stored v1 → only `ForwardHop` with `Some(v1)`.
  - `route_node_older_version_keeps_carried` (Review Focus 1): stored v0, carried `Some(v1)` → only `ForwardHop` with `Some(v1)`.
  - `route_node_without_flo_forwards_unchanged`: no Flo (and no realm) → only `ForwardHop` with the carried version.
  - `closest_node_answers_only_newer`: `DHTRouterOut::MessageClosest` with `ReadFlo(rid, Some(v1))`, stored v1 → no output; with `None` → `FloValue`.
  - `reader_emits_only_newer`: reader with the realm gets `MessageDest::FloValue(v0)` → one `DHTStorageOut::FloValue`; v0 again → none; v1 → one.
  - `reader_drops_unverified` (Review Focus 2): a `FloValue` whose Flo doesn't verify → no `DHTStorageOut::FloValue`, not stored.
- [ ] **Step 2: Run** `devbox run -- cargo test -p flmodules --lib dht_storage::intern::tests::read_route` — expected: compile errors / failures.
- [ ] **Step 3: Implement.** `DHTStorageIn::ReadFlo` uses `to_hop`. Handle `DHTRouterOut::MessageHop` in `msg_dht_router`: unwrap `MessageClosest`; for `ReadFlo` call `read_route` and append `ForwardHop(orig, next_hop, key, ReadFlo(rid, carried))`; other `MessageClosest` messages arriving by hop are only forwarded. `MessageClosest` arriving at the closest node calls `read_route` and drops the forward. `msg_dest` emits `DHTStorageOut::FloValue` only if the Flo verifies and no stored version `>=` it existed before.
- [ ] **Step 4: Run** the `read_route` tests, then all flmodules tests (Global Constraints skip), and `devbox run -- cargo test -p flmodules --test dht_large` — expected: all pass.
- [ ] **Step 5: Commit** `feat(dht_storage): forward ReadFlo with the version already sent`.

### Task 3: Read counts in RealmStorage

**Files:**
- Modify: `flmodules/src/dht_storage/core.rs` (`RealmStorage`, `score`, tests)

**Interfaces:**
- Produces:
  - field `#[serde(default)] reads: HashMap<FloID, u32>` on `RealmStorage` (persisted with it).
  - `pub fn count_read(&mut self, id: &FloID)`: +1; when a count reaches `MAX_COUNT` all counts are halved and zeros removed; with `MAX_READS` entries a new FloID replaces the one with the lowest count.
  - `pub fn reads(&self, id: &FloID) -> u32`
  - `fn score_id(&self, id: &FloID) -> u64`: `KNode::get_depth(our_id, id) + (1 + reads(id)).ilog2()`; `score(fs)` delegates to it, so eviction, `size_below_score` and `sync_filter`'s `min` use it.
  - `pub fn would_keep(&self, id: &FloID) -> bool`: `true` for `SyncFilter::All`, else `score_id(id) >= m` for `MinScore(_, m)`.
  - consts `RealmStorage::MAX_COUNT: u32 = 1024`, `RealmStorage::MAX_READS: usize = 10_000`.

- [ ] **Step 1: Write the failing tests** in `core.rs` tests:
  - `reads_raise_score`: for a stored Flo at depth `d`, after 0, 1, 3, 7 reads `score_id` is `d`, `d+1`, `d+2`, `d+3`.
  - `popular_far_flo_survives`: full realm (`get_flo_depth` helper), a depth-0 Flo read 8 times survives storing a depth-2 Flo that needs one eviction, while an unread depth-1 Flo is evicted.
  - `counts_halve_at_max`: A read 1023 times, B 11 times; one more read of A → `reads(A) == 512`, `reads(B) == 5`.
  - `reads_bounded`: after counting 10 001 distinct FloIDs (one with 2 reads) the map holds 10 000 entries and still has the one with 2 reads.
  - `reads_persist` (Review Focus 4): serde_yaml roundtrip keeps `reads`; the YAML with the `reads` entry removed loads with `reads(id) == 0` for all.
  - `would_keep_follows_filter`: not full → true; full with min local score `m` → a FloID with `score_id < m+1` gives false, one read enough to reach `m+1` gives true.
- [ ] **Step 2: Run** `devbox run -- cargo test -p flmodules --lib dht_storage::core` — expected: compile errors / failures.
- [ ] **Step 3: Implement.** If `VersionedSerde` rejects `#[serde(default)]`, check `flmacro/src/lib.rs` and add a new version instead; the test of Step 1 decides.
- [ ] **Step 4: Run** core tests, then all flmodules tests — expected: all pass (existing eviction tests have no reads, so the score is unchanged for them).
- [ ] **Step 5: Commit** `feat(dht_storage): keep persisted read counts and score with them`.

### Task 4: Count reads and save them

**Files:**
- Modify: `flmodules/src/dht_storage/intern.rs`

**Interfaces:**
- Consumes: `count_read` (Task 3), `read_route` (Task 2), `ticks` (existing, incremented per `SyncFromNeighbors`).
- Produces: field `reads_dirty: bool` on `Messages`; `fn save(&self)` holding the `serde_yaml` + `ds.set` code now inline in `store_flo`.

- [ ] **Step 1: Write the failing tests** in `mod read_route`:
  - `route_reads_counted`: two `MessageHop` `ReadFlo` for a Flo of a stored realm, one stored and one not → `reads` of both is 2 (read through `a.realms[&rid].reads(&id)`).
  - `local_read_counted`: `DHTStorageIn::ReadFlo` of a stored Flo → `reads == 1`.
  - `unknown_realm_read_only_forwarded` (Review Focus 3): `MessageHop` `ReadFlo` for a realm not stored → only the `ForwardHop`, no panic.
  - `sync_saves_counts`: after a counted read and one `SyncFromNeighbors`, a new `Messages` on the same `DataStorage` content has `reads == 1`.
  - `idle_syncs_keep_counts` (Review Focus 5): 1000 `SyncFromNeighbors` without reads leave `reads` unchanged.
- [ ] **Step 2: Run** `devbox run -- cargo test -p flmodules --lib dht_storage::intern::tests::read_route` — expected: the new tests fail.
- [ ] **Step 3: Implement.** Count in `read_route` (route and closest) and in `DHTStorageIn::ReadFlo` when the realm is stored, set `reads_dirty`; in `SyncFromNeighbors` call `save()` and clear the flag when set.
- [ ] **Step 4: Run** the module tests, then all flmodules tests — expected: all pass.
- [ ] **Step 5: Commit** `feat(dht_storage): count the reads a node sees and save them`.

### Task 5: Fetch popular Flos

**Files:**
- Modify: `flmodules/src/dht_storage/intern.rs`

**Interfaces:**
- Consumes: `count_read`, `reads`, `would_keep` (Task 3); `read_route` (Task 2/4); `MessageClosest::to_hop` (Task 2).
- Produces: field `fetched: HashMap<(RealmID, FloID), u64>` (tick of the fetch, not persisted, entries older than `FETCH_PAUSE` dropped on sync); consts `Messages::FETCH_READS: u32 = 4`, `Messages::FETCH_PAUSE: u64 = 60`.

- [ ] **Step 1: Write the failing tests** in `mod read_route`:
  - `passing_reads_fetch_once`: a node with the realm, not storing Flo F: 3 `MessageHop` reads of F → no `MessageClosestHop`; the 4th → exactly one `MessageClosestHop(F, ReadFlo(rid, None))`; reads 5–8 → none; after 60 `SyncFromNeighbors` the next read → one again.
  - `unkeepable_not_fetched`: full realm whose min local score `m` is above `depth(F) + 2`; 4 reads of F → no fetch.
  - `fetched_flo_kept`: deliver the fetched F as `MessageDest::FloValue` to that full realm → F is stored (its reads raise its score above the evicted Flo).
- [ ] **Step 2: Run** the `read_route` tests — expected: the new tests fail.
- [ ] **Step 3: Implement** in `read_route`, after counting a read of a Flo not stored: fetch when `reads >= FETCH_READS`, `would_keep`, and no `fetched` entry younger than `FETCH_PAUSE`.
- [ ] **Step 4: Run** the module tests, all flmodules tests and `--test dht_large` — expected: all pass.
- [ ] **Step 5: Commit** `feat(dht_storage): fetch Flos read often`.

### Task 6: Docs and full check

**Files:**
- Modify: `flmodules/src/dht_storage/README.md`, `flmodules/src/dht_router` docs if any mention `Closest`, `TODO.md` (item 4 → done, link the spec, replace its body with a 2–3 line summary like items 1–3)

- [ ] **Step 1:** Add a "Reading and replicas" section to the storage README: hop-by-hop `ReadFlo` with the version sent, read counts (no time decay, halved at 1024, max 10 000, persisted), score, fetching after 4 reads at most once an hour.
- [ ] **Step 2: Run** all flmodules tests, `--test dht_large`, and `devbox run -- cargo check --workspace` — expected: all pass.
- [ ] **Step 3: Commit** `docs(dht_storage): describe read counts and popular replicas`.

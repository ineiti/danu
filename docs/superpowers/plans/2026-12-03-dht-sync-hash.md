# DHT Storage Hash-Based Sync Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the per-minute exchange of full `FloMeta` lists between neighbours with a per-neighbour hash of only the Flos the requester would keep.

**Architecture:** `core.rs` gets one `EvictionRule` that scores Flos; eviction and the new `SyncFilter` both use it, and `RealmStorage` computes filtered `FloMeta` lists and their hash. `intern.rs` gets three new `MessageNeighbour` variants and the per-neighbour state (`last_synced`, `requested_filter`) that decides when a full list is needed.

**Tech Stack:** Rust, `flmodules` crate, serde / serde_yaml / rmp-serde, sha2 via `U256::hash_data`.

**Spec:** `docs/superpowers/specs/2026-12-03-dht-sync-hash-design.md`

## Global Constraints

- Work in the jj workspace `/Users/home/Programming/Federated/ois-project/danu-bandwidth`, inside a `devbox shell` (`$DEVBOX_SHELL_ENABLED` set). Never `devbox run --`.
- Each task starts with `jj new -m "<conventional commit message>"`; no backups of edited files.
- The first `EvictionRule` reproduces today's behaviour: score = `KNode::get_depth(requester_id, flo_id)`.
- The realm Flo and FloAuths (`AuthData::FLO_TYPE`) are never evicted and always pass a `SyncFilter`.
- Keep answering `RequestRealmIDs`, `RequestFloMetas` and `RequestFlos` as today (old nodes).
- `RealmStorage` data already on disk (`fledger_DHTStorage.yaml`) must still load.
- Test command for the crate: `cargo test -p flmodules dht_storage`; full check at the end: `cargo test -p flmodules`.

## Review Focus

1. Data persisted by the current version (no `eviction` field in `DHTConfig`) must still deserialize. Test in Task 1.
2. An old node sending `RequestFloMetas` still gets the full `AvailableFlos`. Test in Task 3.
3. A `FloHash` that answers an older filter (the requester's filter changed in between) is ignored. Test in Task 3.
4. State for a neighbour that disconnected is dropped, so a reconnect does a fresh sync. Test in Task 3.

---

### Task 1: `EvictionRule` drives eviction

**Files:**
- Modify: `flmodules/src/dht_storage/core.rs` (`DHTConfig`, `FloStorage`, `upsert_flo_with`, `remove_furthest`, tests module)

**Interfaces:**
- Produces:
  - `#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash, Default)] pub enum EvictionRule { #[default] Depth }`
  - `impl EvictionRule { fn score(&self, requester: &NodeID, fs: &FloStorage, now: i64) -> u64 }` (module-private, since `FloStorage` is private). `Depth` returns `KNode::get_depth(requester, &fs.flo.flo_id())` as `u64`; `now` is unused for `Depth`.
  - `DHTConfig { ..., #[serde(default)] pub eviction: EvictionRule }`, set to `EvictionRule::Depth` in `DHTConfig::default`.
  - `RealmStorage::remove_lowest_score(&mut self) -> bool` replaces `remove_furthest`: it removes the evictable Flo with the lowest `score(our_id, ..)`, returns false if none is evictable.
  - `RealmStorage::size_below_score(&self, score: u64) -> u64`: total size of evictable Flos scoring strictly less than `score`. Replaces the `size_at_depth` sum in `upsert_flo_with`.

- [ ] **Step 1: `jj new -m "refactor(dht_storage): evict through an EvictionRule"`**

- [ ] **Step 2: Write the failing tests** in the `core.rs` tests module

```rust
#[test]
fn dht_config_without_eviction_loads() -> anyhow::Result<()> {
    let yaml = "our_id: 00\nrealms: []\nowned: []\ntimeout: 1000\n";
    let c: DHTConfig = serde_yaml::from_str(yaml)?;
    assert_eq!(EvictionRule::Depth, c.eviction);
    Ok(())
}

#[test]
fn depth_rule_scores_shared_bits() -> anyhow::Result<()> {
    let root = U256::from_str("00")?;
    let rid = get_realm_depth(&root, 0).realm_id();
    for depth in 1..=3 {
        let fs: FloStorage = get_flo_depth(&root, &rid, depth).into();
        assert_eq!(depth as u64, EvictionRule::Depth.score(&root, &fs, now()));
    }
    Ok(())
}
```

Rename `remove_furthest` to `remove_lowest_score` in `test_furthest`; its assertions stay unchanged.

- [ ] **Step 3: Run the tests and make sure they fail to compile**

Run: `cargo test -p flmodules dht_storage::core`
Expected: compile errors for `EvictionRule`, `eviction` and `remove_lowest_score`.

- [ ] **Step 4: Implement** the interfaces above. `upsert_flo_with` accepts a new Flo when the realm is full if `flo_size <= self.size_below_score(score_of_new_flo)`. Keep `distances`, as `flo_distribution` uses it.

- [ ] **Step 5: Run the tests and make sure they pass**

Run: `cargo test -p flmodules dht_storage`
Expected: PASS, including `test_furthest` and `auths_are_not_evicted`.

---

### Task 2: `SyncFilter`, filtered metas and hash

**Files:**
- Modify: `flmodules/src/dht_storage/core.rs`

**Interfaces:**
- Consumes: `EvictionRule::score`, `RealmStorage::evictable` (Task 1).
- Produces:
  - `#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Hash)] pub enum SyncFilter { All, MinScore(EvictionRule, u64) }`
  - `RealmStorage::sync_filter(&self) -> SyncFilter`: `All` if no Flo is evictable, or if `size + size / flo_count <= max_space` (the average Flo still fits). Otherwise `MinScore(self.dht_config.eviction, s)`, where `s` is the lowest `score(our_id, ..)` of the evictable Flos.
  - `RealmStorage::get_flo_metas_filtered(&self, requester: &NodeID, filter: &SyncFilter) -> Vec<FloMeta>`: the metas of the Flos that pass, sorted by the FloID's `U256`. A Flo passes `MinScore(rule, s)` if `!self.evictable(id) || rule.score(requester, fs, now()) >= s`, and always passes `All`.
  - `pub fn metas_hash(metas: &[FloMeta]) -> U256`: sorts a copy by FloID and returns `U256::hash_data(&rmp_serde::to_vec(&sorted)?)`.
  - `RealmStorage::flo_hash(&self, requester: &NodeID, filter: &SyncFilter) -> U256` = `metas_hash(&self.get_flo_metas_filtered(requester, filter))`.

- [ ] **Step 1: `jj new -m "feat(dht_storage): filter and hash FloMetas for a requester"`**

- [ ] **Step 2: Write the failing tests** in the `core.rs` tests module. Build the storages with `get_realm_depth` / `get_flo_depth` and `put`, like `test_furthest`.

- `metas_hash_ignores_order`: hash of the metas equals the hash of the reversed metas; changing one meta's `cuckoos` changes the hash.
- `filter_all_lists_everything`: `get_flo_metas_filtered(&other, &SyncFilter::All).len() == storage.flo_count()`.
- `filter_min_score_keeps_close_and_unevictable`: root `00`, Flos at depths 1, 2, 3. `MinScore(Depth, 2)` with requester `00` returns the depth-2 and depth-3 Flos plus the realm Flo (depth 0) — 3 entries.
- `sync_filter_all_until_full`: a fresh storage returns `SyncFilter::All`. A storage whose realm `max_space` fits the realm Flo and 3 Flos at depths 1–3, but not a fourth of the same size, returns `SyncFilter::MinScore(EvictionRule::Depth, 1)`.

- [ ] **Step 3: Run the tests and make sure they fail**

Run: `cargo test -p flmodules dht_storage::core`
Expected: compile errors for `SyncFilter`, `metas_hash`, `get_flo_metas_filtered`, `sync_filter`.

- [ ] **Step 4: Implement** the interfaces above.

- [ ] **Step 5: Run the tests and make sure they pass**

Run: `cargo test -p flmodules dht_storage`
Expected: PASS.

---

### Task 3: Hash-based neighbour sync

**Files:**
- Modify: `flmodules/src/dht_storage/intern.rs` (`MessageNeighbour`, `Messages`, `msg_dht_router`, `msg_dht_storage`, `msg_neighbour`, tests)
- Modify: `flmodules/src/dht_storage/README.md` (new "Synchronization" section)
- Modify: `TODO.md` (mark item 1 done)

**Interfaces:**
- Consumes: `SyncFilter`, `RealmStorage::{sync_filter, get_flo_metas_filtered, flo_hash}`, `metas_hash` (Task 2).
- Produces:
  - New `MessageNeighbour` variants, added after the existing ones: `RequestFloHash(RealmID, SyncFilter)`, `FloHash(RealmID, SyncFilter, U256)`, `RequestFloMetasFiltered(RealmID, SyncFilter)`.
  - New `Messages` fields: `last_synced: HashMap<(NodeID, RealmID, SyncFilter), U256>` and `requested_filter: HashMap<(NodeID, RealmID), SyncFilter>`.

Behaviour (`origin` = sending neighbour, `realm` = our `RealmStorage`):

| Input | Output |
|---|---|
| `SyncFromNeighbors` | `RequestRealmIDs` broadcast, plus `RequestFloHash(rid, realm.sync_filter())` to each node in `self.nodes`, for each realm |
| `AvailableRealmIDs(ids)` | for accepted unknown realms only: `RequestFlos(rid, [rid])` and `RequestFloMetas(rid)`. Known realms: nothing |
| `RequestFloHash(rid, f)` | `FloHash(rid, f, realm.flo_hash(&origin, &f))` |
| `FloHash(rid, f, h)` | nothing if `f != realm.sync_filter()`, or `h == realm.flo_hash(&our_id, &f)`, or `last_synced[(origin, rid, f)] == h`. Otherwise store `requested_filter[(origin, rid)] = f` and send `RequestFloMetasFiltered(rid, f)` |
| `RequestFloMetasFiltered(rid, f)` | `AvailableFlos(rid, realm.get_flo_metas_filtered(&origin, &f))`. The list is never empty, as the realm Flo always passes |
| `AvailableFlos(rid, metas)` | as today; in addition, if `sync_available` returns `None` and `requested_filter[(origin, rid)]` exists, set `last_synced[(origin, rid, f)] = metas_hash(&metas)` |
| `NodeList(nodes)` | as today; drop `last_synced` / `requested_filter` entries whose node is not in `nodes` |

- [ ] **Step 1: `jj new -m "feat(dht_storage): sync neighbours through hashes of the kept Flos"`**

- [ ] **Step 2: Write the failing tests** in the `intern.rs` tests module, driving `Messages` directly. Add a helper `fn neighbour_msgs(out: &[InternOut]) -> Vec<(NodeID, MessageNeighbour)>` that decodes `InternOut::Routing(DHTRouterIn::MessageNeighbour(dst, nw))` with `nw.unwrap_yaml(MODULE_NAME)`, and a helper that routes the messages of one `Messages` into another via `msg_dht_router(DHTRouterOut::MessageNeighbour(from, nw))`.

- `sync_requests_hash_not_metas`: a node with a realm and `NodeList([n1])`. `SyncFromNeighbors` sends `RequestFloHash` to `n1` and no `RequestFloMetas`.
- `equal_sets_stop_at_hash`: A and B hold the same realm and Flos. A's `RequestFloHash` → B's `FloHash` → A outputs no neighbour message.
- `missing_flo_is_fetched`: B has one Flo more than A. The exchange ends with A storing that Flo; the next round stops at `FloHash`.
- `superset_records_last_synced`: A has one Flo more than B. The first round sends `RequestFloMetasFiltered` and nothing is missing. In the second round, the same `FloHash` from B produces no message.
- `old_request_flo_metas_answered` (Review Focus 2): `RequestFloMetas(rid)` returns `AvailableFlos` with all metas.
- `filtered_metas_keep_unevictable`: `RequestFloMetasFiltered(rid, MinScore(Depth, 255))` produces an `AvailableFlos` with only the realm Flo.
- `stale_filter_ignored` (Review Focus 3): a `FloHash(rid, MinScore(Depth, 7), h)` while A's filter is `All` produces no message.
- `disconnect_drops_state` (Review Focus 4): after `superset_records_last_synced`, `NodeList([])` followed by `NodeList([b])` makes the same `FloHash` produce `RequestFloMetasFiltered` again.

- [ ] **Step 3: Run the tests and make sure they fail**

Run: `cargo test -p flmodules dht_storage::intern`
Expected: compile errors for the new variants and fields.

- [ ] **Step 4: Implement** the table above.

- [ ] **Step 5: Run the dht_storage tests and make sure they pass**

Run: `cargo test -p flmodules dht_storage`
Expected: PASS, including `test_realm_propagation` and `test_cuckoo_propagation` in `broker.rs`, which check convergence over the simulated network.

- [ ] **Step 6: Run the whole crate**

Run: `cargo test -p flmodules`
Expected: PASS, including `tests/dht_large.rs`.

- [ ] **Step 7: Document** the sync flow in `flmodules/src/dht_storage/README.md`, in a short "Synchronization" section: per-minute `RequestFloHash`, when the full list is requested, `SyncFilter` and `EvictionRule`. In `TODO.md`, mark item 1 as done.

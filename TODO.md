# TODO: DHT storage bandwidth

Every node runs `DHTStorageIn::SyncFromNeighbors` once a minute
(`flmodules/src/dht_storage/broker.rs`). Each neighbour answers with
`MessageNeighbour::AvailableFlos`, listing the `FloMeta` of every Flo in the
realm. Messages are YAML nested three times (dht_storage → dht_router →
network). In the production realm, 622 Flos (584 of them `Verifier`s) give
about 106 kB per reply. With 3 neighbours, that is about 450 MB/day in each
direction per node, and it grows with every new Flo and neighbour.

## 1. Send FloMetas only when they changed — done

Design: [docs/superpowers/specs/2026-12-03-dht-sync-hash-design.md](docs/superpowers/specs/2026-12-03-dht-sync-hash-design.md).
Each node asks every neighbour for a hash of only the Flos it would keep (by
the score of its `EvictionRule`), and downloads the `FloMeta` list only when that hash
changed since the last full sync.
A Flo a neighbour offers but which never verifies locally still makes the
full list come back every minute, until item 2 is done.

## 2. Don't re-request Flos that would be dropped

`RealmStorage::sync_available` (`flmodules/src/dht_storage/core.rs`) requests
every Flo that is missing locally, even if the realm is full and the Flo
would be evicted right away (`upsert_flo_with` / `remove_lowest_score`). Once a
realm reaches `max_space`, every evicted Flo is fetched again from every
neighbour each minute.

- `sync_available` skips Flos which `upsert_flo_with` would not keep
  (distance and free space), and Flos which don't verify.

## 3. Fetch missing Flos from one neighbour only

A node missing a realm or Flos sends `RequestFlos` to every neighbour that
offers them (`MessageNeighbour::AvailableRealmIDs` and `AvailableFlos` in
`flmodules/src/dht_storage/intern.rs`), so it downloads the same Flos once per
neighbour. A new peer pulls the whole realm (> 500 kB) from each neighbour.

- Remember which Flos have been requested and from whom, and request each
  missing Flo from only one neighbour.
- If no answer arrives within a timeout, request it from another neighbour.

## 4. Evict by distance, age and number of reads

Today `RealmStorage::remove_furthest` (`flmodules/src/dht_storage/core.rs`)
only looks at the distance between our ID and the FloID: the evictable Flo
with the smallest depth goes first. `FloStorage` already has `time_create`,
`time_update`, `time_read` and `reads`, but they are never used, and only
`time_create` is set.

- Update `time_update` when a newer version is stored, and `time_read` /
  `reads` when the Flo is served (`ReadFlo`, `RequestFlos`).
- Evict by a score that combines distance, age and reads, so popular or
  recently updated Flos survive longer even when they are far from our ID.
- The score is the one `EvictionRule` from the sync design (item 1), so
  eviction and the sync filter always agree on what a node keeps.
- Open: whether read counts are only local, or shared between nodes.

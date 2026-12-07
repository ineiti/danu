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

## 2. Don't re-request Flos that would be dropped — done

- A full realm only asks for Flos scoring more than its lowest kept score,
  as only those can be stored (`RealmStorage::sync_filter`).
- A Flo received from a neighbour but not stored (doesn't verify, too large,
  doesn't fit) is remembered per realm with its version, and left out when
  comparing the neighbour's `AvailableFlos`. A newer version is still
  fetched.
- The remembered Flos of a realm are cleared when a FloAuth is stored in it,
  and all of them every 60 syncs (one hour).

## 3. Fetch missing Flos from one neighbour only — done

Design: [docs/superpowers/specs/2026-12-04-dht-fetch-once-design.md](docs/superpowers/specs/2026-12-04-dht-fetch-once-design.md).

Each missing Flo or new realm is requested from the first neighbour offering
it. It is requested from another neighbour if it doesn't arrive within two
syncs or the first neighbour disconnects.

## 4. More replicas for popular Flos — done

Design: [docs/superpowers/specs/2026-12-07-dht-popular-replicas-design.md](docs/superpowers/specs/2026-12-07-dht-popular-replicas-design.md).

Each node counts the reads it sees and adds `log2(1 + reads)` to a Flo's depth
when evicting, and fetches Flos read often. A `ReadFlo` goes hop by hop and is
answered only with versions newer than the one already sent.

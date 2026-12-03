# DHT storage: hash-based neighbour sync

## Intent

Every minute, each node sends every neighbour the full `FloMeta` list of each
realm (`MessageNeighbour::AvailableFlos`), whether anything changed or not. In
the production realm (622 Flos) this is about 106 kB per neighbour per minute
on the wire, about 450 MB/day in each direction per node. The sync must cost a
few hundred bytes per neighbour per minute when nothing relevant changed, also
once the network holds more Flos than one node can store.

## Goals

- Steady state: a constant, small cost per neighbour, realm and minute,
  independent of the number of Flos.
- A node only downloads a neighbour's `FloMeta` list when something changed
  among the Flos it would keep.
- Nodes still converge after a new Flo, a new version or new cuckoo IDs.
- Works when a realm is full (`max_space` reached) and neighbours hold
  different sets of Flos.

## Non-goals

- Changing which Flos a node evicts: the first `EvictionRule` reproduces
  today's distance-only eviction. Age and reads come with TODO item 4.
- Fetching missing Flos from only one neighbour (TODO item 3).
- Changing the YAML wire format.

## Approaches

1. **Compare my own hash with the neighbour's hash.** Doesn't work with full
   realms: neighbours store different sets, the hashes never match, and the
   full list goes out every minute.
2. **Broadcast one hash per realm; skip if it equals my own hash or the last
   hash synced from that neighbour.** Works while nothing changes, but the
   hash covers the neighbour's whole set. In a busy network it changes almost
   every minute, and the full list (up to ~200 kB at 1 MB `max_space`) is
   downloaded again to find the few Flos near my ID.
3. **Per-neighbour request for a hash of only the Flos I would keep**
   (chosen). The cost only depends on changes among the Flos I would keep.

## Design

### Keep rule

Eviction and sync use the same rule, an `EvictionRule` in
`flmodules/src/dht_storage/core.rs`:

- `score(requester_id, flo_storage, now) -> u64`: a larger score means the
  Flo is more worth keeping for the node with ID `requester_id`.
- `RealmStorage::remove_furthest` becomes "remove the evictable Flo with the
  lowest score".
- The realm Flo and FloAuths are never evicted, so they are always included.

The first rule is today's behaviour: `score = get_depth(requester_id,
flo_id)`, the number of leading bits two IDs share. TODO item 4 adds age and
reads to the score, without changing the sync protocol.

A node's **sync filter** for a realm is:

- `SyncFilter::All` while the realm has free space;
- otherwise `SyncFilter::MinScore(rule, s + 1)`, where `s` is the lowest score
  of a stored evictable Flo. Only Flos scoring less than a new Flo are evicted
  for it, so a Flo scoring `s` can't be stored.

`SyncFilter` and the rule's parameters are serializable enums, so a new rule
is a new variant. A neighbour which doesn't know a variant can't parse the
message and ignores it, like any unknown message.

The neighbour computes the score with its own `FloStorage` data (age, reads),
which is the best estimate available of how much the Flo is used.

### Messages

New `MessageNeighbour` variants:

- `RequestFloHash(RealmID, SyncFilter)`: ask a neighbour for the hash of the
  Flos it stores which pass the requester's filter.
- `FloHash(RealmID, SyncFilter, U256)`: the reply.
- `RequestFloMetasFiltered(RealmID, SyncFilter)`: like `RequestFloMetas`, but
  the reply (`AvailableFlos`) only lists the Flos which pass the filter.

A Flo *passes* `SyncFilter::MinScore(rule, s)` for requester R if
`rule.score(R, flo, now) >= s`, or if it is the realm Flo or a FloAuth. Every
Flo passes `SyncFilter::All`.

The hash is computed over the `FloMeta`s which pass the filter (`id`, `version`,
`cuckoos`), sorted by `id`. The neighbour may cache the hash of the full set
for `SyncFilter::All`.

### Flow, every minute (`DHTStorageIn::SyncFromNeighbors`)

For each neighbour N and each realm the node has:

1. Send `RequestFloHash(realm, my_filter)` to N.
2. On `FloHash(realm, filter, h)` from N:
   - if `filter` isn't my current sync filter, ignore it;
   - if `h` equals my own hash with that filter, or equals
     `last_synced[N, realm, filter]`, stop;
   - otherwise send `RequestFloMetasFiltered(realm, filter)`.
3. On `AvailableFlos(realm, metas)` from N, with `filter` the one of the last
   `RequestFloMetasFiltered` sent to N for this realm: compute the hash of
   `metas`. Run
   `sync_available`. If nothing is missing, store
   `last_synced[N, realm, filter] = hash`; otherwise send `RequestFlos` as
   today. The next minute retries, and stores the hash once nothing is
   missing.

`last_synced` lives in memory and drops entries of disconnected neighbours.
After a restart, every neighbour costs one full exchange.

### Realm discovery

Learning about new realms stays as today: `RequestRealmIDs` is sent when the
first neighbours appear, and `AvailableRealmIDs` is answered as before. For
new realms the node accepts, it requests the realm Flo and then syncs as
above. The minute timer also sends `RequestRealmIDs` (about 100 bytes per
realm).

### Compatibility

Nodes keep answering `RequestRealmIDs`, `RequestFloMetas` and `RequestFlos`.
Old nodes ignore the new variants, as they cannot parse them, so a new node
only pulls from an old node when it first connects. All production nodes are
updated together.

## Left to the builder

- Exact threshold for "the realm has free space" (e.g. the average Flo size
  still fits).
- Hash function and serialization of the sorted `FloMeta`s, using what
  `flcrypto` / `flarch` already provide.
- Whether the full-set hash is cached or recomputed.
- Scores must be coarse (like the depth, which takes few values), so the sync
  filter and the hashes stay the same for many minutes. A score that changes
  with every eviction or every read would force a full list exchange each
  minute.

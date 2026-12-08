# DHT storage: more replicas for popular Flos

## Intent

A Flo is stored by the nodes closest to its ID. A Flo read often should be
held by more nodes: reads get shorter, the closest nodes get fewer full
answers to send, and the Flo stays available when its closest nodes go away.
This is TODO item 4.

Today a full realm evicts by distance only (`EvictionRule::Depth` in
`flmodules/src/dht_storage/core.rs`), and the router passes a routed
`ReadFlo` on to the next hop before the local storage sees it
(`message_closest` in `flmodules/src/dht_router/intern.rs`). Every node on
the route that has the Flo answers with the full Flo, and the request
always reaches the closest node.

## Goals

- The more a Flo is read, the more nodes around the read routes keep a copy.
- A read sends the full Flo back once, plus once per newer version found
  further along the route, and the reader ends up with the newest version
  on the route.
- The hash-based sync of item 1 keeps its cost.

## Non-goals

- Age-based eviction: `time_create`, `time_update` and `time_read` of
  `FloStorage` stay unused.
- Sharing read counts between nodes: each node only counts what it sees.
- Compatibility with nodes of the previous version: all nodes are updated
  together, and the router wire format changes.
- Refreshing a Flo the reader already stores: `DHTStorageIn::ReadFlo`
  still answers from local storage without a network request.

## Approaches

1. **Copies along the read routes from local counts** (chosen). Each node
   counts the reads it sees per Flo and keeps or fetches the Flos read often.
   No sync change; copies appear where reads pass.
2. **Popularity shared in `FloMeta`.** All nodes agree on a score and the
   sync spreads popular Flos, but needs a decaying shared counter, changes
   the sync hash whenever a popularity level changes, and places copies
   where nobody reads.
3. **The closest node pushes copies.** One node counts, but the receivers
   need a popularity marker on the wire to keep the copies, and the closest
   node carries all the load.

Routing a `ReadFlo`:

- **a. Stop at the first node that has the Flo.** Shortest, but the reader
  can get an old version.
- **b. Keep today's routing.** Every copy on the route sends the full Flo.
- **c. Forward with the version already sent** (chosen). A node answers
  only with a newer version than the one the request carries, and passes
  the request on with the version it sent.

## Design

### Routing: messages forwarded by storage

The router gets a second kind of routed message, forwarded hop by hop by
the storage instead of the router:

- `ModuleMessage::ClosestHop(orig, key, msg)` on the wire.
- `DHTRouterIn::MessageClosestHop(key, msg)` starts one from this node.
- On receiving `ClosestHop`, the router computes the next hop like for
  `Closest`, but doesn't send anything. It emits
  `DHTRouterOut::MessageHop(orig, last_hop, next_hop, key, msg)`, or
  `DHTRouterOut::MessageClosest(orig, last_hop, key, msg)` if this node is
  the closest, as today.
- `DHTRouterIn::ForwardHop(orig, next_hop, key, msg)` sends
  `ClosestHop(orig, key, msg)` to `next_hop`.

`Closest` and all other messages stay as they are.

### Reading

- `MessageClosest::ReadFlo(RealmID)` becomes
  `ReadFlo(RealmID, Option<FloRevision>)`: the newest version already sent
  to the reader. It is sent with `MessageClosestHop`.
- A node getting it through `MessageHop`:
  1. counts the read (below);
  2. if it stores the Flo with a version above the one carried, sends the
     Flo to `orig` with `MessageDest::FloValue`, like today, and carries
     its version on;
  3. sends `ForwardHop` with the possibly updated `ReadFlo` to `next_hop`.
- The closest node (`MessageClosest`) does 1 and 2.
- The reader can receive several `FloValue`s. It stores each, and emits
  `DHTStorageOut::FloValue` only if it stores a newer version than before.
  `get_flo` returns the first answer, which may not be the newest; the
  newer one is stored when it arrives.

### Counting reads

`RealmStorage` keeps `reads: HashMap<FloID, u32>`, for stored Flos and
for Flos it doesn't have:

- +1 for each `ReadFlo` this node handles (`MessageHop` or
  `MessageClosest`), and for each local `DHTStorageIn::ReadFlo` of a Flo not stored here:
  reads answered locally would raise the score of Flos the node keeps
  anyway.
- Counts don't decay with time, so the most read Flos stay known through
  long periods without reads. They only shrink relative to other Flos
  being read:
  - when a count reaches `MAX_COUNT` (1024), all counts of the realm are
    halved, and zeros removed;
  - at most `MAX_READS` entries (10 000) per realm: when full, a new FloID
    replaces the one with the lowest count.
- Persisted with the realm, as most nodes are short lived: `reads` is part
  of the stored `RealmStorage`. A node saves its realms on the next sync
  tick after a count changed, so at most one minute of counts is lost.
  Data stored without `reads` loads with empty counts.
- Only nodes storing the realm count: a node without the realm forwards
  the `ReadFlo` and nothing else.

### Scoring and eviction

- The local score of a stored Flo is
  `depth + log2(1 + reads)` (`ilog2`), with `depth` from
  `EvictionRule::Depth`. Eviction (`remove_lowest_score`,
  `size_below_score`) uses it.
- A Flo read 2^k times counts as if its ID shared k more bits with the
  node's ID. With `MAX_COUNT` the bonus is at most 10.

### Fetching popular Flos

- After counting a read for a Flo it doesn't store, a node fetches it when
  its count reaches `FETCH_READS` (4), its local score is above the
  lowest local score of the evictable Flos (or the realm isn't full), and
  it wasn't fetched in the last `FETCH_PAUSE` syncs (60, one hour). The
  fetch times aren't persisted.
- Fetching is a normal `ReadFlo(realm, None)` from this node. The answer
  arrives through `msg_dest` and is stored by the usual `store_flo`, now
  scored with its read count.

### Sync

The sync filter of item 1 doesn't change: `SyncFilter::MinScore` stays
`(EvictionRule::Depth, min + 1)`, with `min` the lowest local score of the
evictable Flos. The neighbour filters by depth only, so it sends a subset
of the Flos this node would keep, and Flos kept for their reads aren't
synced from neighbours; they are refreshed by reads.

## Constraints

- Every `RequestFloHash` and `RequestFloMetasFiltered` is answered by
  depth only, so both sides compute the same hash.
- The `reads` map and the fetch state stay bounded.

## Left to the builder

- The exact names of the new variants and constants.
- Where the fetch times live.
- Tests: route nodes answer only with newer versions; the request always
  reaches the closest node; read counts change the eviction order;
  repeated passing reads trigger one fetch; reaching `MAX_COUNT` halves
  all counts while idle time changes nothing; counts survive a reload; the
  reader emits `FloValue` only for newer versions.

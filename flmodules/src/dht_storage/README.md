# DHT-Storage

Creates a DHT storage which can hold [Realm]s containing [Flo](../flo/README.md)s.
A Realm is a configuration of a storage, defining how long it holds the data,
and what the replication factor for the data is.
It uses the [dht_router](../dht_router/README.md) module to contact other nodes and 
exchange data.

## Initialization

Before the DHT-Storage system can be used, it needs to be initialized with a Realm.
You can find an example of how to set it up in [webpage.rs](../../tests/webpage.rs).
For instructions how to set it up on the CLI, you can have a look at 
[fledger](../../../cli/fledger/README.md).
If you want to use it in the browser, go to [fledg.re](https://web.fledg.re) and follow
the instructions there.

# Elements

Here is a short overview of the elements of the DHT-Storage.
For more details, refer to [Flo](../flo/README.md).
- `Realm` is a configuration for one DHT-storage. Each realm is independant of the others.
- `Flo` is a Fledger Object and can store any data. Several pre-defined Flos exist, but most
  usage will be done with the `Blob`.
- `Badge`, `ACE` and `Rules` refer to control structures for the signatures and the verification,
  allowing flexible configuration of the access to the `Flo`s.

# Storing

A new Flo is routed to the node closest to its ID (`MessageClosest::StoreFlo`).
Nodes on the route keep it if it fits or scores high enough, but don't route it
again. The node where it arrives, or its creator if no neighbour shares more
leading bits with its ID, keeps it even if its realm is full: it evicts the
lowest-scoring Flos, whatever their score. It then sends the Flo with
`MessageNeighbour::StoreReplica` to its two neighbours closest to the ID by XOR
distance, which keep it the same way. A creator keeping a Flo this way still routes it, in
case the router knows a closer node. So each Flo is stored by at least three
nodes when it is created, even if it scores low everywhere. Later syncs can
still evict it again for Flos scoring higher.

# Synchronization

Every minute, each node synchronizes every realm with its neighbours:

1. It sends `RequestFloHash(realm, filter)` to each neighbour. The neighbour
   replies with `FloHash`: the hash of the `FloMeta`s (ID, version, number of
   cuckoos) of the Flos passing the filter.
2. If that hash equals the node's own hash, or the hash of the last full list
   received from this neighbour, nothing more is sent.
3. Otherwise the node sends `RequestFloMetasFiltered(realm, filter)`, gets the
   filtered `AvailableFlos`, and requests the Flos it is missing with
   `RequestFlos`. Once nothing is missing, it remembers the hash of that list.
   Flos received but not stored (they don't verify or don't fit) aren't
   requested again, until a FloAuth arrives in the realm or an hour has
   passed.

Each missing Flo is requested from one neighbour at a time: the first
neighbour offering it gets the request. If the Flo doesn't arrive within two
syncs, or that neighbour disconnects, the next neighbour offering it gets the
request. The same holds for a new realm.

The filter is the node's `SyncFilter`:
- `All` while the realm still has room for an average Flo;
- `MinScore(rule, score)` once it is full: only Flos scoring more than the
  lowest-scoring Flo the node would evict, as only those can be stored. The realm Flo and the
  FloAuths are never evicted and always pass.

The score of the filter comes from the `EvictionRule` in the `DHTConfig`.
`EvictionRule::Depth` scores a Flo by the number of leading bits its ID shares
with the node's ID. Neighbours answer `RequestFloHash` and
`RequestFloMetasFiltered` with this depth only, so both sides compute the same
hash. Eviction adds the read bonus described below.

A node learns about new realms with `RequestRealmIDs`, and fetches a new
realm completely with `RequestFlos` and `RequestFloMetas`. These older
messages are still answered for nodes which don't know `RequestFloHash`.

# Reading and replicas

A `ReadFlo` travels hop by hop towards the node closest to the Flo's ID
(`DHTRouterIn::MessageClosestHop`). It carries the newest version already sent
to the reader. Each node on the route that stores a newer version sends it to
the reader with `MessageDest::FloValue`, and passes the request on with its own
version (`DHTRouterIn::ForwardHop`). So the request always reaches the closest
node, and the reader gets the full Flo once, plus once per newer version found
further along the route. The reader passes on a `FloValue` only if it verifies
and is newer than the version it stores.

Every node storing the realm counts the reads it sees, on the route, at the
closest node, and from local requests it can't answer itself, also for Flos it
doesn't store:
- counts don't decay with time; when a count reaches 1024, all counts of the
  realm are halved;
- at most 10 000 counts are kept per realm: a new Flo replaces the one with the
  lowest count;
- the counts are stored with the realm, and saved on the next sync after they
  changed.

A stored Flo scores `depth + log2(1 + reads)` for eviction, so a Flo read 2^k
times counts as if its ID shared k more bits with the node's ID.

A node fetches a Flo it doesn't store, with its own `ReadFlo`, after it saw
four reads of it, if the Flo would score high enough to be kept, and at most
once an hour per Flo, with at most 1000 fetches per hour. Flos kept for their reads aren't synced from neighbours,
which filter by depth only: they are refreshed by reads.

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

The score comes from the `EvictionRule` in the `DHTConfig`, which also decides
which Flo is evicted first. `EvictionRule::Depth` scores a Flo by the number of
leading bits its ID shares with the node's ID.

A node learns about new realms with `RequestRealmIDs`, and fetches a new
realm completely with `RequestFlos` and `RequestFloMetas`. These older
messages are still answered for nodes which don't know `RequestFloHash`.

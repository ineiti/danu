# DHT storage: fetch missing Flos from one neighbour

## Intent

A node missing a realm or Flos asks every neighbour that offers them, so it
downloads the same Flos once per neighbour. Each neighbour's message is
handled on its own in `Messages::msg_neighbour`
(`flmodules/src/dht_storage/intern.rs`):

- `AvailableRealmIDs` with an unknown realm → `RequestFlos(realm, [realm])`
  and `RequestFloMetas(realm)` to that neighbour. A new peer pulls the whole
  realm (> 500 kB) from each neighbour.
- `AvailableFlos` → `RequestFlos(needed)` to that neighbour. The replies of
  all neighbours arrive before any `Flos`, so each one is asked for the same
  set.
- `Flos` → `request_missing_auths()` to that neighbour, again for every
  neighbour sending `Flos`.

Each missing Flo must be requested from one neighbour at a time.

## Design

`Messages` keeps the Flos it requested and not yet received:

```rust
/// Flos requested from a neighbour and not received yet, with the
/// neighbour and the sync tick of the request.
in_flight: HashMap<(RealmID, FloID), (NodeID, u64)>,
/// Number of SyncFromNeighbors so far.
ticks: u64,
```

- **Requesting.** Every outgoing `RequestFlos(realm, ids)` of
  `msg_neighbour` drops the ids already in `in_flight`, and records the
  others with the neighbour and the current tick. A request left empty isn't
  sent.
- **Unknown realm.** In `AvailableRealmIDs`, a realm whose `(realm, realm)`
  entry is in flight is skipped, so neither `RequestFlos` nor
  `RequestFloMetas` goes out for it. The realm's own Flo is then recorded as
  in flight by the rule above.
- **Receiving.** Each Flo in `Flos` removes its `(realm, flo)` entry, whether
  it was stored or not.
- **Timeout.** `SyncFromNeighbors` increments `ticks` and drops the entries
  with `ticks - tick >= IN_FLIGHT_TICKS` (2), so a request lives one to two
  minutes. There's no separate retry: the next `FloHash` / `AvailableFlos` or
  `AvailableRealmIDs` from any neighbour requests the Flo again.
- **Disconnect.** `NodeList` drops the entries of neighbours no longer in
  the list, so their Flos can be requested from another neighbour at once.

A neighbour may not have a requested Flo, and then it doesn't send it. The
entry waits for the timeout.

## Non-goals

- Spreading one realm's missing Flos over several neighbours: the first
  neighbour whose offer arrives gets the request.
- Changing the wire format.

## Tests

In `intern.rs`, module `hash_sync`:

1. Two neighbours offer the same missing Flos: only the first gets a
   `RequestFlos`.
2. An unknown realm offered by two neighbours: only the first gets
   `RequestFlos` and `RequestFloMetas`.
3. No answer: after `IN_FLIGHT_TICKS` syncs the second neighbour's offer
   leads to a `RequestFlos`.
4. Received Flos are no longer in flight: a Flo received but rejected, then
   allowed again by a new FloAuth, is requested at once from the second
   neighbour.
5. The first neighbour disconnects: the second neighbour's offer leads to a
   `RequestFlos` at once.

Missing auths go through the same `RequestFlos` filter and need no own test.

# Known bugs

## Open

None.

## Fixed

### BUG-3: A Flo refused for a missing Auth wasn't forwarded

A node which didn't hold an Auth refused a `StoreFlo` signed through it, and didn't forward
it towards the closest node.

Fixed by forwarding a refused Flo if it names Auths the node doesn't have
(`RealmStorage::missing_auths`). Each version is forwarded once, so nodes which all miss
the Auth don't pass it around forever.

### BUG-2: A realm signed through an Auth couldn't be joined

A joining node verified the realm Flo before it had any storage, so it couldn't look up the
FloAuths the realm's signatures go through, and refused the realm.

Fixed by keeping such a realm pending, and its FloAuths with it, until it verifies
(`RealmStorage::new_with`). After receiving Flos from a neighbour, a node asks it for the
FloAuths its pending realms still miss (`RealmStorage::missing_auths`).

### BUG-4: Flos from the network were returned without verifying them

`Messages::msg_dest` in `flmodules/src/dht_storage/intern.rs` passed every received Flo on to
the reader, even if the storage refused it. Any node could answer with a forged Flo.

Fixed by returning the stored Flo, or the received one if it verifies. A refused Flo without
a stored version isn't returned.

### BUG-1: Badge signatures didn't bind the Badge's condition

A `ConditionSignature` carried its own copy of each Badge's condition, and verification
checked the signatures against that copy. Anyone could sign as a Badge by putting their
own key in it, and removed members could keep signing with an old version.

Fixed by the FloAuth: signatures carry no condition, and storage evaluates the stored
`ConditionLink`, looking up each Auth in its FloAuth at the version the signature names.
New signatures must also be valid for the latest stored version of each Auth, so removed
members can't sign anymore. Legacy `Badge` links from V1
Flos resolve only at the Badge's current data version.

**Known limit:** a removed member can still create a new version of a Flo for a node
which doesn't hold that Flo yet, so nodes can diverge until they sync.

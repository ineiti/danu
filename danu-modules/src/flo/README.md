# Flo

A Flo is the basic data structure of danu: like the flow of the river Danu,
it carries the data through the network.
It holds data, governed by two conditions (see the module documentation in [flo.rs](./flo.rs)):

- the **admin condition** `A`: who may replace `A` itself or `W`
- the **write condition** `W`: who may change the data

Each version is a `FloRevision` `(n, vw, vd)`: the admin version, the writer version and
the data version. Flos created as FloV1 are converted on reading ([flo_v1.rs](./flo_v1.rs)).

All data is stored in a `Flo`, even though the [dht_storage](../dht_storage/core.rs)
module puts it in a `FloMeta` structure, adding timestamps and `Cuckoo`s.
To make it easier to work with the different data types stored in a `Flo`,
you can use a `FloWrapper<T>`.
It holds a copy of the original data, as well as the corresponding `Flo`.

The `FloWrapper`s defined are:
- [auth](./auth.rs)
  - `FloAuth` holds an Auth: its write condition `open` are the members who sign as
    the Auth, its admin condition `update` who may change it
- [crypto/keys](./crypto/keys.rs)
  - `FloKeys` holds the `AccountSecrets` of an Auth which reads or has a password,
    sealed to its recipients
- [crypto/encryption](./crypto/encryption.rs)
  - `FloEncrypted` is encrypted data with one `EncryptorSlots` slot per authorized
    decryptor, and an unencrypted `clear` field
- [crypto/badge](./crypto/badge.rs)
  - `FloVerifier` wraps the public key of a keypair
  - `FloBadge` is a legacy `ConditionLink` with a fixed ID, kept for FloV1
- [realm](./realm.rs)
  - `FloRealm` for a realm which holds a DHT configuration
- [blob](./blob.rs)
  - `FloBlob` a generic data storage
  - `FloBlobPage` holds a html page, including its resources
  - `FloBlobTag` points to other tags and Flos

## Updating

- `UpdateDataSign` collects the signatures of `W` for new data.
- `UpdateWriterSign` collects the signatures of `A` for a new `W`.
- `UpdateAdminSign` collects the signatures of `A` for a new `A`.

## Cuckoo

Mostly used for FloBlobTag and FloBlobPage, to allow attaching to existing, well-known
FloBlob* elements.

# Future Flo-types

The following `FloWrapper`s are on the TODO list:
- `FloNode` to represent the public configuration of a node
- `FloLedger` holds the definition of a ledger, to serve as a central
  blackboard
  - GlobalState and History
- `FloMana` represents tokens for an Auth

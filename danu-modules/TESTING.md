# Testing

Here is a list of all testing harnesses in `danu-modules/testing` and what they do:

- [wallet.rs](./src/testing/wallet.rs) - provides a `Wallet` to simplify setting up the signatures for the Flos
- [router_simul.rs](./src/testing/router_simul.rs) - `RouterSimul`, only offers a router to connect to
- [network_simul.rs](./src/testing/network_simul.rs) - `NetworkSimul`, quite complete, creates `RouterNode`s
- `full_simul.rs` - not written yet: a full signal/network/danu-node simulation

These are used here:
- in `danu-modules`:
  - [dht_storage/broker.rs](./src/dht_storage/broker.rs) - `SimulStorage` - uses `NetworkSimul` and creates `DHTStorage` - very simplistic
  - [tests/webpage.rs](./tests/webpage.rs) - uses the `Simul` of [tests/simul](./tests/simul/mod.rs) and creates Nodes with wallets
- [danu-node/tests/helpers](../danu-node/tests/helpers/mod.rs) - `NetworkSimul` - `NodeTimer` - manual processing of messages

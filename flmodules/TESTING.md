# Testing

Here is a list of all testing harnesses in `flmodules/testing` and what they do:

- [wallet.rs](./src/testing/wallet.rs) - provides a `Wallet` to simplify setting up the signatures for the Flos
- [router_simul.rs](./src/testing/router_simul.rs) - `RouterSimul`, only offers a router to connect to
- [network_simul.rs](./src/testing/network_simul.rs) - `NetworkSimul`, quite complete, creates `RouterNode`s
- `full_simul.rs` - not written yet: a full signal/network/flnode simulation

These are used here:
- in `flmodules`:
  - [dht_storage/broker.rs](./src/dht_storage/broker.rs) - `SimulStorage` - uses `NetworkSimul` and creates `DHTStorage` - very simplistic
  - [tests/webpage.rs](./tests/webpage.rs) - uses the `Simul` of [tests/simul](./tests/simul/mod.rs) and creates Nodes with wallets
- [flnode/tests/helpers](../flnode/tests/helpers/mod.rs) - `NetworkSimul` - `NodeTimer` - manual processing of messages

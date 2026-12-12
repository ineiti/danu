# Fledger Node Logic

This directory holds the logic for a Fledger Node.
The `Node` structure sets up the different modules from
`danu-modules` and connects them with each other.

## Statistics

`NetworkStats` ([stat.rs](./src/stat.rs)) collects the statistics of the
connections: it is linked to the output of the network broker, and on every
message it updates a `NetStats` structure (connection states, connected and
online nodes, their `NodeInfo`s).
The `Node` holds the latest version in `Node.stat`, a
`watch::Receiver<NetStats>`, so it can be read without a Mutex.

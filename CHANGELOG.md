Following https://keepachangelog.com/en/1.1.0/ and using
- `Added` for new features.
- `Changed` for changes in existing functionality.
- `Deprecated` for soon-to-be removed features.
- `Removed` for now removed features.
- `Fixed` for any bug fixes.
- `Security` in case of vulnerabilities.

See [WIP.md](./WIP.md) for current work and bugs to fix

## [Unreleased]

### Added
- danu-arch
  - a TURN server can have several URLs after its login, separated by commas, each `turn:` or
    `turns:` with an optional `?transport=udp|tcp`, e.g.
    `user:pass@turn:domain:3478,turn:domain:3478?transport=tcp`. The default TURN server is
    also reached over TCP, for networks which block UDP
- broker
  - added ReadableStream 'taps'
- danu-arch
  - IndexedDB storage
- danu-crypto
  - `Encryptor` / `Decryptor` with X25519 ECDH and AES256-GCM encryption
  - `EncryptorArgon` / `DecryptorArgon` — password-recoverable key pair derived via Argon2id
  - `EncryptorID` — dedicated identity type for encryptors, distinct from `KeyPairID`
  - `EncryptorSlots` — newtype struct over `HashMap<EncryptorID, Bytes>` with `encrypt`,
    `decrypt`, `contains`, `add_encryptor`, `remove` methods
  - `Argon2KdfParams` with `testing()` helper for fast tests
- danu-modules::flo
  - `EncryptedData` / `FloEncrypted` — AES256-GCM encrypted Flo with one slot per
    authorized decryptor, unencrypted `clear` field, and nonce-prepended `ciphertext`
  - `AccountKeys` / `FloKeys` — the keys Flo of a `FloAuth`: the `AccountSecrets` of an Auth,
    sealed to its recipients
  - FloV2 with an admin condition and a write condition; FloV1 Flos are converted on reading
  - `FloAuth` and signatures without embedded conditions; conditions with several signers
- dht_storage
  - neighbours sync through hashes of the kept Flos
  - read counts, and replicas of Flos read often
  - the closest node and two replicas store a Flo even when their realm is full

### Removed
- forgejo
  - the Forgejo workflows, added in this release: development is back on
    https://github.com/ineiti/danu, and the repository URLs point there
- danu-modules::flo
  - `FloEncryptionBox` / `EncryptionBox` (slots now inline in `FloEncrypted`)
  - `FlAccount` / `FloAccount` (replaced by the keys Flo of a `FloAuth`)
- package
  - clean npm package for front-end development
  - use BroadcastChannel to allow for multiple tabs
- frontend
  - the unused TypeScript frontend: danu-browser stays the web UI

### Fixed
- danu-modules
  - a `CryptoStorage` stored by fledger, which has no `decryptors`, keeps its signers; it used
    to fail to load, so danu created a new key and stored it over the old one
- danu-arch
  - the connection type (Host, STUNServer, STUNPeer, TURN) is that of the candidate pair the
    connection uses, read from the selected pair of the WebRTC stats, for the local and the
    remote end; it used to be the type of whichever candidate the browser listed last, and
    native nodes reported `Unknown`. danu.li shows both ends, e.g. `TURN → Host`
  - native nodes read the selected pair from the ICE transport, as the stats of webrtc-rs
    miss a remote candidate learned from a connectivity check: that remote is `STUNPeer`, not
    `Unknown`
  - libc websocket server, which made the signalling server stop answering: connections
    are kept by their id instead of their position in a list, so a failed handshake or a
    closed connection no longer sends messages to the wrong node or drops them. Handshakes
    run in their own task with a 10 s timeout, sends time out after 5 s, closed connections
    are removed, and a client's Close is answered so the client doesn't reconnect.
  - libc websocket client: the read task stops when the stream ends instead of spinning
- danu-arch
  - wasm IndexedDB storage: sets and removes go through one write queue, so no lock is
    held across an await, and writes queued during a drain are not delayed
  - wasm WebRTC: the data channel is an `Rc<RefCell>` instead of an `Arc<Mutex>`
- package
  - the wasm build: use the `FloID` and `RealmID` classes of danu-modules instead of
    defining them a second time
- cli/danu
  - better following of updates and display of realms
- danu-crypto
  - Badge cycles and the `NotAvailable` panic
  - signatures bind the Auth and Badge versions
- dht_storage
  - only verified Flos received from the network are returned
  - missing Flos are fetched from one neighbour only
  - a Flo stored as a replica is saved; it was only kept in memory, so a restart brought back
    the older version
  - Flos offered again by a sync, which are already stored, are skipped without the warning
    "Not storing flo … which doesn't verify"
- dht_router
  - a disconnected node is removed also from the root bucket, and the router sends the new
    node list when a node disconnects or stops answering, so dht_storage doesn't keep syncing
    with it

### Changed
- danu-browser
  - while starting up, the values are checked every 100 ms and the start-up states
    advance as far as they can, instead of one state per second
- danu-node
  - `Node::nodes_info_all` also returns the NodeInfos sent by the signalling server, so
    `nodes_online` and `nodes_connected` count nodes before their gossip arrives
- danu-modules
  - random connections publishes its stats after every message, not only once per second
- renaming to danu (breaking: the FloV2 network needs a reset)
  - crates `flarch`, `flcrypto`, `flmacro`, `flmodules`, `flnode`, `flbrowser`
    and `dawasm` are now `danu-arch`, `danu-crypto`, `danu-macro`,
    `danu-modules`, `danu-node`, `danu-browser` and `danu-wasm` (0.11)
  - `FledgerState`, `FledgerConfig` and `FledgerMessage` are now `DanuState`,
    `DanuConfig` and `DanuMessage`
  - binaries `fledger` and `flsignal` are now `danu` and `danu-signal`; the default
    configuration directory `./flnode` is moved to `./danu-config` on start
  - Docker images are in the registry `registry.danu.li` (`danu`, `danu-signal`, `web`)
    instead of `fledgre/*` on Docker Hub; CI needs the secrets `REGISTRY_USER` and
    `REGISTRY_PASSWORD`. `examples/docker-compose/docker-compose.registry.yaml` runs it behind
    traefik: pulls need no login, pushes and deletes do
  - every push to `main` publishes the Docker images as `:dev`, a release tag as `:latest` and
    `:<tag>`. The CI no longer deploys over ssh: the servers pull `:latest` themselves with
    `examples/docker-compose/danu-update.{service,timer}`
  - `examples/docker-compose/docker-compose.web.yaml` serves the web frontend
  - the example compose files only run danu: the traefik labels are in
    `docker-compose.{signalling,web}.traefik.yaml`, traefik itself (now v3, without the insecure
    dashboard on port 8080) in `docker-compose.traefik.yaml`
  - default servers: signalling `wss://signal.danu.li`, TURN `turn:danu.li:3478`, web UI
    `https://danu.li`, instead of `signal.fledg.re` and `web.fledg.re`
  - the npm package `@fledger/danu` is now `@ineiti/danu` (`@danu` is taken on npm)
  - FloV2 hash domains and `flcrypto::Condition` hashes use `ican.li.danu.*`
  - all `FLO_TYPE`s use `ican.li.danu.*`; Flos converted from FloV1 keep their
    old type, accepted through `FloContent::LEGACY_FLO_TYPE`
  - `KeyPairID` and `EncryptorID` domains are kept, so keys keep their IDs
  - config files are `danu_*.yaml`, browser storage uses `danu_*`; the old
    `fledger_*` entries are migrated on start
- dht_storage
  - sends a 'sync' when the # of connected nodes goes from 0 to >0
  - sends DHTStorage::RealmIDs when a new realm gets created
  - only depends on BrokerDHTStorage and can be cloned
- dependencies
  - upgraded to the latest versions, among them rand 0.10, getrandom 0.4,
    ed25519-dalek / x25519-dalek 3, aes-gcm 0.11, argon2 0.6, syn 3 and webrtc 0.21;
    held back: serde_yaml 0.8 (stored format), reqwest 0.12 (TLS provider),
    yew 0.20 (ybc)
  - danu-arch: libc WebRTC ported to the webrtc 0.20+ API (event handler per peer
    connection, polled data channel), with a libc↔libc connect/send/reset test
  - danu-crypto test checks that keys, signatures and ciphertexts stored with
    the previous crates still load, verify and decrypt

## [0.10.0] - 2025-11-11

### Added

- flbrowser
  - add editing of new pages
  - show cuckoo pages on the bottom

### Changed

- webrtc - better error reporting
- added Modules::stable for a default of all modules which should be used
- Using Node::start_network
- adding TimerBroker to network_start
- flarch::Browser got macros for handling forward messages
- WebRTCConnInput, WebRTCConnOutput to WebRTCConnIn, WebRTCConnOut
- Adding NetworkMessage to NetworkOut
- removed possibility to give configuration on the URL
- handle connections and disconnections better
- created different templates
- updated flmodules to match templates:
  - dht_router
  - dht_storage
  - gossip_events
  - network
  - random_connections
  - router
  - web_proxy
- removed ping module
- updated READMEs
- timing and number of messages exchanged to minimize traffic when system is idle

### Fixed

- enforce single tab and only one connection per node-ID
- flmodules::network - add chunking of big messages
- flmodules::realmstorage - avoid cycling of flos when
flo A and B replace each other
- webrtc sends first message before connection setup message
- don't delete DHTStorage when changing nodes
- don't reset configuration (including private keys) when loading danu-page

## [0.9.2] - 2025-05-11

### Added
- flbrowser - page edits, cuckoos, parents, children

### Changed
- flbrowser - re-arranging files and modularizing a bit more
- DHT_router
  - change broadcast:
    - add NeighborMessage which is not forwarded
    - DHTRouterIn::Broadcast sends to all active nodes a NeighborMessage
    - The answer is also a NeighborMessage
- FLSignal
  - Don't send full list of nodes
- UI chat scrolls to the bottom when showing the first message.
- `RealmView` is now tied to have a `root-page` and a `root-tag`
- added configuration options to `cli/fledger` for local run only

## [0.9.1] - 2025-03-17

### Added

### Changed
- flarch::Broker - replaced `Broker` with `BrokerIO` everywhere
- flmodules::* - unified the use of `broker.rs` / `message.rs` / `core.rs` in all modules
- flcrypto / flmodules::flo - simplified usage of Flos wrt signing
- using `VersionedSerde` for node configurations now
- config files are now stored as `.yaml` instead of `.toml`

### Fixed
- correct loading of old configurations

## [0.9.0] - 2025-02-24

This release is mostly for the start of the student project.
It is a mostly working version of the dht_storage module, but most of the CLI tools
and web-frontend are still missing.

### Added
- flcrypto: for some basic cryptography wrappers around different types of signatures
- flmacro: with macros for simplifying the `Send` / `Sync`
- flmodules::flo handling Fledger Objects
- flmodules::dht_router implements a routing based on Kademlia
- flmodules::dht_storage to store FLOs in a distributed hash table

### Fixed
- reconnections should work better now, both for libc and wasm
- removed mdns calls, so it doesn't flood my home network

### Changed
- re-arranged file names in the flmodules section, to better fit with the `template` module
- changed the names of the networking messages
- added an `Overlay` module to abstract the network handling
- more changes in names of the messages to remove ambiguities
- Renamed `Overlay` to `Router`
  - think how the `Overlay` (should be renamed to `Adapter` or so) can be
  redone. One possibility is to have the network module using a good
  `NetworkMessage` which includes the `NetworkWrapper` and can also be used
  by `Random` and `Loopix`.
      - Question: how to handle special messages then? Like asking to reshuffle
      connections in `random` or accessing the providers in `loopix`?
      - Answer: they can be added as a broker with another message type, which is also
      added to the broker structure
        - add an internal message enum to separate them from the outside messages

## [0.8.0] - 2024-09-09

### Changed
- Updated versions of most dependencies
- use tokio::sync::watch to pass configuration from `Translate` to `Broker`
- re-arranged modules:
  - removed flnet
  - put all arch-dependant code to flarch
  - replaced feature-flags "wasm", "libc", "nosend" with #[cfg(target_family="(wasm|unix)")]
- updated login screen in flbrowser

### Removed
- flnet went into flarch and flmodules

### Added
- Create a template to fill out
- License files
- Devbox
- Create a proxy module that links to the html display
- Added a webproxy module to send GET requests from another node

## [0.7.0] - 2022-08-01

### Added
  - Add background processing of broker messages
  - Re-arranging crates and publish
  - Adding examples

### Changed
  - cleaned up for a release of flnet
      - merged flnet-libc and flnet-wasm into flnet
      - simplified directory hierarchy
  - Moving stuff around to make it easier to understand

## [0.6.0] - 2022-05-01

### Changed
  - Rewrite of networking layer

### Added
  - Use real gossiped decentralized message passing
  - Offer crates for using parts of fledger directly

## [0.5.0] - 2022-03-01

### Changed
  - Rewrote big parts of the library and application to make it more modular

## [0.4.1] - 2021-09-16

### Changed
  - Using thiserror::Error instead of String

## [0.4.0] - 2021-07-27

### Changed
  - Added signature to the connection with the signal-server, thanks to
      Bolton Bailey <bolton.bailey@gmail.com>
    during the IC3 Hackathon

## [0.3.0] - 2021-04-08

### Changed
  - More stable everything
  - Clean up a lot of locking issues
  - Fixing issues

## [0.2.3] - 2021-03-04

### Added
  - Add docker-compose.yaml

### Fix
  - Fix node Running

## [0.2.2] - 2021-03-02

### Added
  - Run some nodes constantly on https://fledg.re to have a minimum consensus

## [0.2.1] - 2021-02-28

### Changed
  - Make the https://web.fledg.re a bit nicer and more automatic

## [0.2] - 2021-02-26

### Added
  - Simple ping test with the nodes
  - CLI node using headless Chrome
  - Have website https://fledg.re running and pointing to an up-to-date Fledger code

## [0.1] - 2021-02-05

### Added
  - add ICE connection through the server
    - use websockets to connect to server
    - implement connection in Node

## [0.0] - 2020-12-xx

### Added
  - start the idea

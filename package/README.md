# @ineiti/danu

Browser library for Danu network, compiled to WebAssembly.

## Installation

For local development:
```bash
npm install file:../package
```

When published:
```bash
npm install @ineiti/danu
```

## Usage

```typescript
import { effect } from "@preact/signals-core";
import init, { DaNode, DanuState, initialize } from "@ineiti/danu";

// Initialize the wasm module, logging and panic hooks
await init();
initialize();

// Start a node with the default signalling server and an IndexedDB storage,
// or use DaNode.from_config(storage_name, signal_server, stun_server, turn_server)
// with turn_server as "user:pass@turn:domain:port,turn:domain:port?transport=tcp"
// (more URLs of the same server after commas, `turn:` or `turns:`)
const node = await DaNode.from_default();

// Optional: show a status bar in the div with the given id
await node.set_status_div("danu-stats");

// Follow the state of the node as preact signals
const init_state = await node.get_state();
const state = await DanuState.create(init_state.stream, init_state.state);
effect(() => console.log("Connected:", state.$signalConnected.value));
effect(() => console.log("Realms:", state.$realm_ids.value));
```

`node.get_realm(id)` returns a `RealmObserver`, whose `get_flo_page_id` and
`get_flo_page_path` stream the pages of that realm.

`DaNode` instances in several tabs of the same browser share one node: one tab is
the leader and the others proxy to it (`state.$is_leader`, `state.$tab_list`).

## Testing

```bash
npm ci
make build
npm test                             # TypeScript tests
wasm-pack test --headless --chrome   # Rust tests in the browser, needs Chrome
```

`make wasm_test` in `danu/` runs all of these, plus danu-arch's browser tests and the
`test/danu-wasm` smoke test.

## Building

```bash
# Development build
make build

# Production build
make build-release

# Clean build artifacts
make clean

# Create npm package
make pack
```

## Requirements

Run the commands inside `devbox shell` from `danu/`: it provides Rust, wasm-pack and
Node.js.

## License

MIT OR Apache-2.0

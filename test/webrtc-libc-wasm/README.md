# Test wasm node

Tests the WebRTC interaction between a wasm node (running in `node`) and a
libc node.

To run the test, type:

```
make test
```

This builds both parts and starts the libc part, which runs the signalling
server and a node. It then starts the wasm part, which connects to the
signalling server and exchanges messages with the libc node:

1. wasm → libc: "Hello from Rust wasm"
2. libc → wasm: "Reply from libc"
3. wasm → libc: "Got reply"

`make test` exits with 0 once the libc node gets the acknowledgement. It fails
if that doesn't happen within 60 seconds.

`make` runs both parts in the background without checking the result.

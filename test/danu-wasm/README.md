# danu-wasm-test

Smoke tests for the [`danu-wasm`](../../danu-wasm) proc-macros, built with
`wasm-pack` and executed via `node` from a TypeScript harness.

The crate is intentionally excluded from both danu workspaces (root and
`test/`) so wasm-pack uses its own `Cargo.lock` and `target/` directory.

## Layout

- `src/lib.rs` — Rust types annotated with `danu-wasm` macros.
- `run/main.ts` — TypeScript harness that imports the wasm-pack output and
  runs a list of test cases against it.
- `run/tsconfig.json`, `run/package.json` — TS config + the `typescript` /
  `@types/node` devDependencies.
- `static/` — wasm-pack output (`wasm.js`, `wasm.d.ts`, `wasm_bg.wasm`).
- `run/main.js` — compiled JS output (sits next to `main.ts`).

## Build & run

```sh
make run
```

This:
1. Runs `wasm-pack build --release --target nodejs --out-name wasm --out-dir ./static` if Rust sources changed.
2. Runs `npm install` in `run/` (first time only).
3. Compiles `run/main.ts` with `tsc -p run/tsconfig.json` to `run/main.js`.
4. Executes `node run/main.js`.

The harness prints `ok <name>` per passing test or `FAIL <name>: <error>`,
runs every case, then exits non-zero if any failed.

Other targets:

- `make build` — wasm-pack build only.
- `make clean` — wipe `static/`, `target/`, `run/main.js`, `run/node_modules/`.

## Adding a test case

1. If the case needs a new Rust-side type or method, add it to
   [`src/lib.rs`](src/lib.rs). Annotate types/impl blocks with the relevant
   `danu-wasm` macro (`#[wasm_data]` for round-tripping values/enums,
   `#[wasm_object]` for output-only handles, `#[wasm_impl]` for method blocks).
2. In [`run/main.ts`](run/main.ts), append a tuple to the `tests` array:

   ```ts
   ['my_case', () => {
     const d = new wasm.Demo({ id: 1, name: 'x' });
     assertEq(d.greet(), 'hi 1: x', 'greet');
   }],
   ```

3. Re-run `make run`.

The wrapper class is exposed under the original Rust type name (so
`#[wasm_data] struct Demo` becomes `wasm.Demo` in TS), and wasm-pack emits
a `static/wasm.d.ts` so all wrapper APIs are fully typed.

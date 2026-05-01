# dawasm

`wasm-bindgen` helper proc-macros for danu/fledger. Extracted from `flmacro`
so they can evolve independently of the other fledger macros.

These macros generate `wasm-bindgen` wrappers (classes, getters/setters and
TypeScript type definitions) for use under `target_family = "wasm"`. On native
targets the original Rust types are kept untouched.

## Macros

### `#[wasm_struct]`

Attribute macro on a struct. Generates a `wasm_bindgen`-exported wrapper class
with field getters/setters and TS typings.

```rust
use dawasm::wasm_struct;

#[wasm_struct]
pub struct Demo {
    pub id: u32,
    pub name: String,
}
```

### `#[wasm_struct_impl]`

Attribute macro on an `impl` block of a `#[wasm_struct]` type. Each public
method is exported on the wasm wrapper.

```rust
use dawasm::wasm_struct_impl;

#[wasm_struct_impl]
impl Demo {
    pub fn greet(&self) -> String { format!("hi {}: {}", self.id, self.name) }
}
```

If the matching `#[wasm_struct]` lives in another module, pass its path:

```rust
#[wasm_struct_impl(path = crate::types)]
impl Demo { /* ... */ }
```

### `#[wasm_enum]`

Attribute macro on an enum. Generates a `wasm_bindgen` wrapper class with
`.variant`, `.value`, `.enum` getters and a TS discriminated-union type.

```rust
use dawasm::wasm_enum;

#[wasm_enum]
pub enum Status {
    Idle,
    Running(u32),
    Done { code: i32 },
}
```

### `#[wasm_enum_impl]`

Attribute macro on an `impl` block of a `#[wasm_enum]` type. Same `path = ...`
convention as `#[wasm_struct_impl]`.

## Type mappings

The macros translate Rust types to TypeScript on a best-effort basis. The
non-obvious mappings:

| Rust | TypeScript | Runtime JS |
|---|---|---|
| `String` | `string` | string |
| `u8` … `i32`, `usize`, `f32`/`f64` | `number` | number |
| `i64` `u64` `i128` `u128` `BigInt` | `bigint` | bigint |
| `U256`, `BigFloat` | `string` | string |
| `Bytes` | `Uint8Array` | Uint8Array |
| `Vec<T>` | `Array<T>` | Array |
| `Option<T>` | `T \| null` | value or null |
| `Either<L, R>` | `L \| R` | value of either side |
| `HashMap<K, V>` / `BTreeMap<K, V>` | `Map<Kʹ, V>` | real JS `Map` |

### `HashMap` keys

`HashMap` and `BTreeMap` become real JS `Map` instances (not plain objects),
so equality on keys works the way callers expect. The TS key type `Kʹ`
depends on the Rust key type:

- **Numeric/string primitives** (`u32`, `String`, …): pass through as their
  native JS type. `Map<number, V>`, `Map<string, V>`.
- **Newtype wrappers** registered via `#[wasm_struct]` (e.g. `NodeID(U256)`):
  the inner primitive is used as the key. The TS type becomes
  `Map<NodeIDValue, V>`, where `NodeIDValue` is the alias the macro emits
  for the wrapper. The wrapper's `Serialize` impl produces the inner value
  (here, a string), so two `NodeID` instances with the same id resolve to
  the same Map key.
- **Anything else**: the TS type emits `<TypeName>Value` and there will be no
  alias under that name — that's intentional, as a compile-time signal that
  the type isn't usable as a JS Map key.

To look up by a wrapper-typed key from JS, pass the inner value (e.g.
`state.nodes.get(myNodeID.value)`).

### `toJSON()`

Each `#[wasm_struct]`/`#[wasm_enum]` wrapper exposes `toJSON()`. The output
is JSON-compatible:

- `HashMap`s are flattened to plain objects with stringified keys (so
  `Map<1 → x>` → `{ "1": x }`). This applies recursively to nested maps
  inside structs, enum payloads, `Vec`s, and other plain objects.
- `JSON.stringify(x.toJSON())` round-trips cleanly — no silent `undefined`,
  no `[object Map]` leakage.

Note that the runtime getters (`.field`, `.value`, `.enum`) keep `HashMap`
as real JS `Map` for equality/lookup ergonomics; only `toJSON()` does the
flattening.

## Testing

A node-driven, wasm-pack-based smoke test crate lives in
[`../test/dawasm`](../test/dawasm). See its README for how to add new cases.

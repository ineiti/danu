# danu-wasm

`wasm-bindgen` helper proc-macros for danu/fledger. Extracted from `danu-macro`
so they can evolve independently of the other fledger macros.

These macros generate `wasm-bindgen` wrappers (classes, getters/setters and
TypeScript type definitions) for use under `target_family = "wasm"`. On native
targets the original Rust types are kept untouched.

## Macros

The macros split by one question: **is this value ever reconstructed from its
own serialized form?**

- **Yes** → it's a *data model*: use `#[wasm_data]` (round-trips, wire and/or
  storage). Applies to structs, tuple/newtype structs, and enums.
- **No** → it's a *behavioral handle*: use `#[wasm_object]` (output-only, holds
  brokers/runtime state, exposes methods, constructed only by Rust).
  Struct-only.

### `#[wasm_data]` / `#[wasm_data(constructor)]`

Attribute macro on a struct, tuple/newtype struct, or enum that round-trips
through its own serialized form. **You must derive both `Serialize` and
`Deserialize`** — the macro requires them (enforced by a compile-time trait
assertion) but never adds them.

Generates:

- `toJSON()` — serialize to a plain JS object;
- `fromJSON(obj)` — *static* restore from a plain JS object (the persistence /
  wire restore path; restores **all** fields, including private — serde ignores
  Rust visibility);
- for enums, the `.variant` / `.value` / `.enum` getters and per-variant
  constructors (`Status.Running(...)`), always on;
- `new(...)` **only** when `(constructor)` is set.

```rust
use danu_wasm::wasm_data;
use serde::{Serialize, Deserialize};

#[wasm_data(constructor)]
#[derive(Clone, Serialize, Deserialize)]
pub struct Demo {
    pub id: u32,
    pub name: String,
}

#[wasm_data]
#[derive(Clone, Serialize, Deserialize)]
pub enum Status {
    Idle,
    Running(u32),
    Done { code: i32 },
}
```

`new(...)` takes **wrapper-instance-shaped** input (complex fields are live
wrapper instances), while `fromJSON(obj)` takes the **plain-JS-object** (JSON)
shape. On a *named* struct, `#[wasm_data(constructor)]` is a compile error if
any field is private/`#[serde(skip)]` (such a field can't be supplied from JS):
make all fields public, or drop `(constructor)` and write the constructor in a
`#[wasm_impl]` block.

### `#[wasm_object]`

Attribute macro on a **struct only** (an enum is a compile error — enums are
data, use `#[wasm_data]`). For output-only handles that are never reconstructed
from data.

The macro adds `#[derive(Serialize)]` itself and auto-`#[serde(skip)]`s every
private field, so **do not** write `Serialize`/`Deserialize` yourself (that's a
duplicate-derive error). It generates `toJSON()` only — no `fromJSON`, no `new`
(provide constructors via `#[wasm_impl]`).

```rust
use danu_wasm::wasm_object;

#[wasm_object]
pub struct Handle {
    pub label: String,
    broker: SomeBroker,  // private → auto #[serde(skip)], never serialized
}
```

### `#[wasm_impl]`

Attribute macro on an `impl` block of a `#[wasm_data]` / `#[wasm_object]` type.
Each public method is exported on the wasm wrapper. (Replaces the former
`#[wasm_struct_impl]` / `#[wasm_enum_impl]`, which were identical.)

```rust
use danu_wasm::wasm_impl;

#[wasm_impl]
impl Demo {
    pub fn greet(&self) -> String { format!("hi {}: {}", self.id, self.name) }
}
```

If the matching `#[wasm_data]` / `#[wasm_object]` lives in another module, pass
its path:

```rust
#[wasm_impl(path = crate::types)]
impl Demo { /* ... */ }
```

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
- **Newtype wrappers** registered via `#[wasm_data]` (e.g. `NodeID(U256)`):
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

Each `#[wasm_data]`/`#[wasm_object]` wrapper exposes `toJSON()`. The output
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
[`../test/danu-wasm`](../test/danu-wasm). See its README for how to add new cases.

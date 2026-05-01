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

## Testing

A node-driven, wasm-pack-based smoke test crate lives in
[`../test/dawasm`](../test/dawasm). See its README for how to add new cases.

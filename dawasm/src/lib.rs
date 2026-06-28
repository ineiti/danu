use proc_macro::TokenStream;
use syn::parse_macro_input;
use syn::{Item, ItemImpl};

mod wasm_common;
mod wasm_data;
mod wasm_enum;
mod wasm_impl;
mod wasm_impl_shared;
mod wasm_object;
mod wasm_struct;

/// Attribute macro for a value/record that round-trips through its own
/// serialized form (wire and/or storage). Applies to structs, tuple/newtype
/// structs, and enums.
///
/// The author must write `#[derive(Serialize, Deserialize)]` themselves —
/// `#[wasm_data]` requires both and does not add them. It generates:
/// - `toJSON()` — serialize to a plain JS object;
/// - `fromJSON(obj)` — *static* restore from a plain JS object (all fields,
///   including private); this is the persistence/wire restore path;
/// - per-variant constructors and `.variant`/`.value`/`.enum` getters (enums);
/// - a TS-callable `new(...)` **only** when `#[wasm_data(constructor)]` is set.
///
/// `#[wasm_data(constructor)]` adds `new(...)`, which consumes
/// wrapper-instance-shaped input (not the JSON shape). On a named struct it is
/// a compile error to request `(constructor)` while any field is
/// private/`#[serde(skip)]`.
#[proc_macro_attribute]
pub fn wasm_data(attr: TokenStream, input: TokenStream) -> TokenStream {
    let item = parse_macro_input!(input as Item);
    let attr2 = proc_macro2::TokenStream::from(attr);
    TokenStream::from(wasm_data::expand(attr2, item))
}

/// Attribute macro for an output-only behavioral handle: holds brokers/runtime
/// state, exposes methods, and is constructed only by Rust — never
/// reconstructed from its own serialized form. **Struct only** (using it on an
/// enum is a compile error: enums are data, use `#[wasm_data]`).
///
/// The macro adds `#[derive(Serialize)]` and auto-`#[serde(skip)]`s every
/// private field (writing `Serialize`/`Deserialize` yourself is a
/// duplicate-derive error). It generates `toJSON()` only — no `fromJSON`, no
/// `new` (provide constructors via `#[wasm_impl]`).
#[proc_macro_attribute]
pub fn wasm_object(attr: TokenStream, input: TokenStream) -> TokenStream {
    let item = parse_macro_input!(input as Item);
    let attr2 = proc_macro2::TokenStream::from(attr);
    TokenStream::from(wasm_object::expand(attr2, item))
}

/// Attribute macro for impl blocks on a `#[wasm_data]` / `#[wasm_object]` type:
/// wraps each public method for wasm_bindgen export on the corresponding
/// WasmTypeName wrapper. Replaces the former `#[wasm_struct_impl]` /
/// `#[wasm_enum_impl]` (which were identical).
///
/// Usage:
/// - `#[wasm_impl]` — when the impl is in the same module as the matching
///   `#[wasm_data]` / `#[wasm_object]`. The bare `WasmTypeName` is referenced.
/// - `#[wasm_impl(path = some::module)]` — when the impl lives in a different
///   module. References to `WasmTypeName` (the self-wrapper as well as
///   cross-type method parameters) are resolved through `some::module`.
///
/// If you see `cannot find type 'WasmXxx' in this scope`:
/// - Either add `#[wasm_data]`/`#[wasm_object]` to the corresponding type,
/// - Or pass `path = ...` pointing at the module that defines the wrapper.
#[proc_macro_attribute]
pub fn wasm_impl(attr: TokenStream, input: TokenStream) -> TokenStream {
    let item = parse_macro_input!(input as ItemImpl);
    let attr2 = proc_macro2::TokenStream::from(attr);
    TokenStream::from(wasm_impl::expand(attr2, item))
}

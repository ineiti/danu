use proc_macro::TokenStream;
use syn::parse_macro_input;
use syn::{ItemEnum, ItemImpl, ItemStruct};

mod wasm_common;
mod wasm_enum;
mod wasm_enum_impl;
mod wasm_impl_shared;
mod wasm_struct;
mod wasm_struct_impl;

/// Attribute macro for structs: generates a wasm_bindgen wrapper class with
/// getters/setters and TypeScript type definitions.
///
/// Usage: `#[wasm_struct]` on a struct definition.
#[proc_macro_attribute]
pub fn wasm_struct(attr: TokenStream, input: TokenStream) -> TokenStream {
    let item = parse_macro_input!(input as ItemStruct);
    let attr2 = proc_macro2::TokenStream::from(attr);
    TokenStream::from(wasm_struct::expand(attr2, item))
}

/// Attribute macro for impl blocks on structs: wraps each public method
/// for wasm_bindgen export on the corresponding WasmTypeName wrapper.
///
/// Usage:
/// - `#[wasm_struct_impl]` — when the impl is in the same module as the
///   matching `#[wasm_struct]`. The bare `WasmStructName` is referenced.
/// - `#[wasm_struct_impl(path = some::module)]` — when the impl lives in a
///   different module. References to `WasmStructName` (the self-wrapper as
///   well as cross-type method parameters) are resolved through `some::module`.
///
/// If you see `cannot find type 'WasmXxx' in this scope`:
/// - Either add `#[wasm_struct]` to the corresponding type definition,
/// - Or pass `path = ...` pointing at the module that defines the wrapper.
#[proc_macro_attribute]
pub fn wasm_struct_impl(attr: TokenStream, input: TokenStream) -> TokenStream {
    let item = parse_macro_input!(input as ItemImpl);
    let attr2 = proc_macro2::TokenStream::from(attr);
    TokenStream::from(wasm_struct_impl::expand(attr2, item))
}

/// Attribute macro for enums: generates a wasm_bindgen wrapper class with
/// `.variant`, `.value`, `.enum` getters and TypeScript discriminated union types.
///
/// Usage: `#[wasm_enum]` on an enum definition.
#[proc_macro_attribute]
pub fn wasm_enum(attr: TokenStream, input: TokenStream) -> TokenStream {
    let item = parse_macro_input!(input as ItemEnum);
    let attr2 = proc_macro2::TokenStream::from(attr);
    TokenStream::from(wasm_enum::expand(attr2, item))
}

/// Attribute macro for impl blocks on enums: wraps each public method
/// for wasm_bindgen export on the corresponding WasmTypeName wrapper.
///
/// Usage:
/// - `#[wasm_enum_impl]` — when the impl is in the same module as the
///   matching `#[wasm_enum]`. The bare `WasmEnumName` is referenced.
/// - `#[wasm_enum_impl(path = some::module)]` — when the impl lives in a
///   different module. References to `WasmEnumName` (the self-wrapper as
///   well as cross-type method parameters) are resolved through `some::module`.
///
/// If you see `cannot find type 'WasmXxx' in this scope`:
/// - Either add `#[wasm_enum]` to the corresponding type definition,
/// - Or pass `path = ...` pointing at the module that defines the wrapper.
#[proc_macro_attribute]
pub fn wasm_enum_impl(attr: TokenStream, input: TokenStream) -> TokenStream {
    let item = parse_macro_input!(input as ItemImpl);
    let attr2 = proc_macro2::TokenStream::from(attr);
    TokenStream::from(wasm_enum_impl::expand(attr2, item))
}

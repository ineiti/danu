use proc_macro2::TokenStream;
use quote::{format_ident, quote};
use syn::Item;

use crate::wasm_common::attr_has_flag;
use crate::wasm_enum;
use crate::wasm_struct::{self, StructMode};

/// `#[wasm_data]` / `#[wasm_data(constructor)]`.
///
/// A value/record that round-trips through its own serialized form. Applies to
/// structs, tuple/newtype structs, and enums. The author must derive both
/// `Serialize` and `Deserialize`; the macro requires them (enforced by a
/// compile-time trait assertion) but never adds them.
pub fn expand(attr: TokenStream, item: Item) -> TokenStream {
    let constructor = attr_has_flag(&attr, "constructor");

    let (generated, ident) = match item {
        Item::Struct(item) => {
            let ident = item.ident.clone();
            (
                wasm_struct::expand(StructMode::Data { constructor }, item),
                ident,
            )
        }
        Item::Enum(item) => {
            let ident = item.ident.clone();
            (wasm_enum::expand(constructor, item), ident)
        }
        other => {
            return syn::Error::new_spanned(
                other,
                "#[wasm_data] can only be applied to a struct or enum",
            )
            .to_compile_error();
        }
    };

    let assertion = serde_assertion(&ident);
    quote! {
        #generated
        #assertion
    }
}

/// Emit a compile-time assertion that the annotated type implements both
/// `Serialize` and `DeserializeOwned`. A `#[wasm_data]` value round-trips
/// through its own serialized form, so both are required. This is enforced via
/// a trait bound rather than by inspecting `#[derive(...)]` attributes, because
/// an attribute macro cannot see derives written *above* it — only a bound is
/// order-independent.
///
/// Scoped under `#[cfg(target_family = "wasm")]` so native builds (which never
/// touch the wasm wrapper) are not forced to satisfy it; the wrapper code that
/// actually relies on serde is wasm-only too.
fn serde_assertion(ident: &syn::Ident) -> TokenStream {
    let fn_name = format_ident!("__assert_wasm_data_serde_{}", ident);
    quote! {
        #[cfg(target_family = "wasm")]
        #[doc(hidden)]
        #[allow(non_snake_case)]
        fn #fn_name() {
            fn __assert<T: serde::Serialize + serde::de::DeserializeOwned>() {}
            // If this errors, add `#[derive(Serialize, Deserialize)]` to the
            // type. (If it is an output-only handle that never round-trips,
            // use #[wasm_object] instead.)
            __assert::<#ident>();
        }
    }
}

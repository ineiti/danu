use proc_macro2::TokenStream;
use syn::{Fields, Item, ItemStruct};

use crate::wasm_common::{has_derive, has_serde_skip};
use crate::wasm_struct::{self, StructMode};

/// `#[wasm_object]`: an output-only behavioral handle. Struct only.
///
/// The macro adds `#[derive(Serialize)]` and auto-`#[serde(skip)]`s every
/// private field, then generates `toJSON()` only (no `fromJSON`, no `new`).
pub fn expand(_attr: TokenStream, item: Item) -> TokenStream {
    let mut item = match item {
        Item::Struct(s) => s,
        Item::Enum(e) => {
            return syn::Error::new_spanned(
                e.ident,
                "#[wasm_object] cannot be applied to an enum: enums are data, \
                 use #[wasm_data]. (A wasm_object is an output-only handle; \
                 an enum is always a data shape that round-trips.)",
            )
            .to_compile_error();
        }
        other => {
            return syn::Error::new_spanned(
                other,
                "#[wasm_object] can only be applied to a struct",
            )
            .to_compile_error();
        }
    };

    // The author must NOT write serde derives — the macro owns them. Writing
    // `Serialize`/`Deserialize` here would be a duplicate-derive (Serialize) or
    // a meaningless one (Deserialize, which wasm_object never uses).
    if has_derive(&item.attrs, "Serialize") || has_derive(&item.attrs, "Deserialize") {
        return syn::Error::new_spanned(
            &item.ident,
            "#[wasm_object] adds `#[derive(Serialize)]` itself and never \
             deserializes: remove the author-written `Serialize`/`Deserialize` \
             derives. (If this type is actually a data model that round-trips, \
             use #[wasm_data] instead, where you write both derives.)",
        )
        .to_compile_error();
    }

    // Auto-`#[serde(skip)]` every private field so the auto-added `Serialize`
    // skips it. (Public fields serialize normally.) This is safe precisely
    // because wasm_object never deserializes — the skip→`Default` coupling that
    // bites on deserialize never applies here.
    if let Fields::Named(named) = &mut item.fields {
        for field in &mut named.named {
            let is_private = !matches!(field.vis, syn::Visibility::Public(_));
            if is_private && !has_serde_skip(field) {
                // Gate on the wasm target to match the cfg'd-in `Serialize`
                // derive — on native builds neither exists, so the orphan
                // `#[serde(skip)]` can't error.
                field
                    .attrs
                    .push(syn::parse_quote! { #[cfg_attr(target_family = "wasm", serde(skip))] });
            }
        }
    } else if let Fields::Unnamed(unnamed) = &mut item.fields {
        for field in &mut unnamed.unnamed {
            let is_private = !matches!(field.vis, syn::Visibility::Public(_));
            if is_private && !has_serde_skip(field) {
                // Gate on the wasm target to match the cfg'd-in `Serialize`
                // derive — on native builds neither exists, so the orphan
                // `#[serde(skip)]` can't error.
                field
                    .attrs
                    .push(syn::parse_quote! { #[cfg_attr(target_family = "wasm", serde(skip))] });
            }
        }
    }

    // Add the auto `Serialize` derive (only for the wasm target, so native
    // builds aren't forced to pull in serde for a pure handle).
    inject_serialize_derive(&mut item);

    wasm_struct::expand(StructMode::Object, item)
}

/// Prepend `#[cfg_attr(target_family = "wasm", derive(serde::Serialize))]` to
/// the struct so the wasm wrapper's `toJSON()` has a `Serialize` impl without
/// imposing serde on native builds.
fn inject_serialize_derive(item: &mut ItemStruct) {
    let attr: syn::Attribute = syn::parse_quote! {
        #[cfg_attr(target_family = "wasm", derive(serde::Serialize))]
    };
    // Insert before existing attributes so user attributes (e.g. derives) still
    // apply; order does not matter for derives but keep it deterministic.
    item.attrs.insert(0, attr);
}

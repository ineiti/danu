use proc_macro2::TokenStream;
use syn::ItemImpl;

use crate::wasm_common::WrapperPathAttr;
use crate::wasm_impl_shared;

pub fn expand(attr: TokenStream, item: ItemImpl) -> TokenStream {
    let parsed: WrapperPathAttr = match syn::parse2(attr) {
        Ok(p) => p,
        Err(e) => return e.to_compile_error(),
    };
    wasm_impl_shared::expand_impl(item, parsed.path)
}

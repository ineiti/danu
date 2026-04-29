use proc_macro2::TokenStream;
use syn::ItemImpl;

use crate::wasm_impl_shared;

pub fn expand(_attr: TokenStream, item: ItemImpl) -> TokenStream {
    wasm_impl_shared::expand_impl(item)
}

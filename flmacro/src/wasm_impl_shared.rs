use proc_macro2::TokenStream;
use quote::{format_ident, quote};
use syn::{FnArg, ImplItem, ItemImpl, ReturnType, Pat};

use crate::wasm_common::{is_wasm_native, gen_serde_from_js, gen_serde_to_js, unwrap_wasm_readable_stream, rust_type_to_ts};

/// Check if a type refers to Self or the given type name.
fn is_self_type(ty: &syn::Type, type_name: &syn::Ident) -> bool {
    match ty {
        syn::Type::Path(tp) => {
            if let Some(seg) = tp.path.segments.last() {
                seg.ident == "Self" || seg.ident == *type_name
            } else {
                false
            }
        }
        _ => false,
    }
}

/// Shared logic for wasm_struct_impl and wasm_enum_impl.
/// Generates a `#[wasm_bindgen] impl WasmTypeName { ... }` block
/// that wraps each public method from the original impl.
pub fn expand_impl(item: ItemImpl) -> TokenStream {
    let self_ty = &item.self_ty;

    // Extract the type name from the self type
    let type_name = match self_ty.as_ref() {
        syn::Type::Path(tp) => tp.path.segments.last().unwrap().ident.clone(),
        _ => panic!("wasm_*_impl: expected a path type for Self"),
    };

    let wrapper_name = format_ident!("Wasm{}", type_name);
    let name_str = type_name.to_string();

    let mut wrapped_methods = Vec::new();
    let mut ts_overrides = Vec::new();

    for item in &item.items {
        if let ImplItem::Fn(method) = item {
            // Only wrap public methods
            if !matches!(method.vis, syn::Visibility::Public(_)) {
                continue;
            }

            let method_name = &method.sig.ident;

            let is_static = method.sig.inputs.iter().all(|arg| !matches!(arg, FnArg::Receiver(_)));
            let has_mut_self = method.sig.inputs.iter().any(|arg| {
                if let FnArg::Receiver(r) = arg {
                    r.mutability.is_some()
                } else {
                    false
                }
            });

            // Check if return type is Self/TypeName
            let returns_self = match &method.sig.output {
                ReturnType::Default => false,
                ReturnType::Type(_, ty) => is_self_type(ty, &type_name),
            };

            // Check if return type is WasmReadableStream<T>
            let returns_readable_stream = match &method.sig.output {
                ReturnType::Default => false,
                ReturnType::Type(_, ty) => unwrap_wasm_readable_stream(ty).is_some(),
            };

            // Build the argument conversion and forwarding
            let mut wrapper_params = Vec::new();
            let mut forward_args = Vec::new();
            let mut arg_conversions = Vec::new();
            let mut has_non_native_args = false;

            for arg in &method.sig.inputs {
                match arg {
                    FnArg::Receiver(_) => {
                        // Skip — we handle self separately
                    }
                    FnArg::Typed(pat_ty) => {
                        let pat = &pat_ty.pat;
                        let ty = &pat_ty.ty;

                        let arg_name = match pat.as_ref() {
                            Pat::Ident(pi) => pi.ident.clone(),
                            _ => panic!("wasm_*_impl: unsupported pattern in function argument"),
                        };

                        if is_wasm_native(ty) {
                            wrapper_params.push(quote! { #arg_name: #ty });
                            forward_args.push(quote! { #arg_name });
                        } else if is_self_type(ty, &type_name) {
                            // Accept the wrapper type and extract .inner
                            let converted_name = format_ident!("__{}_converted", arg_name);
                            wrapper_params.push(quote! { #arg_name: #wrapper_name });
                            arg_conversions.push(quote! {
                                let #converted_name = #arg_name.into_inner();
                            });
                            forward_args.push(quote! { #converted_name });
                        } else {
                            let converted_name = format_ident!("__{}_converted", arg_name);
                            let from_js = gen_serde_from_js(quote! { #arg_name }, ty);
                            wrapper_params.push(quote! { #arg_name: wasm_bindgen::JsValue });
                            arg_conversions.push(quote! {
                                let #converted_name: #ty = #from_js?;
                            });
                            forward_args.push(quote! { #converted_name });
                            has_non_native_args = true;
                        }
                    }
                }
            }

            // Determine return type wrapping
            let return_type = if returns_self {
                quote! { -> #wrapper_name }
            } else if returns_readable_stream {
                quote! { -> web_sys::ReadableStream }
            } else {
                match &method.sig.output {
                    ReturnType::Default => {
                        if has_non_native_args {
                            quote! { -> Result<(), wasm_bindgen::JsValue> }
                        } else {
                            quote! {}
                        }
                    }
                    ReturnType::Type(_, ty) => {
                        if is_wasm_native(ty) && !has_non_native_args {
                            quote! { -> #ty }
                        } else {
                            quote! { -> Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue> }
                        }
                    }
                }
            };

            let is_async = method.sig.asyncness.is_some();

            // Build the call expression
            let call = if is_static {
                quote! { #type_name::#method_name(#(#forward_args),*) }
            } else {
                quote! { self.inner.#method_name(#(#forward_args),*) }
            };

            let call = if is_async {
                quote! { #call.await }
            } else {
                call
            };

            // Wrap the return value
            let body = if returns_self {
                quote! {
                    #(#arg_conversions)*
                    #wrapper_name::from(#call)
                }
            } else if returns_readable_stream {
                // Convert WasmReadableStream<T> → web_sys::ReadableStream via Into
                quote! {
                    #(#arg_conversions)*
                    #call.into()
                }
            } else {
                match &method.sig.output {
                    ReturnType::Default => {
                        if has_non_native_args {
                            quote! {
                                #(#arg_conversions)*
                                #call;
                                Ok(())
                            }
                        } else {
                            quote! {
                                #(#arg_conversions)*
                                #call;
                            }
                        }
                    }
                    ReturnType::Type(_, ty) => {
                        if is_wasm_native(ty) && !has_non_native_args {
                            quote! {
                                #(#arg_conversions)*
                                #call
                            }
                        } else {
                            let to_js = gen_serde_to_js(quote! { __result });
                            quote! {
                                #(#arg_conversions)*
                                let __result = #call;
                                Ok(#to_js)
                            }
                        }
                    }
                }
            };

            let async_kw = if is_async { quote! { async } } else { quote! {} };

            let self_param = if is_static {
                quote! {}
            } else if has_mut_self {
                quote! { &mut self, }
            } else {
                quote! { &self, }
            };

            wrapped_methods.push(quote! {
                pub #async_kw fn #method_name(#self_param #(#wrapper_params),*) #return_type {
                    #body
                }
            });

            // Emit TS type override for WasmReadableStream methods
            if returns_readable_stream {
                if let ReturnType::Type(_, ty) = &method.sig.output {
                    let ts_ret = rust_type_to_ts(ty);
                    let method_name_str = method_name.to_string();
                    let promise_wrap = if is_async {
                        format!("Promise<{}>", ts_ret)
                    } else {
                        ts_ret
                    };
                    let ts_params: Vec<String> = method.sig.inputs.iter().filter_map(|arg| {
                        if let FnArg::Typed(pat_ty) = arg {
                            let name = match pat_ty.pat.as_ref() {
                                Pat::Ident(pi) => pi.ident.to_string(),
                                _ => "_".into(),
                            };
                            let ty = rust_type_to_ts(&pat_ty.ty);
                            Some(format!("{}: {}", name, ty))
                        } else {
                            None
                        }
                    }).collect();
                    ts_overrides.push(format!(
                        "interface {} {{ {}({}): {}; }}",
                        name_str,
                        method_name_str,
                        ts_params.join(", "),
                        promise_wrap,
                    ));
                }
            }
        }
    }

    let ts_sections: Vec<TokenStream> = ts_overrides.iter().map(|ts| {
        quote! {
            #[cfg(target_family = "wasm")]
            #[wasm_bindgen::prelude::wasm_bindgen(typescript_custom_section)]
            const _: &str = #ts;
        }
    }).collect();

    quote! {
        #item

        #[cfg(target_family = "wasm")]
        #[wasm_bindgen::prelude::wasm_bindgen(js_class = #name_str)]
        impl #wrapper_name {
            #(#wrapped_methods)*
        }

        #(#ts_sections)*
    }
}

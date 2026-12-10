use proc_macro2::TokenStream;
use quote::{format_ident, quote};
use syn::{FnArg, ImplItem, ItemImpl, Pat, ReturnType, Type};

use crate::wasm_common::{
    gen_into_js_wrapped, gen_serde_from_js, gen_serde_to_js, is_wasm_native, rust_type_to_ts,
    unwrap_option, unwrap_result, unwrap_wasm_readable_stream, unwrap_wasm_signal,
};

/// True if the method takes `&mut self` or `mut self`.
fn receiver_is_mut(sig: &syn::Signature) -> bool {
    sig.inputs.iter().any(|arg| match arg {
        FnArg::Receiver(r) => {
            r.mutability.is_some() || matches!(r.kind, syn::ReceiverKind::Reference(_, _, Some(_)))
        }
        _ => false,
    })
}

/// Build a path expression for `WasmXxx`, optionally prefixed by a module path.
fn wrapper_path(prefix: &Option<syn::Path>, ident: &syn::Ident) -> TokenStream {
    match prefix {
        Some(p) => quote! { #p::#ident },
        None => quote! { #ident },
    }
}

/// If the type is a plain named path type (e.g., `DatahogIn`, `NodeID`),
/// return its last segment ident so we can form the `WasmXxx` wrapper name.
/// Returns None for primitives, generics like Vec<T>, references, etc.
fn extract_plain_type_ident(ty: &Type) -> Option<syn::Ident> {
    if let Type::Path(tp) = ty {
        if tp.qself.is_none() {
            if let Some(seg) = tp.path.segments.last() {
                // Only plain types with no generic arguments
                if matches!(seg.arguments, syn::PathArguments::None) {
                    return Some(seg.ident.clone());
                }
            }
        }
    }
    None
}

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
///
/// `wrapper_path_prefix` is an optional module path used to qualify references
/// to `WasmXxx` types (both the self-wrapper and cross-type method parameters).
/// Pass `None` when the impl block lives in the same module as the matching
/// `#[wasm_struct]` / `#[wasm_enum]`. Pass `Some(crate::some::module)` when the
/// impl block lives in a different module.
pub fn expand_impl(item: ItemImpl, wrapper_path_prefix: Option<syn::Path>) -> TokenStream {
    let self_ty = &item.self_ty;

    // Extract the type name from the self type
    let type_name = match self_ty.as_ref() {
        syn::Type::Path(tp) => tp.path.segments.last().unwrap().ident.clone(),
        _ => panic!("wasm_*_impl: expected a path type for Self"),
    };

    let wrapper_name = format_ident!("Wasm{}", type_name);
    let wrapper_ref = wrapper_path(&wrapper_path_prefix, &wrapper_name);
    let name_str = type_name.to_string();

    let mut wrapped_methods = Vec::new();

    for item in &item.items {
        if let ImplItem::Fn(method) = item {
            // Only wrap public methods
            if !matches!(method.vis, syn::Visibility::Public(_)) {
                continue;
            }

            let method_name = &method.sig.ident;

            let is_static = method
                .sig
                .inputs
                .iter()
                .all(|arg| !matches!(arg, FnArg::Receiver(_)));
            let has_mut_self = receiver_is_mut(&method.sig);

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

            // Check if return type is WasmSignal<T>
            let returns_wasm_signal = match &method.sig.output {
                ReturnType::Default => false,
                ReturnType::Type(_, ty) => unwrap_wasm_signal(ty).is_some(),
            };

            // Check if return type is Result<T, E> for any E.
            let result_ok_type = match &method.sig.output {
                ReturnType::Default => None,
                ReturnType::Type(_, ty) => unwrap_result(ty),
            };

            // Check if return type is Option<T> (only when not already a Result).
            // Option<T> is mapped to `T | null` in TS, and the body emits the
            // wrapper class instance via JsValueWrapper when Some, or
            // JsValue::NULL when None — so callers get a real wrapper instance
            // (with methods) on the Some side, not a plain serde object.
            let option_inner_type = if result_ok_type.is_some() {
                None
            } else {
                match &method.sig.output {
                    ReturnType::Default => None,
                    ReturnType::Type(_, ty) => unwrap_option(ty),
                }
            };

            // Whether the Result's Ok type is Self / TypeName — drives
            // returning the wrapper class instead of a serde JsValue.
            let result_ok_is_self = result_ok_type
                .map(|ok| is_self_type(ok, &type_name))
                .unwrap_or(false);

            // Whether the Result's Ok type is WasmReadableStream<T> /
            // WasmSignal<T> — drives unwrapping to web_sys::ReadableStream /
            // wasm_bindgen::JsValue inside the Ok arm.
            let result_ok_readable_stream = result_ok_type.and_then(unwrap_wasm_readable_stream);
            let result_ok_wasm_signal = result_ok_type.and_then(unwrap_wasm_signal);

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
                            wrapper_params.push(quote! { #arg_name: #wrapper_ref });
                            arg_conversions.push(quote! {
                                let #converted_name = #arg_name.into_inner();
                            });
                            forward_args.push(quote! { #converted_name });
                        } else if let Some(plain_ident) = extract_plain_type_ident(ty) {
                            // Plain named type — assume it has a WasmXxx wrapper generated by
                            // #[wasm_enum] or #[wasm_struct]. Accept the wrapper and unwrap it.
                            let wasm_wrapper_ident = format_ident!("Wasm{}", plain_ident);
                            let wasm_wrapper =
                                wrapper_path(&wrapper_path_prefix, &wasm_wrapper_ident);
                            let converted_name = format_ident!("__{}_converted", arg_name);
                            wrapper_params.push(quote! { #arg_name: #wasm_wrapper });
                            arg_conversions.push(quote! {
                                let #converted_name = #arg_name.into_inner();
                            });
                            forward_args.push(quote! { #converted_name });
                        } else {
                            let converted_name = format_ident!("__{}_converted", arg_name);
                            let from_js = gen_serde_from_js(quote! { #arg_name }, ty);
                            let ts_ty = rust_type_to_ts(ty);
                            wrapper_params.push(quote! {
                                #[wasm_bindgen(unchecked_param_type = #ts_ty)]
                                #arg_name: wasm_bindgen::JsValue
                            });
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
                quote! { -> #wrapper_ref }
            } else if returns_readable_stream {
                quote! { -> web_sys::ReadableStream }
            } else if returns_wasm_signal {
                quote! { -> wasm_bindgen::JsValue }
            } else if result_ok_type.is_some() {
                // Result<T, E> — propagate the error via `?`. The Err type
                // must impl `Into<wasm_bindgen::JsValue>`.
                let ok_ty = result_ok_type.unwrap();
                if result_ok_is_self {
                    quote! { -> Result<#wrapper_ref, wasm_bindgen::JsValue> }
                } else if result_ok_readable_stream.is_some() {
                    quote! { -> Result<web_sys::ReadableStream, wasm_bindgen::JsValue> }
                } else if result_ok_wasm_signal.is_some() {
                    quote! { -> Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue> }
                } else if is_wasm_native(ok_ty) && !has_non_native_args {
                    quote! { -> Result<#ok_ty, wasm_bindgen::JsValue> }
                } else {
                    quote! { -> Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue> }
                }
            } else if option_inner_type.is_some() {
                // Option<T> — `Some(v)` → wrapper instance, `None` → JsValue::NULL.
                // Combined with non-native args (which use `?`), wrap in Result.
                if has_non_native_args {
                    quote! { -> Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue> }
                } else {
                    quote! { -> wasm_bindgen::JsValue }
                }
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
                    <#wrapper_ref as From<_>>::from(#call)
                }
            } else if returns_readable_stream {
                // Convert WasmReadableStream<T> → web_sys::ReadableStream via Into
                quote! {
                    #(#arg_conversions)*
                    #call.into()
                }
            } else if returns_wasm_signal {
                // Convert WasmSignal<T> → wasm_bindgen::JsValue via Into
                quote! {
                    #(#arg_conversions)*
                    #call.into()
                }
            } else if let Some(ok_ty) = result_ok_type {
                // Result<T, E> — use `?` to propagate the error. `.map_err`
                // funnels any `E: Into<JsValue>` through the conversion so
                // crate-local error types (e.g. `WasmError`) work.
                if result_ok_is_self {
                    quote! {
                        #(#arg_conversions)*
                        let __result = #call.map_err(wasm_bindgen::JsValue::from)?;
                        Ok(<#wrapper_ref as From<_>>::from(__result))
                    }
                } else if result_ok_readable_stream.is_some() || result_ok_wasm_signal.is_some() {
                    // Result<WasmReadableStream<T>, _> / Result<WasmSignal<T>, _>:
                    // unwrap via Into into the underlying JS-native type.
                    quote! {
                        #(#arg_conversions)*
                        let __result = #call.map_err(wasm_bindgen::JsValue::from)?;
                        Ok(__result.into())
                    }
                } else if is_wasm_native(ok_ty) && !has_non_native_args {
                    quote! {
                        #(#arg_conversions)*
                        #call.map_err(wasm_bindgen::JsValue::from)
                    }
                } else {
                    // Non-native, non-Self ok type: use JsValueWrapper so types
                    // with a `#[wasm_struct]`/`#[wasm_enum]` wrapper are
                    // returned as wrapper class instances rather than plain
                    // serde objects.
                    let to_js = gen_into_js_wrapped(quote! { (&__result) }, ok_ty);
                    quote! {
                        #(#arg_conversions)*
                        let __result = #call.map_err(wasm_bindgen::JsValue::from)?;
                        Ok(#to_js)
                    }
                }
            } else if let Some(inner_ty) = option_inner_type {
                // Option<T>: wrap Some via JsValueWrapper (so wrapper classes
                // surface with their methods), and emit JsValue::NULL for None.
                let to_js = gen_into_js_wrapped(quote! { (&__inner) }, inner_ty);
                let js_value = quote! {
                    match #call {
                        Some(__inner) => #to_js,
                        None => wasm_bindgen::JsValue::NULL,
                    }
                };
                if has_non_native_args {
                    quote! {
                        #(#arg_conversions)*
                        Ok(#js_value)
                    }
                } else {
                    quote! {
                        #(#arg_conversions)*
                        #js_value
                    }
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

            let async_kw = if is_async {
                quote! { async }
            } else {
                quote! {}
            };

            let self_param = if is_static {
                quote! {}
            } else if has_mut_self {
                quote! { &mut self, }
            } else {
                quote! { &self, }
            };

            // Determine the unchecked_return_type annotation, if any
            let maybe_return_attr = if returns_readable_stream || returns_wasm_signal {
                // WasmReadableStream<T> / WasmSignal<T> → emit the precise TS type
                // directly on the method. wasm-bindgen wraps async methods in
                // Promise<> itself, so we provide the inner type only; the
                // Promise<> wrapper is added by wasm-bindgen.
                if let ReturnType::Type(_, ty) = &method.sig.output {
                    let ts_ret = rust_type_to_ts(ty);
                    quote! { #[wasm_bindgen(unchecked_return_type = #ts_ret)] }
                } else {
                    quote! {}
                }
            } else if !returns_self
                && matches!(
                    &method.sig.output,
                    ReturnType::Type(_, ty) if !is_wasm_native(ty)
                )
            {
                // Non-native, non-self return — annotate with the TS type
                let ts_ret = if result_ok_is_self {
                    name_str.clone()
                } else if let Some(ok_ty) = result_ok_type {
                    rust_type_to_ts(ok_ty)
                } else if let ReturnType::Type(_, ty) = &method.sig.output {
                    rust_type_to_ts(ty)
                } else {
                    unreachable!()
                };
                // `void` is a JS keyword and rejected by wasm-bindgen's
                // `unchecked_return_type`. Skip the annotation so wasm-bindgen
                // infers the default `Promise<void>` / `void` itself.
                if ts_ret == "void" {
                    quote! {}
                } else {
                    quote! { #[wasm_bindgen(unchecked_return_type = #ts_ret)] }
                }
            } else {
                quote! {}
            };

            wrapped_methods.push(quote! {
                #maybe_return_attr
                pub #async_kw fn #method_name(#self_param #(#wrapper_params),*) #return_type {
                    #body
                }
            });
        }
    }

    // Inherent impls require a bare type name (`impl Foo {}`, not `impl path::Foo {}`).
    // When a path prefix is given, scope a `use` to a small private submodule so
    // the `impl WasmXxx` block resolves regardless of where `#[wasm_struct_impl]`
    // is invoked from, without polluting the caller's namespace.
    let wasm_block = match &wrapper_path_prefix {
        Some(p) => {
            let mod_name = format_ident!("__wasm_impl_{}", type_name.to_string().to_lowercase());
            quote! {
                #[cfg(target_family = "wasm")]
                #[doc(hidden)]
                mod #mod_name {
                    // Inherit the outer module's `use`s so wrapped method bodies
                    // can reference the original type (e.g. `AuthCondition::accept`)
                    // and any other items they depend on.
                    use super::*;
                    use #p::#wrapper_name;

                    #[wasm_bindgen::prelude::wasm_bindgen(js_class = #name_str)]
                    impl #wrapper_name {
                        #(#wrapped_methods)*
                    }
                }
            }
        }
        None => quote! {
            #[cfg(target_family = "wasm")]
            #[wasm_bindgen::prelude::wasm_bindgen(js_class = #name_str)]
            impl #wrapper_name {
                #(#wrapped_methods)*
            }
        },
    };

    quote! {
        #item

        #wasm_block
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use syn::parse_quote;

    fn sig(item: syn::ImplItemFn) -> syn::Signature {
        item.sig
    }

    #[test]
    fn receiver_mutability() {
        assert!(!receiver_is_mut(&sig(parse_quote!(
            fn a(&self) {}
        ))));
        assert!(receiver_is_mut(&sig(parse_quote!(
            fn a(&mut self) {}
        ))));
        assert!(receiver_is_mut(&sig(parse_quote!(
            fn a(&'a mut self) {}
        ))));
        assert!(receiver_is_mut(&sig(parse_quote!(
            fn a(mut self) {}
        ))));
        assert!(!receiver_is_mut(&sig(parse_quote!(
            fn a(self) {}
        ))));
        assert!(!receiver_is_mut(&sig(parse_quote!(
            fn a(x: u32) {}
        ))));
    }
}

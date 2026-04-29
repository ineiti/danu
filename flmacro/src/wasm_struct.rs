use proc_macro2::TokenStream;
use quote::{format_ident, quote};
use syn::{Fields, ItemStruct};

use crate::wasm_common::{gen_serde_from_js, gen_serde_to_js, is_wasm_native, rust_type_to_ts, has_serde_skip};

pub fn expand(_attr: TokenStream, item: ItemStruct) -> TokenStream {
    let name = &item.ident;
    let vis = &item.vis;
    let wrapper_name = format_ident!("Wasm{}", name);
    let name_str = name.to_string();

    let (wasm_impl, ts_section) = match &item.fields {
        Fields::Named(named) => gen_named_struct(name, &wrapper_name, &name_str, vis, named),
        Fields::Unnamed(unnamed) => {
            gen_tuple_struct(name, &wrapper_name, &name_str, vis, unnamed)
        }
        Fields::Unit => {
            // Unit structs — just a simple wrapper
            let wasm = quote! {
                #[cfg(target_family = "wasm")]
                #[wasm_bindgen::prelude::wasm_bindgen(js_name = #name_str)]
                #vis struct #wrapper_name;

                #[cfg(target_family = "wasm")]
                #[wasm_bindgen::prelude::wasm_bindgen(js_class = #name_str)]
                impl #wrapper_name {
                    #[wasm_bindgen::prelude::wasm_bindgen(constructor)]
                    pub fn new() -> Self {
                        Self
                    }
                }
            };
            (wasm, quote! {})
        }
    };

    let from_impls = quote! {
        #[cfg(target_family = "wasm")]
        impl From<#name> for #wrapper_name {
            fn from(inner: #name) -> Self {
                #wrapper_name { inner }
            }
        }

        #[cfg(target_family = "wasm")]
        impl From<#wrapper_name> for #name {
            fn from(wrapper: #wrapper_name) -> Self {
                wrapper.inner
            }
        }

        #[cfg(target_family = "wasm")]
        impl #wrapper_name {
            pub fn into_inner(self) -> #name {
                self.inner
            }

            pub fn inner_ref(&self) -> &#name {
                &self.inner
            }

            pub fn inner_mut(&mut self) -> &mut #name {
                &mut self.inner
            }
        }
    };

    // For unit structs, skip the From impls and WasmWrappable (no inner field)
    let (from_impls, wasm_wrappable) = if matches!(item.fields, Fields::Unit) {
        (quote! {}, quote! {})
    } else {
        (from_impls, quote! {
            #[cfg(target_family = "wasm")]
            impl flarch::broker::WasmWrappable for #name {
                fn into_js_wrapped(self) -> wasm_bindgen::JsValue {
                    <#wrapper_name as From<#name>>::from(self).into()
                }
            }
        })
    };

    quote! {
        #item

        #wasm_impl
        #from_impls
        #wasm_wrappable
        #ts_section
    }
}

fn gen_named_struct(
    name: &syn::Ident,
    wrapper_name: &syn::Ident,
    name_str: &str,
    vis: &syn::Visibility,
    named: &syn::FieldsNamed,
) -> (TokenStream, TokenStream) {
    let mut getters = Vec::new();
    let mut setters = Vec::new();
    let mut ts_fields = Vec::new();

    for field in &named.named {
        let field_name = field.ident.as_ref().unwrap();
        let field_name_str = field_name.to_string();
        let ty = &field.ty;

        // Skip non-public fields and fields marked with #[serde(skip)]
        if !matches!(field.vis, syn::Visibility::Public(_)) || has_serde_skip(field) {
            continue;
        }

        let ts_ty = rust_type_to_ts(ty);
        ts_fields.push(format!("  {}: {};", field_name_str, ts_ty));

        if is_wasm_native(ty) {
            // Native types can be returned directly
            getters.push(quote! {
                #[wasm_bindgen::prelude::wasm_bindgen(getter)]
                pub fn #field_name(&self) -> #ty {
                    self.inner.#field_name.clone()
                }
            });
            let setter_name = format_ident!("set_{}", field_name);
            setters.push(quote! {
                #[wasm_bindgen::prelude::wasm_bindgen(setter)]
                pub fn #setter_name(&mut self, val: #ty) {
                    self.inner.#field_name = val;
                }
            });
        } else {
            // Complex types go through serde
            let to_js = gen_serde_to_js(quote! { self.inner.#field_name });
            let from_js = gen_serde_from_js(quote! { val }, ty);
            getters.push(quote! {
                #[wasm_bindgen::prelude::wasm_bindgen(getter)]
                pub fn #field_name(&self) -> wasm_bindgen::JsValue {
                    #to_js
                }
            });
            let setter_name = format_ident!("set_{}", field_name);
            setters.push(quote! {
                #[wasm_bindgen::prelude::wasm_bindgen(setter)]
                pub fn #setter_name(&mut self, val: wasm_bindgen::JsValue) -> Result<(), wasm_bindgen::JsValue> {
                    self.inner.#field_name = #from_js?;
                    Ok(())
                }
            });
        }
    }

    let ts_interface = format!(
        "export interface {}Fields {{\n{}\n}}",
        name_str,
        ts_fields.join("\n")
    );

    let fields_ts_type = format!("{}Fields", name_str);

    let wasm = quote! {
        #[cfg(target_family = "wasm")]
        #[wasm_bindgen::prelude::wasm_bindgen(js_name = #name_str)]
        #vis struct #wrapper_name {
            inner: #name,
        }

        #[cfg(target_family = "wasm")]
        #[wasm_bindgen::prelude::wasm_bindgen(js_class = #name_str)]
        impl #wrapper_name {
            #[wasm_bindgen::prelude::wasm_bindgen(constructor)]
            pub fn new(
                #[wasm_bindgen(unchecked_param_type = #fields_ts_type)]
                val: wasm_bindgen::JsValue,
            ) -> Result<#wrapper_name, wasm_bindgen::JsValue> {
                let inner: #name = serde_wasm_bindgen::from_value(val)
                    .map_err(|e| wasm_bindgen::JsValue::from_str(&format!("{}", e)))?;
                Ok(#wrapper_name { inner })
            }

            /// Serialize the entire struct to a JS object.
            #[wasm_bindgen::prelude::wasm_bindgen(js_name = "toJSON", unchecked_return_type = #fields_ts_type)]
            pub fn to_json(&self) -> wasm_bindgen::JsValue {
                serde_wasm_bindgen::to_value(&self.inner).unwrap_or(wasm_bindgen::JsValue::UNDEFINED)
            }

            #(#getters)*
            #(#setters)*
        }
    };

    let ts = quote! {
        #[cfg(target_family = "wasm")]
        #[wasm_bindgen::prelude::wasm_bindgen(typescript_custom_section)]
        const _: &str = #ts_interface;
    };

    (wasm, ts)
}

fn gen_tuple_struct(
    name: &syn::Ident,
    wrapper_name: &syn::Ident,
    name_str: &str,
    vis: &syn::Visibility,
    unnamed: &syn::FieldsUnnamed,
) -> (TokenStream, TokenStream) {
    let field_count = unnamed.unnamed.len();

    if field_count == 1 {
        // Newtype wrapper — provide value getter and constructor
        let ty = &unnamed.unnamed[0].ty;
        let ts_ty = rust_type_to_ts(ty);

        let wasm = if is_wasm_native(ty) {
            quote! {
                #[cfg(target_family = "wasm")]
                #[wasm_bindgen::prelude::wasm_bindgen(js_name = #name_str)]
                #vis struct #wrapper_name {
                    inner: #name,
                }

                #[cfg(target_family = "wasm")]
                #[wasm_bindgen::prelude::wasm_bindgen(js_class = #name_str)]
                impl #wrapper_name {
                    #[wasm_bindgen::prelude::wasm_bindgen(constructor)]
                    pub fn new(val: #ty) -> #wrapper_name {
                        #wrapper_name { inner: #name(val) }
                    }

                    #[wasm_bindgen::prelude::wasm_bindgen(getter)]
                    pub fn value(&self) -> #ty {
                        self.inner.0.clone()
                    }

                    #[wasm_bindgen::prelude::wasm_bindgen(js_name = "toString")]
                    pub fn to_js_string(&self) -> String {
                        format!("{:?}", self.inner.0)
                    }

                    #[wasm_bindgen::prelude::wasm_bindgen(js_name = "toJSON")]
                    pub fn to_json(&self) -> wasm_bindgen::JsValue {
                        serde_wasm_bindgen::to_value(&self.inner).unwrap_or(wasm_bindgen::JsValue::UNDEFINED)
                    }
                }
            }
        } else {
            let to_js = gen_serde_to_js(quote! { self.inner.0 });
            let from_js = gen_serde_from_js(quote! { val }, ty);

            let value_ts_type = format!("{}Value", name_str);
            quote! {
                #[cfg(target_family = "wasm")]
                #[wasm_bindgen::prelude::wasm_bindgen(js_name = #name_str)]
                #vis struct #wrapper_name {
                    inner: #name,
                }

                #[cfg(target_family = "wasm")]
                #[wasm_bindgen::prelude::wasm_bindgen(js_class = #name_str)]
                impl #wrapper_name {
                    #[wasm_bindgen::prelude::wasm_bindgen(constructor)]
                    pub fn new(
                        #[wasm_bindgen(unchecked_param_type = #value_ts_type)]
                        val: wasm_bindgen::JsValue,
                    ) -> Result<#wrapper_name, wasm_bindgen::JsValue> {
                        let inner_val: #ty = #from_js?;
                        Ok(#wrapper_name { inner: #name(inner_val) })
                    }

                    #[wasm_bindgen::prelude::wasm_bindgen(getter, unchecked_return_type = #value_ts_type)]
                    pub fn value(&self) -> wasm_bindgen::JsValue {
                        #to_js
                    }

                    #[wasm_bindgen::prelude::wasm_bindgen(js_name = "toString")]
                    pub fn to_js_string(&self) -> String {
                        let js_val = #to_js;
                        js_val.as_string().unwrap_or_else(|| format!("{:?}", js_val))
                    }

                    #[wasm_bindgen::prelude::wasm_bindgen(js_name = "toJSON", unchecked_return_type = #value_ts_type)]
                    pub fn to_json(&self) -> wasm_bindgen::JsValue {
                        serde_wasm_bindgen::to_value(&self.inner).unwrap_or(wasm_bindgen::JsValue::UNDEFINED)
                    }
                }
            }
        };

        let ts_type = format!("export type {}Value = {};", name_str, ts_ty);
        let ts = quote! {
            #[cfg(target_family = "wasm")]
            #[wasm_bindgen::prelude::wasm_bindgen(typescript_custom_section)]
            const _: &str = #ts_type;
        };

        (wasm, ts)
    } else {
        // Multi-field tuple struct — numbered getters
        let mut getters = Vec::new();
        let mut ts_fields = Vec::new();

        for (i, field) in unnamed.unnamed.iter().enumerate() {
            let ty = &field.ty;
            let ts_ty = rust_type_to_ts(ty);
            let getter_name = format_ident!("field_{}", i);
            let idx = syn::Index::from(i);

            ts_fields.push(ts_ty);

            if is_wasm_native(ty) {
                getters.push(quote! {
                    #[wasm_bindgen::prelude::wasm_bindgen(getter, js_name = #getter_name)]
                    pub fn #getter_name(&self) -> #ty {
                        self.inner.#idx.clone()
                    }
                });
            } else {
                let to_js = gen_serde_to_js(quote! { self.inner.#idx });
                getters.push(quote! {
                    #[wasm_bindgen::prelude::wasm_bindgen(getter, js_name = #getter_name)]
                    pub fn #getter_name(&self) -> wasm_bindgen::JsValue {
                        #to_js
                    }
                });
            }
        }

        let wasm = quote! {
            #[cfg(target_family = "wasm")]
            #[wasm_bindgen::prelude::wasm_bindgen(js_name = #name_str)]
            #vis struct #wrapper_name {
                inner: #name,
            }

            #[cfg(target_family = "wasm")]
            #[wasm_bindgen::prelude::wasm_bindgen(js_class = #name_str)]
            impl #wrapper_name {
                #[wasm_bindgen::prelude::wasm_bindgen(constructor)]
                pub fn new(val: wasm_bindgen::JsValue) -> Result<#wrapper_name, wasm_bindgen::JsValue> {
                    let inner: #name = serde_wasm_bindgen::from_value(val)
                        .map_err(|e| wasm_bindgen::JsValue::from_str(&format!("{}", e)))?;
                    Ok(#wrapper_name { inner })
                }

                #[wasm_bindgen::prelude::wasm_bindgen(js_name = "toJSON")]
                pub fn to_json(&self) -> wasm_bindgen::JsValue {
                    serde_wasm_bindgen::to_value(&self.inner).unwrap_or(wasm_bindgen::JsValue::UNDEFINED)
                }

                #(#getters)*
            }
        };

        let ts_type = format!(
            "export type {}Fields = [{}];",
            name_str,
            ts_fields.join(", ")
        );
        let ts = quote! {
            #[cfg(target_family = "wasm")]
            #[wasm_bindgen::prelude::wasm_bindgen(typescript_custom_section)]
            const _: &str = #ts_type;
        };

        (wasm, ts)
    }
}

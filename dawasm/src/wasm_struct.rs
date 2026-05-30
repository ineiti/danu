use proc_macro2::TokenStream;
use quote::{format_ident, quote};
use syn::{Fields, ItemStruct};

use crate::wasm_common::{
    gen_into_js_wrapped, gen_serde_from_js, is_field_ignored_in_wasm, is_wasm_native,
    rust_type_to_ts, rust_type_to_ts_json,
};

pub fn expand(_attr: TokenStream, item: ItemStruct) -> TokenStream {
    let name = &item.ident;
    let vis = &item.vis;
    let wrapper_name = format_ident!("Wasm{}", name);
    let name_str = name.to_string();

    let (wasm_impl, ts_section) = match &item.fields {
        Fields::Named(named) => gen_named_struct(name, &wrapper_name, &name_str, vis, named),
        Fields::Unnamed(unnamed) => gen_tuple_struct(name, &wrapper_name, &name_str, vis, unnamed),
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
        (
            from_impls,
            quote! {
                #[cfg(target_family = "wasm")]
                impl flarch::broker::WasmWrappable for #name {
                    fn into_js_wrapped(self) -> wasm_bindgen::JsValue {
                        <#wrapper_name as From<#name>>::from(self).into()
                    }
                }
            },
        )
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
    let mut ts_fields_json = Vec::new();
    let mut public_field_names = Vec::new();
    let mut public_field_types = Vec::new();
    let mut ignored_field_names = Vec::new();

    for field in &named.named {
        let field_name = field.ident.as_ref().unwrap();
        let ty = &field.ty;

        if is_field_ignored_in_wasm(field) {
            // Track ignored fields so the constructor can default them
            ignored_field_names.push(field_name.clone());
            continue;
        }

        let field_name_str = field_name.to_string();
        let ts_ty = rust_type_to_ts(ty);
        let ts_ty_json = rust_type_to_ts_json(ty);
        ts_fields.push(format!("  {}: {};", field_name_str, ts_ty));
        ts_fields_json.push(format!("  {}: {};", field_name_str, ts_ty_json));
        public_field_names.push(field_name.clone());
        public_field_types.push(ty.clone());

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
            // Complex types: return wrapper class instances (recursing into
            // containers) instead of plain serde JSON. Annotate with TS types
            // so wasm-bindgen emits the correct type instead of `any`.
            let to_js = gen_into_js_wrapped(quote! { &self.inner.#field_name }, ty);
            let from_js = gen_serde_from_js(quote! { val }, ty);
            let ts_ty = rust_type_to_ts(ty);
            getters.push(quote! {
                #[wasm_bindgen::prelude::wasm_bindgen(getter, unchecked_return_type = #ts_ty)]
                pub fn #field_name(&self) -> wasm_bindgen::JsValue {
                    #to_js
                }
            });
            // wasm-bindgen does not support unchecked_param_type on setter attributes,
            // so we expose a regular method with js_name matching the setter convention.
            let setter_name = format_ident!("set_{}", field_name);
            let setter_js_name = format!("set_{}", field_name_str);
            setters.push(quote! {
                #[wasm_bindgen::prelude::wasm_bindgen(js_name = #setter_js_name)]
                pub fn #setter_name(
                    &mut self,
                    #[wasm_bindgen::prelude::wasm_bindgen(unchecked_param_type = #ts_ty)]
                    val: wasm_bindgen::JsValue,
                ) -> Result<(), wasm_bindgen::JsValue> {
                    self.inner.#field_name = #from_js?;
                    Ok(())
                }
            });
        }
    }

    let ts_interface = format!(
        "export interface {}Fields {{\n{}\n}}\n\nexport interface {}FieldsJSON {{\n{}\n}}",
        name_str,
        ts_fields.join("\n"),
        name_str,
        ts_fields_json.join("\n"),
    );

    let fields_ts_type = format!("{}Fields", name_str);
    let json_ts_type = format!("{}JSON", name_str);
    let json_alias_ts = format!(
        "export type {}JSON = {}FieldsJSON;",
        name_str, name_str
    );

    // If there are ignored (private/skipped) fields, generate a helper struct
    // for deserialization so that those fields are filled with Default::default().
    let constructor = if ignored_field_names.is_empty() {
        // All fields are public — deserialize directly
        quote! {
            #[wasm_bindgen::prelude::wasm_bindgen(constructor)]
            pub fn new(
                #[wasm_bindgen(unchecked_param_type = #fields_ts_type)]
                val: wasm_bindgen::JsValue,
            ) -> Result<#wrapper_name, wasm_bindgen::JsValue> {
                let inner: #name = serde_wasm_bindgen::from_value(val)
                    .map_err(|e| wasm_bindgen::JsValue::from_str(&format!("{}", e)))?;
                Ok(#wrapper_name { inner })
            }
        }
    } else {
        // Some fields are private/ignored — use a helper struct for the public fields
        // and fill ignored fields with Default::default().
        let helper_name = format_ident!("__{}PublicFields", name);
        quote! {
            #[wasm_bindgen::prelude::wasm_bindgen(constructor)]
            pub fn new(
                #[wasm_bindgen(unchecked_param_type = #fields_ts_type)]
                val: wasm_bindgen::JsValue,
            ) -> Result<#wrapper_name, wasm_bindgen::JsValue> {
                #[derive(serde::Deserialize)]
                struct #helper_name {
                    #(pub #public_field_names: #public_field_types,)*
                }
                let partial: #helper_name = serde_wasm_bindgen::from_value(val)
                    .map_err(|e| wasm_bindgen::JsValue::from_str(&format!("{}", e)))?;
                let inner = #name {
                    #(#public_field_names: partial.#public_field_names,)*
                    #(#ignored_field_names: Default::default(),)*
                };
                Ok(#wrapper_name { inner })
            }
        }
    };

    let wasm = quote! {
        #[cfg(target_family = "wasm")]
        #[wasm_bindgen::prelude::wasm_bindgen(js_name = #name_str)]
        #vis struct #wrapper_name {
            inner: #name,
        }

        #[cfg(target_family = "wasm")]
        #[wasm_bindgen::prelude::wasm_bindgen(js_class = #name_str)]
        impl #wrapper_name {
            #constructor

            /// Serialize the entire struct to a JS object.
            #[wasm_bindgen::prelude::wasm_bindgen(js_name = "toJSON", unchecked_return_type = #json_ts_type)]
            pub fn to_json(&self) -> wasm_bindgen::JsValue {
                flarch::broker::serialize_to_json(&self.inner)
            }

            #(#getters)*
            #(#setters)*
        }
    };

    let ts = quote! {
        #[cfg(target_family = "wasm")]
        #[wasm_bindgen::prelude::wasm_bindgen(typescript_custom_section)]
        const _: &str = #ts_interface;

        #[cfg(target_family = "wasm")]
        #[wasm_bindgen::prelude::wasm_bindgen(typescript_custom_section)]
        const _: &str = #json_alias_ts;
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
        let value_ts_type = format!("{}Value", name_str);
        let json_ts_type = format!("{}JSON", name_str);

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

                    #[wasm_bindgen::prelude::wasm_bindgen(js_name = "toJSON", unchecked_return_type = #json_ts_type)]
                    pub fn to_json(&self) -> wasm_bindgen::JsValue {
                        flarch::broker::serialize_to_json(&self.inner)
                    }
                }
            }
        } else {
            let to_js = gen_into_js_wrapped(quote! { &self.inner.0 }, ty);
            let from_js = gen_serde_from_js(quote! { val }, ty);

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
                        let js_val: wasm_bindgen::JsValue = #to_js;
                        js_val.as_string().unwrap_or_else(|| format!("{:?}", js_val))
                    }

                    #[wasm_bindgen::prelude::wasm_bindgen(js_name = "toJSON", unchecked_return_type = #json_ts_type)]
                    pub fn to_json(&self) -> wasm_bindgen::JsValue {
                        flarch::broker::serialize_to_json(&self.inner)
                    }
                }
            }
        };

        let ts_type = format!(
            "export type {}Value = {};\n\nexport type {}JSON = {}Value;",
            name_str, ts_ty, name_str, name_str
        );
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
        let mut ts_fields_json = Vec::new();

        for (i, field) in unnamed.unnamed.iter().enumerate() {
            let ty = &field.ty;
            let ts_ty = rust_type_to_ts(ty);
            let ts_ty_json = rust_type_to_ts_json(ty);
            let getter_name = format_ident!("field_{}", i);
            let idx = syn::Index::from(i);

            ts_fields.push(ts_ty);
            ts_fields_json.push(ts_ty_json);

            if is_wasm_native(ty) {
                getters.push(quote! {
                    #[wasm_bindgen::prelude::wasm_bindgen(getter, js_name = #getter_name)]
                    pub fn #getter_name(&self) -> #ty {
                        self.inner.#idx.clone()
                    }
                });
            } else {
                let to_js = gen_into_js_wrapped(quote! { &self.inner.#idx }, ty);
                getters.push(quote! {
                    #[wasm_bindgen::prelude::wasm_bindgen(getter, js_name = #getter_name)]
                    pub fn #getter_name(&self) -> wasm_bindgen::JsValue {
                        #to_js
                    }
                });
            }
        }

        let json_ts_type = format!("{}JSON", name_str);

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

                #[wasm_bindgen::prelude::wasm_bindgen(js_name = "toJSON", unchecked_return_type = #json_ts_type)]
                pub fn to_json(&self) -> wasm_bindgen::JsValue {
                    flarch::broker::serialize_to_json(&self.inner)
                }

                #(#getters)*
            }
        };

        let ts_type = format!(
            "export type {}Fields = [{}];\n\nexport type {}JSON = [{}];",
            name_str,
            ts_fields.join(", "),
            name_str,
            ts_fields_json.join(", "),
        );
        let ts = quote! {
            #[cfg(target_family = "wasm")]
            #[wasm_bindgen::prelude::wasm_bindgen(typescript_custom_section)]
            const _: &str = #ts_type;
        };

        (wasm, ts)
    }
}

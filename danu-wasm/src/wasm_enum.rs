use proc_macro2::TokenStream;
use quote::{format_ident, quote};
use syn::{Fields, ItemEnum};

use crate::wasm_common::{is_simple_enum, is_wasm_native, variant_value_ts, variant_value_ts_json};

/// `#[wasm_data]` / `#[wasm_data(constructor)]` on an enum. `constructor` gates
/// only the whole-object `new(val)` builder; `.variant`/`.value`/`.enum`,
/// `toJSON`, `fromJSON`, and the per-variant constructors are always emitted.
pub fn expand(constructor: bool, item: ItemEnum) -> TokenStream {
    let name = &item.ident;
    let vis = &item.vis;
    let wrapper_name = format_ident!("Wasm{}", name);
    let name_str = name.to_string();

    if is_simple_enum(&item.variants) {
        gen_simple_enum(name, &wrapper_name, &name_str, vis, &item, constructor)
    } else {
        gen_complex_enum(name, &wrapper_name, &name_str, vis, &item, constructor)
    }
}

/// Simple enum (all unit variants): TS type = "Variant1" | "Variant2" | ...
fn gen_simple_enum(
    name: &syn::Ident,
    wrapper_name: &syn::Ident,
    name_str: &str,
    vis: &syn::Visibility,
    item: &ItemEnum,
    constructor: bool,
) -> TokenStream {
    let variant_names: Vec<String> = item.variants.iter().map(|v| v.ident.to_string()).collect();

    // .variant getter: match arms returning string
    let variant_match_arms: Vec<TokenStream> = item
        .variants
        .iter()
        .map(|v| {
            let vname = &v.ident;
            let vname_str = vname.to_string();
            quote! { #name::#vname => #vname_str.into() }
        })
        .collect();

    // Static constructors
    let static_constructors: Vec<TokenStream> = item
        .variants
        .iter()
        .map(|v| {
            let vname = &v.ident;
            let fn_name = variant_fn_ident(&vname.to_string());
            let vname_str = vname.to_string();
            quote! {
                #[wasm_bindgen::prelude::wasm_bindgen(js_name = #vname_str)]
                pub fn #fn_name() -> #wrapper_name {
                    #wrapper_name { inner: #name::#vname }
                }
            }
        })
        .collect();

    // TS type definition. Emit both `<Name>` and `<Name>JSON` (they're
    // identical for simple enums) so consumers can use the same JSON-form
    // convention everywhere.
    let ts_variants: Vec<String> = variant_names.iter().map(|v| format!("\"{}\"", v)).collect();
    let union_ts = ts_variants.join(" | ");
    let ts_type = format!(
        "export type {} = {};\n\nexport type {}JSON = {};",
        name_str, union_ts, name_str, union_ts
    );
    let variant_ts_type = union_ts.clone();
    let json_ts_type = format!("{}JSON", name_str);

    // `new(val)` is gated behind `(constructor)`. For a simple enum the
    // wrapper-shaped input is identical to the JSON shape (a variant string),
    // so it shares `fromJSON`'s whole-object deserialize.
    let constructor_method = if constructor {
        quote! {
            /// Construct from a string variant name (wrapper-shaped input).
            #[wasm_bindgen::prelude::wasm_bindgen(constructor)]
            pub fn new(
                #[wasm_bindgen(unchecked_param_type = #variant_ts_type)]
                val: wasm_bindgen::JsValue,
            ) -> Result<#wrapper_name, wasm_bindgen::JsValue> {
                let inner: #name = serde_wasm_bindgen::from_value(val)
                    .map_err(|e| wasm_bindgen::JsValue::from_str(&format!("{}", e)))?;
                Ok(#wrapper_name { inner })
            }
        }
    } else {
        quote! {}
    };

    quote! {
        #item

        #[cfg(target_family = "wasm")]
        #[wasm_bindgen::prelude::wasm_bindgen(js_name = #name_str)]
        #vis struct #wrapper_name {
            inner: #name,
        }

        #[cfg(target_family = "wasm")]
        #[wasm_bindgen::prelude::wasm_bindgen(js_class = #name_str)]
        impl #wrapper_name {
            /// Returns the variant name as a string.
            #[wasm_bindgen::prelude::wasm_bindgen(getter, unchecked_return_type = #variant_ts_type)]
            pub fn variant(&self) -> String {
                match &self.inner {
                    #(#variant_match_arms),*
                }
            }

            /// Returns the string representation (same as variant for simple enums).
            #[wasm_bindgen::prelude::wasm_bindgen(getter, js_name = "enum", unchecked_return_type = #variant_ts_type)]
            pub fn enum_val(&self) -> String {
                self.variant()
            }

            /// Serialize to JSON.
            #[wasm_bindgen::prelude::wasm_bindgen(js_name = "toJSON", unchecked_return_type = #json_ts_type)]
            pub fn to_json(&self) -> wasm_bindgen::JsValue {
                danu_arch::broker::serialize_to_json(&self.inner)
            }

            /// Restore from a plain JS variant string (the `toJSON` shape).
            #[wasm_bindgen::prelude::wasm_bindgen(js_name = "fromJSON")]
            pub fn from_json(
                #[wasm_bindgen(unchecked_param_type = #json_ts_type)]
                val: wasm_bindgen::JsValue,
            ) -> Result<#wrapper_name, wasm_bindgen::JsValue> {
                let inner: #name = serde_wasm_bindgen::from_value(val)
                    .map_err(|e| wasm_bindgen::JsValue::from_str(&format!("{}", e)))?;
                Ok(#wrapper_name { inner })
            }

            #constructor_method

            #(#static_constructors)*
        }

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

        #[cfg(target_family = "wasm")]
        impl danu_arch::broker::WasmWrappable for #name {
            fn into_js_wrapped(self) -> wasm_bindgen::JsValue {
                <#wrapper_name as From<#name>>::from(self).into()
            }
        }

        #[cfg(target_family = "wasm")]
        #[wasm_bindgen::prelude::wasm_bindgen(typescript_custom_section)]
        const _: &str = #ts_type;
    }
}

/// Complex enum (at least one variant with fields):
/// TS type = { variant: "A" } | { variant: "B", value: ... } | ...
fn gen_complex_enum(
    name: &syn::Ident,
    wrapper_name: &syn::Ident,
    name_str: &str,
    vis: &syn::Visibility,
    item: &ItemEnum,
    constructor: bool,
) -> TokenStream {
    // .variant getter match arms
    let variant_match_arms: Vec<TokenStream> = item
        .variants
        .iter()
        .map(|v| {
            let vname = &v.ident;
            let vname_str = vname.to_string();
            let pattern = match &v.fields {
                Fields::Unit => quote! { #name::#vname },
                Fields::Unnamed(_) => quote! { #name::#vname(..) },
                Fields::Named(_) => quote! { #name::#vname { .. } },
            };
            quote! { #pattern => #vname_str.into() }
        })
        .collect();

    // .value getter match arms
    let value_match_arms: Vec<TokenStream> = item
        .variants
        .iter()
        .map(|v| {
            let vname = &v.ident;
            match &v.fields {
                Fields::Unit => {
                    quote! { #name::#vname => wasm_bindgen::JsValue::UNDEFINED }
                }
                Fields::Unnamed(unnamed) => {
                    if unnamed.unnamed.len() == 1 {
                        let ty = &unnamed.unnamed[0].ty;
                        if is_wasm_native(ty) {
                            // Native types: serialize via serde (returns JS primitive)
                            quote! {
                                #name::#vname(ref val) => {
                                    serde_wasm_bindgen::to_value(val).unwrap_or(wasm_bindgen::JsValue::UNDEFINED)
                                }
                            }
                        } else {
                            // Non-native: use JsValueWrapper which returns wrapper objects
                            // when available, serde otherwise
                            quote! {
                                #name::#vname(ref val) => {
                                    danu_arch::broker::JsValueWrapper(val.clone()).into_js()
                                }
                            }
                        }
                    } else {
                        // Multi-field tuple: build a JS array, wrapping each element
                        let bindings: Vec<syn::Ident> = (0..unnamed.unnamed.len())
                            .map(|i| format_ident!("f{}", i))
                            .collect();
                        let field_types: Vec<&syn::Type> =
                            unnamed.unnamed.iter().map(|f| &f.ty).collect();
                        let pattern_bindings = bindings.iter().map(|b| quote! { ref #b });
                        let pushes: Vec<TokenStream> = bindings
                            .iter()
                            .zip(field_types.iter())
                            .map(|(b, ty)| {
                                if is_wasm_native(ty) {
                                    quote! {
                                        __arr.push(&serde_wasm_bindgen::to_value(#b)
                                            .unwrap_or(wasm_bindgen::JsValue::UNDEFINED));
                                    }
                                } else {
                                    quote! {
                                        __arr.push(&danu_arch::broker::JsValueWrapper(#b.clone()).into_js());
                                    }
                                }
                            })
                            .collect();
                        quote! {
                            #name::#vname(#(#pattern_bindings),*) => {
                                let __arr = js_sys::Array::new();
                                #(#pushes)*
                                __arr.into()
                            }
                        }
                    }
                }
                Fields::Named(named) => {
                    let field_names: Vec<&syn::Ident> = named
                        .named
                        .iter()
                        .map(|f| f.ident.as_ref().unwrap())
                        .collect();
                    let field_types: Vec<&syn::Type> =
                        named.named.iter().map(|f| &f.ty).collect();
                    let pattern_bindings = field_names.iter().map(|f| quote! { ref #f });
                    let field_sets: Vec<TokenStream> = field_names
                        .iter()
                        .zip(field_types.iter())
                        .map(|(fname, ty)| {
                            if is_wasm_native(ty) {
                                quote! {
                                    let js_field = serde_wasm_bindgen::to_value(#fname)
                                        .unwrap_or(wasm_bindgen::JsValue::UNDEFINED);
                                    js_sys::Reflect::set(&obj, &stringify!(#fname).into(), &js_field).unwrap();
                                }
                            } else {
                                quote! {
                                    let js_field = danu_arch::broker::JsValueWrapper(#fname.clone()).into_js();
                                    js_sys::Reflect::set(&obj, &stringify!(#fname).into(), &js_field).unwrap();
                                }
                            }
                        })
                        .collect();
                    quote! {
                        #name::#vname { #(#pattern_bindings),* } => {
                            let obj = js_sys::Object::new();
                            #(#field_sets)*
                            obj.into()
                        }
                    }
                }
            }
        })
        .collect();

    // .enum getter: builds { variant: "Name", value: ... } manually via js_sys
    let enum_match_arms: Vec<TokenStream> = item
        .variants
        .iter()
        .map(|v| {
            let vname = &v.ident;
            let vname_str = vname.to_string();
            match &v.fields {
                Fields::Unit => {
                    quote! {
                        #name::#vname => {
                            let obj = js_sys::Object::new();
                            js_sys::Reflect::set(&obj, &"variant".into(), &wasm_bindgen::JsValue::from_str(#vname_str)).unwrap();
                            obj.into()
                        }
                    }
                }
                Fields::Unnamed(unnamed) => {
                    if unnamed.unnamed.len() == 1 {
                        let ty = &unnamed.unnamed[0].ty;
                        let value_expr = if is_wasm_native(ty) {
                            quote! { serde_wasm_bindgen::to_value(val).unwrap_or(wasm_bindgen::JsValue::UNDEFINED) }
                        } else {
                            quote! { danu_arch::broker::JsValueWrapper(val.clone()).into_js() }
                        };
                        quote! {
                            #name::#vname(ref val) => {
                                let obj = js_sys::Object::new();
                                js_sys::Reflect::set(&obj, &"variant".into(), &wasm_bindgen::JsValue::from_str(#vname_str)).unwrap();
                                let js_val = #value_expr;
                                js_sys::Reflect::set(&obj, &"value".into(), &js_val).unwrap();
                                obj.into()
                            }
                        }
                    } else {
                        let bindings: Vec<syn::Ident> = (0..unnamed.unnamed.len())
                            .map(|i| format_ident!("f{}", i))
                            .collect();
                        let field_types: Vec<&syn::Type> =
                            unnamed.unnamed.iter().map(|f| &f.ty).collect();
                        let pattern_bindings = bindings.iter().map(|b| quote! { ref #b });
                        let pushes: Vec<TokenStream> = bindings
                            .iter()
                            .zip(field_types.iter())
                            .map(|(b, ty)| {
                                if is_wasm_native(ty) {
                                    quote! {
                                        __arr.push(&serde_wasm_bindgen::to_value(#b)
                                            .unwrap_or(wasm_bindgen::JsValue::UNDEFINED));
                                    }
                                } else {
                                    quote! {
                                        __arr.push(&danu_arch::broker::JsValueWrapper(#b.clone()).into_js());
                                    }
                                }
                            })
                            .collect();
                        quote! {
                            #name::#vname(#(#pattern_bindings),*) => {
                                let obj = js_sys::Object::new();
                                js_sys::Reflect::set(&obj, &"variant".into(), &wasm_bindgen::JsValue::from_str(#vname_str)).unwrap();
                                let __arr = js_sys::Array::new();
                                #(#pushes)*
                                js_sys::Reflect::set(&obj, &"value".into(), &__arr.into()).unwrap();
                                obj.into()
                            }
                        }
                    }
                }
                Fields::Named(named) => {
                    let field_names: Vec<&syn::Ident> = named
                        .named
                        .iter()
                        .map(|f| f.ident.as_ref().unwrap())
                        .collect();
                    let field_types: Vec<&syn::Type> =
                        named.named.iter().map(|f| &f.ty).collect();
                    let pattern_bindings = field_names.iter().map(|f| quote! { ref #f });
                    let field_sets: Vec<TokenStream> = field_names
                        .iter()
                        .zip(field_types.iter())
                        .map(|(fname, ty)| {
                            if is_wasm_native(ty) {
                                quote! {
                                    let js_field = serde_wasm_bindgen::to_value(#fname)
                                        .unwrap_or(wasm_bindgen::JsValue::UNDEFINED);
                                    js_sys::Reflect::set(&value_obj, &stringify!(#fname).into(), &js_field).unwrap();
                                }
                            } else {
                                quote! {
                                    let js_field = danu_arch::broker::JsValueWrapper(#fname.clone()).into_js();
                                    js_sys::Reflect::set(&value_obj, &stringify!(#fname).into(), &js_field).unwrap();
                                }
                            }
                        })
                        .collect();
                    quote! {
                        #name::#vname { #(#pattern_bindings),* } => {
                            let obj = js_sys::Object::new();
                            js_sys::Reflect::set(&obj, &"variant".into(), &wasm_bindgen::JsValue::from_str(#vname_str)).unwrap();
                            let value_obj = js_sys::Object::new();
                            #(#field_sets)*
                            js_sys::Reflect::set(&obj, &"value".into(), &value_obj.into()).unwrap();
                            obj.into()
                        }
                    }
                }
            }
        })
        .collect();

    // Static constructors per variant
    let static_constructors: Vec<TokenStream> = item
        .variants
        .iter()
        .map(|v| {
            let vname = &v.ident;
            let fn_name = variant_fn_ident(&vname.to_string());
            let vname_str = vname.to_string();
            match &v.fields {
                Fields::Unit => {
                    quote! {
                        #[wasm_bindgen::prelude::wasm_bindgen(js_name = #vname_str)]
                        pub fn #fn_name() -> #wrapper_name {
                            #wrapper_name { inner: #name::#vname }
                        }
                    }
                }
                Fields::Unnamed(unnamed) => {
                    if unnamed.unnamed.len() == 1 {
                        let ty = &unnamed.unnamed[0].ty;
                        let ts_val_type = crate::wasm_common::rust_type_to_ts(ty);
                        let from_js = crate::wasm_common::gen_serde_from_js(quote! { val }, ty);
                        quote! {
                            #[wasm_bindgen::prelude::wasm_bindgen(js_name = #vname_str)]
                            pub fn #fn_name(
                                #[wasm_bindgen(unchecked_param_type = #ts_val_type)]
                                val: wasm_bindgen::JsValue,
                            ) -> Result<#wrapper_name, wasm_bindgen::JsValue> {
                                let inner_val: #ty = #from_js?;
                                Ok(#wrapper_name { inner: #name::#vname(inner_val) })
                            }
                        }
                    } else {
                        // Multi-field tuple variant: accept a JsValue (array) and destructure
                        let field_types: Vec<&syn::Type> =
                            unnamed.unnamed.iter().map(|f| &f.ty).collect();
                        let bindings: Vec<syn::Ident> = (0..unnamed.unnamed.len())
                            .map(|i| format_ident!("f{}", i))
                            .collect();
                        let tuple_type = quote! { (#(#field_types),*,) };
                        let types: Vec<String> = unnamed
                            .unnamed
                            .iter()
                            .map(|f| crate::wasm_common::rust_type_to_ts(&f.ty))
                            .collect();
                        let ts_val_type = format!("[{}]", types.join(", "));
                        let from_js = crate::wasm_common::gen_serde_from_js(
                            quote! { val },
                            &syn::parse_quote! { #tuple_type },
                        );
                        quote! {
                            #[wasm_bindgen::prelude::wasm_bindgen(js_name = #vname_str)]
                            pub fn #fn_name(
                                #[wasm_bindgen(unchecked_param_type = #ts_val_type)]
                                val: wasm_bindgen::JsValue,
                            ) -> Result<#wrapper_name, wasm_bindgen::JsValue> {
                                let (#(#bindings),*,): #tuple_type = #from_js?;
                                Ok(#wrapper_name { inner: #name::#vname(#(#bindings),*) })
                            }
                        }
                    }
                }
                Fields::Named(named) => {
                    let fields: Vec<String> = named
                        .named
                        .iter()
                        .map(|f| {
                            let fname = f.ident.as_ref().unwrap().to_string();
                            let fty = crate::wasm_common::rust_type_to_ts(&f.ty);
                            format!("{}: {}", fname, fty)
                        })
                        .collect();
                    let ts_val_type = format!("{{ {} }}", fields.join(", "));
                    // Struct variant: accept a JsValue object, deserialize the whole enum
                    // We build it from the variant fields
                    quote! {
                        #[wasm_bindgen::prelude::wasm_bindgen(js_name = #vname_str)]
                        pub fn #fn_name(
                            #[wasm_bindgen(unchecked_param_type = #ts_val_type)]
                            val: wasm_bindgen::JsValue,
                        ) -> Result<#wrapper_name, wasm_bindgen::JsValue> {
                            // For struct variants, we expect the value object with fields
                            // We'll construct via serde by building the externally-tagged repr
                            let obj = js_sys::Object::new();
                            js_sys::Reflect::set(&obj, &#vname_str.into(), &val).unwrap();
                            let inner: #name = serde_wasm_bindgen::from_value(obj.into())
                                .map_err(|e| wasm_bindgen::JsValue::from_str(&format!("{}", e)))?;
                            Ok(#wrapper_name { inner })
                        }
                    }
                }
            }
        })
        .collect();

    // TS type definition — discriminated union (class-nested form).
    // Nested user-defined types appear as their wrapper classes; pairs with
    // the `.enum` getter for users who want the Rust-enum-faithful view.
    let ts_variants: Vec<String> = item
        .variants
        .iter()
        .map(|v| {
            let vname = v.ident.to_string();
            match variant_value_ts(&v.fields) {
                None => format!("  | {{ variant: \"{}\" }}", vname),
                Some(ts_val) => format!("  | {{ variant: \"{}\", value: {} }}", vname, ts_val),
            }
        })
        .collect();

    // JSON form — every nested user-defined type becomes `<Name>JSON`, giving
    // a fully-unwrapped tree that matches the runtime shape returned by
    // `toJSON()`. Pure data, constructable from JS without instantiating any
    // wrapper class.
    let ts_variants_json: Vec<String> = item
        .variants
        .iter()
        .map(|v| {
            let vname = v.ident.to_string();
            match variant_value_ts_json(&v.fields) {
                None => format!("  | {{ variant: \"{}\" }}", vname),
                Some(ts_val) => format!("  | {{ variant: \"{}\", value: {} }}", vname, ts_val),
            }
        })
        .collect();

    let ts_type = format!(
        "export type {}Enum =\n{};\n\nexport type {}JSON =\n{};",
        name_str,
        ts_variants.join("\n"),
        name_str,
        ts_variants_json.join("\n")
    );

    let enum_ts_type = format!("{}Enum", name_str);
    let enum_json_ts_type = format!("{}JSON", name_str);

    // `.variant` literal union, e.g. `"True" | "Auth" | "Password" | "Threshold"`.
    let variant_ts_type: String = item
        .variants
        .iter()
        .map(|v| format!("\"{}\"", v.ident))
        .collect::<Vec<_>>()
        .join(" | ");

    // `.value` union of per-variant payload types (class-nested form to match
    // `.enum`). Unit variants contribute `undefined`. Deduplicated and joined
    // with ` | ` so common payload shapes collapse.
    let value_ts_type: String = {
        let mut parts: Vec<String> = Vec::new();
        let mut seen_undefined = false;
        for v in &item.variants {
            let part = match variant_value_ts(&v.fields) {
                None => {
                    if seen_undefined {
                        continue;
                    }
                    seen_undefined = true;
                    "undefined".to_string()
                }
                Some(s) => s,
            };
            if !parts.contains(&part) {
                parts.push(part);
            }
        }
        if parts.is_empty() {
            "undefined".into()
        } else {
            parts.join(" | ")
        }
    };

    // `new(val)` is gated behind `(constructor)`. It accepts the wrapper-shaped
    // discriminated union `{ variant, value }` where `value` may be a wasm
    // wrapper instance. We normalize `value` through a `toJSON` probe (mirroring
    // `gen_serde_from_js`'s leniency) before reconstructing the union object for
    // serde. `fromJSON` is the path for already-plain JSON input.
    let constructor_method = if constructor {
        quote! {
            /// Construct from the wrapper-shaped `{ variant, value }` union,
            /// where `value` may be a wasm wrapper instance.
            #[wasm_bindgen::prelude::wasm_bindgen(constructor)]
            pub fn new(
                #[wasm_bindgen(unchecked_param_type = #enum_ts_type)]
                val: wasm_bindgen::JsValue,
            ) -> Result<#wrapper_name, wasm_bindgen::JsValue> {
                // Normalize the wrapper-shaped `{ variant, value }` union into
                // serde's externally-tagged form (`"Variant"` for unit, else
                // `{ "Variant": value }`), probing `value` for a `toJSON`
                // method so wrapper instances are unwrapped to plain JSON.
                let __normalized: wasm_bindgen::JsValue = '__norm: {
                    if !val.is_object() {
                        break '__norm val;
                    }
                    let __variant = js_sys::Reflect::get(
                        &val, &wasm_bindgen::JsValue::from_str("variant"),
                    )?;
                    let __value = js_sys::Reflect::get(
                        &val, &wasm_bindgen::JsValue::from_str("value"),
                    )?;
                    if __value.is_undefined() {
                        // Unit variant: serde wants the bare variant string.
                        break '__norm __variant;
                    }
                    let __value_json: wasm_bindgen::JsValue = '__v: {
                        if __value.is_object() {
                            if let Ok(f) = js_sys::Reflect::get(
                                &__value, &wasm_bindgen::JsValue::from_str("toJSON"),
                            ) {
                                if f.is_function() {
                                    if let Ok(j) = js_sys::Function::from(f).call0(&__value) {
                                        break '__v j;
                                    }
                                }
                            }
                        }
                        __value
                    };
                    let __obj = js_sys::Object::new();
                    js_sys::Reflect::set(&__obj, &__variant, &__value_json)?;
                    __obj.into()
                };
                let inner: #name = serde_wasm_bindgen::from_value(__normalized)
                    .map_err(|e| wasm_bindgen::JsValue::from_str(&format!("{}", e)))?;
                Ok(#wrapper_name { inner })
            }
        }
    } else {
        quote! {}
    };

    quote! {
        #item

        #[cfg(target_family = "wasm")]
        #[wasm_bindgen::prelude::wasm_bindgen(js_name = #name_str)]
        #vis struct #wrapper_name {
            inner: #name,
        }

        #[cfg(target_family = "wasm")]
        #[wasm_bindgen::prelude::wasm_bindgen(js_class = #name_str)]
        impl #wrapper_name {
            /// Returns the variant name as a string.
            #[wasm_bindgen::prelude::wasm_bindgen(getter, unchecked_return_type = #variant_ts_type)]
            pub fn variant(&self) -> String {
                match &self.inner {
                    #(#variant_match_arms),*
                }
            }

            /// Returns the value of the variant (undefined for unit variants).
            #[wasm_bindgen::prelude::wasm_bindgen(getter, unchecked_return_type = #value_ts_type)]
            pub fn value(&self) -> wasm_bindgen::JsValue {
                use danu_arch::broker::IntoJsFallback as _;
                match &self.inner {
                    #(#value_match_arms),*
                }
            }

            /// Returns the full discriminated union object { variant, value }.
            #[wasm_bindgen::prelude::wasm_bindgen(getter, js_name = "enum", unchecked_return_type = #enum_ts_type)]
            pub fn enum_val(&self) -> wasm_bindgen::JsValue {
                use danu_arch::broker::IntoJsFallback as _;
                match &self.inner {
                    #(#enum_match_arms),*
                }
            }

            /// Serialize to JSON (uses serde representation).
            #[wasm_bindgen::prelude::wasm_bindgen(js_name = "toJSON", unchecked_return_type = #enum_json_ts_type)]
            pub fn to_json(&self) -> wasm_bindgen::JsValue {
                danu_arch::broker::serialize_to_json(&self.inner)
            }

            /// Restore from a plain JS object (the `toJSON` / `.enum` JSON shape).
            /// This is the persistence/wire restore path; nested values are
            /// plain objects, never wrapper instances.
            #[wasm_bindgen::prelude::wasm_bindgen(js_name = "fromJSON")]
            pub fn from_json(
                #[wasm_bindgen(unchecked_param_type = #enum_json_ts_type)]
                val: wasm_bindgen::JsValue,
            ) -> Result<#wrapper_name, wasm_bindgen::JsValue> {
                let inner: #name = serde_wasm_bindgen::from_value(val)
                    .map_err(|e| wasm_bindgen::JsValue::from_str(&format!("{}", e)))?;
                Ok(#wrapper_name { inner })
            }

            #constructor_method

            #(#static_constructors)*
        }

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

        #[cfg(target_family = "wasm")]
        impl danu_arch::broker::WasmWrappable for #name {
            fn into_js_wrapped(self) -> wasm_bindgen::JsValue {
                <#wrapper_name as From<#name>>::from(self).into()
            }
        }

        #[cfg(target_family = "wasm")]
        #[wasm_bindgen::prelude::wasm_bindgen(typescript_custom_section)]
        const _: &str = #ts_type;
    }
}

/// Convert PascalCase to snake_case, escaping Rust keywords with `r#` prefix.
fn to_snake_case(s: &str) -> String {
    let mut result = String::new();
    for (i, c) in s.chars().enumerate() {
        if c.is_uppercase() {
            if i > 0 {
                result.push('_');
            }
            result.push(c.to_lowercase().next().unwrap());
        } else {
            result.push(c);
        }
    }
    result
}

/// Create a function-name ident from a variant name, handling Rust keywords.
fn variant_fn_ident(variant_name: &str) -> syn::Ident {
    let snake = to_snake_case(variant_name);
    // Check if it's a Rust keyword
    match snake.as_str() {
        "true" | "false" | "self" | "super" | "crate" | "type" | "fn" | "mod" | "use" | "pub"
        | "let" | "mut" | "ref" | "if" | "else" | "for" | "while" | "loop" | "match" | "return"
        | "break" | "continue" | "as" | "in" | "impl" | "trait" | "struct" | "enum" | "const"
        | "static" | "async" | "await" | "move" | "where" | "extern" | "unsafe" | "dyn"
        | "abstract" | "become" | "box" | "do" | "final" | "macro" | "override" | "priv"
        | "typeof" | "unsized" | "virtual" | "yield" => {
            format_ident!("r#{}", snake)
        }
        _ => format_ident!("{}", snake),
    }
}

use proc_macro2::TokenStream;
use quote::quote;
use syn::parse::{Parse, ParseStream};
use syn::{Fields, Token, Type};

/// Parsed `path = <module::path>` attribute argument used by the
/// `wasm_struct_impl` and `wasm_enum_impl` macros.
pub struct WrapperPathAttr {
    pub path: Option<syn::Path>,
}

impl Parse for WrapperPathAttr {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        if input.is_empty() {
            return Ok(Self { path: None });
        }
        let key: syn::Ident = input.parse()?;
        if key != "path" {
            return Err(syn::Error::new(
                key.span(),
                format!(
                    "unexpected attribute `{}`; only `path = <module::path>` is supported",
                    key
                ),
            ));
        }
        let _: Token![=] = input.parse()?;
        let path: syn::Path = input.parse()?;
        Ok(Self { path: Some(path) })
    }
}

/// Returns true if an enum has only unit variants (no fields on any variant).
pub fn is_simple_enum(
    variants: &syn::punctuated::Punctuated<syn::Variant, syn::Token![,]>,
) -> bool {
    variants.iter().all(|v| matches!(v.fields, Fields::Unit))
}

/// Maps a Rust type to its TypeScript representation string.
pub fn rust_type_to_ts(ty: &Type) -> String {
    match ty {
        Type::Path(tp) => {
            let seg = tp.path.segments.last().unwrap();
            let ident = seg.ident.to_string();
            match ident.as_str() {
                // Primitives
                "String" | "str" => "string".into(),
                "bool" => "boolean".into(),
                "u8" | "u16" | "u32" | "i8" | "i16" | "i32" | "f32" | "f64" | "usize" | "isize" => {
                    "number".into()
                }
                "i64" | "u64" | "i128" | "u128" => "bigint".into(),
                // External types with known mappings
                "U256" => "string".into(),
                "Bytes" => "Uint8Array".into(),
                "BigInt" => "bigint".into(),
                "BigFloat" => "string".into(),
                // Generic containers
                "Vec" => {
                    let inner = first_generic_arg(&seg.arguments);
                    format!("Array<{}>", inner)
                }
                "Option" => {
                    let inner = first_generic_arg(&seg.arguments);
                    format!("{} | null", inner)
                }
                "HashMap" => {
                    let (k, v) = two_generic_args(&seg.arguments);
                    format!("Record<{}, {}>", k, v)
                }
                "Either" => {
                    let (l, r) = two_generic_args(&seg.arguments);
                    format!("{} | {}", l, r)
                }
                "Box" => first_generic_arg(&seg.arguments),
                "WasmReadableStream" => {
                    let inner = first_generic_arg(&seg.arguments);
                    format!("ReadableStream<{}>", inner)
                }
                // Any other type name — assume it has its own TS definition
                other => other.to_string(),
            }
        }
        Type::Tuple(tt) => {
            if tt.elems.is_empty() {
                "void".into()
            } else {
                let inner: Vec<String> = tt.elems.iter().map(rust_type_to_ts).collect();
                format!("[{}]", inner.join(", "))
            }
        }
        Type::Reference(r) => rust_type_to_ts(&r.elem),
        _ => "any".into(),
    }
}

fn first_generic_arg(args: &syn::PathArguments) -> String {
    match args {
        syn::PathArguments::AngleBracketed(ab) => {
            for arg in &ab.args {
                if let syn::GenericArgument::Type(ty) = arg {
                    return rust_type_to_ts(ty);
                }
            }
            "any".into()
        }
        _ => "any".into(),
    }
}

fn two_generic_args(args: &syn::PathArguments) -> (String, String) {
    match args {
        syn::PathArguments::AngleBracketed(ab) => {
            let types: Vec<String> = ab
                .args
                .iter()
                .filter_map(|arg| {
                    if let syn::GenericArgument::Type(ty) = arg {
                        Some(rust_type_to_ts(ty))
                    } else {
                        None
                    }
                })
                .collect();
            if types.len() >= 2 {
                (types[0].clone(), types[1].clone())
            } else {
                ("any".into(), "any".into())
            }
        }
        _ => ("any".into(), "any".into()),
    }
}

/// Generate code to convert a Rust expression to JsValue via serde_wasm_bindgen.
pub fn gen_serde_to_js(expr: TokenStream) -> TokenStream {
    quote! {
        serde_wasm_bindgen::to_value(&#expr).unwrap_or(wasm_bindgen::JsValue::UNDEFINED)
    }
}

/// Generate code to convert a JsValue to a Rust type via serde_wasm_bindgen.
///
/// If the incoming JsValue is a wasm_bindgen wrapper object (i.e. it has a
/// `toJSON()` method), the method is called first to obtain a serde-compatible
/// plain JS value before deserialization.  This allows callers to pass wrapper
/// class instances (e.g. `WasmActorID`) wherever the macro-generated code
/// expects a serde-deserializable value.
pub fn gen_serde_from_js(expr: TokenStream, ty: &Type) -> TokenStream {
    quote! {
        {
            let __raw = #expr;
            let __serde_ready: wasm_bindgen::JsValue = '__from_js: {
                if __raw.is_object() {
                    if let Ok(f) = js_sys::Reflect::get(
                        &__raw,
                        &wasm_bindgen::JsValue::from_str("toJSON"),
                    ) {
                        if f.is_function() {
                            if let Ok(json_val) = js_sys::Function::from(f).call0(&__raw) {
                                break '__from_js json_val;
                            }
                        }
                    }
                }
                __raw
            };
            serde_wasm_bindgen::from_value::<#ty>(__serde_ready)
                .map_err(|e| wasm_bindgen::JsValue::from_str(&format!("{}", e)))
        }
    }
}

/// Returns true if a field should be ignored in the WASM interface:
/// private fields (non-public visibility) or fields marked with `#[serde(skip)]`.
pub fn is_field_ignored_in_wasm(field: &syn::Field) -> bool {
    !matches!(field.vis, syn::Visibility::Public(_)) || has_serde_skip(field)
}

/// Returns true if a field has `#[serde(skip)]` or `#[serde(skip_serializing)]`
/// or `#[serde(skip_deserializing)]` attribute.
pub fn has_serde_skip(field: &syn::Field) -> bool {
    field.attrs.iter().any(|attr| {
        if !attr.path().is_ident("serde") {
            return false;
        }
        let mut found = false;
        let _ = attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("skip")
                || meta.path.is_ident("skip_serializing")
                || meta.path.is_ident("skip_deserializing")
            {
                found = true;
            }
            Ok(())
        });
        found
    })
}

/// If the type is `WasmReadableStream<T>`, return the inner type `T`.
pub fn unwrap_wasm_readable_stream(ty: &Type) -> Option<&Type> {
    if let Type::Path(tp) = ty {
        let seg = tp.path.segments.last()?;
        if seg.ident == "WasmReadableStream" {
            if let syn::PathArguments::AngleBracketed(ab) = &seg.arguments {
                for arg in &ab.args {
                    if let syn::GenericArgument::Type(inner) = arg {
                        return Some(inner);
                    }
                }
            }
        }
    }
    None
}

/// If the type is `Result<T, JsValue>` or `Result<T, wasm_bindgen::JsValue>`,
/// return the inner ok type `T`. Returns `None` for any other type.
pub fn unwrap_result_js_value(ty: &Type) -> Option<&Type> {
    if let Type::Path(tp) = ty {
        let seg = tp.path.segments.last()?;
        if seg.ident == "Result" {
            if let syn::PathArguments::AngleBracketed(ab) = &seg.arguments {
                let args: Vec<_> = ab.args.iter().collect();
                if args.len() == 2 {
                    // Check err type is JsValue
                    if let syn::GenericArgument::Type(err_ty) = &args[1] {
                        let is_js_value = if let Type::Path(ep) = err_ty {
                            ep.path
                                .segments
                                .last()
                                .map(|s| s.ident == "JsValue")
                                .unwrap_or(false)
                        } else {
                            false
                        };
                        if is_js_value {
                            if let syn::GenericArgument::Type(ok_ty) = &args[0] {
                                return Some(ok_ty);
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

/// Returns true if the Rust type can be passed directly through wasm_bindgen
/// without serde round-tripping.
pub fn is_wasm_native(ty: &Type) -> bool {
    match ty {
        Type::Path(tp) => {
            let ident = tp.path.segments.last().unwrap().ident.to_string();
            matches!(
                ident.as_str(),
                "String"
                    | "str"
                    | "bool"
                    | "u8"
                    | "u16"
                    | "u32"
                    | "i8"
                    | "i16"
                    | "i32"
                    | "f32"
                    | "f64"
                    | "usize"
                    | "isize"
            )
        }
        _ => false,
    }
}

/// Generate the TS type string for an enum variant's value.
/// Returns None for unit variants.
pub fn variant_value_ts(fields: &Fields) -> Option<String> {
    match fields {
        Fields::Unit => None,
        Fields::Unnamed(unnamed) => {
            if unnamed.unnamed.len() == 1 {
                Some(rust_type_to_ts(&unnamed.unnamed[0].ty))
            } else {
                let types: Vec<String> = unnamed
                    .unnamed
                    .iter()
                    .map(|f| rust_type_to_ts(&f.ty))
                    .collect();
                Some(format!("[{}]", types.join(", ")))
            }
        }
        Fields::Named(named) => {
            let fields: Vec<String> = named
                .named
                .iter()
                .map(|f| {
                    let name = f.ident.as_ref().unwrap().to_string();
                    let ts_ty = rust_type_to_ts(&f.ty);
                    format!("{}: {}", name, ts_ty)
                })
                .collect();
            Some(format!("{{ {} }}", fields.join(", ")))
        }
    }
}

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

/// Returns true if the attribute token stream contains a bare `flag` ident,
/// e.g. `#[wasm_data(constructor)]`.
pub fn attr_has_flag(attr: &TokenStream, flag: &str) -> bool {
    attr.clone()
        .into_iter()
        .any(|tt| matches!(tt, proc_macro2::TokenTree::Ident(ref id) if *id == flag))
}

/// Returns true if any `#[derive(...)]` attribute on the item lists `name`
/// (matched on the last path segment, so both `Serialize` and
/// `serde::Serialize` match `"Serialize"`).
pub fn has_derive(attrs: &[syn::Attribute], name: &str) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("derive") {
            return false;
        }
        let mut found = false;
        let _ = attr.parse_nested_meta(|meta| {
            if meta
                .path
                .segments
                .last()
                .map(|s| s.ident == name)
                .unwrap_or(false)
            {
                found = true;
            }
            Ok(())
        });
        found
    })
}

/// Returns true if an enum has only unit variants (no fields on any variant).
pub fn is_simple_enum(
    variants: &syn::punctuated::Punctuated<syn::Variant, syn::Token![,]>,
) -> bool {
    variants.iter().all(|v| matches!(v.fields, Fields::Unit))
}

/// Maps a Rust type to its TypeScript representation string.
pub fn rust_type_to_ts(ty: &Type) -> String {
    rust_type_to_ts_inner(ty, /* json */ false)
}

/// JSON-form variant of [`rust_type_to_ts`]: nested user-defined types are
/// renamed to `<Name>JSON`, matching the alias that the macros emit for each
/// wrapper. Used to type `toJSON()` return values so the resulting TS tree is
/// fully unwrapped (no wrapper-class references inside).
pub fn rust_type_to_ts_json(ty: &Type) -> String {
    rust_type_to_ts_inner(ty, /* json */ true)
}

fn rust_type_to_ts_inner(ty: &Type, json: bool) -> String {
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
                    let inner = first_generic_arg_inner(&seg.arguments, json);
                    format!("Array<{}>", inner)
                }
                "Option" => {
                    let inner = first_generic_arg_inner(&seg.arguments, json);
                    format!("{} | null", inner)
                }
                "HashMap" | "BTreeMap" => {
                    let (k_ts, v_ts) = match two_generic_types(&seg.arguments) {
                        Some((k_ty, v_ty)) => (map_key_ts(k_ty), rust_type_to_ts_inner(v_ty, json)),
                        None => ("any".into(), "any".into()),
                    };
                    format!("Map<{}, {}>", k_ts, v_ts)
                }
                "Either" => {
                    let (l, r) = two_generic_args_inner(&seg.arguments, json);
                    format!("{} | {}", l, r)
                }
                "Box" => first_generic_arg_inner(&seg.arguments, json),
                "WasmReadableStream" => {
                    let inner = first_generic_arg_inner(&seg.arguments, json);
                    format!("ReadableStream<{}>", inner)
                }
                "WasmSignal" => {
                    let inner = first_generic_arg_inner(&seg.arguments, json);
                    format!(
                        "import(\"@preact/signals-core\").Signal<{} | undefined>",
                        inner
                    )
                }
                // Any other type name — assume it has its own TS definition.
                // In JSON mode, append "JSON" so we reference the unwrapped alias
                // emitted by the macro for that type.
                other => {
                    if json {
                        format!("{}JSON", other)
                    } else {
                        other.to_string()
                    }
                }
            }
        }
        Type::Tuple(tt) => {
            if tt.elems.is_empty() {
                "void".into()
            } else {
                let inner: Vec<String> = tt
                    .elems
                    .iter()
                    .map(|t| rust_type_to_ts_inner(t, json))
                    .collect();
                format!("[{}]", inner.join(", "))
            }
        }
        Type::Reference(r) => rust_type_to_ts_inner(&r.elem, json),
        _ => "any".into(),
    }
}

fn first_generic_arg_inner(args: &syn::PathArguments, json: bool) -> String {
    match args {
        syn::PathArguments::AngleBracketed(ab) => {
            for arg in &ab.args {
                if let syn::GenericArgument::Type(ty) = arg {
                    return rust_type_to_ts_inner(ty, json);
                }
            }
            "any".into()
        }
        _ => "any".into(),
    }
}

/// TS type for a map key. Primitives pass through; everything else becomes
/// `<Name>Value` — matching the alias the macro emits for newtype wrappers
/// (e.g. `NodeID(U256)` → `NodeIDValue = string`). Non-newtype structs don't
/// produce that alias, so using one as a key will surface as a TS error,
/// which is the desired signal: structs aren't usable as JS Map keys.
fn map_key_ts(ty: &Type) -> String {
    if let Type::Path(tp) = ty {
        let ident = tp.path.segments.last().unwrap().ident.to_string();
        match ident.as_str() {
            "String" | "str" => return "string".into(),
            "bool" => return "boolean".into(),
            "u8" | "u16" | "u32" | "i8" | "i16" | "i32" | "f32" | "f64" | "usize" | "isize" => {
                return "number".into();
            }
            "i64" | "u64" | "i128" | "u128" => return "bigint".into(),
            "U256" | "BigFloat" => return "string".into(),
            "BigInt" => return "bigint".into(),
            other => return format!("{}Value", other),
        }
    }
    "any".into()
}

fn two_generic_args_inner(args: &syn::PathArguments, json: bool) -> (String, String) {
    match args {
        syn::PathArguments::AngleBracketed(ab) => {
            let types: Vec<String> = ab
                .args
                .iter()
                .filter_map(|arg| {
                    if let syn::GenericArgument::Type(ty) = arg {
                        Some(rust_type_to_ts_inner(ty, json))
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

/// Generate code to convert a Rust expression of type `ty` to a `JsValue`,
/// preferring wasm_bindgen wrapper class instances over plain serde JSON for
/// types that have a wrapper. Recurses into container types (`Vec`, `HashMap`,
/// `Option`, `Either`, `Box`, tuples) so the inner elements are also wrapped.
///
/// `expr` must evaluate to a value of type `&ty` (i.e. a reference). The
/// generated code will clone owned copies as needed before handing values to
/// `JsValueWrapper`.
pub fn gen_into_js_wrapped(expr: TokenStream, ty: &Type) -> TokenStream {
    // wasm-native primitives and known external types — go straight through serde.
    if is_wasm_native(ty) || is_external_serde_type(ty) {
        return quote! {
            serde_wasm_bindgen::to_value(#expr).unwrap_or(wasm_bindgen::JsValue::UNDEFINED)
        };
    }

    // Container types: recurse on the element type.
    if let Type::Path(tp) = ty {
        let seg = tp.path.segments.last().unwrap();
        let ident = seg.ident.to_string();
        match ident.as_str() {
            "Vec" => {
                if let Some(inner) = first_generic_type(&seg.arguments) {
                    let inner_wrapped = gen_into_js_wrapped(quote! { __item }, inner);
                    return quote! {
                        {
                            let __vec = #expr;
                            let __arr = js_sys::Array::new();
                            for __item in __vec.iter() {
                                __arr.push(&#inner_wrapped);
                            }
                            __arr.into()
                        }
                    };
                }
            }
            "HashMap" | "BTreeMap" => {
                if let Some((k_ty, v_ty)) = two_generic_types(&seg.arguments) {
                    let val_wrapped = gen_into_js_wrapped(quote! { __v }, v_ty);
                    let key_expr = gen_map_key_to_js(quote! { __k }, k_ty);
                    return quote! {
                        {
                            let __map = #expr;
                            let __jsmap = js_sys::Map::new();
                            for (__k, __v) in __map.iter() {
                                let __kv = #key_expr;
                                let __vv = #val_wrapped;
                                __jsmap.set(&__kv, &__vv);
                            }
                            __jsmap.into()
                        }
                    };
                }
            }
            "Option" => {
                if let Some(inner) = first_generic_type(&seg.arguments) {
                    let inner_wrapped = gen_into_js_wrapped(quote! { __val }, inner);
                    return quote! {
                        {
                            let __opt = #expr;
                            match __opt.as_ref() {
                                Some(__val) => #inner_wrapped,
                                None => wasm_bindgen::JsValue::NULL,
                            }
                        }
                    };
                }
            }
            "Box" => {
                if let Some(inner) = first_generic_type(&seg.arguments) {
                    let inner_wrapped = gen_into_js_wrapped(quote! { __inner }, inner);
                    return quote! {
                        {
                            let __boxed = #expr;
                            let __inner = &**__boxed;
                            #inner_wrapped
                        }
                    };
                }
            }
            "Either" => {
                if let Some((l_ty, r_ty)) = two_generic_types(&seg.arguments) {
                    let l_wrapped = gen_into_js_wrapped(quote! { __l }, l_ty);
                    let r_wrapped = gen_into_js_wrapped(quote! { __r }, r_ty);
                    return quote! {
                        {
                            let __either = #expr;
                            match __either {
                                either::Either::Left(__l) => #l_wrapped,
                                either::Either::Right(__r) => #r_wrapped,
                            }
                        }
                    };
                }
            }
            _ => {}
        }
    }

    // Tuple types: build an array, wrap each element.
    if let Type::Tuple(tt) = ty {
        if tt.elems.is_empty() {
            return quote! { wasm_bindgen::JsValue::UNDEFINED };
        }
        let pieces: Vec<TokenStream> = tt
            .elems
            .iter()
            .enumerate()
            .map(|(i, elem_ty)| {
                let idx = syn::Index::from(i);
                let elem_wrapped = gen_into_js_wrapped(quote! { (&__tup.#idx) }, elem_ty);
                quote! { __arr.push(&#elem_wrapped); }
            })
            .collect();
        return quote! {
            {
                let __tup = #expr;
                let __arr = js_sys::Array::new();
                #(#pieces)*
                __arr.into()
            }
        };
    }

    // Default: assume the type has a wasm wrapper class. Use JsValueWrapper,
    // which dispatches to the wrapper when available and falls back to serde
    // otherwise (so unknown external types still work).
    quote! {
        {
            use danu_arch::broker::IntoJsFallback as _;
            danu_arch::broker::JsValueWrapper(::std::clone::Clone::clone(#expr)).into_js()
        }
    }
}

/// Generate code to convert a map key reference to a JsValue suitable for use
/// as a JS `Map` key. Primitives (numbers, strings) pass through as their
/// native JS types so equality works via SameValueZero. Newtype wrappers
/// (e.g. `NodeID(U256)`) serde-serialize to their inner primitive value
/// (e.g. a string), so two distinct `NodeID` instances with the same id
/// resolve to the same Map key.
fn gen_map_key_to_js(expr: TokenStream, ty: &Type) -> TokenStream {
    if let Type::Path(tp) = ty {
        let ident = tp.path.segments.last().unwrap().ident.to_string();
        match ident.as_str() {
            "String" => return quote! { wasm_bindgen::JsValue::from_str(#expr) },
            "u8" | "u16" | "u32" | "i8" | "i16" | "i32" | "f32" | "f64" | "usize" | "isize" => {
                return quote! { wasm_bindgen::JsValue::from_f64(*#expr as f64) };
            }
            _ => {}
        }
    }
    // Fallback: serde-serialize the key to a JS value.
    quote! {
        serde_wasm_bindgen::to_value(#expr).unwrap_or(wasm_bindgen::JsValue::UNDEFINED)
    }
}

/// Returns the inner type for a generic with one type argument (e.g. `Vec<T>`).
fn first_generic_type(args: &syn::PathArguments) -> Option<&Type> {
    if let syn::PathArguments::AngleBracketed(ab) = args {
        for arg in &ab.args {
            if let syn::GenericArgument::Type(ty) = arg {
                return Some(ty);
            }
        }
    }
    None
}

/// Returns the two inner types for a generic with two type arguments
/// (e.g. `HashMap<K, V>`).
fn two_generic_types(args: &syn::PathArguments) -> Option<(&Type, &Type)> {
    if let syn::PathArguments::AngleBracketed(ab) = args {
        let types: Vec<&Type> = ab
            .args
            .iter()
            .filter_map(|arg| {
                if let syn::GenericArgument::Type(ty) = arg {
                    Some(ty)
                } else {
                    None
                }
            })
            .collect();
        if types.len() >= 2 {
            return Some((types[0], types[1]));
        }
    }
    None
}

/// Types that don't have a wasm-bindgen wrapper class but are known to
/// serialize cleanly via serde (numeric/binary externals). These are returned
/// as plain JS values rather than going through `JsValueWrapper`.
fn is_external_serde_type(ty: &Type) -> bool {
    if let Type::Path(tp) = ty {
        let ident = tp.path.segments.last().unwrap().ident.to_string();
        matches!(
            ident.as_str(),
            "U256" | "Bytes" | "BigInt" | "BigFloat" | "i64" | "u64" | "i128" | "u128"
        )
    } else {
        false
    }
}

/// Generate code to convert a JsValue to a Rust type via serde_wasm_bindgen.
///
/// If the incoming JsValue is a wasm_bindgen wrapper object (i.e. it has a
/// `toJSON()` method), the method is called first to obtain a serde-compatible
/// plain JS value before deserialization.  This allows callers to pass wrapper
/// class instances (e.g. `WasmAuthID`) wherever the macro-generated code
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

/// Returns true if a field has `#[serde(skip)]` / `#[serde(skip_serializing)]`
/// / `#[serde(skip_deserializing)]`, including when wrapped in a
/// `#[cfg_attr(<cond>, serde(skip))]` (so a wasm-gated skip still suppresses the
/// field's getter/setter and constructor handling).
pub fn has_serde_skip(field: &syn::Field) -> bool {
    field.attrs.iter().any(|attr| {
        if attr.path().is_ident("serde") {
            return serde_meta_has_skip(&attr.meta);
        }
        // `#[cfg_attr(<cond>, serde(skip), ...)]`: the predicate after the
        // condition may itself be a `serde(skip*)`. The `<cond>` part defeats
        // `parse_nested_meta` (it can carry name-value pairs), so match the
        // attribute's token stream textually for a `serde` … `skip` sequence.
        if attr.path().is_ident("cfg_attr") {
            return cfg_attr_has_serde_skip(&attr.meta);
        }
        false
    })
}

/// Match a `#[cfg_attr(<cond>, serde(skip...))]` attribute's tokens for a
/// `serde` ident directly followed by a parenthesised group that contains a
/// `skip` / `skip_serializing` / `skip_deserializing` ident.
fn cfg_attr_has_serde_skip(meta: &syn::Meta) -> bool {
    use proc_macro2::TokenTree;
    let syn::Meta::List(list) = meta else {
        return false;
    };
    let mut prev_was_serde = false;
    for tt in list.tokens.clone() {
        match tt {
            TokenTree::Ident(id) => {
                prev_was_serde = id == "serde";
            }
            TokenTree::Group(g) if prev_was_serde => {
                for inner in g.stream() {
                    if let TokenTree::Ident(id) = inner {
                        if id == "skip" || id == "skip_serializing" || id == "skip_deserializing" {
                            return true;
                        }
                    }
                }
                prev_was_serde = false;
            }
            _ => prev_was_serde = false,
        }
    }
    false
}

/// Probe a parsed `#[serde(...)]` meta for a `skip` / `skip_serializing` /
/// `skip_deserializing` entry.
fn serde_meta_has_skip(meta: &syn::Meta) -> bool {
    let mut found = false;
    if let syn::Meta::List(list) = meta {
        let _ = list.parse_nested_meta(|nested| {
            if nested.path.is_ident("skip")
                || nested.path.is_ident("skip_serializing")
                || nested.path.is_ident("skip_deserializing")
            {
                found = true;
            }
            Ok(())
        });
    }
    found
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

/// If the type is `WasmSignal<T>`, return the inner type `T`.
pub fn unwrap_wasm_signal(ty: &Type) -> Option<&Type> {
    if let Type::Path(tp) = ty {
        let seg = tp.path.segments.last()?;
        if seg.ident == "WasmSignal" {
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

/// If the type is `Option<T>`, return the inner type `T`. Returns `None` for
/// any other type.
pub fn unwrap_option(ty: &Type) -> Option<&Type> {
    if let Type::Path(tp) = ty {
        let seg = tp.path.segments.last()?;
        if seg.ident == "Option" {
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

/// If the type is `Result<T, E>` (with either one or two generic args — the
/// single-arg form covers crate-local `Result<T>` aliases), return the inner
/// ok type `T`. Returns `None` for any other type.
///
/// The Err type is intentionally not inspected: error propagation in the
/// generated wrapper relies on `E: Into<wasm_bindgen::JsValue>`, which is the
/// caller's responsibility to provide.
pub fn unwrap_result(ty: &Type) -> Option<&Type> {
    if let Type::Path(tp) = ty {
        let seg = tp.path.segments.last()?;
        if seg.ident == "Result" {
            if let syn::PathArguments::AngleBracketed(ab) = &seg.arguments {
                for arg in &ab.args {
                    if let syn::GenericArgument::Type(ok_ty) = arg {
                        return Some(ok_ty);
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
    variant_value_ts_with(fields, rust_type_to_ts)
}

/// JSON-form analogue of [`variant_value_ts`]: every nested user-defined type
/// becomes `<Name>JSON` so the resulting TS type describes the fully-unwrapped
/// runtime shape returned by `toJSON()`.
pub fn variant_value_ts_json(fields: &Fields) -> Option<String> {
    variant_value_ts_with(fields, rust_type_to_ts_json)
}

fn variant_value_ts_with(fields: &Fields, conv: fn(&Type) -> String) -> Option<String> {
    match fields {
        Fields::Unit => None,
        Fields::Unnamed(unnamed) => {
            if unnamed.unnamed.len() == 1 {
                Some(conv(&unnamed.unnamed[0].ty))
            } else {
                let types: Vec<String> = unnamed.unnamed.iter().map(|f| conv(&f.ty)).collect();
                Some(format!("[{}]", types.join(", ")))
            }
        }
        Fields::Named(named) => {
            let fields: Vec<String> = named
                .named
                .iter()
                .map(|f| {
                    let name = f.ident.as_ref().unwrap().to_string();
                    let ts_ty = conv(&f.ty);
                    format!("{}: {}", name, ts_ty)
                })
                .collect();
            Some(format!("{{ {} }}", fields.join(", ")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use syn::parse_quote;

    #[test]
    fn primitive_and_container_ts_unchanged_in_json_mode() {
        let ty: Type = parse_quote!(String);
        assert_eq!(rust_type_to_ts(&ty), "string");
        assert_eq!(rust_type_to_ts_json(&ty), "string");

        let ty: Type = parse_quote!(Vec<u32>);
        assert_eq!(rust_type_to_ts(&ty), "Array<number>");
        assert_eq!(rust_type_to_ts_json(&ty), "Array<number>");

        let ty: Type = parse_quote!(Option<U256>);
        assert_eq!(rust_type_to_ts(&ty), "string | null");
        assert_eq!(rust_type_to_ts_json(&ty), "string | null");
    }

    #[test]
    fn user_defined_types_pick_up_json_suffix() {
        let ty: Type = parse_quote!(AuthCondition);
        assert_eq!(rust_type_to_ts(&ty), "AuthCondition");
        assert_eq!(rust_type_to_ts_json(&ty), "AuthConditionJSON");

        // Recursion through containers.
        let ty: Type = parse_quote!(Vec<AuthCondition>);
        assert_eq!(rust_type_to_ts(&ty), "Array<AuthCondition>");
        assert_eq!(rust_type_to_ts_json(&ty), "Array<AuthConditionJSON>");

        // Tuple recursion: every user-defined slot becomes the JSON form.
        let ty: Type = parse_quote!((u32, AuthID));
        assert_eq!(rust_type_to_ts(&ty), "[number, AuthID]");
        assert_eq!(rust_type_to_ts_json(&ty), "[number, AuthIDJSON]");
    }

    #[test]
    fn variant_value_ts_json_renames_nested_types() {
        let unnamed: syn::FieldsUnnamed = parse_quote!((AuthID));
        let f = Fields::Unnamed(unnamed);
        assert_eq!(variant_value_ts(&f).as_deref(), Some("AuthID"));
        assert_eq!(variant_value_ts_json(&f).as_deref(), Some("AuthIDJSON"));

        let unnamed: syn::FieldsUnnamed = parse_quote!((u32, Vec<AuthCondition>));
        let f = Fields::Unnamed(unnamed);
        assert_eq!(
            variant_value_ts(&f).as_deref(),
            Some("[number, Array<AuthCondition>]"),
        );
        assert_eq!(
            variant_value_ts_json(&f).as_deref(),
            Some("[number, Array<AuthConditionJSON>]"),
        );
    }
}

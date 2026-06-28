//! No-wasm empty structs and implementations for running tests on part of the
//! wasm-code.

use crate::broker::{Broker, Message, Translate};

pub trait WasmWrappable: Sized {
    fn into_js_wrapped(self) -> String;
}

pub struct JsValueWrapper<T>(pub T);

impl<T: WasmWrappable> JsValueWrapper<T> {
    pub fn into_js(self) -> String {
        todo!()
    }
}

impl<T> WasmWrappable for T {
    fn into_js_wrapped(self) -> String {
        todo!()
    }
}

pub trait IntoJsFallback {
    fn into_js(self) -> String;
}

impl<T: serde::Serialize> IntoJsFallback for JsValueWrapper<T> {
    fn into_js(self) -> String {
        todo!()
    }
}

pub fn serialize_to_json<T: serde::Serialize>(_value: &T) -> String {
    todo!()
}

pub struct WasmReadableStream<T> {
    _marker: std::marker::PhantomData<T>,
}

impl<T> From<String> for WasmReadableStream<T> {
    fn from(_s: String) -> WasmReadableStream<T> {
        todo!()
    }
}

pub struct WasmSignal<T> {
    _marker: std::marker::PhantomData<T>,
}

impl<W: 'static> WasmSignal<W> {
    pub fn from_watch<T: 'static>(
        _rx: tokio::sync::watch::Receiver<T>,
        _translate: impl Fn(&T) -> Option<W> + 'static,
    ) -> Self {
        todo!()
    }
}

impl<I: 'static + Message, O: 'static + Message> Broker<I, O> {
    pub async fn get_async_iterable_out_translate<W>(
        &mut self,
        _translate: Translate<O, W>,
    ) -> anyhow::Result<(String, usize)> {
        todo!()
    }

    pub async fn get_async_iterable_out(&mut self) -> anyhow::Result<(String, usize)>
    where
        O: WasmWrappable,
    {
        todo!()
    }

    pub async fn get_async_iterable_out_translate_wrapped<W: WasmWrappable + 'static>(
        &mut self,
        _translate: Translate<O, W>,
    ) -> anyhow::Result<(String, usize)> {
        todo!()
    }

    pub async fn get_async_iterable_in_translate<W>(
        &mut self,
        _translate: Translate<I, W>,
    ) -> anyhow::Result<(String, usize)> {
        todo!()
    }

    pub async fn get_async_iterable_in(&mut self) -> anyhow::Result<(String, usize)>
    where
        I: WasmWrappable + 'static,
    {
        todo!()
    }

    pub async fn get_async_iterable_in_translate_wrapped<W: WasmWrappable + 'static>(
        &mut self,
        _translate: Translate<I, W>,
    ) -> anyhow::Result<(String, usize)> {
        todo!()
    }

    pub async fn get_signal_out_translate<W>(
        &mut self,
        _translate: Translate<O, W>,
    ) -> anyhow::Result<(WasmSignal<W>, usize)> {
        todo!()
    }

    pub async fn get_signal_out(&mut self) -> anyhow::Result<(WasmSignal<O>, usize)>
    where
        O: WasmWrappable + 'static,
    {
        todo!()
    }

    pub async fn get_signal_out_translate_wrapped<W: WasmWrappable + 'static>(
        &mut self,
        _translate: Translate<O, W>,
    ) -> anyhow::Result<(WasmSignal<W>, usize)> {
        todo!()
    }

    pub async fn get_signal_in_translate<W>(
        &mut self,
        _translate: Translate<I, W>,
    ) -> anyhow::Result<(WasmSignal<W>, usize)> {
        todo!()
    }

    pub async fn get_signal_in(&mut self) -> anyhow::Result<(WasmSignal<I>, usize)>
    where
        I: WasmWrappable + 'static,
    {
        todo!()
    }

    pub async fn get_signal_in_translate_wrapped<W: WasmWrappable + 'static>(
        &mut self,
        _translate: Translate<I, W>,
    ) -> anyhow::Result<(WasmSignal<W>, usize)> {
        todo!()
    }
}

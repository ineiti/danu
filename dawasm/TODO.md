# TODO

## wasm concurrency warnings in flarch

`cargo clippy --target wasm32-unknown-unknown -p flarch` still reports five warnings.
They are left visible on purpose: they point to real issues, not to style.

### MutexGuard held across an await point

`flarch/src/data_storage/wasm.rs`, `DataStorageIndexedDB` keeps the IndexedDB handle in
an `Arc<std::sync::Mutex<Option<IdbDatabase>>>`:

- `do_persist_set` takes it with `try_lock` and holds it while awaiting each write. This
  is on purpose: whoever holds it drains `future_write`, and the others return.
- `do_persist_remove` takes it with a blocking `lock().unwrap()` and holds it across
  `await_request`.
- `update_cache` holds both `cache` and `db` with `lock().unwrap()` across
  `load_all_data(..).await`.

wasm is single-threaded, so a second `lock()` on a held `std::sync::Mutex` can't wait
for the holder to finish: it panics or hangs. This happens if a remove, or
`update_cache`, starts while a set is still awaiting a write.

Possible fix: use an async mutex (`futures::lock::Mutex` or `tokio::sync::Mutex`) for
`db`, or route removes through the same `future_write` queue as sets, so only the
drainer ever touches the database.

### Arc that is not Send and Sync

- `flarch/src/data_storage/wasm.rs`: `Arc<Mutex<Option<IdbDatabase>>>`
- `flarch/src/web_rtc/wasm/web_rtc_setup.rs`: `Arc<Mutex<Option<RtcDataChannel>>>`

The browser handles are not `Send`, so the `Arc` gives no thread safety, and `Rc` would
be the honest type. Check first that no `Send` bound on the surrounding traits or
spawns requires the `Arc`.

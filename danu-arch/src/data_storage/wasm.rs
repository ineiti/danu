use async_trait::async_trait;
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    rc::Rc,
    sync::{Arc, Mutex},
};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use web_sys::{window, IdbDatabase, IdbRequest, IdbTransactionMode};

use crate::data_storage::{DataStorage, StorageError};

pub struct DataStorageLocal {
    base: String,
}

impl DataStorageLocal {
    #[allow(clippy::new_ret_no_self)]
    pub fn new(base_str: &str) -> Box<dyn DataStorage + Send> {
        let base = if base_str.is_empty() {
            "".to_string()
        } else {
            base_str.to_string() + "_"
        };
        Box::new(DataStorageLocal { base })
    }

    /// Like [DataStorageLocal::new], but first moves the entries stored under
    /// `old_base` to `base`, unless an entry with the new name exists. Used to
    /// keep the data stored under the old fledger name.
    pub fn new_migrate(base_str: &str, old_base: &str) -> Box<dyn DataStorage + Send> {
        if let Some(storage) = window().and_then(|w| w.local_storage().ok().flatten()) {
            let (old, new) = (format!("{old_base}_"), format!("{base_str}_"));
            let keys: Vec<String> = (0..storage.length().unwrap_or(0))
                .filter_map(|i| storage.key(i).ok().flatten())
                .filter(|k| k.starts_with(&old))
                .collect();
            for key in keys {
                let target = format!("{new}{}", &key[old.len()..]);
                if let (Ok(None), Ok(Some(value))) = (storage.get(&target), storage.get(&key)) {
                    if storage.set(&target, &value).is_ok() {
                        let _ = storage.remove_item(&key);
                    }
                }
            }
        }
        Self::new(base_str)
    }
}

#[async_trait(?Send)]
impl DataStorage for DataStorageLocal {
    fn get(&self, key: &str) -> Result<String, StorageError> {
        let key_entry = format!("{}{}", self.base, key);
        Ok(window()
            .unwrap()
            .local_storage()
            .map_err(|e| StorageError::Underlying(e.as_string().unwrap()))?
            .unwrap()
            .get(&key_entry)
            .map_err(|e| StorageError::Underlying(e.as_string().unwrap()))?
            .unwrap_or_else(|| "".to_string()))
    }

    fn set(&mut self, key: &str, value: &str) -> Result<(), StorageError> {
        let key_entry = format!("{}{}", self.base, key);
        window()
            .unwrap()
            .local_storage()
            .map_err(|e| StorageError::Underlying(e.as_string().unwrap()))?
            .unwrap()
            .set(&key_entry, value)
            .map_err(|e| StorageError::Underlying(e.as_string().unwrap()))
    }

    fn remove(&mut self, key: &str) -> Result<(), StorageError> {
        let key_entry = format!("{}{}", self.base, key);
        window()
            .unwrap()
            .local_storage()
            .map_err(|e| StorageError::Underlying(e.as_string().unwrap()))?
            .unwrap()
            .remove_item(&key_entry)
            .map_err(|e| StorageError::Underlying(e.as_string().unwrap()))
    }

    fn clone_box(&self) -> Box<dyn DataStorage + Send> {
        Box::new(DataStorageLocal {
            base: self.base.clone(),
        })
    }
}

const STORE_NAME: &str = "kv_store";

/// IndexedDB-based data storage that works in both window and shared worker contexts.
///
/// Since IndexedDB operations are asynchronous but the DataStorage trait is synchronous,
/// this implementation caches all data in memory. The async `new` constructor loads
/// existing data from IndexedDB, and all mutations are persisted asynchronously.
///
/// Sets and removes go to the `pending` queue. Only one task drains it at a time
/// (`draining`), and it drains until the queue is empty, so the writes for one key
/// reach IndexedDB in order. wasm has a single thread, so `Rc` is enough.
#[derive(Debug)]
pub struct DataStorageIndexedDB {
    db_name: String,
    cache: Arc<Mutex<HashMap<String, String>>>,
    db: IdbDatabase,
    writes: Rc<Writes>,
}

/// The writes waiting for IndexedDB: `Some(value)` to set a key, `None` to remove it.
#[derive(Debug, Default)]
struct Writes {
    pending: RefCell<HashMap<String, Option<String>>>,
    draining: Cell<bool>,
}

unsafe impl Send for DataStorageIndexedDB {}

impl DataStorageIndexedDB {
    /// Creates a new IndexedDB-backed storage.
    ///
    /// This async constructor opens the database, creates the object store if needed,
    /// and loads all existing key-value pairs into memory.
    pub async fn new(db_name: &str) -> Result<Box<Self>, StorageError> {
        let db = Self::open_database(db_name).await?;
        let cache = Self::load_all_data(&db).await?;

        Ok(Box::new(DataStorageIndexedDB {
            db_name: db_name.to_string(),
            cache: Arc::new(Mutex::new(cache)),
            db,
            writes: Rc::new(Writes::default()),
        }))
    }

    pub async fn update_cache(&mut self) -> Result<(), StorageError> {
        let data = Self::load_all_data(&self.db).await?;
        *self.cache.lock().unwrap() = data;
        Ok(())
    }

    /// Gets the IDBFactory from either window or worker global scope.
    fn get_idb_factory() -> Result<web_sys::IdbFactory, StorageError> {
        // Try window first (regular browser context)
        if let Some(window) = web_sys::window() {
            if let Ok(Some(idb)) = window.indexed_db() {
                return Ok(idb);
            }
        }

        // Fall back to WorkerGlobalScope (shared worker context)
        let global = js_sys::global();
        let idb = js_sys::Reflect::get(&global, &JsValue::from_str("indexedDB"))
            .map_err(|e| StorageError::Underlying(format!("Failed to get indexedDB: {:?}", e)))?;

        if idb.is_undefined() || idb.is_null() {
            return Err(StorageError::Underlying(
                "IndexedDB not available in this context".to_string(),
            ));
        }

        idb.dyn_into::<web_sys::IdbFactory>()
            .map_err(|_| StorageError::Underlying("Failed to cast to IdbFactory".to_string()))
    }

    async fn open_database(db_name: &str) -> Result<IdbDatabase, StorageError> {
        let idb_factory = Self::get_idb_factory()?;

        let open_request = idb_factory
            .open_with_u32(db_name, 1)
            .map_err(|e| StorageError::Underlying(format!("Failed to open database: {:?}", e)))?;

        // Set up the upgrade handler to create the object store
        let store_name = STORE_NAME.to_string();
        let onupgradeneeded = Closure::once(move |event: web_sys::IdbVersionChangeEvent| {
            let target = event.target().unwrap();
            let request: IdbRequest = target.dyn_into().unwrap();
            let db: IdbDatabase = request.result().unwrap().dyn_into().unwrap();

            if !db.object_store_names().contains(&store_name) {
                db.create_object_store(&store_name)
                    .expect("Failed to create object store");
            }
        });
        open_request.set_onupgradeneeded(Some(onupgradeneeded.as_ref().unchecked_ref()));
        onupgradeneeded.forget();

        // Wait for the database to open
        let result = Self::await_request(&open_request).await?;

        result.dyn_into::<IdbDatabase>().map_err(|_| {
            StorageError::Underlying("Failed to cast result to IdbDatabase".to_string())
        })
    }

    async fn load_all_data(db: &IdbDatabase) -> Result<HashMap<String, String>, StorageError> {
        let transaction = db
            .transaction_with_str_and_mode(STORE_NAME, IdbTransactionMode::Readonly)
            .map_err(|e| {
                StorageError::Underlying(format!("Failed to create transaction: {:?}", e))
            })?;

        let store = transaction.object_store(STORE_NAME).map_err(|e| {
            StorageError::Underlying(format!("Failed to get object store: {:?}", e))
        })?;

        let request = store
            .open_cursor()
            .map_err(|e| StorageError::Underlying(format!("Failed to open cursor: {:?}", e)))?;

        let data = Arc::new(Mutex::new(HashMap::new()));
        let data_clone = Arc::clone(&data);

        // Use a promise to collect all cursor results
        let promise = js_sys::Promise::new(&mut |resolve, _reject| {
            let data_inner = Arc::clone(&data_clone);
            let resolve_clone = resolve.clone();

            let onsuccess = Closure::wrap(Box::new(move |event: web_sys::Event| {
                let target = event.target().unwrap();
                let request: IdbRequest = target.dyn_into().unwrap();
                let result = request.result().unwrap();

                if result.is_null() || result.is_undefined() {
                    // No more entries
                    resolve_clone.call0(&JsValue::NULL).unwrap();
                } else {
                    let cursor: web_sys::IdbCursorWithValue = result.dyn_into().unwrap();
                    let key = cursor.key().unwrap();
                    let value = cursor.value().unwrap();

                    if let (Some(k), Some(v)) = (key.as_string(), value.as_string()) {
                        let mut cache = data_inner.lock().unwrap();
                        cache.insert(k, v);
                    }

                    cursor.continue_().unwrap();
                }
            }) as Box<dyn FnMut(_)>);

            request.set_onsuccess(Some(onsuccess.as_ref().unchecked_ref()));
            onsuccess.forget();
        });

        JsFuture::from(promise)
            .await
            .map_err(|e| StorageError::Underlying(format!("Failed to load data: {:?}", e)))?;

        let result = data.lock().unwrap().clone();
        Ok(result)
    }

    async fn await_request(request: &IdbRequest) -> Result<JsValue, StorageError> {
        let promise = js_sys::Promise::new(&mut |resolve, reject| {
            let resolve_clone = resolve.clone();
            let reject_clone = reject.clone();

            let onsuccess = Closure::once(move |_event: web_sys::Event| {
                resolve_clone.call0(&JsValue::NULL).unwrap();
            });

            let onerror = Closure::once(move |_event: web_sys::Event| {
                reject_clone
                    .call1(&JsValue::NULL, &JsValue::from_str("Request failed"))
                    .unwrap();
            });

            request.set_onsuccess(Some(onsuccess.as_ref().unchecked_ref()));
            request.set_onerror(Some(onerror.as_ref().unchecked_ref()));

            onsuccess.forget();
            onerror.forget();
        });

        JsFuture::from(promise)
            .await
            .map_err(|e| StorageError::Underlying(format!("Request failed: {:?}", e)))?;

        request
            .result()
            .map_err(|e| StorageError::Underlying(format!("Failed to get result: {:?}", e)))
    }

    /// Queues a write and persists it to IndexedDB asynchronously.
    fn persist(&self, key: String, value: Option<String>) {
        let db = self.db.clone();
        let writes = Rc::clone(&self.writes);

        wasm_bindgen_futures::spawn_local(async move {
            if let Err(e) = Self::do_persist(&db, &writes, key, value).await {
                log::error!("Failed to persist to IndexedDB: {:?}", e);
            }
        });
    }

    /// Sets the value in IndexedDB. If another task is already writing, the value is
    /// queued and written by that task.
    pub async fn async_set(&self, key: String, value: String) -> Result<(), StorageError> {
        Self::do_persist(&self.db, &self.writes, key, Some(value)).await
    }

    async fn do_persist(
        db: &IdbDatabase,
        writes: &Writes,
        key: String,
        value: Option<String>,
    ) -> Result<(), StorageError> {
        writes.pending.borrow_mut().insert(key, value);
        if writes.draining.replace(true) {
            return Ok(());
        }
        let result = Self::drain(db, writes).await;
        writes.draining.set(false);
        result
    }

    async fn drain(db: &IdbDatabase, writes: &Writes) -> Result<(), StorageError> {
        loop {
            let kvs = writes.pending.borrow_mut().drain().collect::<Vec<_>>();
            if kvs.is_empty() {
                return Ok(());
            }
            for (key, value) in kvs {
                Self::write(db, &key, value.as_deref()).await?;
            }
        }
    }

    async fn write(db: &IdbDatabase, key: &str, value: Option<&str>) -> Result<(), StorageError> {
        let transaction = db
            .transaction_with_str_and_mode(STORE_NAME, IdbTransactionMode::Readwrite)
            .map_err(|e| {
                StorageError::Underlying(format!("Failed to create transaction: {:?}", e))
            })?;

        let store = transaction.object_store(STORE_NAME).map_err(|e| {
            StorageError::Underlying(format!("Failed to get object store: {:?}", e))
        })?;

        let request = match value {
            Some(value) => store
                .put_with_key(&JsValue::from_str(value), &JsValue::from_str(key))
                .map_err(|e| StorageError::Underlying(format!("Failed to put value: {:?}", e)))?,
            None => store
                .delete(&JsValue::from_str(key))
                .map_err(|e| StorageError::Underlying(format!("Failed to delete key: {:?}", e)))?,
        };

        Self::await_request(&request).await?;
        Ok(())
    }
}

#[async_trait(?Send)]
impl DataStorage for DataStorageIndexedDB {
    fn get(&self, key: &str) -> Result<String, StorageError> {
        let cache = self
            .cache
            .lock()
            .map_err(|e| StorageError::Underlying(e.to_string()))?;
        Ok(cache.get(key).cloned().unwrap_or_default())
    }

    fn set(&mut self, key: &str, value: &str) -> Result<(), StorageError> {
        {
            let mut cache = self
                .cache
                .lock()
                .map_err(|e| StorageError::Underlying(e.to_string()))?;
            cache.insert(key.to_string(), value.to_string());
        }

        // Persist to IndexedDB asynchronously
        self.persist(key.to_string(), Some(value.to_string()));
        Ok(())
    }

    fn remove(&mut self, key: &str) -> Result<(), StorageError> {
        {
            let mut cache = self
                .cache
                .lock()
                .map_err(|e| StorageError::Underlying(e.to_string()))?;
            cache.remove(key);
        }

        // Remove from IndexedDB asynchronously
        self.persist(key.to_string(), None);
        Ok(())
    }

    fn clone_box(&self) -> Box<dyn DataStorage + Send> {
        Box::new(DataStorageIndexedDB {
            db_name: self.db_name.clone(),
            cache: Arc::clone(&self.cache),
            db: self.db.clone(),
            writes: Rc::clone(&self.writes),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tasks::wait_ms;
    use wasm_bindgen_test::*;

    wasm_bindgen_test_configure!(run_in_browser);

    fn db_name() -> String {
        format!("danu_arch_test_{}", js_sys::Math::random())
    }

    /// Opens the database again until it holds `expected`, or fails after 2s.
    async fn assert_stored(name: &str, expected: &[(&str, &str)]) {
        let mut last = HashMap::new();
        for _ in 0..40 {
            let fresh = DataStorageIndexedDB::new(name).await.unwrap();
            last = fresh.cache.lock().unwrap().clone();
            let want: HashMap<String, String> = expected
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            if last == want {
                return;
            }
            wait_ms(50).await;
        }
        panic!("IndexedDB holds {last:?}, expected {expected:?}");
    }

    #[wasm_bindgen_test]
    fn local_storage_migrates_old_entries() {
        let rnd = js_sys::Math::random().to_string().replace('.', "");
        let (old, new) = (format!("fledger{rnd}"), format!("danu{rnd}"));
        let mut legacy = DataStorageLocal::new(&old);
        legacy.set("nodeConfig", "keys").unwrap();
        legacy.set("both", "old").unwrap();
        DataStorageLocal::new(&new).set("both", "new").unwrap();

        let storage = DataStorageLocal::new_migrate(&new, &old);
        assert_eq!(storage.get("nodeConfig").unwrap(), "keys");
        assert_eq!(storage.get("both").unwrap(), "new");
        assert_eq!(legacy.get("nodeConfig").unwrap(), "");
        // An entry existing under both names keeps the old one untouched.
        assert_eq!(legacy.get("both").unwrap(), "old");
    }

    #[wasm_bindgen_test]
    async fn sets_and_removes_reach_indexeddb() {
        let name = db_name();
        let mut storage = DataStorageIndexedDB::new(&name).await.unwrap();
        storage.set("a", "1").unwrap();
        storage.set("b", "2").unwrap();
        storage.set("c", "3").unwrap();
        storage.remove("b").unwrap();
        assert_eq!(storage.get("a").unwrap(), "1");
        assert_eq!(storage.get("b").unwrap(), "");

        assert_stored(&name, &[("a", "1"), ("c", "3")]).await;
    }

    #[wasm_bindgen_test]
    async fn the_last_write_to_a_key_wins() {
        let name = db_name();
        let mut storage = DataStorageIndexedDB::new(&name).await.unwrap();
        for i in 0..20 {
            storage.set("key", &i.to_string()).unwrap();
        }
        // Writes arriving while a drain is running are picked up by it.
        wait_ms(10).await;
        for i in 20..40 {
            storage.set("key", &i.to_string()).unwrap();
        }

        assert_stored(&name, &[("key", "39")]).await;
    }

    #[wasm_bindgen_test]
    async fn async_set_is_written_when_it_returns() {
        let name = db_name();
        let storage = DataStorageIndexedDB::new(&name).await.unwrap();
        storage.async_set("k".into(), "v".into()).await.unwrap();

        let fresh = DataStorageIndexedDB::new(&name).await.unwrap();
        assert_eq!(fresh.get("k").unwrap(), "v");
    }
}

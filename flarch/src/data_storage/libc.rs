use std::{
    fs::{create_dir_all, remove_file, File},
    path::PathBuf,
};

use async_trait::async_trait;

use crate::data_storage::{DataStorage, StorageError};

pub struct DataStorageLocal {}
impl DataStorageLocal {
    #[allow(clippy::new_ret_no_self)]
    pub fn new(_: &str) -> Box<dyn DataStorage + Send> {
        panic!("Only implemented for target_family=wasm");
    }

    pub fn clone() -> Box<dyn DataStorage + Send> {
        panic!("Only implemented for target_family=wasm");
    }

    pub fn new_migrate(_: &str, _: &str) -> Box<dyn DataStorage + Send> {
        panic!("Only implemented for target_family=wasm");
    }
}

pub struct DataStorageFile {
    dir: PathBuf,
    base: String,
}

impl DataStorageFile {
    pub fn new(root: String, base: String) -> Self {
        let mut dir = PathBuf::new();
        dir.push(root);
        if !dir.exists() {
            create_dir_all(dir.clone()).expect("Creating directory");
        }
        Self { dir, base }
    }

    /// Renames the files stored under `old_base` to this base, unless a file
    /// with the new name already exists. Used to keep the data stored under
    /// the old fledger name.
    pub fn migrate_from(self, old_base: &str) -> Self {
        let prefix = format!("{old_base}_");
        if let Ok(entries) = std::fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                let file = entry.file_name().to_string_lossy().to_string();
                let Some(key) = file
                    .strip_prefix(&prefix)
                    .and_then(|k| k.strip_suffix(".yaml"))
                else {
                    continue;
                };
                let target = self.name(key);
                if !target.exists() {
                    if let Err(e) = std::fs::rename(entry.path(), &target) {
                        log::warn!("Couldn't migrate {file}: {e:?}");
                    }
                }
            }
        }
        self
    }

    fn name(&self, key: &str) -> PathBuf {
        let mut name = self.dir.clone();
        name.push(if self.base.is_empty() {
            format!("danu_{}.yaml", key)
        } else {
            format!("{}_{}.yaml", self.base, key)
        });
        name
    }
}

use std::io::prelude::*;

#[async_trait]
impl DataStorage for DataStorageFile {
    fn get(&self, key: &str) -> Result<String, StorageError> {
        let name = &self.name(key);
        Ok(if name.exists() {
            let mut contents = String::new();
            File::open(name)
                .map_err(|e| StorageError::Underlying(format!("While opening file: {:?}", e)))?
                .read_to_string(&mut contents)
                .map_err(|e| StorageError::Underlying(format!("While reading file: {:?}", e)))?;
            contents
        } else {
            "".into()
        })
    }

    fn set(&mut self, key: &str, value: &str) -> Result<(), StorageError> {
        File::create(self.name(key))
            .map_err(|e| StorageError::Underlying(format!("While creating file: {:?}", e)))?
            .write_all(value.as_bytes())
            .map_err(|e| StorageError::Underlying(format!("While writing file: {:?}", e)))?;
        Ok(())
    }

    fn remove(&mut self, key: &str) -> Result<(), StorageError> {
        remove_file(self.name(key))
            .map_err(|e| StorageError::Underlying(format!("While removing file: {:?}", e)))?;
        Ok(())
    }

    fn clone_box(&self) -> Box<dyn DataStorage + Send> {
        Box::new(DataStorageFile {
            dir: self.dir.clone(),
            base: self.base.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::nodeids::U256;

    use super::*;

    #[test]
    fn write_read() -> anyhow::Result<()> {
        let tempdir = format!("/tmp/{}", U256::rnd());
        let mut storage = DataStorageFile::new(tempdir.clone(), "one".into());
        storage.set("two", "three")?;
        assert_eq!("three", storage.get("two")?);

        let storage = DataStorageFile::new(tempdir, "one".into());
        assert_eq!("three", storage.get("two")?);
        Ok(())
    }

    #[test]
    fn migrate_from() -> anyhow::Result<()> {
        let tempdir = format!("/tmp/{}", U256::rnd());
        let mut old = DataStorageFile::new(tempdir.clone(), "fledger".into());
        old.set("config", "keys")?;
        old.set("both", "old")?;
        let mut new = DataStorageFile::new(tempdir.clone(), "danu".into());
        new.set("both", "new")?;

        let storage = DataStorageFile::new(tempdir.clone(), "danu".into()).migrate_from("fledger");
        assert_eq!("keys", storage.get("config")?);
        assert_eq!("new", storage.get("both")?);
        assert_eq!("", old.get("config")?);
        Ok(())
    }
}

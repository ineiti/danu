use danu_arch::data_storage::DataStorage;
use danu_crypto::{
    encryptor::Decryptor, encryptor_x25519::DecryptorX25519, signer::Signer,
    signer_ed25519::SignerEd25519,
};
use serde::{Deserialize, Serialize};

use super::super::realm::RealmID;

#[derive(Serialize, Deserialize, Default)]
pub struct CryptoStorage {
    #[serde(skip)]
    ds: Option<Box<dyn DataStorage + Send>>,
    realm_id: RealmID,
    pub signers: Vec<Signer>,
    /// Missing in a `CryptoStorage` stored by fledger.
    #[serde(default)]
    pub decryptors: Vec<Decryptor>,
}

const STORAGE_NAME: &str = "CryptoStorage";

impl CryptoStorage {
    pub fn new(ds: Box<dyn DataStorage + Send>) -> Self {
        Self {
            ds: Some(ds.clone()),
            ..serde_yaml::from_str(&ds.get(STORAGE_NAME).unwrap_or("".to_string()))
                .unwrap_or(CryptoStorage::default())
        }
    }

    pub fn get_signer(&mut self) -> Signer {
        if let Some(signer) = self.signers.first() {
            return (*signer).clone();
        }
        self.add_signer()
    }

    pub fn add_signer(&mut self) -> Signer {
        self.signers.push(SignerEd25519::new());
        self.store();
        self.get_signer()
    }

    pub fn get_decryptor(&mut self) -> Decryptor {
        if let Some(dec) = self.decryptors.first() {
            return dec.clone();
        }
        self.add_decryptor()
    }

    pub fn add_decryptor(&mut self) -> Decryptor {
        let dec = DecryptorX25519::new();
        self.decryptors.push(dec.clone());
        self.store();
        dec
    }

    pub fn store(&mut self) {
        let ser = serde_yaml::to_string(&self).unwrap_or("".to_string());
        self.ds.as_mut().map(|ds| ds.set(STORAGE_NAME, &ser));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use danu_arch::data_storage::DataStorageTemp;
    use danu_crypto::{encryptor::DecryptorTrait, signer::SignerTrait};

    fn make_storage() -> CryptoStorage {
        CryptoStorage::new(Box::new(DataStorageTemp::new()))
    }

    #[test]
    fn get_or_create_decryptor() {
        let mut cs = make_storage();
        let dec1 = cs.get_decryptor();
        let dec2 = cs.get_decryptor();
        assert_eq!(dec1.get_id(), dec2.get_id());
    }

    #[test]
    fn add_decryptor_creates_new() {
        let mut cs = make_storage();
        let dec1 = cs.get_decryptor();
        let dec2 = cs.add_decryptor();
        assert_ne!(dec1.get_id(), dec2.get_id());
        assert_eq!(cs.decryptors.len(), 2);
    }

    /// The `CryptoStorage` as fledger stored it, before `decryptors` existed.
    #[derive(Serialize)]
    struct FledgerCryptoStorage {
        realm_id: RealmID,
        signers: Vec<Signer>,
    }

    #[test]
    fn keeps_fledger_signers() {
        let signer = SignerEd25519::new();
        let id = signer.get_id();
        let fledger = serde_yaml::to_string(&FledgerCryptoStorage {
            realm_id: RealmID::rnd(),
            signers: vec![signer],
        })
        .unwrap();
        let mut ds = DataStorageTemp::new();
        ds.set(STORAGE_NAME, &fledger).unwrap();

        let mut cs = CryptoStorage::new(ds.clone_box());
        assert_eq!(id, cs.get_signer().get_id());
        assert!(cs.decryptors.is_empty());

        // A new decryptor is stored next to the old signer.
        cs.get_decryptor();
        let mut reloaded = CryptoStorage::new(ds.clone_box());
        assert_eq!(id, reloaded.get_signer().get_id());
        assert_eq!(1, reloaded.decryptors.len());
    }

    #[test]
    fn persist_decryptor() {
        // Create storage, get decryptor ID, serialize, reload from YAML
        let mut cs = make_storage();
        let id = cs.get_decryptor().get_id();

        // Simulate persistence: serialize and deserialize
        let yaml = serde_yaml::to_string(&cs).unwrap();
        let mut cs2: CryptoStorage = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(cs2.get_decryptor().get_id(), id);
    }
}

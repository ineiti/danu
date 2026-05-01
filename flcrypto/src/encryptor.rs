use bytes::Bytes;
use enum_dispatch::enum_dispatch;
use flarch::nodeids::U256;
use dawasm::wasm_struct;
use flmacro::AsU256;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::{Debug, Display};
use thiserror::Error;

use crate::encryptor_argon::{DecryptorArgon, EncryptorArgon};
use crate::encryptor_x25519::{DecryptorX25519, EncryptorX25519};

/// Unique identifier for an encryptor key pair.
/// Distinct from `KeyPairID` (used for signing) to avoid conflation.
#[derive(AsU256, Serialize, Deserialize, Clone, PartialEq, Eq, Hash)]
#[wasm_struct]
pub struct EncryptorID(U256);

#[derive(Debug, Error, PartialEq)]
pub enum EncryptorError {
    #[error("No matching decryptor found")]
    NoMatchingDecryptor,
    #[error("Encryption failed: {0}")]
    EncryptionFailed(String),
    #[error("Decryption failed: {0}")]
    DecryptionFailed(String),
    #[error("Invalid ciphertext format")]
    InvalidCiphertext,
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[enum_dispatch]
pub enum Decryptor {
    X25519(DecryptorX25519),
    Argon(DecryptorArgon),
}

impl Debug for Decryptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::X25519(arg0) => f.debug_tuple("X25519").field(&arg0.get_id()).finish(),
            Self::Argon(arg0) => f.debug_tuple("Argon").field(&arg0.get_id()).finish(),
        }
    }
}

impl Display for Decryptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_fmt(format_args!(
            "{}({})",
            match self {
                Decryptor::X25519(_) => "X25519",
                Decryptor::Argon(_) => "Argon",
            },
            self.get_id()
        ))
    }
}

#[enum_dispatch(Decryptor)]
pub trait DecryptorTrait {
    fn decrypt(&self, ciphertext: &[u8]) -> anyhow::Result<Bytes>;

    fn encryptor(&self) -> Encryptor;

    fn get_id(&self) -> EncryptorID;
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[enum_dispatch]
pub enum Encryptor {
    X25519(EncryptorX25519),
    Argon(EncryptorArgon),
}

impl Debug for Encryptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::X25519(arg0) => f.debug_tuple("X25519").field(&arg0.get_id()).finish(),
            Self::Argon(arg0) => f.debug_tuple("Argon").field(&arg0.get_id()).finish(),
        }
    }
}

impl Display for Encryptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_fmt(format_args!(
            "{}({})",
            match self {
                Encryptor::X25519(_) => "X25519",
                Encryptor::Argon(_) => "Argon",
            },
            self.get_id()
        ))
    }
}

#[enum_dispatch(Encryptor)]
pub trait EncryptorTrait {
    fn encrypt(&self, plaintext: &[u8]) -> anyhow::Result<Bytes>;

    fn get_id(&self) -> EncryptorID;
}

/// A map from `EncryptorID` to an encrypted symmetric key (one slot per authorized decryptor).
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Default)]
pub struct EncryptorSlots(HashMap<EncryptorID, Bytes>);

impl EncryptorSlots {
    pub fn new() -> Self {
        Self(HashMap::new())
    }

    /// Encrypt `plaintext` to each of the given encryptors.
    /// Returns an error if `encryptors` is empty.
    pub fn encrypt(encryptors: &[Encryptor], plaintext: &[u8]) -> anyhow::Result<Self> {
        if encryptors.is_empty() {
            return Err(EncryptorError::EncryptionFailed(
                "must provide at least one encryptor".to_string(),
            )
            .into());
        }
        let mut map = HashMap::new();
        for enc in encryptors {
            let ct = enc.encrypt(plaintext)?;
            map.insert(enc.get_id(), ct);
        }
        Ok(Self(map))
    }

    /// Decrypt the slot for `decryptor`, returning the plaintext (the symmetric key).
    pub fn decrypt(&self, decryptor: &impl DecryptorTrait) -> anyhow::Result<Bytes> {
        let encrypted_sym_key = self
            .0
            .get(&decryptor.get_id())
            .ok_or(EncryptorError::NoMatchingDecryptor)?;
        decryptor.decrypt(encrypted_sym_key)
    }

    /// Returns true if there is a slot for `id`.
    pub fn contains(&self, id: &EncryptorID) -> bool {
        self.0.contains_key(id)
    }

    /// Add a new slot by decrypting the sym key with `existing_decryptor` and
    /// re-encrypting it for `new_encryptor`. Returns new `EncryptorSlots` with the extra entry.
    pub fn add_encryptor(
        &self,
        existing_decryptor: &impl DecryptorTrait,
        new_encryptor: &Encryptor,
    ) -> anyhow::Result<Self> {
        let sym_key = self.decrypt(existing_decryptor)?;
        let new_ct = new_encryptor.encrypt(&sym_key)?;
        let mut new_map = self.0.clone();
        new_map.insert(new_encryptor.get_id(), new_ct);
        Ok(Self(new_map))
    }

    /// Remove the slot for `id`. Returns a new `EncryptorSlots` without that entry.
    pub fn remove(&self, id: &EncryptorID) -> Self {
        Self(
            self.0
                .iter()
                .filter(|(k, _)| *k != id)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        )
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

use bytes::Bytes;
use danu_arch::nodeids::U256;
use danu_macro::AsU256;
use danu_wasm::wasm_data;
use enum_dispatch::enum_dispatch;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::{Debug, Display};
use thiserror::Error;

use crate::encryptor_argon::{Argon2KdfParams, DecryptorArgon, EncryptorArgon};
use crate::encryptor_x25519::{DecryptorX25519, EncryptorX25519};

/// Unique identifier for an encryptor key pair.
/// Distinct from `KeyPairID` (used for signing) to avoid conflation.
#[derive(AsU256, Serialize, Deserialize, Clone, PartialEq, Eq, Hash)]
#[wasm_data]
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

/// One authorized-decryptor slot: the symmetric key encrypted to that decryptor,
/// plus — for password-derived (Argon) encryptors — the public KDF descriptor a
/// reader needs to rebuild the matching `DecryptorArgon` from a password alone.
/// `kdf` is `None` for X25519 slots (nothing to derive from a password).
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
pub struct Slot {
    /// The AES symmetric key, encrypted to this slot's encryptor.
    pub encrypted_sym_key: Bytes,
    /// `(params, salt)` for an Argon slot; `None` for X25519. Neither is secret.
    pub kdf: Option<(Argon2KdfParams, [u8; 32])>,
}

/// A map from `EncryptorID` to its [`Slot`] (one slot per authorized decryptor).
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Default)]
pub struct EncryptorSlots(HashMap<EncryptorID, Slot>);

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
            map.insert(enc.get_id(), Self::slot_for(enc, plaintext)?);
        }
        Ok(Self(map))
    }

    /// Build a [`Slot`] for `encryptor`, capturing the Argon KDF descriptor when
    /// the encryptor is password-derived.
    fn slot_for(encryptor: &Encryptor, sym_key: &[u8]) -> anyhow::Result<Slot> {
        Ok(Slot {
            encrypted_sym_key: encryptor.encrypt(sym_key)?,
            kdf: match encryptor {
                Encryptor::Argon(a) => Some(a.kdf()),
                Encryptor::X25519(_) => None,
            },
        })
    }

    /// Decrypt the slot for `decryptor`, returning the plaintext (the symmetric key).
    pub fn decrypt(&self, decryptor: &impl DecryptorTrait) -> anyhow::Result<Bytes> {
        let slot = self
            .0
            .get(&decryptor.get_id())
            .ok_or(EncryptorError::NoMatchingDecryptor)?;
        decryptor.decrypt(&slot.encrypted_sym_key)
    }

    /// Returns true if there is a slot for `id`.
    pub fn contains(&self, id: &EncryptorID) -> bool {
        self.0.contains_key(id)
    }

    /// The `(params, salt)` KDF descriptors of every password-derived (Argon)
    /// slot, so a reader holding only a password can rebuild each candidate
    /// `DecryptorArgon` (via `DecryptorArgon::from_password`) and try it.
    pub fn argon_descriptors(&self) -> Vec<(Argon2KdfParams, [u8; 32])> {
        self.0.values().filter_map(|s| s.kdf.clone()).collect()
    }

    /// Add a new slot by decrypting the sym key with `existing_decryptor` and
    /// re-encrypting it for `new_encryptor`. Returns new `EncryptorSlots` with the extra entry.
    pub fn add_encryptor(
        &self,
        existing_decryptor: &impl DecryptorTrait,
        new_encryptor: &Encryptor,
    ) -> anyhow::Result<Self> {
        let sym_key = self.decrypt(existing_decryptor)?;
        let mut new_map = self.0.clone();
        new_map.insert(
            new_encryptor.get_id(),
            Self::slot_for(new_encryptor, &sym_key)?,
        );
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryptor_argon::{Argon2KdfParams, DecryptorArgon};
    use crate::encryptor_x25519::DecryptorX25519;

    /// A reader holding only the password (not the salt) can rebuild the matching
    /// `DecryptorArgon` from the KDF descriptors published in the slots, and
    /// decrypt — the salt lives with the slot, so no out-of-band salt is needed.
    #[test]
    fn argon_descriptor_lets_password_reader_decrypt() -> anyhow::Result<()> {
        let params = Argon2KdfParams::testing();
        // Writer builds a slot for a password with a *random* salt.
        let (writer_dec, _salt) = DecryptorArgon::new_random("hunter2", params.clone())?;
        let sym_key = b"a-32-byte-symmetric-key-here!!!!";
        let slots = EncryptorSlots::encrypt(&[writer_dec.encryptor()], sym_key)?;

        // Reader knows only "hunter2". It recovers (params, salt) from the slots.
        let descriptors = slots.argon_descriptors();
        assert_eq!(descriptors.len(), 1, "one Argon slot descriptor");
        let (dparams, dsalt) = descriptors[0].clone();

        // Rebuild the decryptor from password + published salt/params → decrypts.
        let reader_dec = DecryptorArgon::from_password("hunter2", dsalt, dparams)?;
        let recovered = slots.decrypt(&reader_dec)?;
        assert_eq!(recovered.as_ref(), sym_key);
        Ok(())
    }

    /// X25519 slots carry no KDF descriptor (nothing to rebuild from a password).
    #[test]
    fn x25519_slots_have_no_argon_descriptor() -> anyhow::Result<()> {
        let dec = DecryptorX25519::new();
        let slots =
            EncryptorSlots::encrypt(&[dec.encryptor()], b"sym-key-32-bytes-xxxxxxxxxxxxxxxx")?;
        assert!(slots.argon_descriptors().is_empty());
        Ok(())
    }
}

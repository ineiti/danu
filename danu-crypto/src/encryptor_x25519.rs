use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Key, Nonce,
};
use base64::prelude::*;
use bytes::Bytes;
use hkdf::Hkdf;
use rand::{rand_core::UnwrapErr, rngs::SysRng, Rng};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};

use crate::encryptor::{Decryptor, Encryptor, EncryptorError, EncryptorID, EncryptorTrait};

use super::encryptor::DecryptorTrait;

/// X25519-based decryptor (holds the static secret key).
/// The secret is stored as raw bytes and re-constructed on deserialize.
#[derive(Clone)]
pub struct DecryptorX25519 {
    secret: StaticSecret,
    public: PublicKey,
}

impl PartialEq for DecryptorX25519 {
    fn eq(&self, other: &Self) -> bool {
        self.get_id() == other.get_id()
    }
}

impl DecryptorX25519 {
    #[allow(clippy::new_ret_no_self)]
    pub fn new() -> Decryptor {
        let secret = StaticSecret::random_from_rng(&mut UnwrapErr(SysRng));
        let public = PublicKey::from(&secret);
        Decryptor::X25519(Self { secret, public })
    }
}

impl DecryptorTrait for DecryptorX25519 {
    fn decrypt(&self, ciphertext: &[u8]) -> anyhow::Result<Bytes> {
        x25519_decrypt(&self.secret, ciphertext)
    }

    fn encryptor(&self) -> Encryptor {
        Encryptor::X25519(EncryptorX25519 {
            public: self.public,
        })
    }

    fn get_id(&self) -> EncryptorID {
        // Keeps the old fledger name, so stored encryption slots still match.
        EncryptorID::hash_domain_parts(
            "ican.re.fledg.flmodules.crypto.encryptor_x25519",
            &[self.public.as_bytes()],
        )
    }
}

// Custom serde: store secret as base64
impl Serialize for DecryptorX25519 {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let b64 = BASE64_STANDARD.encode(self.secret.as_bytes());
        serializer.serialize_str(&b64)
    }
}

impl<'de> Deserialize<'de> for DecryptorX25519 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        use serde::de::Error;
        let b64: String = Deserialize::deserialize(deserializer)?;
        let bytes = BASE64_STANDARD
            .decode(b64)
            .map_err(|e| D::Error::custom(format!("Base64 decode error: {e}")))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| D::Error::custom("Invalid key length for X25519 secret"))?;
        let secret = StaticSecret::from(arr);
        let public = PublicKey::from(&secret);
        Ok(Self { secret, public })
    }
}

/// X25519-based encryptor (holds only the public key).
#[derive(Clone, PartialEq)]
pub struct EncryptorX25519 {
    public: PublicKey,
}

impl EncryptorTrait for EncryptorX25519 {
    fn encrypt(&self, plaintext: &[u8]) -> anyhow::Result<Bytes> {
        x25519_encrypt(&self.public, plaintext)
    }

    fn get_id(&self) -> EncryptorID {
        // Keeps the old fledger name, so stored encryption slots still match.
        EncryptorID::hash_domain_parts(
            "ican.re.fledg.flmodules.crypto.encryptor_x25519",
            &[self.public.as_bytes()],
        )
    }
}

// Custom serde: store public key as base64
impl Serialize for EncryptorX25519 {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let b64 = BASE64_STANDARD.encode(self.public.as_bytes());
        serializer.serialize_str(&b64)
    }
}

impl<'de> Deserialize<'de> for EncryptorX25519 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        use serde::de::Error;
        let b64: String = Deserialize::deserialize(deserializer)?;
        let bytes = BASE64_STANDARD
            .decode(b64)
            .map_err(|e| D::Error::custom(format!("Base64 decode error: {e}")))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| D::Error::custom("Invalid key length for X25519 public key"))?;
        Ok(Self {
            public: PublicKey::from(arr),
        })
    }
}

/// Encrypt `plaintext` to an X25519 public key.
/// Ciphertext format: [ephemeral_pubkey (32) | nonce (12) | aes_gcm_ciphertext]
pub(crate) fn x25519_encrypt(public: &PublicKey, plaintext: &[u8]) -> anyhow::Result<Bytes> {
    let ephemeral_secret = EphemeralSecret::random_from_rng(&mut UnwrapErr(SysRng));
    let ephemeral_pubkey = PublicKey::from(&ephemeral_secret);
    let shared_secret = ephemeral_secret.diffie_hellman(public);

    let aes_key = derive_aes_key(shared_secret.as_bytes());
    let cipher = Aes256Gcm::new(&aes_key);
    let mut nonce_bytes = [0u8; 12];
    UnwrapErr(SysRng).fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from(nonce_bytes);

    let enc_data = cipher
        .encrypt(&nonce, plaintext)
        .map_err(|e| EncryptorError::EncryptionFailed(e.to_string()))?;

    let mut out = Vec::with_capacity(32 + 12 + enc_data.len());
    out.extend_from_slice(ephemeral_pubkey.as_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&enc_data);
    Ok(Bytes::from(out))
}

/// Decrypt a ciphertext produced by `x25519_encrypt` using a static secret.
pub(crate) fn x25519_decrypt(secret: &StaticSecret, ciphertext: &[u8]) -> anyhow::Result<Bytes> {
    if ciphertext.len() < 32 + 12 {
        return Err(EncryptorError::InvalidCiphertext.into());
    }
    let ephemeral_pubkey_bytes: [u8; 32] = ciphertext[..32]
        .try_into()
        .map_err(|_| EncryptorError::InvalidCiphertext)?;
    let nonce_bytes: [u8; 12] = ciphertext[32..44]
        .try_into()
        .map_err(|_| EncryptorError::InvalidCiphertext)?;
    let enc_data = &ciphertext[44..];

    let ephemeral_pubkey = PublicKey::from(ephemeral_pubkey_bytes);
    let shared_secret = secret.diffie_hellman(&ephemeral_pubkey);

    let aes_key = derive_aes_key(shared_secret.as_bytes());
    let cipher = Aes256Gcm::new(&aes_key);
    let nonce = Nonce::from(nonce_bytes);

    cipher
        .decrypt(&nonce, enc_data)
        .map(Bytes::from)
        .map_err(|e| EncryptorError::DecryptionFailed(e.to_string()).into())
}

fn derive_aes_key(shared_secret: &[u8]) -> Key<Aes256Gcm> {
    let hk = Hkdf::<Sha256>::new(None, shared_secret);
    let mut okm = [0u8; 32];
    hk.expand(b"danu-encryption-v1", &mut okm)
        .expect("HKDF expand failed");
    Key::<Aes256Gcm>::from(okm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip() -> anyhow::Result<()> {
        let decryptor = DecryptorX25519::new();
        let encryptor = decryptor.encryptor();
        let plaintext = b"hello danu encryption";

        let ciphertext = encryptor.encrypt(plaintext)?;
        let recovered = decryptor.decrypt(&ciphertext)?;

        assert_eq!(recovered.as_ref(), plaintext);
        Ok(())
    }

    #[test]
    fn wrong_key_fails() -> anyhow::Result<()> {
        let decryptor1 = DecryptorX25519::new();
        let decryptor2 = DecryptorX25519::new();
        let encryptor1 = decryptor1.encryptor();

        let ciphertext = encryptor1.encrypt(b"secret")?;
        assert!(decryptor2.decrypt(&ciphertext).is_err());
        Ok(())
    }

    #[test]
    fn ids_match() {
        let decryptor = DecryptorX25519::new();
        let encryptor = decryptor.encryptor();
        assert_eq!(decryptor.get_id(), encryptor.get_id());
    }

    #[test]
    fn serialize_decryptor() -> anyhow::Result<()> {
        let dec = DecryptorX25519::new();
        let yaml = serde_yaml::to_string(&dec)?;
        let dec2: Decryptor = serde_yaml::from_str(&yaml)?;
        // Roundtrip: same ID
        assert_eq!(dec.get_id(), dec2.get_id());
        Ok(())
    }

    #[test]
    fn serialize_encryptor() -> anyhow::Result<()> {
        let dec = DecryptorX25519::new();
        let enc = dec.encryptor();
        let yaml = serde_yaml::to_string(&enc)?;
        let enc2: Encryptor = serde_yaml::from_str(&yaml)?;
        assert_eq!(enc.get_id(), enc2.get_id());
        Ok(())
    }
}

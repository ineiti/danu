use argon2::{Argon2, Params, Version};
use base64::prelude::*;
use bytes::Bytes;
use rand::{rand_core::UnwrapErr, rngs::SysRng, Rng};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::encryptor::{Decryptor, DecryptorTrait, Encryptor, EncryptorID, EncryptorTrait};
use crate::encryptor_x25519::{x25519_decrypt, x25519_encrypt};

/// Parameters for Argon2id KDF.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Argon2KdfParams {
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for Argon2KdfParams {
    fn default() -> Self {
        Self {
            // 19 MiB, 2 iterations, 1 thread — OWASP minimum
            m_cost: 19456,
            t_cost: 2,
            p_cost: 1,
        }
    }
}

impl Argon2KdfParams {
    /// Minimal parameters for use in tests only — do not use in production.
    pub fn testing() -> Self {
        Self {
            m_cost: 8,
            t_cost: 1,
            p_cost: 1,
        }
    }

    /// The params to use at a non-test call site: production [`Self::default`]
    /// normally, or the weak [`Self::testing`] params when the `testing` feature
    /// is enabled (crates enable it in their `[dev-dependencies]` so their tests
    /// don't pay full Argon cost). Prefer this over hardcoding `testing()` in
    /// non-test code.
    pub fn auto() -> Self {
        #[cfg(feature = "testing")]
        {
            Self::testing()
        }
        #[cfg(not(feature = "testing"))]
        {
            Self::default()
        }
    }
}

/// X25519 decryptor whose key pair is derived from a password via Argon2id.
/// The `salt` is stored in this struct and must be persisted so the same key
/// pair can be re-derived from the password.
#[derive(Clone)]
pub struct DecryptorArgon {
    pub salt: [u8; 32],
    pub argon_params: Argon2KdfParams,
    secret: StaticSecret,
    public: PublicKey,
}

impl PartialEq for DecryptorArgon {
    fn eq(&self, other: &Self) -> bool {
        self.get_id() == other.get_id()
    }
}

impl DecryptorArgon {
    /// Derive a decryptor deterministically from `password` and `salt`.
    /// Same inputs → same key pair → same `EncryptorID`.
    pub fn from_password(
        password: &str,
        salt: [u8; 32],
        argon_params: Argon2KdfParams,
    ) -> anyhow::Result<Decryptor> {
        let key_bytes = derive_key(password, &salt, &argon_params)?;
        let secret = StaticSecret::from(key_bytes);
        let public = PublicKey::from(&secret);
        Ok(Decryptor::Argon(Self {
            salt,
            argon_params,
            secret,
            public,
        }))
    }

    /// Create a new decryptor with a random salt. Returns `(Decryptor, salt)`.
    pub fn new_random(
        password: &str,
        argon_params: Argon2KdfParams,
    ) -> anyhow::Result<(Decryptor, [u8; 32])> {
        let mut salt = [0u8; 32];
        UnwrapErr(SysRng).fill_bytes(&mut salt);
        let dec = Self::from_password(password, salt, argon_params)?;
        Ok((dec, salt))
    }
}

impl DecryptorTrait for DecryptorArgon {
    fn decrypt(&self, ciphertext: &[u8]) -> anyhow::Result<Bytes> {
        x25519_decrypt(&self.secret, ciphertext)
    }

    fn encryptor(&self) -> Encryptor {
        Encryptor::Argon(EncryptorArgon {
            salt: self.salt,
            argon_params: self.argon_params.clone(),
            public: self.public,
        })
    }

    fn get_id(&self) -> EncryptorID {
        // Keeps the old fledger name, so stored encryption slots still match.
        EncryptorID::hash_domain_parts(
            "ican.re.fledg.flmodules.crypto.encryptor_argon",
            &[self.public.as_bytes()],
        )
    }
}

// Serialize: store salt + argon_params as structured data; secret is NOT stored.
impl Serialize for DecryptorArgon {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        use serde::ser::SerializeStruct;
        let mut s = serializer.serialize_struct("DecryptorArgon", 3)?;
        s.serialize_field("salt", &BASE64_STANDARD.encode(self.salt))?;
        s.serialize_field("argon_params", &self.argon_params)?;
        s.serialize_field("public", &BASE64_STANDARD.encode(self.public.as_bytes()))?;
        s.end()
    }
}

impl<'de> Deserialize<'de> for DecryptorArgon {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct Raw {
            salt: String,
            argon_params: Argon2KdfParams,
            public: String,
        }
        use serde::de::Error;
        let raw = Raw::deserialize(deserializer)?;
        let salt_bytes = BASE64_STANDARD
            .decode(&raw.salt)
            .map_err(|e| D::Error::custom(format!("Base64 decode error: {e}")))?;
        let salt: [u8; 32] = salt_bytes
            .try_into()
            .map_err(|_| D::Error::custom("Invalid salt length"))?;
        let pub_bytes = BASE64_STANDARD
            .decode(&raw.public)
            .map_err(|e| D::Error::custom(format!("Base64 decode error: {e}")))?;
        let pub_arr: [u8; 32] = pub_bytes
            .try_into()
            .map_err(|_| D::Error::custom("Invalid public key length"))?;
        // Secret is not stored — create a zeroed placeholder.
        // The decryptor cannot decrypt without re-deriving from password.
        let secret = StaticSecret::from([0u8; 32]);
        let public = PublicKey::from(pub_arr);
        Ok(Self {
            salt,
            argon_params: raw.argon_params,
            secret,
            public,
        })
    }
}

/// X25519 encryptor whose key pair was derived from a password via Argon2id.
/// Holds the salt so the corresponding `DecryptorArgon` can be re-derived.
#[derive(Clone, PartialEq)]
pub struct EncryptorArgon {
    pub salt: [u8; 32],
    pub argon_params: Argon2KdfParams,
    public: PublicKey,
}

impl EncryptorTrait for EncryptorArgon {
    fn encrypt(&self, plaintext: &[u8]) -> anyhow::Result<Bytes> {
        x25519_encrypt(&self.public, plaintext)
    }

    fn get_id(&self) -> EncryptorID {
        // Keeps the old fledger name, so stored encryption slots still match.
        EncryptorID::hash_domain_parts(
            "ican.re.fledg.flmodules.crypto.encryptor_argon",
            &[self.public.as_bytes()],
        )
    }
}

impl EncryptorArgon {
    /// Re-derive the `DecryptorArgon` from a password using the stored salt and params.
    pub fn decryptor(&self, password: &str) -> anyhow::Result<Decryptor> {
        DecryptorArgon::from_password(password, self.salt, self.argon_params.clone())
    }

    /// The public KDF descriptor `(params, salt)` needed to rebuild the matching
    /// `DecryptorArgon` from a password. Neither value is secret.
    pub fn kdf(&self) -> (Argon2KdfParams, [u8; 32]) {
        (self.argon_params.clone(), self.salt)
    }
}

impl Serialize for EncryptorArgon {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        use serde::ser::SerializeStruct;
        let mut s = serializer.serialize_struct("EncryptorArgon", 3)?;
        s.serialize_field("salt", &BASE64_STANDARD.encode(self.salt))?;
        s.serialize_field("argon_params", &self.argon_params)?;
        s.serialize_field("public", &BASE64_STANDARD.encode(self.public.as_bytes()))?;
        s.end()
    }
}

impl<'de> Deserialize<'de> for EncryptorArgon {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct Raw {
            salt: String,
            argon_params: Argon2KdfParams,
            public: String,
        }
        use serde::de::Error;
        let raw = Raw::deserialize(deserializer)?;
        let salt_bytes = BASE64_STANDARD
            .decode(&raw.salt)
            .map_err(|e| D::Error::custom(format!("Base64 decode error: {e}")))?;
        let salt: [u8; 32] = salt_bytes
            .try_into()
            .map_err(|_| D::Error::custom("Invalid salt length"))?;
        let pub_bytes = BASE64_STANDARD
            .decode(&raw.public)
            .map_err(|e| D::Error::custom(format!("Base64 decode error: {e}")))?;
        let pub_arr: [u8; 32] = pub_bytes
            .try_into()
            .map_err(|_| D::Error::custom("Invalid public key length"))?;
        Ok(Self {
            salt,
            argon_params: raw.argon_params,
            public: PublicKey::from(pub_arr),
        })
    }
}

fn derive_key(
    password: &str,
    salt: &[u8; 32],
    params: &Argon2KdfParams,
) -> anyhow::Result<[u8; 32]> {
    let argon2_params = Params::new(params.m_cost, params.t_cost, params.p_cost, Some(32))
        .map_err(|e| anyhow::anyhow!("Argon2 params error: {e}"))?;
    let argon2 = Argon2::new(argon2::Algorithm::Argon2id, Version::V0x13, argon2_params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|e| anyhow::anyhow!("Argon2 hashing error: {e}"))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon_roundtrip() -> anyhow::Result<()> {
        let params = Argon2KdfParams::testing();
        let (dec, salt) = DecryptorArgon::new_random("password", params)?;
        let enc = dec.encryptor();
        let plaintext = b"hello argon encryptor";
        let ct = enc.encrypt(plaintext)?;
        let recovered = dec.decrypt(&ct)?;
        assert_eq!(recovered.as_ref(), plaintext);
        let _ = salt;
        Ok(())
    }

    #[test]
    fn argon_deterministic() -> anyhow::Result<()> {
        let params = Argon2KdfParams::testing();
        let mut salt = [0u8; 32];
        UnwrapErr(SysRng).fill_bytes(&mut salt);

        let dec1 = DecryptorArgon::from_password("mypass", salt, params.clone())?;
        let dec2 = DecryptorArgon::from_password("mypass", salt, params)?;
        assert_eq!(dec1.get_id(), dec2.get_id());
        Ok(())
    }

    #[test]
    fn argon_wrong_password_different_id() -> anyhow::Result<()> {
        let params = Argon2KdfParams::testing();
        let mut salt = [0u8; 32];
        UnwrapErr(SysRng).fill_bytes(&mut salt);

        let dec1 = DecryptorArgon::from_password("correct", salt, params.clone())?;
        let dec2 = DecryptorArgon::from_password("wrong", salt, params)?;
        assert_ne!(dec1.get_id(), dec2.get_id());
        Ok(())
    }

    #[test]
    fn argon_encryptor_id_matches_decryptor_id() -> anyhow::Result<()> {
        let params = Argon2KdfParams::testing();
        let (dec, _salt) = DecryptorArgon::new_random("pass", params)?;
        let enc = dec.encryptor();
        assert_eq!(dec.get_id(), enc.get_id());
        Ok(())
    }

    #[test]
    fn argon_serialize_encryptor() -> anyhow::Result<()> {
        let params = Argon2KdfParams::testing();
        let (dec, _) = DecryptorArgon::new_random("pass", params)?;
        let enc = dec.encryptor();
        let yaml = serde_yaml::to_string(&enc)?;
        let enc2: Encryptor = serde_yaml::from_str(&yaml)?;
        assert_eq!(enc.get_id(), enc2.get_id());
        Ok(())
    }

    /// Under the `testing` feature (enabled for this crate's own tests via the
    /// dev-dep self-reference), `auto()` yields the weak test params; without it
    /// it yields production `default()`.
    #[test]
    fn auto_uses_testing_params_under_feature() {
        #[cfg(feature = "testing")]
        assert_eq!(Argon2KdfParams::auto(), Argon2KdfParams::testing());
        #[cfg(not(feature = "testing"))]
        assert_eq!(Argon2KdfParams::auto(), Argon2KdfParams::default());
    }
}

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Key, Nonce,
};
use bytes::Bytes;
use danu_crypto::{
    encryptor::{Decryptor, DecryptorTrait, Encryptor, EncryptorError, EncryptorSlots},
    signer::Signer,
};
use rand::{rand_core::UnwrapErr, rngs::SysRng, Rng};
use serde::{Deserialize, Serialize};

use danu_crypto::access::{Condition, ConditionLink};

use super::super::{
    flo::{FloContent, FloWrapper},
    realm::RealmID,
};

/// Self-contained encrypted Flo.
///
/// Contains one encrypted copy of the symmetric key per authorised decryptor (`slots`),
/// unencrypted associated data (`clear`), and the ciphertext with the AES-GCM nonce
/// prepended (`ciphertext`).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct EncryptedData {
    pub slots: EncryptorSlots,
    pub clear: Bytes,
    /// AES256-GCM ciphertext with the 12-byte nonce prepended: [nonce (12) | ciphertext]
    pub ciphertext: Bytes,
}

impl EncryptedData {
    /// Build an `EncryptedData` directly (without a `FloWrapper`).
    ///
    /// Generates a fresh AES256 symmetric key, encrypts it for each encryptor in
    /// `encryptors`, then encrypts `plaintext` with that key. `clear` is always empty.
    pub fn new(encryptors: &[Encryptor], plaintext: &[u8]) -> anyhow::Result<Self> {
        let sym_key = gen_sym_key();
        let slots = EncryptorSlots::encrypt(encryptors, &sym_key)?;
        let ciphertext = aes_encrypt(&sym_key, plaintext)?;
        Ok(EncryptedData {
            slots,
            clear: Bytes::new(),
            ciphertext,
        })
    }

    /// Decrypt the ciphertext using the provided decryptor.
    pub fn decrypt(&self, decryptor: &impl DecryptorTrait) -> anyhow::Result<Bytes> {
        let sym_key = self.slots.decrypt(decryptor)?;
        aes_decrypt(&sym_key, &self.ciphertext)
    }

    /// Re-encrypt the contents with a new set of decryptors.
    ///
    /// Searches `decryptors` for one whose ID appears in `self.slots` as an
    /// authorization check. Decrypts the existing ciphertext, generates a fresh
    /// symmetric key, re-encrypts with it, and builds new slots from the provided
    /// decryptors (one slot per decryptor, any one can unlock).
    pub fn update_secrets(&self, decryptors: &[Decryptor]) -> anyhow::Result<Self> {
        // Authorization: find a decryptor that can open a current slot.
        let matching = decryptors
            .iter()
            .find(|d| self.slots.contains(&d.get_id()))
            .ok_or(EncryptorError::NoMatchingDecryptor)?;

        // Decrypt the existing plaintext.
        let old_sym_key = self.slots.decrypt(matching)?;
        let plaintext = aes_decrypt(&old_sym_key, &self.ciphertext)?;

        // Fresh sym key for key rotation.
        let new_sym_key = gen_sym_key();
        let new_ciphertext = aes_encrypt(&new_sym_key, &plaintext)?;
        let encryptors: Vec<Encryptor> = decryptors.iter().map(|d| d.encryptor()).collect();
        let new_slots = EncryptorSlots::encrypt(&encryptors, &new_sym_key)?;

        Ok(EncryptedData {
            slots: new_slots,
            clear: self.clear.clone(),
            ciphertext: new_ciphertext,
        })
    }
}

pub type FloEncrypted = FloWrapper<EncryptedData>;

impl FloContent for EncryptedData {
    const FLO_TYPE: &'static str = "ican.li.danu.EncryptedData";
    const LEGACY_FLO_TYPE: Option<&'static str> =
        Some("flmodules::flo::crypto::encryption::EncryptedData");
}

impl FloEncrypted {
    /// Create a new `FloEncrypted`.
    ///
    /// Generates a fresh AES256 symmetric key, encrypts it for each encryptor in
    /// `encryptors`, then encrypts `to_encrypt` with that key. The `clear` bytes are
    /// stored without encryption.
    pub fn new(
        realm: RealmID,
        cond: ConditionLink,
        encryptors: &[Encryptor],
        to_encrypt: &[u8],
        clear: Bytes,
    ) -> anyhow::Result<Self> {
        let sym_key = gen_sym_key();
        let slots = EncryptorSlots::encrypt(encryptors, &sym_key)?;
        let ciphertext = aes_encrypt(&sym_key, to_encrypt)?;
        let enc_data = EncryptedData {
            slots,
            clear,
            ciphertext,
        };
        FloWrapper::from_type(realm, cond, enc_data)
    }

    /// Decrypt the ciphertext using the provided decryptor.
    pub fn decrypt(&self, decryptor: &impl DecryptorTrait) -> anyhow::Result<Bytes> {
        self.cache().decrypt(decryptor)
    }

    /// Re-encrypt with new decryptors, preserving the Flo identity and same plaintext.
    ///
    /// `decryptors` must contain at least one decryptor whose slot exists in the
    /// current `EncryptedData` (authorization check). The new slots are built from
    /// the same `decryptors` slice.
    pub fn reencrypt(
        &self,
        decryptors: &[Decryptor],
        cond: Condition,
        signers: &[&Signer],
    ) -> anyhow::Result<Self> {
        let new_enc_data = self.cache().update_secrets(decryptors)?;
        self.edit_data_signers(cond, |d| *d = new_enc_data.clone(), signers)
    }
}

/// Encrypt `plaintext` with AES256-GCM.
/// Returns `[nonce (12) | aes_gcm_ciphertext]`.
fn aes_encrypt(sym_key: &[u8], plaintext: &[u8]) -> anyhow::Result<Bytes> {
    let key = Key::<Aes256Gcm>::try_from(sym_key)
        .map_err(|_| anyhow::anyhow!("Invalid key length: {}", sym_key.len()))?;
    let cipher = Aes256Gcm::new(&key);
    let mut nonce_bytes = [0u8; 12];
    UnwrapErr(SysRng).fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from(nonce_bytes);
    let enc_data = cipher
        .encrypt(&nonce, plaintext)
        .map_err(|e| anyhow::anyhow!("Encryption failed: {e}"))?;
    let mut out = Vec::with_capacity(12 + enc_data.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&enc_data);
    Ok(Bytes::from(out))
}

/// Decrypt `ciphertext` (format: `[nonce (12) | aes_gcm_ciphertext]`) with AES256-GCM.
fn aes_decrypt(sym_key: &[u8], ciphertext: &[u8]) -> anyhow::Result<Bytes> {
    if ciphertext.len() < 12 {
        anyhow::bail!("Ciphertext too short");
    }
    let nonce_bytes: [u8; 12] = ciphertext[..12]
        .try_into()
        .map_err(|_| anyhow::anyhow!("Invalid nonce"))?;
    let enc_data = &ciphertext[12..];
    let key = Key::<Aes256Gcm>::try_from(sym_key)
        .map_err(|_| anyhow::anyhow!("Invalid key length: {}", sym_key.len()))?;
    let cipher = Aes256Gcm::new(&key);
    let nonce = Nonce::from(nonce_bytes);
    cipher
        .decrypt(&nonce, enc_data)
        .map(Bytes::from)
        .map_err(|e| anyhow::anyhow!("Decryption failed: {e}"))
}

fn gen_sym_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    UnwrapErr(SysRng).fill_bytes(&mut key);
    key
}

#[cfg(test)]
mod tests {
    use super::*;
    use danu_crypto::{
        access::Condition, encryptor::DecryptorTrait, encryptor_x25519::DecryptorX25519,
        signer_ed25519::SignerEd25519,
    };

    fn make_dec() -> (
        danu_crypto::encryptor::Decryptor,
        danu_crypto::encryptor::Encryptor,
    ) {
        let dec = DecryptorX25519::new();
        let enc = dec.encryptor();
        (dec, enc)
    }

    fn make_signer_cond() -> (danu_crypto::signer::Signer, Condition) {
        use danu_crypto::signer::SignerTrait;
        let signer = SignerEd25519::new();
        let cond = Condition::Verifier(signer.verifier());
        (signer, cond)
    }

    #[test]
    fn encrypted_flo_new_and_decrypt() -> anyhow::Result<()> {
        let (dec, enc) = make_dec();
        let (_, cond) = make_signer_cond();
        let realm = RealmID::rnd();
        let plaintext = b"hello encrypted flo";

        let flo_enc = FloEncrypted::new(realm, cond.to_link(), &[enc], plaintext, Bytes::new())?;

        let recovered = flo_enc.decrypt(&dec)?;
        assert_eq!(recovered.as_ref(), plaintext);
        Ok(())
    }

    #[test]
    fn encrypted_flo_clear_accessible() -> anyhow::Result<()> {
        let (_, enc) = make_dec();
        let (_, cond) = make_signer_cond();
        let realm = RealmID::rnd();
        let clear = Bytes::from("public metadata");

        let flo_enc = FloEncrypted::new(realm, cond.to_link(), &[enc], b"secret", clear.clone())?;

        assert_eq!(flo_enc.cache().clear, clear);
        Ok(())
    }

    #[test]
    fn encrypted_flo_wrong_decryptor_fails() -> anyhow::Result<()> {
        let (_, enc) = make_dec();
        let (dec_wrong, _) = make_dec();
        let (_, cond) = make_signer_cond();
        let realm = RealmID::rnd();

        let flo_enc = FloEncrypted::new(realm, cond.to_link(), &[enc], b"secret", Bytes::new())?;

        assert!(flo_enc.decrypt(&dec_wrong).is_err());
        Ok(())
    }

    #[test]
    fn encrypted_flo_two_encryptors() -> anyhow::Result<()> {
        let (dec0, enc0) = make_dec();
        let (dec1, enc1) = make_dec();
        let (_, cond) = make_signer_cond();
        let realm = RealmID::rnd();
        let plaintext = b"two encryptors test";

        let flo_enc = FloEncrypted::new(
            realm,
            cond.to_link(),
            &[enc0, enc1],
            plaintext,
            Bytes::new(),
        )?;

        assert_eq!(flo_enc.decrypt(&dec0)?.as_ref(), plaintext);
        assert_eq!(flo_enc.decrypt(&dec1)?.as_ref(), plaintext);
        Ok(())
    }

    #[test]
    fn add_encryptor_then_decrypt() -> anyhow::Result<()> {
        let (dec0, enc0) = make_dec();
        let (dec1, enc1) = make_dec();
        let (signer, cond) = make_signer_cond();
        let realm = RealmID::rnd();
        let plaintext = b"add encryptor test";

        let flo_enc = FloEncrypted::new(
            realm.clone(),
            cond.clone().to_link(),
            &[enc0],
            plaintext,
            Bytes::new(),
        )?;

        // Add enc1 to the slots using dec0
        let new_slots = flo_enc.cache().slots.add_encryptor(&dec0, &enc1)?;
        // Create updated flo with new slots
        let flo_enc2 = flo_enc.edit_data_signers(cond, |d| d.slots = new_slots, &[&signer])?;

        assert_eq!(flo_enc2.decrypt(&dec0)?.as_ref(), plaintext);
        assert_eq!(flo_enc2.decrypt(&dec1)?.as_ref(), plaintext);
        Ok(())
    }

    #[test]
    fn rm_encryptor_then_fails() -> anyhow::Result<()> {
        let (dec0, enc0) = make_dec();
        let (dec1, enc1) = make_dec();
        let (signer, cond) = make_signer_cond();
        let realm = RealmID::rnd();

        let flo_enc = FloEncrypted::new(
            realm.clone(),
            cond.clone().to_link(),
            &[enc0, enc1],
            b"data",
            Bytes::new(),
        )?;

        let new_slots = flo_enc.cache().slots.remove(&dec1.get_id());
        let flo_enc2 = flo_enc.edit_data_signers(cond, |d| d.slots = new_slots, &[&signer])?;

        assert!(flo_enc2.decrypt(&dec0).is_ok());
        assert!(flo_enc2.decrypt(&dec1).is_err());
        Ok(())
    }
}

use flcrypto::{
    access::{Condition, ConditionLink},
    encryptor::{
        Decryptor, DecryptorTrait, Encryptor, EncryptorError, EncryptorID, EncryptorTrait,
    },
    signer::{KeyPairID, Signer, SignerTrait, Verifier, VerifierTrait},
    tofrombytes::ToFromBytes,
};
use serde::{Deserialize, Serialize};

use super::{
    super::{
        flo::{FloContent, FloWrapper},
        realm::RealmID,
    },
    encryption::EncryptedData,
};

/// The data stored in a `FloAccount` Flo — public fields plus the encrypted secrets.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Account {
    pub alias: String,
    pub verifiers: Vec<Verifier>,
    pub encryptors: Vec<Encryptor>,
    pub encrypted: EncryptedData,
}

impl Account {
    /// Find the first `Encryptor::Argon` and re-derive its decryptor from `password`.
    /// Returns an error if no Argon encryptor is present.
    pub fn password_decryptor(&self, password: &str) -> anyhow::Result<Decryptor> {
        for enc in &self.encryptors {
            if let Encryptor::Argon(argon_enc) = enc {
                return argon_enc.decryptor(password);
            }
        }
        Err(anyhow::anyhow!(EncryptorError::NoMatchingDecryptor))
    }
}

/// Encrypted portion of a `FloAccount` — the user's private keys.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct AccountSecrets {
    pub decryptors: Vec<Decryptor>,
    pub signers: Vec<Signer>,
}

pub type FloAccount = FloWrapper<Account>;

impl FloContent for Account {
    const FLO_TYPE: &'static str = "flmodules::flo::crypto::account::Account";
}

impl FloAccount {
    /// Create a new `FloAccount` from `AccountSecrets`.
    ///
    /// The alias and public key material are stored in clear as Flo data; the private
    /// keys are encrypted inside `Account.encrypted`. `secrets.decryptors` must contain
    /// at least one decryptor — include an `Argon` decryptor (via
    /// `DecryptorArgon::new_random`) to support password-based access.
    pub fn create(
        realm: RealmID,
        alias: &str,
        secrets: AccountSecrets,
        cond: ConditionLink,
    ) -> anyhow::Result<Self> {
        let encryptors = secrets_encryptors(&secrets)?;
        let encrypted = EncryptedData::new(&encryptors, &secrets.to_rmp_bytes())?;
        let account = Account {
            alias: alias.to_string(),
            verifiers: secrets.signers.iter().map(|s| s.verifier()).collect(),
            encryptors: secrets.decryptors.iter().map(|d| d.encryptor()).collect(),
            encrypted,
        };
        FloWrapper::from_type(realm, cond, account)
    }

    /// Decrypt and return the account's private keys using the provided decryptor.
    ///
    /// Returns `EncryptorError::NoMatchingDecryptor` if the decryptor has no slot in
    /// this account. For password-based access: `account.cache().password_decryptor(pw)`.
    pub fn decrypt_secrets(&self, decryptor: &Decryptor) -> anyhow::Result<AccountSecrets> {
        let plaintext = self.cache().encrypted.decrypt(decryptor)?;
        Ok(rmp_serde::from_slice(&plaintext)?)
    }

    /// Return the account alias.
    pub fn alias(&self) -> &str {
        &self.cache().alias
    }

    /// Replace the encrypted secrets with new ones, preserving the alias.
    pub fn update_secrets(
        &self,
        new_secrets: AccountSecrets,
        cond: Condition,
        signers: &[&Signer],
    ) -> anyhow::Result<Self> {
        let encryptors = secrets_encryptors(&new_secrets)?;
        let new_encrypted = EncryptedData::new(&encryptors, &new_secrets.to_rmp_bytes())?;
        let new_verifiers: Vec<Verifier> =
            new_secrets.signers.iter().map(|s| s.verifier()).collect();
        let new_encryptors: Vec<Encryptor> = new_secrets
            .decryptors
            .iter()
            .map(|d| d.encryptor())
            .collect();

        self.edit_data_signers(
            cond,
            |acc| {
                acc.verifiers = new_verifiers.clone();
                acc.encryptors = new_encryptors.clone();
                acc.encrypted = new_encrypted.clone();
            },
            signers,
        )
    }

    /// Add a new decryptor to the account.
    ///
    /// `existing_secret` is used to decrypt the secrets blob so it can be re-encrypted with
    /// `new_secret` appended. The new encryptor is also added to `Account.encryptors`.
    pub fn secret_add(
        &self,
        existing_secret: &Decryptor,
        new_secret: Decryptor,
        cond: Condition,
        signers: &[&Signer],
    ) -> anyhow::Result<Self> {
        let new_encryptor = new_secret.encryptor();
        let mut secrets = self.decrypt_secrets(existing_secret)?;
        secrets.decryptors.push(new_secret);
        let encryptors = secrets_encryptors(&secrets)?;
        let new_encrypted = EncryptedData::new(&encryptors, &secrets.to_rmp_bytes())?;
        self.edit_data_signers(
            cond,
            |acc| {
                acc.encrypted = new_encrypted.clone();
                acc.encryptors.push(new_encryptor.clone());
            },
            signers,
        )
    }

    /// Remove a decryptor from the account by its `EncryptorID`.
    ///
    /// `existing_secret` is used to decrypt the secrets blob so it can be re-encrypted without
    /// the decryptor matching `rm_id`. The matching encryptor is also removed from `Account.encryptors`.
    pub fn secret_rm(
        &self,
        existing_secret: &Decryptor,
        rm_id: &EncryptorID,
        cond: Condition,
        signers: &[&Signer],
    ) -> anyhow::Result<Self> {
        let mut secrets = self.decrypt_secrets(existing_secret)?;
        secrets
            .decryptors
            .retain(|d| &d.encryptor().get_id() != rm_id);
        let encryptors = secrets_encryptors(&secrets)?;
        let new_encrypted = EncryptedData::new(&encryptors, &secrets.to_rmp_bytes())?;
        self.edit_data_signers(
            cond,
            |acc| {
                acc.encrypted = new_encrypted.clone();
                acc.encryptors.retain(|e| &e.get_id() != rm_id);
            },
            signers,
        )
    }

    /// Add a signer to the account.
    ///
    /// `existing_secret` is used to decrypt the secrets blob so it can be re-encrypted with
    /// `new_signer` appended. The new verifier is also added to `Account.verifiers`.
    pub fn signer_add(
        &self,
        existing_secret: &Decryptor,
        new_signer: Signer,
        cond: Condition,
        signers: &[&Signer],
    ) -> anyhow::Result<Self> {
        let mut secrets = self.decrypt_secrets(existing_secret)?;
        let new_verifier = new_signer.verifier();
        secrets.signers.push(new_signer);
        let encryptors = secrets_encryptors(&secrets)?;
        let new_encrypted = EncryptedData::new(&encryptors, &secrets.to_rmp_bytes())?;
        self.edit_data_signers(
            cond,
            |acc| {
                acc.encrypted = new_encrypted.clone();
                acc.verifiers.push(new_verifier.clone());
            },
            signers,
        )
    }

    /// Remove a signer from the account by its `KeyPairID`.
    ///
    /// `existing_secret` is used to decrypt the secrets blob so it can be re-encrypted without
    /// the signer matching `rm_id`. The matching verifier is also removed from `Account.verifiers`.
    pub fn signer_rm(
        &self,
        existing_secret: &Decryptor,
        rm_id: &KeyPairID,
        cond: Condition,
        signers: &[&Signer],
    ) -> anyhow::Result<Self> {
        let mut secrets = self.decrypt_secrets(existing_secret)?;
        secrets.signers.retain(|s| &s.get_id() != rm_id);
        let encryptors = secrets_encryptors(&secrets)?;
        let new_encrypted = EncryptedData::new(&encryptors, &secrets.to_rmp_bytes())?;
        self.edit_data_signers(
            cond,
            |acc| {
                acc.encrypted = new_encrypted.clone();
                acc.verifiers.retain(|v| &v.get_id() != rm_id);
            },
            signers,
        )
    }
}

fn secrets_encryptors(secrets: &AccountSecrets) -> anyhow::Result<Vec<Encryptor>> {
    if secrets.decryptors.is_empty() {
        return Err(anyhow::anyhow!(
            "AccountSecrets must contain at least one decryptor"
        ));
    }
    Ok(secrets.decryptors.iter().map(|d| d.encryptor()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flcrypto::{
        encryptor::{DecryptorTrait, EncryptorTrait},
        encryptor_argon::{Argon2KdfParams, DecryptorArgon},
        encryptor_x25519::DecryptorX25519,
        signer::{SignerTrait, VerifierTrait},
        signer_ed25519::SignerEd25519,
    };

    /// Build secrets with both an X25519 decryptor and an Argon decryptor.
    fn make_secrets(password: &str) -> anyhow::Result<AccountSecrets> {
        let x25519 = DecryptorX25519::new();
        let signer = SignerEd25519::new();
        let (argon_dec, _) = DecryptorArgon::new_random(password, Argon2KdfParams::testing())?;
        Ok(AccountSecrets {
            decryptors: vec![x25519.into(), argon_dec],
            signers: vec![signer],
        })
    }

    fn make_signer_cond() -> (flcrypto::signer::Signer, Condition) {
        let signer = SignerEd25519::new();
        let cond = Condition::Verifier(signer.verifier());
        (signer, cond)
    }

    #[test]
    fn account_new_encrypt_decrypt() -> anyhow::Result<()> {
        let (_, cond) = make_signer_cond();
        let realm = RealmID::rnd();
        let secrets = make_secrets("pass123")?;
        let x25519_enc_id = secrets.decryptors[0].encryptor().get_id();
        let sig_id = secrets.signers[0].get_id();

        let flo_account = FloAccount::create(realm, "alice", secrets, cond.to_link())?;

        let decryptor = flo_account.cache().password_decryptor("pass123")?;
        let recovered = flo_account.decrypt_secrets(&decryptor)?;

        assert_eq!(recovered.decryptors[0].encryptor().get_id(), x25519_enc_id);
        assert_eq!(recovered.signers[0].get_id(), sig_id);
        Ok(())
    }

    #[test]
    fn account_wrong_password_fails() -> anyhow::Result<()> {
        let (_, cond) = make_signer_cond();
        let realm = RealmID::rnd();
        let flo_account =
            FloAccount::create(realm, "bob", make_secrets("correct")?, cond.to_link())?;

        let bad_dec = flo_account.cache().password_decryptor("wrong")?;
        assert!(flo_account.decrypt_secrets(&bad_dec).is_err());
        Ok(())
    }

    #[test]
    fn account_alias_in_clear() -> anyhow::Result<()> {
        let (_, cond) = make_signer_cond();
        let realm = RealmID::rnd();
        let flo_account =
            FloAccount::create(realm, "carol", make_secrets("pass")?, cond.to_link())?;
        assert_eq!(flo_account.alias(), "carol");
        Ok(())
    }

    #[test]
    fn account_cache_has_keys() -> anyhow::Result<()> {
        let (_, cond) = make_signer_cond();
        let realm = RealmID::rnd();
        let secrets = make_secrets("pass")?;
        let x25519_enc_id = secrets.decryptors[0].encryptor().get_id();
        let sig_id = secrets.signers[0].get_id();

        let flo_account = FloAccount::create(realm, "dave", secrets, cond.to_link())?;
        let account = flo_account.cache();

        assert_eq!(account.encryptors[0].get_id(), x25519_enc_id);
        assert_eq!(account.verifiers[0].get_id(), sig_id);
        Ok(())
    }

    #[test]
    fn account_secret_add() -> anyhow::Result<()> {
        let (signer, cond) = make_signer_cond();
        let realm = RealmID::rnd();
        let secrets = make_secrets("pass")?;
        let flo_account = FloAccount::create(realm, "alice", secrets, cond.clone().to_link())?;

        let new_x25519 = DecryptorX25519::new();
        let new_enc_id = new_x25519.encryptor().get_id();
        let existing = flo_account.cache().password_decryptor("pass")?;

        let updated = flo_account.secret_add(&existing, new_x25519.into(), cond, &[&signer])?;

        // New slot exists in encrypted.
        assert!(updated.cache().encrypted.slots.contains(&new_enc_id));
        // New encryptor in public list.
        assert!(updated
            .cache()
            .encryptors
            .iter()
            .any(|e| e.get_id() == new_enc_id));
        Ok(())
    }

    #[test]
    fn account_secret_rm() -> anyhow::Result<()> {
        let (signer, cond) = make_signer_cond();
        let realm = RealmID::rnd();
        let secrets = make_secrets("pass")?;
        let x25519_id = secrets.decryptors[0].encryptor().get_id();
        let flo_account = FloAccount::create(realm, "bob", secrets, cond.clone().to_link())?;

        let existing = flo_account.cache().password_decryptor("pass")?;
        let updated = flo_account.secret_rm(&existing, &x25519_id, cond, &[&signer])?;

        // Slot removed.
        assert!(!updated.cache().encrypted.slots.contains(&x25519_id));
        // Encryptor removed from public list.
        assert!(!updated
            .cache()
            .encryptors
            .iter()
            .any(|e| e.get_id() == x25519_id));
        Ok(())
    }

    #[test]
    fn account_signer_add() -> anyhow::Result<()> {
        let (signer, cond) = make_signer_cond();
        let realm = RealmID::rnd();
        let secrets = make_secrets("pass")?;
        let flo_account = FloAccount::create(realm, "carol", secrets, cond.clone().to_link())?;

        let new_signer = SignerEd25519::new();
        let new_signer_id = new_signer.get_id();
        let existing = flo_account.cache().password_decryptor("pass")?;

        let updated = flo_account.signer_add(&existing, new_signer.into(), cond, &[&signer])?;

        // Verifier in public list.
        assert!(updated
            .cache()
            .verifiers
            .iter()
            .any(|v| v.get_id() == new_signer_id));
        // Signer in encrypted secrets.
        let recovered = updated.decrypt_secrets(&existing)?;
        assert!(recovered
            .signers
            .iter()
            .any(|s| s.get_id() == new_signer_id));
        Ok(())
    }

    #[test]
    fn account_signer_rm() -> anyhow::Result<()> {
        let (signer, cond) = make_signer_cond();
        let realm = RealmID::rnd();
        let secrets = make_secrets("pass")?;
        let old_signer_id = secrets.signers[0].get_id();
        let flo_account = FloAccount::create(realm, "dave", secrets, cond.clone().to_link())?;

        let existing = flo_account.cache().password_decryptor("pass")?;
        let updated = flo_account.signer_rm(&existing, &old_signer_id, cond, &[&signer])?;

        // Verifier removed from public list.
        assert!(!updated
            .cache()
            .verifiers
            .iter()
            .any(|v| v.get_id() == old_signer_id));
        // Signer removed from encrypted secrets.
        let recovered = updated.decrypt_secrets(&existing)?;
        assert!(!recovered
            .signers
            .iter()
            .any(|s| s.get_id() == old_signer_id));
        Ok(())
    }

    #[test]
    fn account_update_secrets() -> anyhow::Result<()> {
        let (signer, cond) = make_signer_cond();
        let realm = RealmID::rnd();
        let secrets = make_secrets("pass")?;

        let flo_account = FloAccount::create(realm, "eve", secrets, cond.clone().to_link())?;

        // New X25519 + new signer, but reuse the old Argon decryptor (same password →
        // same EncryptorID) so the auth check can open a current slot.
        let new_x25519 = DecryptorX25519::new();
        let new_signer = SignerEd25519::new();
        let old_argon_dec = flo_account.cache().password_decryptor("pass")?;
        let new_secrets = AccountSecrets {
            decryptors: vec![new_x25519.into(), old_argon_dec],
            signers: vec![new_signer],
        };
        let new_x25519_enc_id = new_secrets.decryptors[0].encryptor().get_id();
        let new_sig_id = new_secrets.signers[0].get_id();

        let updated = flo_account.update_secrets(new_secrets, cond, &[&signer])?;

        assert_eq!(updated.alias(), "eve");
        let decryptor = updated.cache().password_decryptor("pass")?;
        let recovered = updated.decrypt_secrets(&decryptor)?;
        assert_eq!(
            recovered.decryptors[0].encryptor().get_id(),
            new_x25519_enc_id
        );
        assert_eq!(recovered.signers[0].get_id(), new_sig_id);
        let account = updated.cache();
        assert_eq!(account.encryptors[0].get_id(), new_x25519_enc_id);
        assert_eq!(account.verifiers[0].get_id(), new_sig_id);
        Ok(())
    }
}

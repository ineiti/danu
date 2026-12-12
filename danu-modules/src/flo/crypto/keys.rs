//! The keys Flo of a [FloAuth](crate::flo::auth): the private keys of an Auth
//! which reads or has a password.
//!
//! The genesis of a Flo isn't signed, so anybody can create a keys Flo with the
//! conditions of an Auth. It is the pointer in the FloAuth which authenticates
//! it: use [FloAuth::check_keys](crate::flo::auth::FloAuth::check_keys) before
//! trusting the `encryptor` or the `recipients`.
//!
//! Older versions of a keys Flo stay validly signed, so a node can hold one of
//! them together with the latest FloAuth. Writing new data may therefore only
//! add access. To remove access, create a new keys Flo with
//! [AccountSecrets::rotate], and set it together with the new `open` using
//! [FloAuth::set](crate::flo::auth::FloAuth::set). A new `update` also needs a
//! new keys Flo: seal the previous secrets in it, else old data is lost.

use danu_crypto::{
    access::ConditionLink,
    encryptor::{Decryptor, DecryptorTrait, Encryptor, EncryptorError},
    encryptor_argon::DecryptorArgon,
    encryptor_x25519::DecryptorX25519,
    signer::Signer,
    signer_ed25519::SignerEd25519,
    tofrombytes::ToFromBytes,
};
use serde::{Deserialize, Serialize};

use super::encryption::EncryptedData;
use crate::{
    dht_storage::core::{Cuckoo, FloConfig},
    flo::{
        flo::{FloContent, FloError, FloWrapper},
        realm::RealmID,
    },
};

/// The private keys of an Auth, sealed in its [AccountKeys].
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct AccountSecrets {
    pub decryptors: Vec<Decryptor>,
    pub signers: Vec<Signer>,
}

/// The keys of an Auth, sealed to its recipients.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct AccountKeys {
    /// What others encrypt to.
    pub encryptor: Encryptor,
    /// Who can open `sealed`. They are kept so that the keys can be sealed
    /// again, also to a password which isn't known.
    pub recipients: Vec<Encryptor>,
    /// The [AccountSecrets].
    pub sealed: EncryptedData,
}

impl FloContent for AccountKeys {
    const FLO_TYPE: &'static str = "ican.li.danu.AccountKeys";
}

pub type FloKeys = FloWrapper<AccountKeys>;

impl AccountSecrets {
    /// New secrets to read, and to sign if the Auth has a password.
    pub fn mint(signs: bool) -> Self {
        Self {
            decryptors: vec![DecryptorX25519::new()],
            signers: signs.then(SignerEd25519::new).into_iter().collect(),
        }
    }

    /// New secrets after removing a member or a leaked password: the signer is
    /// replaced, and the old decryptors are kept to read old data. `open` of
    /// the Auth must be set to the new signer.
    pub fn rotate(&self) -> Self {
        let mut next = Self::mint(!self.signers.is_empty());
        next.decryptors.extend(self.decryptors.iter().cloned());
        next
    }
}

impl AccountKeys {
    /// Seals `secrets` to the `recipients`.
    pub fn seal(secrets: &AccountSecrets, recipients: Vec<Encryptor>) -> anyhow::Result<Self> {
        let encryptor = secrets
            .decryptors
            .first()
            .ok_or_else(|| anyhow::anyhow!("AccountKeys need a decryptor"))?
            .encryptor();
        Ok(Self {
            encryptor,
            sealed: EncryptedData::new(&recipients, &secrets.to_rmp_bytes())?,
            recipients,
        })
    }

    /// Opens the keys with the first decryptor which is a recipient.
    pub fn open(&self, held: &[Decryptor]) -> anyhow::Result<AccountSecrets> {
        let plain = held
            .iter()
            .filter(|d| self.sealed.slots.contains(&d.get_id()))
            .find_map(|d| self.sealed.decrypt(d).ok())
            .ok_or(EncryptorError::NoMatchingDecryptor)?;
        let secrets = AccountSecrets::from_rmp_bytes("AccountSecrets", &plain)?;
        if secrets.decryptors.first().map(|d| d.encryptor()).as_ref() != Some(&self.encryptor) {
            return Err(EncryptorError::DecryptionFailed("not the key of encryptor".into()).into());
        }
        Ok(secrets)
    }

    /// Opens the keys with a password.
    pub fn open_password(&self, password: &str) -> anyhow::Result<AccountSecrets> {
        let held = self
            .sealed
            .slots
            .argon_descriptors()
            .into_iter()
            .map(|(params, salt)| DecryptorArgon::from_password(password, salt, params))
            .collect::<anyhow::Result<Vec<_>>>()?;
        self.open(&held)
    }
}

impl FloKeys {
    /// A new keys Flo governed by `update`, the one of its Auth.
    pub fn create(
        realm: RealmID,
        update: ConditionLink,
        keys: AccountKeys,
    ) -> anyhow::Result<Self> {
        let flo = FloWrapper::from_type_conds(
            realm.clone(),
            FloConfig::new(Cuckoo::None),
            update.clone(),
            update.clone(),
            keys,
        )?;
        flo.check_governed_by(&realm, &update)?;
        Ok(flo)
    }

    /// Checks that `update` is the only condition this Flo ever had. With the
    /// FloID, this excludes keys from somebody who governed it before.
    pub(crate) fn check_governed_by(
        &self,
        realm: &RealmID,
        update: &ConditionLink,
    ) -> anyhow::Result<()> {
        let invalid = |msg: &str| Err(FloError::Invalid(format!("keys Flo: {msg}")).into());
        let flo = self.flo();
        if &flo.realm_id() != realm {
            return invalid("wrong realm");
        }
        if update.needs_no_signature() {
            return invalid("update needs no signature");
        }
        if flo.version().admin != 0 || flo.writer().version != 0 {
            return invalid("conditions have changed");
        }
        if flo.cond_admin() != update || flo.cond() != update {
            return invalid("not governed by update");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use danu_crypto::{
        access::Condition,
        encryptor_argon::Argon2KdfParams,
        signer::{Signer, SignerTrait},
    };

    use super::*;
    use crate::flo::auth::FloAuth;

    struct Key(Signer);

    impl Key {
        fn new() -> Self {
            Self(SignerEd25519::new())
        }
        fn cond(&self) -> Condition {
            Condition::Verifier(self.0.verifier())
        }
        fn link(&self) -> ConditionLink {
            self.cond().to_link()
        }
    }

    fn password(pw: &str) -> Encryptor {
        DecryptorArgon::new_random(pw, Argon2KdfParams::testing())
            .unwrap()
            .0
            .encryptor()
    }

    fn keys_for(update: ConditionLink, realm: &RealmID) -> FloKeys {
        let keys = AccountKeys::seal(&AccountSecrets::mint(true), vec![password("pw")]).unwrap();
        FloKeys::create(realm.clone(), update, keys).unwrap()
    }

    /// An Auth with keys, governed by `admin`.
    fn auth_keys(admin: &Key) -> anyhow::Result<(FloAuth, FloKeys)> {
        let realm = RealmID::rnd();
        let (fa, k) = FloAuth::genesis(realm.clone());
        let keys = keys_for(admin.link(), &realm);
        let fa = fa.set(
            Condition::Verifier(k.verifier()),
            admin.link(),
            ConditionLink::Fail,
            Some(&keys),
            &[&k],
        )?;
        fa.verify()?;
        Ok((fa, keys))
    }

    #[test]
    fn open_by_recipients() -> anyhow::Result<()> {
        let (member, other) = (DecryptorX25519::new(), DecryptorX25519::new());
        let secrets = AccountSecrets::mint(false);
        assert!(secrets.signers.is_empty());
        let keys = AccountKeys::seal(&secrets, vec![member.encryptor(), password("pw")])?;
        assert_eq!(secrets, keys.open(&[other.clone(), member])?);
        assert_eq!(secrets, keys.open_password("pw")?);
        assert!(keys.open(&[other]).is_err());
        assert!(keys.open_password("wrong").is_err());
        Ok(())
    }

    #[test]
    fn rotate_removes_member() -> anyhow::Result<()> {
        let (stays, removed) = (DecryptorX25519::new(), DecryptorX25519::new());
        let old = AccountSecrets::mint(true);
        let pw = password("pw");
        let keys = AccountKeys::seal(
            &old,
            vec![stays.encryptor(), removed.encryptor(), pw.clone()],
        )?;

        let new = keys.open(std::slice::from_ref(&stays))?.rotate();
        // Seals to the password without knowing it.
        let recipients = keys
            .recipients
            .iter()
            .filter(|r| **r != removed.encryptor())
            .cloned()
            .collect();
        let rotated = AccountKeys::seal(&new, recipients)?;
        assert!(rotated.open(&[removed]).is_err());
        assert_eq!(new, rotated.open(&[stays])?);
        assert_eq!(new, rotated.open_password("pw")?);
        assert_ne!(keys.encryptor, rotated.encryptor);
        assert_eq!(1, new.signers.len());
        assert_ne!(old.signers, new.signers);
        assert!(new.decryptors.contains(&old.decryptors[0]));
        Ok(())
    }

    #[test]
    fn encryptor_must_match() -> anyhow::Result<()> {
        let member = DecryptorX25519::new();
        let mut keys = AccountKeys::seal(&AccountSecrets::mint(false), vec![member.encryptor()])?;
        keys.encryptor = DecryptorX25519::new().encryptor();
        assert!(keys.open(&[member]).is_err());
        Ok(())
    }

    #[test]
    fn auth_points_to_keys() -> anyhow::Result<()> {
        let (admin, attacker) = (Key::new(), Key::new());
        let (fa, keys) = auth_keys(&admin)?;
        fa.check_keys(&keys)?;

        // Same update, but not the Flo named by the Auth.
        let fake = keys_for(admin.link(), &fa.flo().realm_id());
        assert!(fa.check_keys(&fake).is_err());

        // New keys by `update`, e.g. a new password.
        let new = AccountKeys::seal(&AccountSecrets::mint(true), vec![password("new")])?;
        let written = keys.edit_data_signers(admin.cond(), |d| *d = new, &[&admin.0])?;
        written.verify()?;
        fa.check_keys(&written)?;

        // Nobody else can write them, also not as the Auth's next admin.
        let data = AccountKeys::seal(&AccountSecrets::mint(true), vec![password("evil")])?;
        assert!(keys
            .edit_data_signers(attacker.cond(), |d| *d = data, &[&attacker.0])
            .map_or(true, |f| f.verify().is_err()));
        Ok(())
    }

    #[test]
    fn changed_conditions_are_refused() -> anyhow::Result<()> {
        let (admin, next) = (Key::new(), Key::new());
        let (fa, keys) = auth_keys(&admin)?;

        let mut moved = keys.clone();
        moved = moved
            .flo()
            .update_admin_signers(admin.cond(), next.link(), &[&admin.0])?
            .try_into()?;
        assert!(fa.check_keys(&moved).is_err());

        // Moved away and back: the previous admin chose the content.
        let back: FloKeys = moved
            .flo()
            .update_admin_signers(next.cond(), admin.link(), &[&next.0])?
            .try_into()?;
        back.verify()?;
        assert_eq!(keys.flo_id(), back.flo_id());
        assert!(fa.check_keys(&back).is_err());

        let rewritten: FloKeys = keys
            .flo()
            .update_writer_signers(admin.cond(), admin.link(), &[&admin.0])?
            .try_into()?;
        assert!(fa.check_keys(&rewritten).is_err());
        Ok(())
    }

    #[test]
    fn new_update_needs_new_keys() -> anyhow::Result<()> {
        let (admin, next) = (Key::new(), Key::new());
        let (fa, keys) = auth_keys(&admin)?;
        let realm = fa.flo().realm_id();
        assert!(fa
            .set_update(admin.cond(), next.link(), &[&admin.0])
            .is_err());
        let set = |keys: Option<&FloKeys>| {
            fa.set(
                admin.cond(),
                next.link(),
                ConditionLink::Fail,
                keys,
                &[&admin.0],
            )
        };
        assert!(set(Some(&keys)).is_err());

        // Without the API, the old keys aren't accepted anymore.
        let flo = fa
            .flo()
            .update_admin_signers(admin.cond(), next.link(), &[&admin.0])?;
        flo.verify()?;
        let bypass: FloAuth = flo.try_into()?;
        assert!(bypass.check_keys(&keys).is_err());

        let new_keys = keys_for(next.link(), &realm);
        let moved = set(Some(&new_keys))?;
        moved.verify()?;
        assert_eq!(2, moved.auth_version());
        moved.check_keys(&new_keys)?;
        assert!(moved.check_keys(&keys).is_err());
        Ok(())
    }

    #[test]
    fn pointer_is_signed() -> anyhow::Result<()> {
        let admin = Key::new();
        let (fa, _) = auth_keys(&admin)?;
        let other = keys_for(admin.link(), &fa.flo().realm_id());

        let mut forged = fa.flo().clone();
        let mut data = fa.cache().clone();
        data.keys = Some(other.flo_id());
        forged.data = crate::flo::flo::FloData::Initial(data.to_flo_data());
        assert!(forged.verify().is_err());

        // Also the pointers of past versions.
        let fa = fa.set_keys(admin.cond(), None, &[&admin.0])?;
        fa.verify()?;
        let mut forged = fa.flo().clone();
        let mut data = fa.cache().clone();
        data.history[1].keys = Some(other.flo_id());
        forged.data = crate::flo::flo::FloData::Initial(data.to_flo_data());
        assert!(forged.verify().is_err());
        Ok(())
    }

    #[test]
    fn set_open_keeps_keys() -> anyhow::Result<()> {
        let (admin, member) = (Key::new(), Key::new());
        let (fa, keys) = auth_keys(&admin)?;
        let fa = fa.set_open(admin.cond(), member.link(), &[&admin.0])?;
        fa.verify()?;
        fa.check_keys(&keys)?;
        Ok(())
    }

    /// Removing a member replaces the keys Flo together with `open`, so that
    /// older versions of the keys aren't accepted anymore.
    #[test]
    fn removed_member_loses_keys() -> anyhow::Result<()> {
        let admin = Key::new();
        let (fa, keys) = auth_keys(&admin)?;
        let old = keys.cache().open_password("pw")?;

        let new = old.rotate();
        let new_open = ConditionLink::Verifier(new.signers[0].get_id());
        let new_keys = FloKeys::create(
            fa.flo().realm_id(),
            admin.link(),
            AccountKeys::seal(&new, vec![password("next")])?,
        )?;
        let fa = fa.set(
            admin.cond(),
            admin.link(),
            new_open,
            Some(&new_keys),
            &[&admin.0],
        )?;
        fa.verify()?;
        fa.check_keys(&new_keys)?;
        assert!(fa.check_keys(&keys).is_err());
        Ok(())
    }

    #[test]
    fn new_update_keeps_old_data() -> anyhow::Result<()> {
        let (admin, next) = (Key::new(), Key::new());
        let (fa, keys) = auth_keys(&admin)?;
        let data = EncryptedData::new(&[keys.cache().encryptor.clone()], b"old data")?;

        let secrets = keys.cache().open_password("pw")?.rotate();
        let new_keys = FloKeys::create(
            fa.flo().realm_id(),
            next.link(),
            AccountKeys::seal(&secrets, vec![password("next")])?,
        )?;
        let fa = fa.set(
            admin.cond(),
            next.link(),
            ConditionLink::Fail,
            Some(&new_keys),
            &[&admin.0],
        )?;
        fa.check_keys(&new_keys)?;
        let opened = new_keys.cache().open_password("next")?;
        assert!(opened
            .decryptors
            .iter()
            .any(|d| data.decrypt(d).is_ok_and(|p| p.as_ref() == b"old data")));
        Ok(())
    }

    /// The realm isn't part of the FloID.
    #[test]
    fn keys_of_another_realm() -> anyhow::Result<()> {
        let admin = Key::new();
        let (fa, keys) = auth_keys(&admin)?;
        let mut flo = keys.flo().clone();
        flo.realm = RealmID::rnd();
        let moved: FloKeys = flo.try_into()?;
        assert_eq!(keys.flo_id(), moved.flo_id());
        assert!(fa.check_keys(&moved).is_err());
        Ok(())
    }

    #[test]
    fn keys_need_a_signed_update() -> anyhow::Result<()> {
        let keys = AccountKeys::seal(&AccountSecrets::mint(true), vec![password("pw")])?;
        assert!(FloKeys::create(RealmID::rnd(), ConditionLink::Pass, keys).is_err());
        Ok(())
    }
}

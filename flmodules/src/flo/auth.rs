//! A FloAuth holds an Auth: who acts as it, and who may change it.
//!
//! - The write condition `W` is `open`: the members, who sign as the Auth.
//! - The admin condition `A` is `update`: who may change `open` and `update`.
//! - The writer version `vw` is the version of the Auth. It only grows.
//! - The data is the [AuthHistory]: the past writers, so that signatures made
//!   with an older version of the Auth can still be verified.
//!
//! `open` only changes with an admin update which commits the new writer
//! together with the new history. Data written by `W` and writers signed by
//! `A` are refused, so members can't change the Auth.
//!
//! A new FloAuth is created with a throwaway key `K` as admin and writer,
//! which fixes its [AuthID]. Its first update sets `update` and `open`, after
//! which `K` is forgotten. Version 0 is never accepted in a signature.

use flarch::nodeids::U256;
use flcrypto::{
    access::{AuthID, Condition, ConditionLink},
    signer::{Signer, SignerTrait},
    signer_ed25519::SignerEd25519,
};
use serde::{Deserialize, Serialize};

use crate::dht_storage::core::{Cuckoo, FloConfig};

use super::{
    flo::{Flo, FloContent, FloError, FloWrapper, WriterProof},
    realm::RealmID,
};

/// The writers of a FloAuth before the current one: entry `k` is the writer
/// of version `k`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct AuthHistory(pub Vec<AuthWriter>);

/// A past writer, with the admin version whose entry committed it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct AuthWriter {
    pub admin_version: u32,
    pub cond: ConditionLink,
}

impl FloContent for AuthHistory {
    const FLO_TYPE: &'static str = "ican.li.danu.Auth";
}

pub type FloAuth = FloWrapper<AuthHistory>;

impl FloAuth {
    /// A new FloAuth governed by the returned throwaway key `K`. Its ID is
    /// already fixed: set its conditions with [FloAuth::set], signed by `K`,
    /// then forget `K`.
    pub fn genesis(realm: RealmID) -> (Self, Signer) {
        let k = SignerEd25519::new();
        let link = ConditionLink::Verifier(k.get_id());
        let fa = FloWrapper::from_type_conds(
            realm,
            FloConfig::nonce(Cuckoo::None, U256::zero()),
            link.clone(),
            link,
            AuthHistory::default(),
        )
        .expect("Creating a FloAuth");
        (fa, k)
    }

    pub fn auth_id(&self) -> AuthID {
        (*self.flo_id()).into()
    }

    /// Who acts as this Auth.
    pub fn open(&self) -> &ConditionLink {
        self.flo().cond()
    }

    /// Who may change this Auth.
    pub fn update(&self) -> &ConditionLink {
        self.flo().cond_admin()
    }

    /// The version of the Auth, used in signatures.
    pub fn auth_version(&self) -> u32 {
        self.flo().writer().version
    }

    /// Sets `update` and `open` in one admin update. `admin` is the current
    /// `update`.
    pub fn set(
        &self,
        admin: Condition,
        update: ConditionLink,
        open: ConditionLink,
        signers: &[&Signer],
    ) -> anyhow::Result<Self> {
        let mut history = self.cache().clone();
        history.0.push(AuthWriter {
            admin_version: self.flo().writer_admin_version(),
            cond: self.open().clone(),
        });
        let flo = self.flo().update_admin_writer_signers(
            admin,
            update,
            open,
            history.to_flo_data(),
            signers,
        )?;
        flo.try_into()
    }

    /// Sets who acts as this Auth. `admin` is the current `update`.
    pub fn set_open(
        &self,
        admin: Condition,
        open: ConditionLink,
        signers: &[&Signer],
    ) -> anyhow::Result<Self> {
        self.set(admin, self.update().clone(), open, signers)
    }

    /// Sets who may change this Auth. `admin` is the current `update`.
    pub fn set_update(
        &self,
        admin: Condition,
        update: ConditionLink,
        signers: &[&Signer],
    ) -> anyhow::Result<Self> {
        self.update_admin_signers(admin, update, signers)
    }
}

impl Flo {
    /// The write condition of this FloAuth at `version`. Only valid for a Flo
    /// which has been verified.
    pub fn auth_cond(&self, version: u32) -> Option<ConditionLink> {
        if self.flo_type() != AuthHistory::FLO_TYPE {
            return None;
        }
        let current = self.writer().version;
        if version == current {
            return Some(self.cond().clone());
        }
        AuthHistory::from_flo(self)
            .ok()?
            .0
            .get(version as usize)
            .map(|w| w.cond.clone())
    }

    /// The first admin entry which committed the current writer. Later
    /// entries which only change `update` commit it again.
    pub fn writer_admin_version(&self) -> u32 {
        let commitment = self.writer_commitment();
        (0..=self.version().admin)
            .find(|&i| self.write_commitment_at(i) == Some(commitment))
            .unwrap_or(self.version().admin)
    }

    /// The admin entry which committed the write condition of `version`: the
    /// admin chain up to it must be valid to trust that condition.
    pub fn auth_admin_version(&self, version: u32) -> Option<u32> {
        if self.flo_type() != AuthHistory::FLO_TYPE {
            return None;
        }
        if version == self.writer().version {
            return Some(self.writer_admin_version());
        }
        AuthHistory::from_flo(self)
            .ok()?
            .0
            .get(version as usize)
            .map(|w| w.admin_version)
    }

    /// Checks the FloAuth rules: the writer was committed by an admin
    /// update, the data was never written by `W`, and each past writer was
    /// committed by the admin entry it names.
    pub(crate) fn verify_auth(&self) -> anyhow::Result<()> {
        let invalid = |msg: &str| Err(FloError::Invalid(format!("FloAuth: {msg}")).into());
        if !matches!(self.writer().proof, WriterProof::Committed) {
            return invalid("writer not committed by an admin update");
        }
        if self.flo_data().version() != 0 {
            return invalid("data written by W");
        }
        let history = AuthHistory::from_flo(self)?;
        if history.0.len() != self.writer().version as usize {
            return invalid("history doesn't match the version");
        }
        for (k, entry) in history.0.iter().enumerate() {
            let prefix = AuthHistory(history.0[..k].to_vec()).to_flo_data();
            let commitment = Flo::write_commitment(
                k as u32,
                &entry.cond,
                &Flo::hash_data(self.flo_type().as_str(), &prefix),
            );
            if self.write_commitment_at(entry.admin_version) != Some(commitment) {
                return invalid("past writer not committed");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use flcrypto::{access::Condition, signer::Signer, tofrombytes::ToFromBytes};

    use super::*;
    use crate::flo::flo::FloData;

    fn key() -> (Signer, Condition, ConditionLink) {
        let s = SignerEd25519::new();
        let c = Condition::Verifier(s.verifier());
        let l = c.to_link();
        (s, c, l)
    }

    /// An Auth at version 1, with its admin and member keys.
    fn auth() -> anyhow::Result<(FloAuth, (Signer, Condition), (Signer, Condition))> {
        let (fa, k) = FloAuth::genesis(RealmID::rnd());
        let (sa, ca, la) = key();
        let (sm, cm, lm) = key();
        let k_cond = Condition::Verifier(k.verifier());
        let fa = fa.set(k_cond, la, lm, &[&k])?;
        Ok((fa, (sa, ca), (sm, cm)))
    }

    #[test]
    fn genesis_then_set() -> anyhow::Result<()> {
        let (genesis, k) = FloAuth::genesis(RealmID::rnd());
        genesis.verify()?;
        assert_eq!(0, genesis.auth_version());

        let (_, _, la) = key();
        let (_, _, lm) = key();
        let (other, oc, _) = key();
        assert!(genesis.set(oc, la.clone(), lm.clone(), &[&other]).is_err());

        let fa = genesis.set(
            Condition::Verifier(k.verifier()),
            la.clone(),
            lm.clone(),
            &[&k],
        )?;
        fa.verify()?;
        assert_eq!(genesis.auth_id(), fa.auth_id());
        assert_eq!(1, fa.auth_version());
        assert_eq!(&la, fa.update());
        assert_eq!(&lm, fa.open());
        assert_eq!(Some(lm), fa.flo().auth_cond(1));
        assert_eq!(
            Some(ConditionLink::Verifier(k.get_id())),
            fa.flo().auth_cond(0)
        );
        assert_eq!(None, fa.flo().auth_cond(2));
        Ok(())
    }

    #[test]
    fn history_keeps_past_writers() -> anyhow::Result<()> {
        let (fa, (sa, ca), (_, cm)) = auth()?;
        let (_, _, l2) = key();
        let (_, _, l3) = key();
        let fa = fa.set_open(ca.clone(), l2.clone(), &[&sa])?;
        let fa = fa.set_update(ca.clone(), ca.to_link(), &[&sa])?;
        let fa = fa.set_open(ca.clone(), l3.clone(), &[&sa])?;
        fa.verify()?;
        assert_eq!(3, fa.auth_version());
        assert_eq!(Some(cm.to_link()), fa.flo().auth_cond(1));
        assert_eq!(Some(l2), fa.flo().auth_cond(2));
        assert_eq!(Some(l3), fa.flo().auth_cond(3));

        let again = Flo::from_rmp_bytes("again", &fa.flo().to_rmp_bytes())?;
        again.verify()?;
        Ok(())
    }

    #[test]
    fn members_cant_change_it() -> anyhow::Result<()> {
        let (fa, (sa, ca), (sm, cm)) = auth()?;
        // A member can't write data.
        let written = fa
            .flo()
            .update_data_signers(cm.clone(), AuthHistory::default(), &[&sm]);
        assert!(written.map_or(true, |f| f.verify().is_err()));
        // A writer signed by the admin, without admin update, is refused.
        let (_, _, l2) = key();
        let signed = fa.update_writer_signers(ca, l2, &[&sa])?;
        assert!(signed.verify().is_err());
        Ok(())
    }

    #[test]
    fn tampered_history() -> anyhow::Result<()> {
        let (fa, (sa, ca), _) = auth()?;
        let (_, _, l2) = key();
        let fa = fa.set_open(ca, l2, &[&sa])?;
        let mut flo = fa.flo().clone();
        let mut history = fa.cache().clone();
        history.0[1].cond = ConditionLink::Pass;
        flo.data = FloData::Initial(history.to_flo_data());
        assert!(flo.verify().is_err());
        Ok(())
    }
}

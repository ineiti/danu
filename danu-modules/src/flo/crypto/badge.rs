use danu_arch::nodeids::U256;
use danu_crypto::{
    access::{BadgeLink, ConditionLink},
    signer::{KeyPairID, Verifier, VerifierTrait},
    signer_ed25519::VerifierEd25519,
    tofrombytes::ToFromBytes,
};
use serde::{Deserialize, Serialize};

use crate::{
    dht_storage::core::{Cuckoo, FloConfig, FloConfigID},
    flo::{
        flo::{Conditions, Flo, FloContent, FloError, FloID},
        flo_v1::{FloV1, FLO_TYPE_VERIFIER_V1},
    },
};

use super::super::{flo::FloWrapper, realm::RealmID};

/// A Verifier is a public key which can verify a signature from a private key.
pub type FloVerifier = FloWrapper<Verifier>;

/// A badge wraps a Condition with a fixed ID.
pub type FloBadge = FloWrapper<BadgeCond>;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct BadgeCond(ConditionLink);

impl FloContent for BadgeCond {
    const FLO_TYPE: &'static str = "ican.li.danu.BadgeCond";
    const LEGACY_FLO_TYPE: Option<&'static str> = Some("flmodules::flo::crypto::badge::BadgeCond");
}

impl BadgeCond {
    pub fn new(cond: ConditionLink) -> Self {
        Self(cond)
    }

    pub fn cond(&self) -> &ConditionLink {
        &self.0
    }
}

impl FloBadge {
    pub fn badge_link(&self) -> BadgeLink {
        BadgeLink {
            id: (*self.flo_id()).into(),
            version: self.data_version(),
            condition: self.cache().0.clone(),
        }
    }
}

/// A Verifier is stored with the raw public key as data, so that
/// `H(D_0) == KeyPairID`.
impl FloContent for Verifier {
    const FLO_TYPE: &'static str = VerifierEd25519::ID_DOMAIN;

    fn to_flo_data(&self) -> bytes::Bytes {
        match self {
            Verifier::Ed25519(ver) => ver.to_bytes().to_vec().into(),
        }
    }

    /// Also accepts a Verifier stored by FloV1. As the FloID of a FloV1
    /// Verifier doesn't bind its data, it checks that the public key fits the
    /// FloID.
    fn from_flo(flo: &Flo) -> anyhow::Result<Self> {
        if flo.flo_type() == FLO_TYPE_VERIFIER_V1 {
            let verifier = Verifier::from_rmp_bytes(FLO_TYPE_VERIFIER_V1, flo.data())?;
            if flo.flo_id() != FloVerifier::calc_id_v1(&verifier.get_id()) {
                return Err(FloError::InvalidContent(
                    FLO_TYPE_VERIFIER_V1.into(),
                    "public key doesn't fit the FloID".into(),
                )
                .into());
            }
            return Ok(verifier);
        }
        flo.check_flo_type(Self::FLO_TYPE)?;
        Ok(Verifier::Ed25519(VerifierEd25519::from_bytes(flo.data())?))
    }
}

impl FloVerifier {
    /// The FloID of a Verifier stored by FloV1.
    pub fn calc_id_v1(kp: &KeyPairID) -> FloID {
        FloV1::calc_flo_id(kp)
    }

    /// The FloID of the FloVerifier holding the public key of `kp`.
    pub fn calc_id(kp: &KeyPairID) -> FloID {
        Flo::calc_flo_id(
            Verifier::FLO_TYPE,
            &Self::config(),
            &Conditions {
                admin: ConditionLink::Fail,
                write: Flo::write_commitment(0, &ConditionLink::Fail, kp),
            },
        )
    }

    pub fn new(rid: RealmID, verifier: Verifier) -> Self {
        FloVerifier::from_type_conds(
            rid,
            Self::config(),
            ConditionLink::Fail,
            ConditionLink::Fail,
            verifier,
        )
        .expect("Creating a FloVerifier")
    }

    fn config() -> FloConfig {
        FloConfig {
            cuckoo: Cuckoo::None,
            calc_id: FloConfigID::Nonce(U256::zero()),
        }
    }
}

#[cfg(test)]
mod test {
    use danu_crypto::{signer::SignerTrait, signer_ed25519::SignerEd25519};

    use super::*;

    #[test]
    fn verifier_id() -> anyhow::Result<()> {
        let verifier = SignerEd25519::new().verifier();
        let kp = verifier.get_id();
        let fv = FloVerifier::new(RealmID::rnd(), verifier.clone());
        fv.verify()?;
        assert_eq!(Verifier::FLO_TYPE, fv.flo().flo_type());
        assert_eq!(*kp, Flo::hash_data(Verifier::FLO_TYPE, fv.data()));
        assert_eq!(FloVerifier::calc_id(&kp), fv.flo_id());
        assert_eq!(
            fv.flo_id(),
            FloVerifier::new(RealmID::rnd(), verifier.clone()).flo_id()
        );

        let fv2: FloVerifier = fv.flo().clone().try_into()?;
        assert_eq!(&verifier, fv2.cache());
        Ok(())
    }

    #[test]
    fn verifier_can_not_change() -> anyhow::Result<()> {
        let signer = SignerEd25519::new();
        let fv = FloVerifier::new(RealmID::rnd(), signer.verifier());
        let other = SignerEd25519::new().verifier();
        assert!(fv
            .edit_data_signers(danu_crypto::access::Condition::Fail, |v| *v = other, &[])
            .is_err());
        Ok(())
    }
}

use flarch::nodeids::U256;
use flcrypto::{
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
    const FLO_TYPE: &'static str = "flmodules::flo::crypto::badge::BadgeCond";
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
    use flcrypto::{signer::SignerTrait, signer_ed25519::SignerEd25519};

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
            .edit_data_signers(flcrypto::access::Condition::Fail, |v| *v = other, &[])
            .is_err());
        Ok(())
    }

    /// Storage must not accept a signature which replaces the Badge's condition
    /// with its own. See BUG-1 in docs/BUGS.md.
    #[test]
    #[ignore = "BUG-1: needs the signed Badge history"]
    fn forged_badge_condition_is_rejected() -> anyhow::Result<()> {
        use flarch::nodeids::NodeID;
        use flcrypto::access::{Badge, Condition, VersionSpec};

        use crate::{
            dht_storage::core::{DHTConfig, RealmConfig, RealmStorage},
            flo::realm::{FloRealm, Realm},
        };

        let realm = FloRealm::from_type(
            RealmID::rnd(),
            ConditionLink::Pass,
            Realm::new(
                "root".into(),
                RealmConfig {
                    max_space: 100_000,
                    max_flo_size: 10_000,
                },
            ),
        )?;
        let rid = realm.realm_id();
        let mut storage = RealmStorage::new(DHTConfig::default(NodeID::rnd()), realm)?;

        let member = SignerEd25519::new();
        let attacker = SignerEd25519::new();
        let member_link = ConditionLink::Verifier(member.get_id());
        let badge = FloBadge::from_type(
            rid.clone(),
            member_link.clone(),
            BadgeCond::new(member_link.clone()),
        )?;
        assert!(storage.upsert_flo(badge.flo().clone()));

        let badge_id: flcrypto::access::BadgeID = (*badge.flo_id()).into();
        let spec = VersionSpec::Minimal(badge_id.clone(), 0);
        let target = FloBadge::from_type(
            rid,
            ConditionLink::Badge(spec.clone()),
            BadgeCond::new(ConditionLink::Fail),
        )?;
        assert!(storage.upsert_flo(target.flo().clone()));

        let claim = |signer: &flcrypto::signer::Signer| {
            Condition::Badge(
                spec.clone(),
                Badge {
                    id: badge_id.clone(),
                    version: 0,
                    condition: Box::new(Condition::Verifier(signer.verifier())),
                },
            )
        };
        let edit = |b: &mut BadgeCond| *b = BadgeCond::new(ConditionLink::Pass);

        let forged = target.edit_data_signers(claim(&attacker), edit, &[&attacker])?;
        assert!(
            !storage.upsert_flo(forged.flo().clone()),
            "the forged Badge signature was accepted"
        );

        let genuine = target.edit_data_signers(claim(&member), edit, &[&member])?;
        assert!(storage.upsert_flo(genuine.flo().clone()));
        Ok(())
    }
}

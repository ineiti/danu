use flcrypto::{
    access::{BadgeLink, ConditionLink},
    signer::{KeyPairID, Verifier, VerifierTrait},
};
use serde::{Deserialize, Serialize};

use crate::flo::{
    flo::{Flo, FloID},
    flo_v1::FloV1,
};

use super::super::{flo::FloWrapper, realm::RealmID};

/// A Verifier is a public key which can verify a signature from a private key.
pub type FloVerifier = FloWrapper<Verifier>;

/// A badge wraps a Condition with a fixed ID.
pub type FloBadge = FloWrapper<BadgeCond>;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct BadgeCond(ConditionLink);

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
            version: self.version(),
            condition: self.cache().0.clone(),
        }
    }
}

impl FloVerifier {
    pub fn calc_id_v1(kp: &KeyPairID) -> FloID {
        FloV1::calc_flo_id(kp)
    }

    pub fn calc_id(kp: &KeyPairID) -> FloID {
        Flo::calc_flo_id(&Flo::flo_type_calc::<Verifier>(), kp)
    }

    pub fn new(rid: RealmID, verifier: Verifier) -> Self {
        let force_id = *verifier.get_id();
        FloVerifier::from_force_id(rid, verifier, force_id).unwrap()
    }
}

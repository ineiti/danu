//! The frozen shape of a FloV1, exactly as it was serialized, and the V1
//! digests needed to verify a converted Flo.
//! See [Converting a FloV1](super::flo#converting-a-flov1).

use std::collections::{BTreeMap, HashMap};

use bytes::Bytes;
use danu_arch::nodeids::U256;
use serde::{Deserialize, Serialize};
use serde_with::{hex::Hex, serde_as};

use danu_crypto::{
    access::{Condition, ConditionLink, ConditionSignature},
    signer::{KeyPairID, Signature, VerifierTrait},
    tofrombytes::ToFromBytes,
};

use crate::{dht_storage::core::Cuckoo, flo::flo::FloID};

use super::realm::RealmID;

/// The flo_type of a Verifier stored by FloV1, with the rmp serialized
/// Verifier as data.
pub(crate) const FLO_TYPE_VERIFIER_V1: &str = "flcrypto::signer::Verifier";

/// The V1 shape of the Flo config. Never change it: FloV1 must keep
/// deserializing the bytes which were already stored.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Default)]
pub(crate) struct FloConfigV1 {
    pub(crate) cuckoo: Cuckoo,
    pub(crate) force_id: Option<U256>,
}

/// The V1 shape of a signature: it carried the resolved condition. Never
/// change it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub(crate) struct ConditionSignatureV1 {
    pub(crate) condition: Condition,
    pub(crate) signatures: HashMap<KeyPairID, Signature>,
}

/// Keeps the signatures, with the public keys and Badge versions taken from
/// the embedded condition. A signature without its public key is dropped, as
/// it can't be verified.
impl From<ConditionSignatureV1> for ConditionSignature {
    fn from(old: ConditionSignatureV1) -> Self {
        let mut sig = ConditionSignature::empty();
        let verifiers: HashMap<KeyPairID, _> = old
            .condition
            .verifiers()
            .into_iter()
            .map(|v| (v.get_id(), v))
            .collect();
        sig.signatures = old
            .signatures
            .into_iter()
            .filter_map(|(id, s)| verifiers.get(&id).map(|v| (id, (v.clone(), s))))
            .collect::<BTreeMap<_, _>>();
        old.condition
            .collect_versions(&mut sig.auths, &mut sig.badges);
        sig
    }
}

/// One version of the V1 condition.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub(crate) struct CondVersionV1 {
    pub(crate) cond: ConditionLink,
    pub(crate) signatures: ConditionSignatureV1,
}

/// The FloV1 as it was serialized. The order of the fields must never change,
/// as rmp serializes structs as arrays.
#[serde_as]
#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct FloV1 {
    pub(crate) realm: RealmID,
    pub(crate) flo_type: String,
    pub(crate) flo_config: FloConfigV1,
    #[serde_as(as = "Hex")]
    pub(crate) data: Bytes,
    pub(crate) data_version: u32,
    pub(crate) data_signature: ConditionSignatureV1,
    pub(crate) nonce: U256,
    pub(crate) cond_genesis: CondVersionV1,
    pub(crate) cond_update: Vec<CondVersionV1>,
}

impl FloV1 {
    pub fn calc_flo_id(hash: &U256) -> FloID {
        FloID::hash_domain_parts("ican.re.fledg.flmodules.flo.Flo", &[&hash.bytes()])
    }

    pub(crate) fn digest_cond_genesis(
        flo_type: &str,
        flo_config: &FloConfigV1,
        cond: &ConditionLink,
        nonce: &U256,
    ) -> U256 {
        U256::hash_domain_parts(
            "flmodules::flo::cond_genesis",
            &[
                flo_type.as_ref(),
                &flo_config.to_rmp_bytes(),
                &cond.to_rmp_bytes(),
                &nonce.bytes(),
            ],
        )
    }

    pub(crate) fn digest_cond_update(id: &FloID, cond_version: u32, cond: &ConditionLink) -> U256 {
        U256::hash_domain_parts(
            "flmodules::flo::cond_update",
            &[
                &id.bytes(),
                &cond_version.to_le_bytes(),
                &cond.to_rmp_bytes(),
            ],
        )
    }

    /// The V1 data digest serialized the number of condition updates as a
    /// `usize`, which is 8 bytes on 64-bit platforms and 4 bytes on wasm32.
    /// This returns both possible digests.
    pub(crate) fn digest_data(id: &FloID, data: &Bytes, data_version: u32, m: u32) -> [U256; 2] {
        let digest = |m: &[u8]| {
            U256::hash_domain_parts(
                "flmodules::flo::data",
                &[&id.bytes(), data, &data_version.to_le_bytes(), m],
            )
        };
        [digest(&(m as u64).to_le_bytes()), digest(&m.to_le_bytes())]
    }
}

#[cfg(test)]
pub(crate) mod test {
    use std::str::FromStr;

    use super::*;
    use crate::dht_storage::core::FloConfigID;
    use crate::flo::{
        blob::{BlobPage, BlobPath, FloBlobPage},
        crypto::badge::FloVerifier,
        flo::{Flo, FloContent, FloData, FloRevision, FloWrapper},
        realm::FloRealm,
    };
    use danu_crypto::{
        access::Condition,
        signer::{Signer, SignerTrait},
        signer_ed25519::SignerEd25519,
    };

    /// A FloV1 serialized by the released FloV1 code, with the signers which
    /// created it.
    pub(crate) struct Fixture {
        pub(crate) name: String,
        pub(crate) flo: Flo,
        pub(crate) json: String,
        pub(crate) flo_id: FloID,
        pub(crate) flo_type: String,
        pub(crate) signers: Vec<Signer>,
    }

    fn from_hex(s: &str) -> Bytes {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect::<Vec<u8>>()
            .into()
    }

    fn fixtures_json() -> serde_json::Value {
        serde_json::from_str(include_str!("fixtures/flo_v1.json")).unwrap()
    }

    pub(crate) fn fixtures() -> Vec<Fixture> {
        fixtures_json()["flos"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| Fixture {
                name: f["name"].as_str().unwrap().into(),
                flo: Flo::from_rmp_bytes("fixture", &from_hex(f["rmp"].as_str().unwrap())).unwrap(),
                json: f["json"].as_str().unwrap().into(),
                flo_id: FloID::from_str(f["flo_id"].as_str().unwrap()).unwrap(),
                flo_type: f["flo_type"].as_str().unwrap().into(),
                signers: f["signers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|s| {
                        Signer::from_rmp_bytes("signer", &from_hex(s.as_str().unwrap())).unwrap()
                    })
                    .collect(),
            })
            .collect()
    }

    pub(crate) fn fixture(name: &str) -> Fixture {
        fixtures().into_iter().find(|f| f.name == name).unwrap()
    }

    fn cond(s: &Signer) -> Condition {
        Condition::Verifier(s.verifier())
    }

    #[test]
    fn fixtures_convert() -> anyhow::Result<()> {
        for f in fixtures() {
            assert_eq!(f.flo_id, f.flo.flo_id(), "{}", f.name);
            assert_eq!(f.flo_type, f.flo.flo_type(), "{}", f.name);
            f.flo
                .verify()
                .map_err(|e| anyhow::anyhow!("{}: {e}", f.name))?;

            let from_json: Flo = serde_json::from_str(&f.json)?;
            assert_eq!(f.flo, from_json, "{}", f.name);

            let again = Flo::from_rmp_bytes("again", &f.flo.to_rmp_bytes())?;
            assert_eq!(f.flo, again, "{}", f.name);
            assert_eq!(f.flo_id, again.flo_id(), "{}", f.name);
        }
        Ok(())
    }

    #[test]
    fn fixtures_versions() {
        let v = |name: &str| fixture(name).flo.version();
        assert_eq!(FloRevision::new(0, 0, 2), v("page_v2"));
        assert_eq!(FloRevision::new(1, 1, 2), v("page_cond1"));
        assert_eq!(FloRevision::new(1, 1, 3), v("page_cond1_v3"));
    }

    #[test]
    fn legacy_flo_types() {
        use crate::flo::{
            blob::{Blob, BlobTag},
            crypto::{badge::BadgeCond, encryption::EncryptedData},
            realm::Realm,
        };
        use crate::testing::wallet::Testing;
        let types = &fixtures_json()["types"];
        let t = |name: &str| types[name].as_str().unwrap().to_string();
        assert_eq!(Some(t("Realm").as_str()), Realm::LEGACY_FLO_TYPE);
        assert_eq!(Some(t("Blob").as_str()), Blob::LEGACY_FLO_TYPE);
        assert_eq!(Some(t("BlobPage").as_str()), BlobPage::LEGACY_FLO_TYPE);
        assert_eq!(Some(t("BlobTag").as_str()), BlobTag::LEGACY_FLO_TYPE);
        assert_eq!(Some(t("BadgeCond").as_str()), BadgeCond::LEGACY_FLO_TYPE);
        assert_eq!(
            Some(t("EncryptedData").as_str()),
            EncryptedData::LEGACY_FLO_TYPE
        );
        assert_eq!(Some(t("Testing").as_str()), Testing::LEGACY_FLO_TYPE);
    }

    #[test]
    fn fixtures_wrap() -> anyhow::Result<()> {
        let realm: FloRealm = fixture("realm").flo.try_into()?;
        assert_eq!(*realm.flo_id(), *realm.realm_id());
        let page: FloBlobPage = fixture("page_cond1_v3").flo.try_into()?;
        assert_eq!(Some(&"three".to_string()), page.get_path());
        let verifier: FloVerifier = fixture("verifier").flo.try_into()?;
        assert_eq!(
            fixture("verifier").signers[0].verifier(),
            verifier.cache().clone()
        );
        Ok(())
    }

    #[test]
    fn legacy_verifier_checks_key() -> anyhow::Result<()> {
        let genuine = fixture("verifier").flo;
        // Search a tampered verifier with a lower hash than the genuine one.
        let tampered = loop {
            let mut flo = genuine.clone();
            flo.data = FloData::V1 {
                version: 0,
                data: SignerEd25519::new().verifier().to_rmp_bytes(),
                signature: ConditionSignature::new(Condition::Fail),
            };
            if flo.hash() < genuine.hash() {
                break flo;
            }
        };
        assert!(tampered.verify().is_err());
        assert!(!tampered.can_replace(&genuine));
        assert!(FloVerifier::try_from(tampered).is_err());
        Ok(())
    }

    #[test]
    fn unsigned_v1_only_for_verifiers() {
        let mut flo = fixture("verifier").flo;
        flo.flo_type = "flmodules::flo::blob::BlobPage".into();
        assert!(flo.verify().is_err());
    }

    #[test]
    fn converted_updates() -> anyhow::Result<()> {
        let f = fixture("page_cond1_v3");
        let (s1, s2) = (&f.signers[0], &f.signers[1]);
        let page: FloBlobPage = f.flo.try_into()?;

        // Data update by W = C_m.
        let page = page.edit_data_signers(cond(s2), |p| p.0.set_path("four".into()), &[s2])?;
        page.verify()?;
        assert_eq!(f.flo_id, page.flo_id());
        assert_eq!(FloRevision::new(1, 1, 4), page.version());
        assert!(page
            .edit_data_signers(cond(s1), |p| p.0.set_path("five".into()), &[s1])
            .is_err());

        // Admin update by A = C_m: the data stays valid.
        let s3 = SignerEd25519::new();
        let page = page.update_admin_signers(cond(s2), cond(&s3).to_link(), &[s2])?;
        page.verify()?;
        assert_eq!(f.flo_id, page.flo_id());
        assert_eq!(FloRevision::new(2, 1, 4), page.version());
        assert_eq!(&cond(s2).to_link(), page.cond());

        // Write update by the new admin.
        let page = page.update_writer_signers(cond(&s3), cond(s1).to_link(), &[&s3])?;
        page.verify()?;
        assert_eq!(FloRevision::new(2, 2, 0), page.version());
        let page = page.edit_data_signers(cond(s1), |p| p.0.set_path("six".into()), &[s1])?;
        page.verify()?;
        assert_eq!(f.flo_id, page.flo_id());
        assert_eq!(FloRevision::new(2, 2, 1), page.version());
        Ok(())
    }

    #[test]
    fn converted_writer_update_without_admin_update() -> anyhow::Result<()> {
        let f = fixture("page_v2");
        let s1 = &f.signers[0];
        let s2 = SignerEd25519::new();
        let page: FloBlobPage = f.flo.try_into()?;
        let page = page.update_writer_signers(cond(s1), cond(&s2).to_link(), &[s1])?;
        page.verify()?;
        assert_eq!(FloRevision::new(0, 1, 0), page.version());
        assert_eq!(&cond(s1).to_link(), page.flo().cond_admin());
        let page = page.edit_data_signers(cond(&s2), |p| p.0.set_path("x".into()), &[&s2])?;
        page.verify()?;
        Ok(())
    }

    #[test]
    fn v1_data_digest_u32_width() -> anyhow::Result<()> {
        let f = fixture("page_cond1_v3");
        let mut flo = f.flo;
        let FloData::V1 { version, data, .. } = flo.data.clone() else {
            panic!("not V1 data");
        };
        let digest = FloV1::digest_data(&flo.flo_id(), &data, version, 1)[1];
        let signer = &f.signers[1];
        let signature = ConditionSignatureV1 {
            condition: cond(signer),
            signatures: HashMap::from([(signer.get_id(), signer.sign(&digest.bytes())?)]),
        };
        flo.data = FloData::V1 {
            version,
            data,
            signature: signature.into(),
        };
        flo.verify()?;
        Ok(())
    }

    #[test]
    fn wrong_admin_len() {
        let mut flo = fixture("page_cond1_v3").flo;
        let FloConfigID::V1 {
            nonce, force_id, ..
        } = flo.flo_config.calc_id.clone()
        else {
            panic!("not V1");
        };
        flo.flo_config.calc_id = FloConfigID::V1 {
            nonce,
            force_id,
            admin_len: 0,
        };
        assert!(flo.verify().is_err());
    }

    #[test]
    fn v1_entry_with_write() {
        let mut flo = fixture("page_cond1_v3").flo;
        flo.admin_updates[0].value.write = U256::rnd();
        assert!(flo.verify().is_err());
    }

    #[test]
    fn v1_data_needs_v1_config() {
        let f = fixture("page_v2");
        let mut flo = f.flo;
        flo.flo_config.calc_id = FloConfigID::Nonce(U256::rnd());
        assert!(flo.verify().is_err());
    }

    #[test]
    fn v1_data_needs_v1_writer_version() -> anyhow::Result<()> {
        let f = fixture("page_v2");
        let s1 = &f.signers[0];
        let s2 = SignerEd25519::new();
        let page: FloWrapper<BlobPage> = f.flo.clone().try_into()?;
        let mut flo = page
            .update_writer_signers(cond(s1), cond(&s2).to_link(), &[s1])?
            .flo()
            .clone();
        flo.data = f.flo.data.clone();
        assert!(flo.verify().is_err());
        Ok(())
    }
}

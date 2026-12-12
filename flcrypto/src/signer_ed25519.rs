use base64::prelude::*;
use bytes::Bytes;
use ed25519_dalek::Signer as _;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::signer::{SignerTrait, VerifierTrait};

use super::signer::{KeyPairID, Signature, Signer, SignerError, Verifier};

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct SignerEd25519 {
    keypair: ed25519_dalek::SigningKey,
}

impl SignerTrait for SignerEd25519 {
    fn sign(&self, msg: &Bytes) -> anyhow::Result<Signature> {
        Ok(self.keypair.sign(msg).to_bytes().to_vec().into())
    }

    fn verifier(&self) -> Verifier {
        Verifier::Ed25519(VerifierEd25519 {
            verifier: self.keypair.verifying_key(),
        })
    }

    fn get_id(&self) -> KeyPairID {
        (*self.verifier().get_id()).into()
    }
}

impl SignerEd25519 {
    #[allow(clippy::new_ret_no_self)]
    pub fn new() -> Signer {
        Signer::Ed25519(Self {
            keypair: ed25519_dalek::SigningKey::generate(&mut UnwrapErr(SysRng)),
        })
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct VerifierEd25519 {
    #[serde(
        serialize_with = "serialize_key_as_base64",
        deserialize_with = "deserialize_key_from_base64"
    )]
    verifier: ed25519_dalek::VerifyingKey,
}

fn serialize_key_as_base64<S>(
    key: &ed25519_dalek::VerifyingKey,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    let base64_str = BASE64_STANDARD.encode(key.to_bytes());
    serializer.serialize_str(&base64_str)
}

fn deserialize_key_from_base64<'de, D>(
    deserializer: D,
) -> Result<ed25519_dalek::VerifyingKey, D::Error>
where
    D: Deserializer<'de>,
{
    use serde::de::Error;

    let base64_str: String = Deserialize::deserialize(deserializer)?;
    let bytes = BASE64_STANDARD
        .decode(base64_str.as_bytes())
        .map_err(|e| D::Error::custom(format!("Base64 decode error: {}", e)))?;
    ed25519_dalek::VerifyingKey::from_bytes(
        &bytes
            .try_into()
            .map_err(|_| D::Error::custom("Invalid key length"))?,
    )
    .map_err(|e| D::Error::custom(format!("Invalid key: {}", e)))
}

impl VerifierTrait for VerifierEd25519 {
    fn verify(&self, msg: &Bytes, sig: &Signature) -> anyhow::Result<()> {
        let s: ed25519_dalek::Signature = TryInto::<[u8; 64]>::try_into(sig.bytes().as_ref())
            .unwrap()
            .into();
        match self.verifier.verify_strict(msg, &s) {
            Ok(_) => Ok(()),
            Err(_) => Err(SignerError::SignatureMessageMismatch.into()),
        }
    }

    fn get_id(&self) -> KeyPairID {
        KeyPairID::hash_domain_parts(Self::ID_DOMAIN, &[self.verifier.as_bytes()])
    }
}

impl VerifierEd25519 {
    /// The domain used to calculate the [KeyPairID] from the public key.
    /// It keeps the old fledger name: changing it would change every
    /// [KeyPairID], and the IDs stored in FloV1 signatures and conditions.
    pub const ID_DOMAIN: &'static str = "ican.re.fledg.flmodules.crypto.verifier_ed25519";

    /// The raw 32 bytes of the public key.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.verifier.to_bytes()
    }

    /// Creates a verifier from the raw 32 bytes of the public key.
    pub fn from_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        let bytes: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("Invalid ed25519 key length: {}", bytes.len()))?;
        Ok(Self {
            verifier: ed25519_dalek::VerifyingKey::from_bytes(&bytes)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ed25519() -> anyhow::Result<()> {
        let signer = SignerEd25519::new();
        let verifier = signer.verifier();
        let msg1 = Bytes::from("message1");
        let msg2 = Bytes::from("message2");

        let sig1 = signer.sign(&msg1)?;
        let sig2 = signer.sign(&msg2)?;

        verifier.verify(&msg1, &sig1)?;
        verifier.verify(&msg2, &sig2)?;

        assert!(verifier.verify(&msg1, &sig2).is_err());
        assert!(verifier.verify(&msg2, &sig1).is_err());

        Ok(())
    }

    #[test]
    fn raw_bytes() -> anyhow::Result<()> {
        let Verifier::Ed25519(ver) = SignerEd25519::new().verifier();
        let bytes = ver.to_bytes();
        assert_eq!(32, bytes.len());
        assert_eq!(ver, VerifierEd25519::from_bytes(&bytes)?);
        assert_eq!(
            ver.get_id(),
            KeyPairID::hash_domain_parts(VerifierEd25519::ID_DOMAIN, &[&bytes])
        );
        assert!(VerifierEd25519::from_bytes(&bytes[1..]).is_err());
        Ok(())
    }

    #[test]
    fn serializing() -> anyhow::Result<()> {
        let signer = SignerEd25519::new();
        let ver = signer.verifier();
        println!("{}", serde_yaml::to_string(&ver)?);
        Ok(())
    }
}

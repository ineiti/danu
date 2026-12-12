//! Keys, signatures and ciphertexts that deployed nodes have already stored
//! must stay readable after dependency upgrades (ed25519-dalek, x25519-dalek,
//! aes-gcm, argon2, hkdf, sha2, ...).
//!
//! `fixtures/compat_v0_10.yaml` was written by `generate_fixture` with the
//! crate versions of danu_crypto 0.10. Regenerate it only on purpose:
//!
//!     cargo test -p danu_crypto --test compat -- --ignored generate_fixture

use base64::prelude::*;
use bytes::Bytes;
use danu_crypto::{
    encryptor::{Decryptor, DecryptorTrait, EncryptorSlots, EncryptorTrait},
    encryptor_argon::{Argon2KdfParams, DecryptorArgon},
    encryptor_x25519::DecryptorX25519,
    signer::{Signature, Signer, SignerTrait, Verifier, VerifierTrait},
    signer_ed25519::SignerEd25519,
    tofrombytes::ToFromBytes,
};
use serde::{Deserialize, Serialize};

const FIXTURE: &str = "tests/fixtures/compat_v0_10.yaml";
const MSG: &[u8] = b"danu compatibility message";
const PASSWORD: &str = "correct horse battery staple";

#[derive(Serialize, Deserialize)]
struct Fixture {
    signer_yaml: String,
    signer_rmp: String,
    verifier_yaml: String,
    verifier_rmp: String,
    verifier_id: String,
    signature: String,

    decryptor_yaml: String,
    decryptor_rmp: String,
    encryptor_yaml: String,
    encryptor_id: String,
    ciphertext: String,

    argon_salt: String,
    argon_params: Argon2KdfParams,
    argon_id: String,
    argon_encryptor_yaml: String,
    argon_ciphertext: String,

    slots_rmp: String,
}

fn b64(b: &[u8]) -> String {
    BASE64_STANDARD.encode(b)
}

fn unb64(s: &str) -> Bytes {
    BASE64_STANDARD.decode(s).unwrap().into()
}

fn argon_params() -> Argon2KdfParams {
    // The production parameters, so the real derivation path is covered.
    Argon2KdfParams::default()
}

#[test]
#[ignore]
fn generate_fixture() -> anyhow::Result<()> {
    let signer = SignerEd25519::new();
    let verifier = signer.verifier();
    let signature = signer.sign(&Bytes::from_static(MSG))?;

    let decryptor = DecryptorX25519::new();
    let encryptor = decryptor.encryptor();
    let ciphertext = encryptor.encrypt(MSG)?;

    let (argon, salt) = DecryptorArgon::new_random(PASSWORD, argon_params())?;
    let argon_enc = argon.encryptor();
    let argon_ciphertext = argon_enc.encrypt(MSG)?;

    let slots = EncryptorSlots::encrypt(&[encryptor.clone(), argon_enc.clone()], MSG)?;

    let fixture = Fixture {
        signer_yaml: serde_yaml::to_string(&signer)?,
        signer_rmp: b64(&signer.to_rmp_bytes()),
        verifier_yaml: serde_yaml::to_string(&verifier)?,
        verifier_rmp: b64(&verifier.to_rmp_bytes()),
        verifier_id: format!("{}", verifier.get_id()),
        signature: b64(signature.bytes()),

        decryptor_yaml: serde_yaml::to_string(&decryptor)?,
        decryptor_rmp: b64(&decryptor.to_rmp_bytes()),
        encryptor_yaml: serde_yaml::to_string(&encryptor)?,
        encryptor_id: format!("{}", encryptor.get_id()),
        ciphertext: b64(&ciphertext),

        argon_salt: b64(&salt),
        argon_params: argon_params(),
        argon_id: format!("{}", argon.get_id()),
        argon_encryptor_yaml: serde_yaml::to_string(&argon_enc)?,
        argon_ciphertext: b64(&argon_ciphertext),

        slots_rmp: b64(&slots.to_rmp_bytes()),
    };
    std::fs::create_dir_all("tests/fixtures")?;
    std::fs::write(FIXTURE, serde_yaml::to_string(&fixture)?)?;
    Ok(())
}

#[test]
fn read_v0_10_data() -> anyhow::Result<()> {
    let f: Fixture = serde_yaml::from_str(&std::fs::read_to_string(FIXTURE)?)?;
    let msg = Bytes::from_static(MSG);
    let signature = Signature::from(unb64(&f.signature).to_vec());

    // Signer and verifier load from both encodings and keep their ids.
    let signer: Signer = serde_yaml::from_str(&f.signer_yaml)?;
    assert_eq!(
        signer,
        Signer::from_rmp_bytes("signer", &unb64(&f.signer_rmp))?
    );
    let verifier: Verifier = serde_yaml::from_str(&f.verifier_yaml)?;
    assert_eq!(
        verifier,
        Verifier::from_rmp_bytes("verifier", &unb64(&f.verifier_rmp))?
    );
    assert_eq!(f.verifier_id, format!("{}", verifier.get_id()));
    assert_eq!(verifier, signer.verifier());
    assert_eq!(f.verifier_yaml, serde_yaml::to_string(&verifier)?);
    assert_eq!(f.signer_yaml, serde_yaml::to_string(&signer)?);

    // Old signatures verify, and ed25519 signing is deterministic.
    verifier.verify(&msg, &signature)?;
    assert_eq!(signature, signer.sign(&msg)?);

    // X25519: the stored secret decrypts the stored ciphertext.
    let decryptor: Decryptor = serde_yaml::from_str(&f.decryptor_yaml)?;
    assert_eq!(
        decryptor,
        Decryptor::from_rmp_bytes("decryptor", &unb64(&f.decryptor_rmp))?
    );
    assert_eq!(f.encryptor_id, format!("{}", decryptor.get_id()));
    assert_eq!(
        f.encryptor_yaml,
        serde_yaml::to_string(&decryptor.encryptor())?
    );
    assert_eq!(MSG, decryptor.decrypt(&unb64(&f.ciphertext))?.as_ref());

    // Argon: the password derives the same key pair from the stored salt.
    let salt: [u8; 32] = unb64(&f.argon_salt).as_ref().try_into()?;
    let argon = DecryptorArgon::from_password(PASSWORD, salt, f.argon_params.clone())?;
    assert_eq!(f.argon_id, format!("{}", argon.get_id()));
    assert_eq!(
        f.argon_encryptor_yaml,
        serde_yaml::to_string(&argon.encryptor())?
    );
    assert_eq!(MSG, argon.decrypt(&unb64(&f.argon_ciphertext))?.as_ref());

    // EncryptorSlots open with either decryptor.
    let slots = EncryptorSlots::from_rmp_bytes("slots", &unb64(&f.slots_rmp))?;
    assert_eq!(MSG, slots.decrypt(&decryptor)?.as_ref());
    assert_eq!(MSG, slots.decrypt(&argon)?.as_ref());

    Ok(())
}

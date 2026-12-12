# Crypto Wrappers

This crypto wrapper defines the following main structures:

- `Signer` - a generic structure to sign messages
- `Verifier` - a generic structure to verify signed messages
- `Condition` / `ConditionLink` - an N-of-T combination of verifiers and Auths
- `ConditionSignature` - the signatures fulfilling a `Condition`
- `Encryptor` / `Decryptor` - encrypt data to one or more recipients

An example use-case is the following:

- A user holds a `Signer`, and an Auth (a `FloAuth` in `danu-modules`) whose write
  condition points to the `Verifier` of that `Signer`. Key rotation is an update of the Auth.
- A group is an Auth whose write condition is an `NofT` of the members' Auths.
- A Flo uses these Auths in its admin and write conditions: changing the members of
  an Auth changes who can update all the Flos pointing to it.

## Signer and Verifier

Currently there is an implementation for:

- `Ed25519` for good old EDDSA signatures

An `MlDSA` implementation for FIPS 204 compatible signatures exists in `signer_mldsa.rs`,
but is currently disabled.

## Condition

A `ConditionLink` holds only the IDs and is what a Flo stores:

- `Verifier(KeyPairID)` - a single public key
- `NofT(n, links)` - at least `n` of the links must sign: `n == 1` is an OR, `n == t` an AND
- `Auth(FloAuthID)` - whoever acts as the Auth: its write condition at the version
  named in the signature
- `Pass` / `Fail` - always / never fulfilled
- `Badge(..)` - legacy: only found in the V1 parts of Flos converted from FloV1

A `Condition` is the same tree with the verifiers and Auth conditions resolved, so a
`ConditionSignature` can be verified against it. The signature records the version of
each Auth used to sign.

## Encryptor and Decryptor

Asymmetric encryption support, analogous to `Signer` / `Verifier`:

- `EncryptorX25519` / `DecryptorX25519` - X25519 ECDH with AES256-GCM
- `EncryptorArgon` / `DecryptorArgon` - a key derived from a password via Argon2id
  (`Argon2KdfParams`)
- `EncryptorSlots` - one encrypted copy of a symmetric key per `EncryptorID`; any one slot
  recovers the key, so the recipients form a flat OR

`FloEncrypted` in `danu-modules` encrypts its data with a single symmetric key, stored in
its `EncryptorSlots`. Adding a new recipient requires an existing `Decryptor` to unwrap
the symmetric key and re-encrypt it for the new `Encryptor`.

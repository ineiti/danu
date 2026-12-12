//! # Flo: conditions, signatures and versions
//!
//! A Flo is governed by two conditions:
//!
//! - the **admin condition** `A`: who may replace `A` itself or `W`.
//! - the **write condition** `W`: who may change the data. Only `W` can
//!   change the data, `A` can't.
//!
//! A Flo stores:
//!
//! ```text
//! struct Flo {
//!     realm: RealmID,                           // not part of the FloID
//!     flo_type: String,
//!     flo_config: FloConfig,
//!     admin_genesis: Conditions,                // A_0, C_0
//!     admin_updates: Vec<Signed<Conditions>>,   // A_1..A_n, C_1..C_n
//!     writer: Writer,
//!     data: FloData,
//! }
//!
//! struct Conditions {
//!     admin: ConditionLink,                     // A_i
//!     write: U256,                              // C_i
//! }
//!
//! struct Signed<T> {
//!     value: T,
//!     signature: Signature,
//! }
//!
//! struct Writer {
//!     version: u32,                             // vw
//!     cond: ConditionLink,                      // W
//!     proof: WriterProof,
//! }
//!
//! enum WriterProof {
//!     Committed,                                // C == C_n
//!     Signed(Signature),                        // by A_n
//! }
//!
//! enum FloData {
//!     Initial(Bytes),                           // D == D_0, vd = 0
//!     Written {
//!         initial: U256,                        // H(D_0)
//!         version: u32,                         // vd >= 1
//!         data: Bytes,                          // D
//!         signature: Signature,                 // by W
//!     },
//!     V1 { version: u32, data: Bytes, signature: Signature },
//! }
//! ```
//!
//! The versions are:
//!
//! - `n = admin_updates.len()`: the admin version.
//! - `vw`: the writer version, incremented each time `W` changes, never reset.
//! - `vd`: the data version, reset to 0 each time `W` changes, incremented
//!   each time `W` writes.
//!
//! `D_0` is the data at the moment the current `W` was set. The write
//! commitment `C = H(vw, H(W), H(D_0))` binds the current `W` to its version
//! and its initial data. `H(D_0)` is `H(D)` as long as `W` hasn't written,
//! and `initial` afterwards.
//!
//! `Signature` is a `ConditionSignature`: the signatures with the public key
//! of each signer, and the version of each Auth used. It holds no condition.
//! Each key signs the digest together with these versions,
//! `H("ican.li.danu.crypto.ConditionSignature", digest, auths, badges)`, so nobody else
//! can change them. Only the V1 parts of a converted Flo sign the plain digest.
//! "Signed by `X`" means the signatures fulfill the stored condition `X` for
//! the digest. An `Auth(id)` in `X` is replaced by the write condition of the
//! FloAuth `id` at the version named in the signature, which storage looks up
//! (see [Auths](super::auth)). `Flo::verify` knows no Auths, so a Flo signed
//! through an Auth only verifies with `Flo::verify_with` and a resolver.
//!
//! `H(domain, ...)` below is `U256::hash_domain_parts`, with these hashes:
//!
//! - `H(D) = H(flo_type, D)`;
//! - `H(W) = H("ican.li.danu.flo.condition", rmp(W))`;
//! - `C = H("ican.li.danu.flo.write_commitment", vw, H(W), H(D_0))`.
//!
//! All versions `n`, `vw` and `vd` are hashed as `u32` little endian, and
//! structs as their rmp serialization. All domains are distinct from the
//! FloV1 domains, so a V1 signature never verifies as a V2 signature and
//! vice versa. Only the hashes which can't be recomputed are stored: `C_i` for
//! each admin entry, and `H(D_0)` once `W` has written.
//!
//! `flo_type` is the fixed name `FloContent::FLO_TYPE` declared by each
//! stored type, never derived from the Rust path, so moving a type or changing the compiler can't
//! change it. All types use the `ican.li.danu.` prefix. Flos converted from
//! FloV1 keep the `flo_type` they had then, e.g. `flmodules::flo::realm::Realm`,
//! because their signatures and IDs depend on it: a type stored by FloV1
//! declares it as `FloContent::LEGACY_FLO_TYPE`. `FloContent::from_flo`
//! reads the value from a Flo with either `flo_type`, and returns
//! `FloError::InvalidFloType` for another `flo_type`, or
//! `FloError::InvalidContent` if the data doesn't fit.
//!
//! A condition appearing in a Flo doesn't mean its signers agreed to it: only
//! a signature shows that. The genesis isn't signed, so nothing shows that
//! the signers of `A_0` agreed to the Flo. Data signed by `W` shows that `W`
//! wrote it.
//!
//! ## Creating a Flo
//!
//! A Flo with admin condition `A_0`, write condition `W_0` and data `D_0`
//! has `vw = 0`, `vd = 0`, `C_0 = H(0, H(W_0), H(D_0))`,
//! `writer = { 0, W_0, Committed }` and `data = Initial(D_0)`. No signature
//! is needed.
//!
//! `flo_config.calc_id` defines the `FloID`:
//!
//! - `FloConfigID::Nonce(nonce)`:
//!   `FloID = H("ican.li.danu.flo.Flo", flo_type, flo_config, admin_genesis)`.
//!   So the `FloID` binds `A_0`, `W_0` and `D_0`, and the genesis can never
//!   change. The nonce lets two Flos with the same genesis have different IDs.
//! - `FloConfigID::V1 { .. }`: a converted FloV1, see
//!   [Converting a FloV1](#converting-a-flov1).
//!
//! A Flo whose ID must be calculated from a known value uses a fixed nonce
//! and puts that value into its genesis. A `FloVerifier` has
//! `flo_type = "ican.re.fledg.flmodules.crypto.verifier_ed25519"`, the
//! domain of the `KeyPairID` (kept, as it defines every `KeyPairID`), the public key as data, `A_0 = W_0 = Fail` and
//! `Nonce(0)`. Then `H(D_0) == KeyPairID`, so anybody knowing the `KeyPairID`
//! can calculate the `FloID`. And any Flo with this `FloID` holds the public
//! key of this `KeyPairID`, which can never change.
//!
//! ## Updating a Flo
//!
//! - **Data** `D -> D'`: `W` signs
//!   `digest_data = H("ican.li.danu.flo.data", flo_id, vw, vd+1, H(D'))`.
//!   `data = Written { H(D_0), vd+1, D', signature }`.
//! - **Write condition** `W -> W'`: `A_n` signs
//!   `digest_writer = H("ican.li.danu.flo.writer", flo_id, n, C')` with
//!   `C' = H(vw+1, H(W'), H(D))`.
//!   `writer = { vw+1, W', Signed(signature) }` and `data = Initial(D)`: the
//!   data doesn't change, it becomes the initial data of `W'`.
//! - **Admin condition** `A_n -> A_n+1`: `A_n` signs
//!   `digest_admin = H("ican.li.danu.flo.admin_update", flo_id, n+1, Conditions_n+1)`
//!   with `Conditions_n+1 = { A_n+1, C }` and the current `C`.
//!   `writer.proof = Committed`, `data` is unchanged.
//!
//! An admin update needs neither the signers of `W` nor of `A_n+1`, and a
//! change of `W` doesn't need the signers of `W'`. If `A_n+1` can't be
//! satisfied, the Flo can't change its conditions anymore. The data
//! signature is bound to `vw` and not to `n`, so it stays valid over admin
//! updates.
//!
//! ## Verifying a Flo
//!
//! A reader holding only the current Flo checks, in this order:
//!
//! 1. **Genesis**: the `FloID` is calculated from `admin_genesis`.
//! 2. **Admin updates**: for every `i` in `1..=n`, the signature of
//!    `admin_updates[i-1]` has `A_i-1` as condition and verifies
//!    `digest_admin(i, Conditions_i)`. So every admin condition was set by
//!    its predecessor, back to `A_0`.
//! 3. **Writer**: with `C = H(vw, H(W), H(D_0))`, one of
//!    - `Committed` and `C == C_n`: `W` was committed by the current admin
//!      condition;
//!    - `Signed(signature)`, with `A_n` as condition, verifying
//!      `digest_writer(n, C)`: `W` was set by the current admin condition.
//! 4. **Data**: one of
//!    - `Initial(D)`: `H(D)` is part of `C`, which was checked in 3.;
//!    - `Written`: the signature has `W` as condition and verifies
//!      `digest_data(vw, vd, H(D))`, and `vd >= 1`.
//!
//! `digest_writer` includes `n`, so a replaced `A_k` can't set a new `W`.
//! A replaced `W` can't sign new data: its signature has the wrong condition
//! or is bound to an older `vw`.
//!
//! Verification can't prove that a Flo is the latest one. An older Flo
//! verifies as well, e.g. with a previous `W` signed by the same `A_n`, and
//! so does a fork: the signers of a replaced `A_k` can still sign a
//! different `Conditions_k+1` and build a chain of their own. Only storage
//! can detect this.
//!
//! ## Storing a Flo
//!
//! Storage only knows `Flo`, never the stored type. A Flo's version is the
//! `FloRevision` `(n, vw, vd)`, compared in this order. An Auth uses `vw` as
//! its version, which never decreases.
//!
//! - **New Flo** (no Flo stored with this `FloID`): it is stored if the
//!   verification above succeeds.
//! - **Update** (a Flo with this `FloID` is stored): the new Flo replaces the
//!   stored one if it verifies and
//!   - has the same `flo_type`, `flo_config` and `admin_genesis`;
//!   - the stored `admin_updates` are a prefix of its `admin_updates`;
//!   - its version is higher than the stored one. For the same version, the
//!     Flo with the lower hash wins, so that all nodes agree;
//!   - each signature the stored Flo doesn't have is also valid for the
//!     latest stored version of its Auths, so members removed from an Auth
//!     can't sign anymore. Signatures already stored keep the version they
//!     used, and a Flo the node has never seen may use any version.
//!
//! Signatures through an Auth need the FloAuth. A Flo whose Auths are
//! missing is refused and comes back with the next sync. FloAuths arriving
//! together, or waiting for each other, are verified together, entry by entry
//! of their admin chains. FloAuths are never evicted.
//!
//! Comparing `vw` before `vd` makes a replaced `W` lose: even if it signs
//! data with a high `vd` on a node which missed the change of `W`, the Flo
//! with the higher `vw` replaces it as soon as it reaches that node. A Flo
//! whose conditions are `Fail` can never change, as nobody can sign anything
//! new.
//!
//! A fork by the signers of a replaced `A_k` is only rejected by nodes which
//! already store the original admin updates beyond `k`. Nodes which only
//! know `A_0..A_k` keep whichever version reaches them first. If old admin
//! keys may be compromised, the admin update must reach the nodes quickly:
//! replacing the keys doesn't undo a fork that already exists.
//!
//! ## Converting a FloV1
//!
//! A `FloV1` has a single condition `C`, used both as admin and as write
//! condition:
//!
//! - `cond_genesis = C_0`, signed by `C_0` over
//!   `H("flmodules::flo::cond_genesis", flo_type, FloConfigV1, C_0, nonce)`;
//! - `cond_update[i-1] = C_i`, signed by `C_i-1` over
//!   `H("flmodules::flo::cond_update", flo_id, i, C_i)`;
//! - `data_signature` by `C_m` over
//!   `H("flmodules::flo::data", flo_id, data, dv, m)`, with
//!   `m = cond_update.len()` serialized as `usize`: 8 bytes natively, 4
//!   bytes on wasm32. Both widths are accepted;
//! - `FloID = H("ican.re.fledg.flmodules.flo.Flo", force_id or genesis digest)`.
//!
//! `From<FloV1> for Flo` converts automatically and keeps the V1 update and
//! data signatures: no signer is involved. The V1 genesis signature is
//! dropped, as the V1 `FloID` either binds the genesis, or is a `force_id`
//! which is only used by `FloVerifier`s with `Fail` conditions.
//!
//! - `admin_genesis = { C_0, 0 }`, `admin_updates[i-1] = { { C_i, 0 }, V1
//!   signature }`: the `write` of converted entries is 0 and unused.
//! - `writer = { m, C_m, Committed }`: the V1 condition is also the write
//!   condition.
//! - `data = V1 { dv, data, data_signature }`: the V1 data is `D_0` of `C_m`.
//!
//! `flo_config.calc_id = FloConfigID::V1 { nonce, force_id, admin_len: m }`
//! records the minimal information needed to verify the V1 parts. `nonce`,
//! `force_id` and `flo_config.cuckoo` rebuild the V1 genesis digest over
//! `FloConfigV1 { cuckoo, force_id }` and the V1 `FloID`, so the `FloID` of
//! a converted Flo never changes. `admin_len <= n` always holds.
//!
//! Verification of a converted Flo differs from a fresh Flo only here:
//!
//! 1. **Genesis**: V1 genesis digest and V1 `FloID`. `admin_genesis.write`
//!    is 0.
//! 2. **Admin updates**: entries `i <= admin_len` have `write == 0` and verify
//!    the V1 digest, entries `i > admin_len` verify `digest_admin`.
//! 3. **Writer**: if `n == admin_len`, `Committed` means `vw == admin_len` and
//!    `W == A_n`. Otherwise `C_n` is a V2 commitment.
//! 4. **Data**: `V1` is only valid with `vw == admin_len` and
//!    `W == A_admin_len`, and its signature has `W` as condition and verifies
//!    the V1 data digest with `m = admin_len`. `H(D_0) = H(D)` for `V1`.
//!    A V1 Flo with a `force_id`, `admin_len == 0` and `W == Fail` can't be
//!    signed, and its `FloID` doesn't bind its data. Its V1 data is only
//!    accepted without a signature if `flo_type` is
//!    `danu_crypto::signer::Verifier` and the data is a `Verifier` whose
//!    `KeyPairID` is the `force_id`.
//!
//! All operations on a converted Flo are the same as on a fresh Flo, so it
//! can move to V2 one condition at a time:
//!
//! - **data update**: `W = C_m` signs `digest_data(m, dv+1, H(D'))`.
//!   `data = Written { H(D_V1), dv+1, D', signature }`.
//! - **write update**: `C_m` signs `digest_writer(m, C')` with
//!   `C' = H(m+1, H(W'), H(D))`. `A` is still the V1 condition `C_m`.
//! - **admin update**: `C_m` signs `digest_admin(m+1, { A_m+1, C })` with
//!   `C = H(m, H(C_m), H(D_0))`. `W` is still the V1 condition `C_m`, and the
//!   V1 data signature stays valid.
//!
//! A converted Flo thus behaves like a fresh Flo created with `W_0 = A_0`.
//!
//! The values in `FloConfigID::V1` can't be abused, since every wrong value
//! fails verification:
//!
//! - `FloConfigID::V1` selects the V1 `FloID` formula, so dropping it, or
//!   adding it to a fresh Flo, yields a different `FloID`.
//! - A wrong `admin_len` checks a V1 entry against a V2 digest or vice versa.
//! - `FloData::V1` is only accepted with `FloConfigID::V1`.

use std::fmt::Display;

use bytes::Bytes;
use danu_arch::nodeids::U256;
use danu_macro::{AsU256, VersionedSerde};
use danu_wasm::wasm_data;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_with::{hex::Hex, serde_as};
use thiserror::Error;

use danu_crypto::{
    access::{AuthResolver, Condition, ConditionLink, ConditionSignature, NoAuths, VersionSpec},
    signer::{Signer, SignerError, Verifier, VerifierTrait},
    tofrombytes::{TFBError, ToFromBytes},
};

use crate::dht_storage::core::{Cuckoo, FloConfig, FloConfigID};

use super::flo_v1::{FloConfigV1, FloV1, FLO_TYPE_VERIFIER_V1};
use super::realm::{GlobalID, RealmID};

#[derive(Debug, Error)]
pub enum FloError {
    #[error("{0}")]
    DeserializationTFB(#[from] TFBError),
    #[error("Couldn't deserialize {0}: '{1:?}'")]
    Deserialization(String, String),
    #[error("Couldn't serialize: {0}")]
    Serialization(String),
    #[error("RMP serialization error {0}")]
    RmpSerialization(#[from] rmp_serde::encode::Error),
    #[error("Expected flo_type '{0}', but was '{1}'")]
    InvalidFloType(String, String),
    #[error("Invalid content for flo_type '{0}': {1}")]
    InvalidContent(String, String),
    #[error("SignerError: {0}")]
    SignerError(#[from] SignerError),
    #[error("Invalid Flo: {0}")]
    Invalid(String),
}

/// A FloID represents a unique data blob in one realm.
#[derive(AsU256, Deserialize, Serialize, Clone, PartialEq, Eq, Hash)]
#[wasm_data]
pub struct FloID(U256);

/// A type which can be stored in a Flo.
///
/// `FLO_TYPE` is a fixed name, never derived from the Rust path. New types
/// use the `ican.li.danu.` prefix, types which were already stored by FloV1
/// keep the Rust path they had then.
pub trait FloContent: Serialize + DeserializeOwned + Clone {
    const FLO_TYPE: &'static str;
    /// The `flo_type` this type had in FloV1. Flos converted from FloV1 keep
    /// it, so it is accepted when reading a Flo.
    const LEGACY_FLO_TYPE: Option<&'static str> = None;

    /// Returns true if a Flo with this `flo_type` holds this type.
    fn accepts_flo_type(flo_type: &str) -> bool {
        flo_type == Self::FLO_TYPE || Self::LEGACY_FLO_TYPE == Some(flo_type)
    }

    /// The data of the Flo holding this value.
    fn to_flo_data(&self) -> Bytes {
        self.to_rmp_bytes()
    }

    /// Reads the value from a Flo. Returns [FloError::InvalidFloType] if the
    /// Flo holds another type, and [FloError::InvalidContent] if the content
    /// doesn't fit.
    fn from_flo(flo: &Flo) -> anyhow::Result<Self> {
        flo.check_content_type::<Self>()?;
        Self::from_rmp_bytes(Self::FLO_TYPE, flo.data())
    }
}

/// The conditions stored for each admin version.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Conditions {
    /// The admin condition `A_i`.
    pub admin: ConditionLink,
    /// The write commitment `C_i`.
    pub write: U256,
}

/// A value together with a signature on it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Signed<T> {
    pub value: T,
    pub signature: ConditionSignature,
}

/// The current write condition `W`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Writer {
    /// The writer version `vw`.
    pub version: u32,
    /// The write condition `W`.
    pub cond: ConditionLink,
    pub proof: WriterProof,
}

/// Shows that `W` was set by the current admin condition.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum WriterProof {
    /// The write commitment is `C_n`.
    Committed,
    /// Signed by `A_n`.
    Signed(ConditionSignature),
}

/// The data of the Flo.
#[serde_as]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub enum FloData {
    /// The initial data `D_0` of `W`, with `vd = 0`.
    Initial(#[serde_as(as = "Hex")] Bytes),
    /// Data written by `W`.
    Written {
        /// `H(D_0)`
        initial: U256,
        /// `vd >= 1`
        version: u32,
        #[serde_as(as = "Hex")]
        data: Bytes,
        signature: ConditionSignature,
    },
    /// The data of a converted FloV1.
    V1 {
        version: u32,
        #[serde_as(as = "Hex")]
        data: Bytes,
        signature: ConditionSignature,
    },
}

/// A signed part of a Flo, to choose how its signature is checked.
#[derive(Clone, Copy)]
enum Part {
    Admin(u32),
    Writer,
    Data,
}

/// The version of a Flo: `(n, vw, vd)`, compared in this order.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FloRevision {
    pub admin: u32,
    pub writer: u32,
    pub data: u32,
}

/// A Flo stores data, governed by an admin condition and a write condition.
/// See the module documentation for the details.
#[serde_as]
#[derive(VersionedSerde, Debug, Clone, PartialEq)]
#[versions = "[FloV1]"]
pub struct Flo {
    // In which realm this Flo resides. It is not part of the FloID.
    pub(crate) realm: RealmID,
    pub(crate) flo_type: String,
    pub(crate) flo_config: FloConfig,
    pub(crate) admin_genesis: Conditions,
    pub(crate) admin_updates: Vec<Signed<Conditions>>,
    pub(crate) writer: Writer,
    pub(crate) data: FloData,
}

/// A convenience method to handle a type T together with its
/// Flo-representation of all the history and ACE.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FloWrapper<T> {
    flo: Flo,
    object: T,
}

/// Collects the signatures of `W` for a data update.
pub struct UpdateDataSign<T> {
    pub(crate) digest: U256,
    pub(crate) update: T,
    pub(crate) signature: ConditionSignature,
}

/// Collects the signatures of `A_n` for a new write condition.
pub struct UpdateWriterSign {
    pub(crate) cond: ConditionLink,
    pub(crate) digest: U256,
    pub(crate) signature: ConditionSignature,
}

/// Collects the signatures of `A_n` for a new admin condition, and
/// optionally a new writer with new data, committed by the same entry.
pub struct UpdateAdminSign {
    pub(crate) conditions: Conditions,
    pub(crate) writer: Option<(ConditionLink, Bytes)>,
    pub(crate) digest: U256,
    pub(crate) signature: ConditionSignature,
}

impl FloRevision {
    pub fn new(admin: u32, writer: u32, data: u32) -> Self {
        Self {
            admin,
            writer,
            data,
        }
    }
}

impl Display for FloRevision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.admin, self.writer, self.data)
    }
}

impl<T> UpdateDataSign<T> {
    pub fn digest(&self) -> &U256 {
        &self.digest
    }

    pub fn signature_mut(&mut self) -> &mut ConditionSignature {
        &mut self.signature
    }
}

impl UpdateWriterSign {
    pub fn digest(&self) -> &U256 {
        &self.digest
    }

    pub fn signature_mut(&mut self) -> &mut ConditionSignature {
        &mut self.signature
    }
}

impl UpdateAdminSign {
    pub fn digest(&self) -> &U256 {
        &self.digest
    }

    pub fn signature_mut(&mut self) -> &mut ConditionSignature {
        &mut self.signature
    }
}

impl FloData {
    pub fn data(&self) -> &Bytes {
        match self {
            FloData::Initial(data) => data,
            FloData::Written { data, .. } => data,
            FloData::V1 { data, .. } => data,
        }
    }

    pub fn version(&self) -> u32 {
        match self {
            FloData::Initial(_) => 0,
            FloData::Written { version, .. } => *version,
            FloData::V1 { version, .. } => *version,
        }
    }
}

impl Flo {
    /// Creates a new Flo. No signature is needed.
    pub fn new(
        realm: RealmID,
        flo_type: &str,
        flo_config: FloConfig,
        admin: ConditionLink,
        write: ConditionLink,
        data: Bytes,
    ) -> Self {
        let flo_type = flo_type.to_string();
        let initial = Self::hash_data(&flo_type, &data);
        Self {
            realm,
            flo_config,
            admin_genesis: Conditions {
                admin,
                write: Self::write_commitment(0, &write, &initial),
            },
            admin_updates: vec![],
            writer: Writer {
                version: 0,
                cond: write,
                proof: WriterProof::Committed,
            },
            data: FloData::Initial(data),
            flo_type,
        }
    }

    /// Creates a new Flo holding `content`.
    pub fn from_content<T: FloContent>(
        realm: RealmID,
        flo_config: FloConfig,
        admin: ConditionLink,
        write: ConditionLink,
        content: &T,
    ) -> Self {
        Self::new(
            realm,
            T::FLO_TYPE,
            flo_config,
            admin,
            write,
            content.to_flo_data(),
        )
    }

    /// The current data `D`.
    pub fn data(&self) -> &Bytes {
        self.data.data()
    }

    pub fn flo_data(&self) -> &FloData {
        &self.data
    }

    /// The current write condition `W`: who may update the data.
    pub fn cond(&self) -> &ConditionLink {
        &self.writer.cond
    }

    /// The current admin condition `A_n`: who may update `W` and `A_n`.
    pub fn cond_admin(&self) -> &ConditionLink {
        self.admin_updates
            .last()
            .map(|s| &s.value.admin)
            .unwrap_or(&self.admin_genesis.admin)
    }

    pub fn writer(&self) -> &Writer {
        &self.writer
    }

    /// The version `(n, vw, vd)` of this Flo.
    pub fn version(&self) -> FloRevision {
        FloRevision::new(
            self.admin_updates.len() as u32,
            self.writer.version,
            self.data.version(),
        )
    }

    /// The data version `vd`, reset to 0 each time `W` changes.
    pub fn data_version(&self) -> u32 {
        self.data.version()
    }

    pub fn flo_id(&self) -> FloID {
        match &self.flo_config.calc_id {
            FloConfigID::Nonce(_) => {
                Self::calc_flo_id(&self.flo_type, &self.flo_config, &self.admin_genesis)
            }
            FloConfigID::V1 {
                nonce, force_id, ..
            } => FloV1::calc_flo_id(&force_id.unwrap_or_else(|| {
                FloV1::digest_cond_genesis(
                    &self.flo_type,
                    &FloConfigV1 {
                        cuckoo: self.flo_config.cuckoo.clone(),
                        force_id: *force_id,
                    },
                    &self.admin_genesis.admin,
                    nonce,
                )
            })),
        }
    }

    pub fn global_id(&self) -> GlobalID {
        GlobalID::new(self.realm.clone(), self.flo_id())
    }

    pub fn realm_id(&self) -> RealmID {
        self.realm.clone()
    }

    pub fn flo_type(&self) -> String {
        self.flo_type.clone()
    }

    pub fn flo_config(&self) -> &FloConfig {
        &self.flo_config
    }

    /// Returns [FloError::InvalidFloType] if this Flo doesn't hold `flo_type`.
    pub fn check_flo_type(&self, flo_type: &str) -> anyhow::Result<()> {
        if self.flo_type != flo_type {
            return Err(FloError::InvalidFloType(flo_type.into(), self.flo_type.clone()).into());
        }
        Ok(())
    }

    /// Checks that this Flo holds a `T`, also accepting its
    /// [FloContent::LEGACY_FLO_TYPE].
    pub fn check_content_type<T: FloContent>(&self) -> anyhow::Result<()> {
        if !T::accepts_flo_type(&self.flo_type) {
            return Err(FloError::InvalidFloType(T::FLO_TYPE.into(), self.flo_type.clone()).into());
        }
        Ok(())
    }

    /// The FloID of a fresh Flo with the given genesis.
    pub fn calc_flo_id(
        flo_type: &str,
        flo_config: &FloConfig,
        admin_genesis: &Conditions,
    ) -> FloID {
        FloID::hash_domain_parts(
            "ican.li.danu.flo.Flo",
            &[
                flo_type.as_bytes(),
                &flo_config.to_rmp_bytes(),
                &admin_genesis.to_rmp_bytes(),
            ],
        )
    }

    /// The data hash `H(D) = H(flo_type, D)`.
    pub fn hash_data(flo_type: &str, data: &[u8]) -> U256 {
        U256::hash_domain_parts(flo_type, &[data])
    }

    /// The hash of a condition `H(W)`.
    pub fn hash_cond(cond: &ConditionLink) -> U256 {
        U256::hash_domain_parts("ican.li.danu.flo.condition", &[&cond.to_rmp_bytes()])
    }

    /// The write commitment `C = H(vw, H(W), H(D_0))`.
    pub fn write_commitment(version: u32, cond: &ConditionLink, initial: &U256) -> U256 {
        U256::hash_domain_parts(
            "ican.li.danu.flo.write_commitment",
            &[
                &version.to_le_bytes(),
                &Self::hash_cond(cond).bytes(),
                &initial.bytes(),
            ],
        )
    }

    /// The hash of this Flo, used to choose between two Flos with the same
    /// version.
    pub fn hash(&self) -> U256 {
        U256::hash_domain_parts("ican.li.danu.flo.hash", &[&self.to_rmp_bytes()])
    }

    /// Returns an [UpdateDataSign] to collect the signatures of `W` for
    /// the new data.
    pub fn start_sign_data<T: FloContent>(
        &self,
        cond: Condition,
        update: T,
    ) -> anyhow::Result<UpdateDataSign<T>> {
        self.check_content_type::<T>()?;
        let digest = self.digest_next_data(&update.to_flo_data());
        Ok(UpdateDataSign {
            digest,
            update,
            signature: ConditionSignature::new(cond),
        })
    }

    /// Returns a new Flo with the data of `update`.
    pub fn update_data<T: FloContent>(&self, update: UpdateDataSign<T>) -> anyhow::Result<Flo> {
        self.check_content_type::<T>()?;
        let data = update.update.to_flo_data();
        let digest = self.digest_next_data(&data);
        Self::check_signature(
            &update.signature,
            &self.writer.cond,
            &[digest],
            update.signature.signer_resolver(),
        )?;
        if digest != update.digest {
            return Err(SignerError::SignatureMessageMismatch.into());
        }
        let mut next = self.clone();
        next.data = FloData::Written {
            initial: self.initial_hash(),
            version: self.data.version() + 1,
            data,
            signature: update.signature,
        };
        Ok(next)
    }

    /// Signs the new data with `signers`, which must fulfill `cond == W`.
    pub fn update_data_signers<T: FloContent>(
        &self,
        cond: Condition,
        update: T,
        signers: &[&Signer],
    ) -> anyhow::Result<Self> {
        let mut up_sig = self.start_sign_data(cond, update)?;
        up_sig.signature.signers_digest(signers, &up_sig.digest)?;
        self.update_data(up_sig)
    }

    /// Returns an [UpdateWriterSign] to collect the signatures of
    /// `admin == A_n` for the new write condition.
    pub fn start_sign_writer(
        &self,
        admin: Condition,
        cond: ConditionLink,
    ) -> anyhow::Result<UpdateWriterSign> {
        let digest = self.digest_next_writer(&cond);
        Ok(UpdateWriterSign {
            cond,
            digest,
            signature: ConditionSignature::new(admin),
        })
    }

    /// Returns a new Flo with the write condition of `update`.
    pub fn update_writer(&self, update: UpdateWriterSign) -> anyhow::Result<Flo> {
        let digest = self.digest_next_writer(&update.cond);
        Self::check_signature(
            &update.signature,
            self.cond_admin(),
            &[digest],
            update.signature.signer_resolver(),
        )?;
        if digest != update.digest {
            return Err(SignerError::SignatureMessageMismatch.into());
        }
        let mut next = self.clone();
        next.writer = Writer {
            version: self.writer.version + 1,
            cond: update.cond,
            proof: WriterProof::Signed(update.signature),
        };
        next.data = FloData::Initial(self.data().clone());
        Ok(next)
    }

    /// Signs the new write condition with `signers`, which must fulfill
    /// `admin == A_n`.
    pub fn update_writer_signers(
        &self,
        admin: Condition,
        cond: ConditionLink,
        signers: &[&Signer],
    ) -> anyhow::Result<Flo> {
        let mut update = self.start_sign_writer(admin, cond)?;
        update.signature.signers_digest(signers, &update.digest)?;
        self.update_writer(update)
    }

    /// Returns an [UpdateAdminSign] to collect the signatures of
    /// `admin == A_n` for the new admin condition.
    pub fn start_sign_admin(
        &self,
        admin: Condition,
        cond: ConditionLink,
    ) -> anyhow::Result<UpdateAdminSign> {
        let conditions = Conditions {
            admin: cond,
            write: self.commitment(),
        };
        let digest = Self::digest_admin(&self.flo_id(), self.admin_version() + 1, &conditions);
        Ok(UpdateAdminSign {
            conditions,
            writer: None,
            digest,
            signature: ConditionSignature::new(admin),
        })
    }

    /// Returns an [UpdateAdminSign] to collect the signatures of
    /// `admin == A_n` for a new admin condition `cond`, together with a new
    /// write condition `writer` and new initial data `data`, both committed
    /// by the new admin entry.
    pub fn start_sign_admin_writer(
        &self,
        admin: Condition,
        cond: ConditionLink,
        writer: ConditionLink,
        data: Bytes,
    ) -> anyhow::Result<UpdateAdminSign> {
        let conditions = Conditions {
            admin: cond,
            write: self.next_writer_commitment(&writer, &data),
        };
        let digest = Self::digest_admin(&self.flo_id(), self.admin_version() + 1, &conditions);
        Ok(UpdateAdminSign {
            conditions,
            writer: Some((writer, data)),
            digest,
            signature: ConditionSignature::new(admin),
        })
    }

    /// Returns a new Flo with the admin condition of `update`, and its new
    /// writer and data if it has one.
    pub fn update_admin(&self, update: UpdateAdminSign) -> anyhow::Result<Flo> {
        let commitment = match &update.writer {
            None => self.commitment(),
            Some((writer, data)) => self.next_writer_commitment(writer, data),
        };
        if update.conditions.write != commitment {
            return Err(
                FloError::Invalid("admin update with wrong write commitment".into()).into(),
            );
        }
        let digest =
            Self::digest_admin(&self.flo_id(), self.admin_version() + 1, &update.conditions);
        Self::check_signature(
            &update.signature,
            self.cond_admin(),
            &[digest],
            update.signature.signer_resolver(),
        )?;
        if digest != update.digest {
            return Err(SignerError::SignatureMessageMismatch.into());
        }
        let mut next = self.clone();
        next.admin_updates.push(Signed {
            value: update.conditions,
            signature: update.signature,
        });
        match update.writer {
            None => next.writer.proof = WriterProof::Committed,
            Some((cond, data)) => {
                next.writer = Writer {
                    version: self.writer.version + 1,
                    cond,
                    proof: WriterProof::Committed,
                };
                next.data = FloData::Initial(data);
            }
        }
        Ok(next)
    }

    /// Signs a new admin condition, write condition and initial data with
    /// `signers`, which must fulfill `admin == A_n`.
    pub fn update_admin_writer_signers(
        &self,
        admin: Condition,
        cond: ConditionLink,
        writer: ConditionLink,
        data: Bytes,
        signers: &[&Signer],
    ) -> anyhow::Result<Flo> {
        let mut update = self.start_sign_admin_writer(admin, cond, writer, data)?;
        update.signature.signers_digest(signers, &update.digest)?;
        self.update_admin(update)
    }

    /// Signs the new admin condition with `signers`, which must fulfill
    /// `admin == A_n`.
    pub fn update_admin_signers(
        &self,
        admin: Condition,
        cond: ConditionLink,
        signers: &[&Signer],
    ) -> anyhow::Result<Flo> {
        let mut update = self.start_sign_admin(admin, cond)?;
        update.signature.signers_digest(signers, &update.digest)?;
        self.update_admin(update)
    }

    /// Returns Ok(true) if this Flo verifies without looking up any Auth,
    /// else an error why it doesn't.
    pub fn verify(&self) -> anyhow::Result<bool> {
        self.verify_with(&NoAuths)
    }

    /// Returns Ok(true) if this Flo verifies, looking up Auths and legacy
    /// Badges with `resolver`, else an error why it doesn't.
    pub fn verify_with(&self, resolver: &dyn AuthResolver) -> anyhow::Result<bool> {
        self.verify_parts(&|_| resolver)
    }

    /// Verifies this Flo as a replacement of `stored`: the signatures `stored`
    /// already has are checked with `resolver`, the new ones with `latest`.
    pub fn verify_replacing(
        &self,
        stored: &Flo,
        resolver: &dyn AuthResolver,
        latest: &dyn AuthResolver,
    ) -> anyhow::Result<bool> {
        let known = stored.admin_updates.len() as u32;
        let writer_new = self.writer != stored.writer;
        let data_new = self.data != stored.data;
        self.verify_parts(&|part| match part {
            Part::Admin(i) if i <= known => resolver,
            Part::Writer if !writer_new => resolver,
            Part::Data if !data_new => resolver,
            _ => latest,
        })
    }

    fn verify_parts<'r>(
        &self,
        pick: &dyn Fn(Part) -> &'r dyn AuthResolver,
    ) -> anyhow::Result<bool> {
        let flo_id = self.flo_id();
        let n = self.admin_version();
        let invalid = |msg: &str| Err(FloError::Invalid(msg.into()).into());

        // 1. Genesis: the FloID is calculated from the genesis, only the V1
        // values need to be checked.
        let v1 = match &self.flo_config.calc_id {
            FloConfigID::Nonce(_) => None,
            FloConfigID::V1 {
                admin_len,
                force_id,
                ..
            } => {
                if *admin_len > n {
                    return invalid("admin_len > n");
                }
                if self.admin_genesis.write != U256::zero() {
                    return invalid("V1 genesis with write commitment");
                }
                Some((*admin_len, *force_id))
            }
        };
        let admin_len = v1.map(|(len, _)| len);

        // 2. Admin updates: every admin condition was set by its predecessor.
        self.check_admin_entries_with(n, pick)?;
        let admin = self.cond_admin();

        // 3. Writer: W was set by the current admin condition.
        match &self.writer.proof {
            WriterProof::Committed => {
                if admin_len == Some(n) {
                    if self.writer.version != n || &self.writer.cond != admin {
                        return invalid("V1 writer is not the V1 condition");
                    }
                } else if self.commitment() != self.admin_commitment() {
                    return invalid("writer doesn't match the write commitment");
                }
            }
            WriterProof::Signed(signature) => {
                let digest = Self::digest_writer(&flo_id, n, &self.commitment());
                Self::check_signature(signature, admin, &[digest], pick(Part::Writer))?;
            }
        }

        // 4. Data: written by W.
        match &self.data {
            FloData::Initial(_) => {}
            FloData::Written {
                version,
                data,
                signature,
                ..
            } => {
                if *version == 0 {
                    return invalid("written data with version 0");
                }
                let digest = Self::digest_data(
                    &flo_id,
                    self.writer.version,
                    *version,
                    &Self::hash_data(&self.flo_type, data),
                );
                Self::check_signature(signature, &self.writer.cond, &[digest], pick(Part::Data))?;
            }
            FloData::V1 {
                version,
                data,
                signature,
            } => {
                let Some((admin_len, force_id)) = v1 else {
                    return invalid("V1 data in a V2 Flo");
                };
                if self.writer.version != admin_len
                    || &self.writer.cond != self.admin_cond_at(admin_len)
                {
                    return invalid("V1 data with a V2 writer");
                }
                match force_id {
                    Some(force_id) if admin_len == 0 && self.writer.cond == ConditionLink::Fail => {
                        Self::check_v1_verifier(&self.flo_type, data, &force_id)?
                    }
                    _ => {
                        let digests = FloV1::digest_data(&flo_id, data, *version, admin_len);
                        Self::check_signature_v1(
                            signature,
                            &self.writer.cond,
                            &digests,
                            pick(Part::Data),
                        )?;
                    }
                }
            }
        }

        if self.flo_type == super::auth::AuthData::FLO_TYPE {
            self.verify_auth()?;
        }

        Ok(true)
    }

    /// Checks that each admin entry `1..=upto` was signed by its predecessor.
    pub(crate) fn check_admin_entries(
        &self,
        upto: u32,
        resolver: &dyn AuthResolver,
    ) -> anyhow::Result<()> {
        self.check_admin_entries_with(upto, &|_| resolver)
    }

    fn check_admin_entries_with<'r>(
        &self,
        upto: u32,
        pick: &dyn Fn(Part) -> &'r dyn AuthResolver,
    ) -> anyhow::Result<()> {
        let flo_id = self.flo_id();
        let admin_len = match &self.flo_config.calc_id {
            FloConfigID::Nonce(_) => None,
            FloConfigID::V1 { admin_len, .. } => Some(*admin_len),
        };
        let mut admin = &self.admin_genesis.admin;
        for (idx, entry) in self.admin_updates.iter().take(upto as usize).enumerate() {
            let i = idx as u32 + 1;
            let resolver = pick(Part::Admin(i));
            if admin_len.is_some_and(|len| i <= len) {
                if entry.value.write != U256::zero() {
                    return Err(
                        FloError::Invalid("V1 admin update with write commitment".into()).into(),
                    );
                }
                let digest = FloV1::digest_cond_update(&flo_id, i, &entry.value.admin);
                Self::check_signature_v1(&entry.signature, admin, &[digest], resolver)?;
            } else {
                let digest = Self::digest_admin(&flo_id, i, &entry.value);
                Self::check_signature(&entry.signature, admin, &[digest], resolver)?;
            }
            admin = &entry.value.admin;
        }
        Ok(())
    }

    /// Returns true if this Flo verifies without looking up any Auth, and
    /// replaces the `stored` Flo.
    pub fn can_replace(&self, stored: &Flo) -> bool {
        self.can_replace_with(stored, &NoAuths)
    }

    /// Returns true if this Flo verifies and replaces the `stored` Flo.
    pub fn can_replace_with(&self, stored: &Flo, resolver: &dyn AuthResolver) -> bool {
        self.replaces(stored) && self.verify_with(resolver).is_ok()
    }

    /// Returns true if this Flo is a later version of `stored`, without
    /// verifying its signatures.
    pub fn replaces(&self, stored: &Flo) -> bool {
        self.flo_id() == stored.flo_id()
            && self.flo_type == stored.flo_type
            && self.flo_config == stored.flo_config
            && self.admin_genesis == stored.admin_genesis
            && self.admin_updates.starts_with(&stored.admin_updates)
            && match self.version().cmp(&stored.version()) {
                std::cmp::Ordering::Greater => true,
                std::cmp::Ordering::Equal => self.hash() < stored.hash(),
                std::cmp::Ordering::Less => false,
            }
    }

    /// The admin version `n`.
    fn admin_version(&self) -> u32 {
        self.admin_updates.len() as u32
    }

    /// The admin condition `A_i`.
    fn admin_cond_at(&self, i: u32) -> &ConditionLink {
        match i {
            0 => &self.admin_genesis.admin,
            _ => &self.admin_updates[i as usize - 1].value.admin,
        }
    }

    /// The write commitment `C_i` of admin entry `i`, with 0 the genesis.
    pub(crate) fn write_commitment_at(&self, i: u32) -> Option<U256> {
        match i {
            0 => Some(self.admin_genesis.write),
            _ => self
                .admin_updates
                .get(i as usize - 1)
                .map(|entry| entry.value.write),
        }
    }

    /// The commitment of a next writer `writer` with initial data `data`.
    fn next_writer_commitment(&self, writer: &ConditionLink, data: &Bytes) -> U256 {
        Self::write_commitment(
            self.writer.version + 1,
            writer,
            &Self::hash_data(&self.flo_type, data),
        )
    }

    /// The write commitment of the current writer.
    pub(crate) fn writer_commitment(&self) -> U256 {
        self.commitment()
    }

    /// The write commitment `C_n` of the current admin condition.
    fn admin_commitment(&self) -> U256 {
        self.admin_updates
            .last()
            .map(|s| s.value.write)
            .unwrap_or(self.admin_genesis.write)
    }

    /// `H(D_0)`: the hash of the data when the current `W` was set.
    fn initial_hash(&self) -> U256 {
        match &self.data {
            FloData::Written { initial, .. } => *initial,
            FloData::Initial(data) | FloData::V1 { data, .. } => {
                Self::hash_data(&self.flo_type, data)
            }
        }
    }

    /// The write commitment `C = H(vw, H(W), H(D_0))` of the current writer.
    fn commitment(&self) -> U256 {
        Self::write_commitment(self.writer.version, &self.writer.cond, &self.initial_hash())
    }

    fn digest_next_data(&self, data: &Bytes) -> U256 {
        Self::digest_data(
            &self.flo_id(),
            self.writer.version,
            self.data.version() + 1,
            &Self::hash_data(&self.flo_type, data),
        )
    }

    fn digest_next_writer(&self, cond: &ConditionLink) -> U256 {
        let commitment = Self::write_commitment(
            self.writer.version + 1,
            cond,
            &Self::hash_data(&self.flo_type, self.data()),
        );
        Self::digest_writer(&self.flo_id(), self.admin_version(), &commitment)
    }

    /// A V1 Flo with a forced ID and Fail conditions can't be signed, and its
    /// FloID doesn't bind its data. It is only accepted for a Verifier whose
    /// KeyPairID is the forced ID.
    fn check_v1_verifier(flo_type: &str, data: &Bytes, force_id: &U256) -> anyhow::Result<()> {
        if flo_type != FLO_TYPE_VERIFIER_V1 {
            return Err(
                FloError::InvalidFloType(FLO_TYPE_VERIFIER_V1.into(), flo_type.into()).into(),
            );
        }
        let verifier = Verifier::from_rmp_bytes(FLO_TYPE_VERIFIER_V1, data)?;
        if *verifier.get_id() != *force_id {
            return Err(FloError::InvalidContent(
                FLO_TYPE_VERIFIER_V1.into(),
                "public key doesn't fit the forced ID".into(),
            )
            .into());
        }
        Ok(())
    }

    /// Checks that `signature` fulfills `cond` for one of the `digests`.
    fn check_signature(
        signature: &ConditionSignature,
        cond: &ConditionLink,
        digests: &[U256],
        resolver: &dyn AuthResolver,
    ) -> anyhow::Result<()> {
        let ok = digests.iter().any(|d| signature.verify(cond, d, resolver));
        ok.then_some(())
            .ok_or(SignerError::SignatureMessageMismatch.into())
    }

    /// Like `check_signature`, for the V1 parts: their signatures don't sign
    /// the versions.
    fn check_signature_v1(
        signature: &ConditionSignature,
        cond: &ConditionLink,
        digests: &[U256],
        resolver: &dyn AuthResolver,
    ) -> anyhow::Result<()> {
        let ok = digests
            .iter()
            .any(|d| signature.verify_v1(cond, d, resolver));
        ok.then_some(())
            .ok_or(SignerError::SignatureMessageMismatch.into())
    }

    fn digest_data(id: &FloID, writer: u32, data_version: u32, data_hash: &U256) -> U256 {
        U256::hash_domain_parts(
            "ican.li.danu.flo.data",
            &[
                &id.bytes(),
                &writer.to_le_bytes(),
                &data_version.to_le_bytes(),
                &data_hash.bytes(),
            ],
        )
    }

    fn digest_writer(id: &FloID, admin_version: u32, commitment: &U256) -> U256 {
        U256::hash_domain_parts(
            "ican.li.danu.flo.writer",
            &[
                &id.bytes(),
                &admin_version.to_le_bytes(),
                &commitment.bytes(),
            ],
        )
    }

    fn digest_admin(id: &FloID, admin_version: u32, conditions: &Conditions) -> U256 {
        U256::hash_domain_parts(
            "ican.li.danu.flo.admin_update",
            &[
                &id.bytes(),
                &admin_version.to_le_bytes(),
                &conditions.to_rmp_bytes(),
            ],
        )
    }
}

impl<T: FloContent> FloWrapper<T> {
    /// Creates a new Flo with `cond` as admin and write condition.
    pub fn from_type(realm: RealmID, cond: ConditionLink, object: T) -> anyhow::Result<Self> {
        Self::from_type_config(realm, cond, FloConfig::new(Cuckoo::None), object)
    }

    pub fn from_type_cuckoo(
        realm: RealmID,
        cond: ConditionLink,
        cuckoo: Cuckoo,
        object: T,
    ) -> anyhow::Result<Self> {
        Self::from_type_config(realm, cond, FloConfig::new(cuckoo), object)
    }

    pub fn from_type_config(
        realm: RealmID,
        cond: ConditionLink,
        config: FloConfig,
        object: T,
    ) -> anyhow::Result<Self> {
        Self::from_type_conds(realm, config, cond.clone(), cond, object)
    }

    /// Creates a new Flo with different admin and write conditions.
    pub fn from_type_conds(
        realm: RealmID,
        config: FloConfig,
        admin: ConditionLink,
        write: ConditionLink,
        object: T,
    ) -> anyhow::Result<Self> {
        let flo = Flo::from_content(realm, config, admin, write, &object);
        Ok(Self { flo, object })
    }

    pub fn cache(&self) -> &T {
        &self.object
    }

    pub fn cache_mut(&mut self) -> &mut T {
        &mut self.object
    }

    pub fn flo(&self) -> &Flo {
        &self.flo
    }

    /// The current write condition `W`.
    pub fn cond(&self) -> &ConditionLink {
        self.flo.cond()
    }

    /// The current admin condition `A_n`.
    pub fn cond_admin(&self) -> &ConditionLink {
        self.flo.cond_admin()
    }

    pub fn data(&self) -> &Bytes {
        self.flo.data()
    }

    pub fn version(&self) -> FloRevision {
        self.flo.version()
    }

    pub fn data_version(&self) -> u32 {
        self.flo.data_version()
    }

    pub fn flo_id(&self) -> FloID {
        self.flo.flo_id()
    }

    pub fn global_id(&self) -> GlobalID {
        self.flo.global_id()
    }

    pub fn realm_id(&self) -> RealmID {
        self.flo.realm_id()
    }

    pub fn edit(&self, edit: impl FnOnce(&mut T)) -> T {
        let mut e = self.cache().clone();
        edit(&mut e);
        e
    }

    pub fn hash_update(&self, update: &T) -> U256 {
        let new_hash = U256::hash_data(&update.to_rmp_bytes()).to_bytes();
        U256::hash_domain_parts("FloUpdate", &[&self.hash().to_bytes(), &new_hash])
    }

    pub fn start_sign_data(&self, cond: Condition, update: T) -> anyhow::Result<UpdateDataSign<T>> {
        self.flo.start_sign_data(cond, update)
    }

    pub fn start_sign_writer(
        &self,
        admin: Condition,
        cond: ConditionLink,
    ) -> anyhow::Result<UpdateWriterSign> {
        self.flo.start_sign_writer(admin, cond)
    }

    pub fn start_sign_admin(
        &self,
        admin: Condition,
        cond: ConditionLink,
    ) -> anyhow::Result<UpdateAdminSign> {
        self.flo.start_sign_admin(admin, cond)
    }

    pub fn edit_data_signers(
        &self,
        cond: Condition,
        edit: impl FnOnce(&mut T),
        signers: &[&Signer],
    ) -> anyhow::Result<Self> {
        let update = self.edit(edit);
        let flo = self
            .flo
            .update_data_signers(cond, update.clone(), signers)?;
        Ok(Self {
            flo,
            object: update,
        })
    }

    pub fn update_data(&self, update: UpdateDataSign<T>) -> anyhow::Result<Self> {
        let object = update.update.clone();
        let flo = self.flo.update_data(update)?;
        Ok(Self { flo, object })
    }

    pub fn update_writer(&self, update: UpdateWriterSign) -> anyhow::Result<Self> {
        self.with_flo(self.flo.update_writer(update)?)
    }

    pub fn update_writer_signers(
        &self,
        admin: Condition,
        cond: ConditionLink,
        signers: &[&Signer],
    ) -> anyhow::Result<Self> {
        self.with_flo(self.flo.update_writer_signers(admin, cond, signers)?)
    }

    pub fn update_admin(&self, update: UpdateAdminSign) -> anyhow::Result<Self> {
        self.with_flo(self.flo.update_admin(update)?)
    }

    pub fn update_admin_signers(
        &self,
        admin: Condition,
        cond: ConditionLink,
        signers: &[&Signer],
    ) -> anyhow::Result<Self> {
        self.with_flo(self.flo.update_admin_signers(admin, cond, signers)?)
    }

    pub fn verify(&self) -> anyhow::Result<bool> {
        self.flo.verify()
    }

    /// Badges use the data version `vd`, which is only increasing as long as
    /// `W` doesn't change.
    pub fn fits_version<ID: Serialize + Clone + AsRef<[u8]> + PartialEq>(
        &self,
        ver: &VersionSpec<ID>,
    ) -> bool {
        ver.get_id().as_ref() == self.flo_id().as_ref() && ver.accepts(self.data_version())
    }

    pub fn hash(&self) -> U256 {
        U256::hash_domain_parts("FloWrapper", &[&self.flo.to_rmp_bytes()])
    }

    /// Moves this Flo to another realm. The realm is not part of the FloID.
    pub(crate) fn with_realm(mut self, realm: RealmID) -> Self {
        self.flo.realm = realm;
        self
    }

    fn with_flo(&self, flo: Flo) -> anyhow::Result<Self> {
        Ok(Self {
            flo,
            object: self.object.clone(),
        })
    }
}

impl<T: FloContent> TryFrom<Flo> for FloWrapper<T> {
    type Error = anyhow::Error;

    fn try_from(flo: Flo) -> anyhow::Result<Self> {
        let object = T::from_flo(&flo)?;
        Ok(Self { flo, object })
    }
}

impl<T> From<FloWrapper<T>> for Flo {
    fn from(value: FloWrapper<T>) -> Self {
        value.flo
    }
}

impl<T> From<&FloWrapper<T>> for Flo {
    fn from(value: &FloWrapper<T>) -> Self {
        value.flo.clone()
    }
}

impl FloContent for String {
    const FLO_TYPE: &'static str = "ican.li.danu.string";
}

impl FloContent for bool {
    const FLO_TYPE: &'static str = "ican.li.danu.bool";
}

impl FloContent for U256 {
    const FLO_TYPE: &'static str = "ican.li.danu.u256";
}

/// Convert a FloV1 to a Flo, keeping the V1 signatures.
impl From<FloV1> for Flo {
    fn from(old: FloV1) -> Self {
        let admin_len = old.cond_update.len() as u32;
        let cond = old
            .cond_update
            .last()
            .unwrap_or(&old.cond_genesis)
            .cond
            .clone();
        Self {
            realm: old.realm,
            flo_type: old.flo_type,
            flo_config: FloConfig {
                cuckoo: old.flo_config.cuckoo,
                calc_id: FloConfigID::V1 {
                    nonce: old.nonce,
                    force_id: old.flo_config.force_id,
                    admin_len,
                },
            },
            admin_genesis: Conditions {
                admin: old.cond_genesis.cond,
                write: U256::zero(),
            },
            admin_updates: old
                .cond_update
                .into_iter()
                .map(|cv| Signed {
                    value: Conditions {
                        admin: cv.cond,
                        write: U256::zero(),
                    },
                    signature: cv.signatures.into(),
                })
                .collect(),
            writer: Writer {
                version: admin_len,
                cond,
                proof: WriterProof::Committed,
            },
            data: FloData::V1 {
                version: old.data_version,
                data: old.data,
                signature: old.data_signature.into(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use danu_crypto::{signer::SignerTrait, signer_ed25519::SignerEd25519};

    use super::*;

    struct Actor {
        signer: Signer,
    }

    impl Actor {
        fn new() -> Self {
            Self {
                signer: SignerEd25519::new(),
            }
        }
        fn cond(&self) -> Condition {
            Condition::Verifier(self.signer.verifier())
        }
        fn link(&self) -> ConditionLink {
            self.cond().to_link()
        }
        fn s(&self) -> [&Signer; 1] {
            [&self.signer]
        }
    }

    fn new_flo(admin: &Actor, write: &Actor, data: &str) -> FloWrapper<String> {
        FloWrapper::from_type_conds(
            RealmID::rnd(),
            FloConfig::new(Cuckoo::None),
            admin.link(),
            write.link(),
            data.to_string(),
        )
        .unwrap()
    }

    fn set(fw: &FloWrapper<String>, w: &Actor, data: &str) -> anyhow::Result<FloWrapper<String>> {
        fw.edit_data_signers(w.cond(), |d| *d = data.into(), &w.s())
    }

    #[test]
    fn danu_flo_types() {
        use crate::flo::{
            blob::{Blob, BlobPage, BlobTag},
            crypto::{badge::BadgeCond, encryption::EncryptedData},
            realm::Realm,
        };
        use crate::testing::wallet::Testing;
        assert_eq!("ican.li.danu.Realm", Realm::FLO_TYPE);
        assert_eq!("ican.li.danu.Blob", Blob::FLO_TYPE);
        assert_eq!("ican.li.danu.BlobPage", BlobPage::FLO_TYPE);
        assert_eq!("ican.li.danu.BlobTag", BlobTag::FLO_TYPE);
        assert_eq!("ican.li.danu.BadgeCond", BadgeCond::FLO_TYPE);
        assert_eq!("ican.li.danu.EncryptedData", EncryptedData::FLO_TYPE);
        assert_eq!("ican.li.danu.Testing", Testing::FLO_TYPE);
    }

    #[test]
    fn danu_domains() {
        let (a, w) = (Actor::new(), Actor::new());
        let fw = new_flo(&a, &w, "zero");
        let flo = fw.flo();
        let genesis = Conditions {
            admin: a.link(),
            write: Flo::write_commitment(
                0,
                &w.link(),
                &Flo::hash_data(String::FLO_TYPE, flo.data()),
            ),
        };
        let id = FloID::hash_domain_parts(
            "ican.li.danu.flo.Flo",
            &[
                String::FLO_TYPE.as_bytes(),
                &flo.flo_config().to_rmp_bytes(),
                &genesis.to_rmp_bytes(),
            ],
        );
        assert_eq!(
            id,
            Flo::calc_flo_id(String::FLO_TYPE, flo.flo_config(), &genesis)
        );
        assert_eq!(
            U256::hash_domain_parts("ican.li.danu.flo.condition", &[&a.link().to_rmp_bytes()]),
            Flo::hash_cond(&a.link())
        );
    }

    #[test]
    fn create() -> anyhow::Result<()> {
        let (a, w) = (Actor::new(), Actor::new());
        let fw = new_flo(&a, &w, "zero");
        fw.verify()?;
        assert_eq!(FloRevision::new(0, 0, 0), fw.version());
        assert_eq!(&a.link(), fw.cond_admin());
        assert_eq!(&w.link(), fw.cond());
        assert_eq!(String::FLO_TYPE, fw.flo().flo_type());
        assert_eq!(
            &FloData::Initial("zero".to_string().to_rmp_bytes()),
            fw.flo().flo_data()
        );

        // The FloID binds A_0, W_0 and D_0.
        let flo = fw.flo();
        let genesis = Conditions {
            admin: a.link(),
            write: Flo::write_commitment(
                0,
                &w.link(),
                &Flo::hash_data(String::FLO_TYPE, flo.data()),
            ),
        };
        assert_eq!(
            Flo::calc_flo_id(String::FLO_TYPE, flo.flo_config(), &genesis),
            fw.flo_id()
        );
        let mut other = flo.clone();
        other.data = FloData::Initial("other".to_string().to_rmp_bytes());
        assert!(other.verify().is_err());
        let mut other = flo.clone();
        other.writer.cond = a.link();
        assert!(other.verify().is_err());
        Ok(())
    }

    /// Resolves one FloAuth.
    struct OneAuth(Flo);

    impl AuthResolver for OneAuth {
        fn auth_cond(
            &self,
            id: &danu_crypto::access::FloAuthID,
            version: u32,
        ) -> Option<ConditionLink> {
            (**id == *self.0.flo_id())
                .then(|| self.0.auth_cond(version))
                .flatten()
        }

        fn badge_cond(&self, _: &danu_crypto::access::BadgeID, _: u32) -> Option<ConditionLink> {
            None
        }
    }

    /// An Auth as writer: the signature is checked against the FloAuth, not
    /// against the condition the signer claims (BUG-1).
    #[test]
    fn auth_writer() -> anyhow::Result<()> {
        use crate::flo::auth::FloAuth;
        let (a, w, attacker) = (Actor::new(), Actor::new(), Actor::new());
        let (fa, k) = FloAuth::genesis(RealmID::rnd());
        let fa = fa.set(
            Condition::Verifier(k.verifier()),
            a.link(),
            w.link(),
            None,
            &[&k],
        )?;
        let resolver = OneAuth(fa.flo().clone());
        let as_auth = |actor: &Actor| {
            Condition::Auth(fa.auth_id(), fa.auth_version(), Box::new(actor.cond()))
        };

        let fw = FloWrapper::from_type_conds(
            RealmID::rnd(),
            FloConfig::new(Cuckoo::None),
            a.link(),
            ConditionLink::Auth(fa.auth_id()),
            "zero".to_string(),
        )?;
        let fw1 = fw.edit_data_signers(as_auth(&w), |d| *d = "one".into(), &w.s())?;
        fw1.flo().verify_with(&resolver)?;
        assert!(fw1.verify().is_err(), "needs the FloAuth");

        let forged =
            fw.edit_data_signers(as_auth(&attacker), |d| *d = "one".into(), &attacker.s())?;
        assert!(forged.flo().verify_with(&resolver).is_err());

        // The Auth version is signed: both versions accept `w`, but the
        // version can't be changed afterwards.
        let fa2 = fa.set_open(a.cond(), w.link(), &a.s())?;
        let resolver = OneAuth(fa2.flo().clone());
        fw1.flo().verify_with(&resolver)?;
        let mut relabeled = fw1.flo().clone();
        let FloData::Written { signature, .. } = &mut relabeled.data else {
            panic!("not written");
        };
        signature.auths.insert(fa.auth_id(), 2);
        assert!(relabeled.verify_with(&resolver).is_err());
        Ok(())
    }

    #[test]
    fn nonce_changes_id() {
        let (a, w) = (Actor::new(), Actor::new());
        assert_ne!(new_flo(&a, &w, "d").flo_id(), new_flo(&a, &w, "d").flo_id());
    }

    #[test]
    fn data_update() -> anyhow::Result<()> {
        let (a, w) = (Actor::new(), Actor::new());
        let fw = new_flo(&a, &w, "zero");
        let fw1 = set(&fw, &w, "one")?;
        fw1.verify()?;
        assert_eq!(fw.flo_id(), fw1.flo_id());
        assert_eq!(FloRevision::new(0, 0, 1), fw1.version());
        assert_eq!("one", fw1.cache());
        let fw2 = set(&fw1, &w, "two")?;
        fw2.verify()?;
        assert_eq!(FloRevision::new(0, 0, 2), fw2.version());

        // The admin condition can't change the data.
        assert!(set(&fw, &a, "admin").is_err());
        // A wrong signature doesn't verify.
        let mut flo = fw2.flo().clone();
        if let FloData::Written { data, .. } = &mut flo.data {
            *data = "three".to_string().to_rmp_bytes();
        }
        assert!(flo.verify().is_err());
        Ok(())
    }

    #[test]
    fn writer_update() -> anyhow::Result<()> {
        let (a, w, w2) = (Actor::new(), Actor::new(), Actor::new());
        let fw = set(&new_flo(&a, &w, "zero"), &w, "one")?;

        // W can't change W.
        assert!(fw
            .update_writer_signers(w.cond(), w2.link(), &w.s())
            .is_err());

        let fw2 = fw.update_writer_signers(a.cond(), w2.link(), &a.s())?;
        fw2.verify()?;
        assert_eq!(fw.flo_id(), fw2.flo_id());
        assert_eq!(FloRevision::new(0, 1, 0), fw2.version());
        assert_eq!(&w2.link(), fw2.cond());
        assert_eq!(fw.data(), fw2.data());

        // The old W can't write anymore.
        assert!(set(&fw2, &w, "old").is_err());
        let fw3 = set(&fw2, &w2, "two")?;
        fw3.verify()?;
        assert_eq!(FloRevision::new(0, 1, 1), fw3.version());

        // An old data signature doesn't verify with the new W.
        let mut flo = fw3.flo().clone();
        flo.data = fw.flo().data.clone();
        assert!(flo.verify().is_err());
        Ok(())
    }

    #[test]
    fn admin_update() -> anyhow::Result<()> {
        let (a, a2, w, w2) = (Actor::new(), Actor::new(), Actor::new(), Actor::new());
        let fw = set(&new_flo(&a, &w, "zero"), &w, "one")?;

        // W can't change A.
        assert!(fw
            .update_admin_signers(w.cond(), a2.link(), &w.s())
            .is_err());

        let fw2 = fw.update_admin_signers(a.cond(), a2.link(), &a.s())?;
        fw2.verify()?;
        assert_eq!(fw.flo_id(), fw2.flo_id());
        assert_eq!(FloRevision::new(1, 0, 1), fw2.version());
        assert_eq!(&a2.link(), fw2.cond_admin());
        // The data signature stays valid.
        assert_eq!(fw.flo().data, fw2.flo().data);
        let fw3 = set(&fw2, &w, "two")?;
        fw3.verify()?;

        // The replaced admin can't change W or A anymore.
        assert!(fw3
            .update_writer_signers(a.cond(), w2.link(), &a.s())
            .is_err());
        assert!(fw3
            .update_admin_signers(a.cond(), a.link(), &a.s())
            .is_err());

        // A writer signed by the replaced admin doesn't verify.
        let old_writer = fw.update_writer_signers(a.cond(), w2.link(), &a.s())?;
        let mut flo = fw3.flo().clone();
        flo.writer = old_writer.flo().writer.clone();
        flo.data = old_writer.flo().data.clone();
        assert!(flo.verify().is_err());

        // The new admin can change W.
        let fw4 = fw3.update_writer_signers(a2.cond(), w2.link(), &a2.s())?;
        fw4.verify()?;
        assert_eq!(FloRevision::new(1, 1, 0), fw4.version());

        // A signed writer becomes committed with an admin update.
        let fw5 = fw4.update_admin_signers(a2.cond(), a.link(), &a2.s())?;
        fw5.verify()?;
        assert_eq!(WriterProof::Committed, fw5.flo().writer.proof);
        assert_eq!(&w2.link(), fw5.cond());
        Ok(())
    }

    #[test]
    fn no_signers_needed_from_new_conditions() -> anyhow::Result<()> {
        let a = Actor::new();
        let fw = new_flo(&a, &a, "zero");
        let fw = fw.update_writer_signers(a.cond(), ConditionLink::Fail, &a.s())?;
        fw.verify()?;
        let fw = fw.update_admin_signers(a.cond(), ConditionLink::Fail, &a.s())?;
        fw.verify()?;
        assert!(fw.update_admin_signers(a.cond(), a.link(), &a.s()).is_err());
        Ok(())
    }

    #[test]
    fn v1_data_not_accepted_for_v2() -> anyhow::Result<()> {
        let w = Actor::new();
        let fw = set(&new_flo(&w, &w, "zero"), &w, "one")?;
        let mut flo = fw.flo().clone();
        let FloData::Written {
            version,
            data,
            signature,
            ..
        } = flo.data.clone()
        else {
            panic!("not written");
        };
        flo.data = FloData::V1 {
            version,
            data,
            signature,
        };
        assert!(flo.verify().is_err());
        Ok(())
    }

    #[test]
    fn serialize() -> anyhow::Result<()> {
        let (a, w) = (Actor::new(), Actor::new());
        let fw = set(&new_flo(&a, &w, "zero"), &w, "one")?;
        let fw = fw.update_admin_signers(a.cond(), w.link(), &a.s())?;
        let flo = Flo::from_rmp_bytes("flo", &fw.flo().to_rmp_bytes())?;
        assert_eq!(fw.flo(), &flo);
        let flo: Flo = serde_json::from_str(&serde_json::to_string(fw.flo())?)?;
        assert_eq!(fw.flo(), &flo);
        let fw2: FloWrapper<String> = flo.try_into()?;
        assert_eq!(fw, fw2);
        Ok(())
    }

    #[test]
    fn wrong_flo_type() {
        let a = Actor::new();
        let flo = new_flo(&a, &a, "zero").flo().clone();
        let err = FloWrapper::<bool>::try_from(flo).unwrap_err();
        assert!(matches!(
            err.downcast_ref::<FloError>(),
            Some(FloError::InvalidFloType(_, _))
        ));
    }

    #[test]
    fn replace() -> anyhow::Result<()> {
        let (a, a2, w, w2) = (Actor::new(), Actor::new(), Actor::new(), Actor::new());
        let fw0 = new_flo(&a, &w, "zero");
        let fw1 = set(&fw0, &w, "one")?;
        assert!(fw1.flo().can_replace(fw0.flo()));
        assert!(!fw0.flo().can_replace(fw1.flo()));
        assert!(!fw1.flo().can_replace(fw1.flo()));

        // Same version: the lower hash wins.
        let fw1b = set(&fw0, &w, "one-b")?;
        assert_ne!(
            fw1.flo().can_replace(fw1b.flo()),
            fw1b.flo().can_replace(fw1.flo())
        );

        // A Flo which doesn't verify never replaces.
        let mut bad = fw1.flo().clone();
        bad.data = FloData::Initial("bad".to_string().to_rmp_bytes());
        assert!(!bad.can_replace(fw0.flo()));

        // A different genesis never replaces.
        let other = set(&new_flo(&a, &w, "zero"), &w, "one")?;
        let other = set(&other, &w, "two")?;
        assert!(!other.flo().can_replace(fw0.flo()));

        // A replaced W loses against a higher vw, even with a higher vd.
        let fw_w2 = fw1.update_writer_signers(a.cond(), w2.link(), &a.s())?;
        let mut fw_w = fw1.clone();
        for i in 0..5 {
            fw_w = set(&fw_w, &w, &format!("{i}"))?;
        }
        assert!(fw_w2.flo().can_replace(fw_w.flo()));
        assert!(!fw_w.flo().can_replace(fw_w2.flo()));

        // A fork by a replaced admin is rejected once the original admin
        // updates are stored.
        let fw_a2 = fw1.update_admin_signers(a.cond(), a2.link(), &a.s())?;
        let fork = fw1.update_admin_signers(a.cond(), w2.link(), &a.s())?;
        let fork = fork.update_admin_signers(w2.cond(), a.link(), &w2.s())?;
        fork.verify()?;
        assert!(fork.flo().can_replace(fw1.flo()));
        assert!(!fork.flo().can_replace(fw_a2.flo()));
        Ok(())
    }
}

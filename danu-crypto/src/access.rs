use std::{collections::BTreeMap, fmt::Display};

use async_recursion::async_recursion;
use danu_arch::nodeids::U256;
use danu_macro::AsU256;
use danu_wasm::wasm_data;
use serde::{Deserialize, Serialize};

use crate::{
    signer::{Signature, Signer, SignerError, SignerTrait, Verifier, VerifierTrait},
    tofrombytes::ToFromBytes,
};

use super::signer::KeyPairID;

#[derive(AsU256, Serialize, Deserialize, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[wasm_data]
pub struct BadgeID(U256);

/// The ID of an Auth: the FloID of the FloAuth holding its conditions. Its
/// wasm class must not have the same name as the one of datahog's `AuthID`.
#[derive(AsU256, Serialize, Deserialize, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[wasm_data]
pub struct FloAuthID(U256);

/// A ConditionLink is a boolean combination of verifiers and Auths
/// which can verify a given signature.
/// The ConditionLink only holds the IDs of the Verifiers and the Auths,
/// and is lightweight.
///
/// New variants are appended, so the encoding of stored conditions doesn't
/// change.
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
pub enum ConditionLink {
    /// A verifier is the only element of a Condition which can be directly
    /// verified.
    Verifier(KeyPairID),
    /// Legacy: only found in the V1 parts of Flos converted from FloV1.
    Badge(VersionSpec<BadgeID>),
    NofT(u32, Vec<ConditionLink>),
    /// The Fail condition is always false.
    Fail,
    /// The Pass condition is always true.
    Pass,
    /// Whoever acts as the Auth: its write condition at the version named in
    /// the signature.
    Auth(FloAuthID),
}

/// A Condition is a ConditionLink with all IDs replaced by their actual
/// values. It is used by the signer to know who has to sign, and is never
/// sent with a signature.
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
pub enum Condition {
    Verifier(Verifier),
    /// The version is needed to verify it's the correct badge.
    Badge(VersionSpec<BadgeID>, Badge),
    NofT(u32, Vec<Condition>),
    NotAvailable,
    Fail,
    Pass,
    /// An Auth at the given version, with its write condition at that version.
    Auth(FloAuthID, u32, Box<Condition>),
}

impl Display for Condition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.to_link().fmt(f)
    }
}

impl Display for ConditionLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&match self {
            ConditionLink::Verifier(verifier) => format!("Verifier({})", verifier),
            ConditionLink::Badge(version_spec) => format!("Badge({:?})", version_spec),
            ConditionLink::NofT(thr, conditionlinks) => format!(
                "NofT({thr}, [{}])",
                conditionlinks
                    .iter()
                    .map(|cond| format!("{cond}"))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            ConditionLink::Fail => "Fail".to_string(),
            ConditionLink::Pass => "Pass".to_string(),
            ConditionLink::Auth(id) => format!("Auth({id})"),
        })
    }
}

/// A badge can be viewed as an identity or a root of trust.
/// It defines one cryptographic actor which can be composed of
/// many different verifiers and other badges.
/// Legacy: replaced by Auths.
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
pub struct BadgeLink {
    pub id: BadgeID,
    pub version: u32,
    pub condition: ConditionLink,
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
pub struct Badge {
    pub id: BadgeID,
    pub version: u32,
    pub condition: Box<Condition>,
}

/// What versions of the badge are accepted.
/// TODO: once the U256 becomes a trait that other IDs can inherit,
/// make T depend on U256.
#[derive(Clone, Serialize, Deserialize, PartialEq, Debug, Eq, Hash)]
pub enum VersionSpec<T: Serialize + Clone + AsRef<[u8]>> {
    /// This is the default - everyone should use it and trust future versions.
    Minimal(T, u32),
    /// Paranoid version pinning. Also problematic because old versions might get
    /// forgotten.
    Exact(T, u32),
    /// Just for completeness' sake - this version and all lower version. This doesn't
    /// really make sense.
    Maximal(T, u32),
}

unsafe impl<T: Serialize + Clone + AsRef<[u8]>> Send for VersionSpec<T> {}

/// The signatures fulfilling a [ConditionLink]. It holds no condition: the
/// verifier evaluates the trusted ConditionLink, and looks up the Auths at the
/// versions given here.
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct ConditionSignature {
    /// The signatures, with the public key of each signer.
    pub signatures: BTreeMap<KeyPairID, (Verifier, Signature)>,
    /// The version of each Auth used to sign.
    pub auths: BTreeMap<FloAuthID, u32>,
    /// Legacy: the version of each Badge used to sign.
    pub badges: BTreeMap<BadgeID, u32>,
    /// The condition used when signing, to refuse wrong signers early.
    #[serde(skip)]
    condition: Option<Condition>,
}

impl PartialEq for ConditionSignature {
    fn eq(&self, other: &Self) -> bool {
        self.signatures == other.signatures
            && self.auths == other.auths
            && self.badges == other.badges
    }
}

/// Returns the condition of an Auth or a legacy Badge at a given version.
/// Only conditions which have been verified must be returned.
pub trait AuthResolver {
    /// The write condition of the Auth at `version`.
    fn auth_cond(&self, id: &FloAuthID, version: u32) -> Option<ConditionLink>;
    /// The condition of the legacy Badge at `version`.
    fn badge_cond(&self, id: &BadgeID, version: u32) -> Option<ConditionLink>;
}

/// A resolver which knows no Auths and no Badges.
pub struct NoAuths;

/// The signer's view: the Auths and Badges as resolved when signing.
impl AuthResolver for Condition {
    fn auth_cond(&self, id: &FloAuthID, version: u32) -> Option<ConditionLink> {
        match self {
            Condition::Auth(aid, v, inner) if aid == id && *v == version => Some(inner.to_link()),
            Condition::Auth(_, _, inner) => inner.auth_cond(id, version),
            Condition::Badge(_, badge) => badge.condition.auth_cond(id, version),
            Condition::NofT(_, conds) => conds.iter().find_map(|c| c.auth_cond(id, version)),
            _ => None,
        }
    }

    fn badge_cond(&self, id: &BadgeID, version: u32) -> Option<ConditionLink> {
        match self {
            Condition::Badge(_, badge) if &badge.id == id && badge.version == version => {
                Some(badge.condition.to_link())
            }
            Condition::Badge(_, badge) => badge.condition.badge_cond(id, version),
            Condition::Auth(_, _, inner) => inner.badge_cond(id, version),
            Condition::NofT(_, conds) => conds.iter().find_map(|c| c.badge_cond(id, version)),
            _ => None,
        }
    }
}

impl AuthResolver for NoAuths {
    fn auth_cond(&self, _: &FloAuthID, _: u32) -> Option<ConditionLink> {
        None
    }

    fn badge_cond(&self, _: &BadgeID, _: u32) -> Option<ConditionLink> {
        None
    }
}

impl<T: Serialize + Clone + AsRef<[u8]>> VersionSpec<T> {
    pub fn get_id(&self) -> T {
        match self {
            VersionSpec::Minimal(id, _) => id.clone(),
            VersionSpec::Exact(id, _) => id.clone(),
            VersionSpec::Maximal(id, _) => id.clone(),
        }
    }

    pub fn accepts(&self, version: u32) -> bool {
        match self {
            VersionSpec::Minimal(_, v) => v <= &version,
            VersionSpec::Exact(_, v) => v == &version,
            VersionSpec::Maximal(_, v) => v >= &version,
        }
    }
}

/// Limits the Auths and Badges followed while resolving or verifying a
/// [ConditionLink], as their content is untrusted: it can contain itself, or
/// expand exponentially.
#[derive(Debug)]
pub struct BadgeGuard {
    path: Vec<U256>,
    remaining: u32,
}

impl BadgeGuard {
    /// The maximum nesting of Auths and Badges.
    pub const MAX_DEPTH: usize = 16;
    /// The maximum number of Auths and Badges resolved for one [ConditionLink].
    pub const MAX_BADGES: u32 = 1024;

    pub fn new() -> Self {
        Self {
            path: vec![],
            remaining: Self::MAX_BADGES,
        }
    }

    /// Returns false if `id` must not be followed. If it returns true,
    /// [BadgeGuard::leave] must be called once it is resolved.
    pub fn enter(&mut self, id: &U256) -> bool {
        if self.remaining == 0 || self.path.len() >= Self::MAX_DEPTH || self.path.contains(id) {
            return false;
        }
        self.remaining -= 1;
        self.path.push(*id);
        true
    }

    pub fn leave(&mut self) {
        self.path.pop();
    }
}

impl Default for BadgeGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl ConditionLink {
    /// Returns true if this link is fulfilled without any signature. Auths
    /// and Badges aren't looked up.
    pub fn needs_no_signature(&self) -> bool {
        match self {
            ConditionLink::Pass => true,
            ConditionLink::NofT(t, links) => {
                links.iter().filter(|l| l.needs_no_signature()).count() >= *t as usize
            }
            ConditionLink::Verifier(_)
            | ConditionLink::Badge(_)
            | ConditionLink::Auth(_)
            | ConditionLink::Fail => false,
        }
    }

    /// Resolves this link for signing. `ga` returns the current version and
    /// write condition of an Auth.
    pub async fn to_condition<A, B, V>(&self, ga: &A, gb: &B, gv: &V) -> Condition
    where
        A: AsyncFn(FloAuthID) -> Option<(u32, ConditionLink)>,
        B: AsyncFn(VersionSpec<BadgeID>) -> Option<BadgeLink>,
        V: AsyncFn(KeyPairID) -> Option<Verifier>,
    {
        self.to_condition_guarded(ga, gb, gv, &mut BadgeGuard::new())
            .await
    }

    #[async_recursion(?Send)]
    async fn to_condition_guarded<A, B, V>(
        &self,
        ga: &A,
        gb: &B,
        gv: &V,
        guard: &mut BadgeGuard,
    ) -> Condition
    where
        A: AsyncFn(FloAuthID) -> Option<(u32, ConditionLink)>,
        B: AsyncFn(VersionSpec<BadgeID>) -> Option<BadgeLink>,
        V: AsyncFn(KeyPairID) -> Option<Verifier>,
    {
        match self {
            ConditionLink::Verifier(ver) => gv(ver.clone())
                .await
                .map(Condition::Verifier)
                .unwrap_or(Condition::NotAvailable),
            ConditionLink::Badge(version) => {
                if !guard.enter(&version.get_id()) {
                    return Condition::NotAvailable;
                }
                let cond = if let Some(b) = gb(version.clone()).await {
                    Condition::Badge(
                        version.clone(),
                        Badge {
                            id: b.id,
                            version: b.version,
                            condition: Box::new(
                                b.condition.to_condition_guarded(ga, gb, gv, guard).await,
                            ),
                        },
                    )
                } else {
                    Condition::NotAvailable
                };
                guard.leave();
                cond
            }
            ConditionLink::Auth(id) => {
                if !guard.enter(id) {
                    return Condition::NotAvailable;
                }
                let cond = match ga(id.clone()).await {
                    Some((version, link)) => Condition::Auth(
                        id.clone(),
                        version,
                        Box::new(link.to_condition_guarded(ga, gb, gv, guard).await),
                    ),
                    None => Condition::NotAvailable,
                };
                guard.leave();
                cond
            }
            ConditionLink::NofT(thr, vec) => {
                let mut conds = vec![];
                for cond in vec {
                    conds.push(cond.to_condition_guarded(ga, gb, gv, guard).await)
                }
                Condition::NofT(*thr, conds)
            }
            ConditionLink::Pass => Condition::Pass,
            ConditionLink::Fail => Condition::Fail,
        }
    }
}

impl Condition {
    pub fn hash(&self) -> U256 {
        match self {
            Condition::Verifier(verifier) => U256::hash_domain_parts(
                "ican.li.danu.crypto.Condition.Verifier",
                &[&verifier.get_id().bytes()],
            ),
            Condition::Badge(ver_spec, badge) => U256::hash_domain_parts(
                "ican.li.danu.crypto.Condition.Badge",
                &[&ver_spec.to_rmp_bytes(), &badge.to_rmp_bytes()],
            ),
            Condition::NofT(thr, conditions) => {
                let mut parts: Vec<bytes::Bytes> =
                    vec![bytes::Bytes::copy_from_slice(&thr.to_le_bytes())];
                for cond in conditions {
                    parts.push(cond.hash().bytes())
                }
                U256::hash_domain_parts(
                    "ican.li.danu.crypto.Condition.NofT",
                    &parts.iter().map(|b| b.as_ref()).collect::<Vec<_>>(),
                )
            }
            Condition::NotAvailable => {
                U256::hash_domain_parts("ican.li.danu.crypto.Condition.NotAvailable", &[])
            }
            Condition::Pass => U256::hash_domain_parts("ican.li.danu.crypto.Condition.Pass", &[]),
            Condition::Fail => U256::hash_domain_parts("ican.li.danu.crypto.Condition.Fail", &[]),
            Condition::Auth(id, version, cond) => U256::hash_domain_parts(
                "ican.li.danu.crypto.Condition.Auth",
                &[&id.bytes(), &version.to_le_bytes(), &cond.hash().bytes()],
            ),
        }
    }

    pub fn equal_link(&self, cond_link: &ConditionLink) -> bool {
        match cond_link {
            ConditionLink::Verifier(key_pair_id) => {
                matches!(self, Condition::Verifier(ver) if &ver.get_id() == key_pair_id)
            }
            ConditionLink::Badge(version_spec) => {
                matches!(self, Condition::Badge(ver_spec, badge)
                if version_spec == ver_spec
                    && version_spec.get_id() == badge.id
                    && version_spec.accepts(badge.version))
            }
            ConditionLink::NofT(t, condition_links) => {
                matches!(self, Condition::NofT(st, conds)
                if st == t
                    && conds.len() == condition_links.len()
                    && conds.iter().zip(condition_links).all(|(c, cl)| c.equal_link(cl)))
            }
            ConditionLink::Pass => matches!(self, Condition::Pass),
            ConditionLink::Fail => matches!(self, Condition::Fail),
            ConditionLink::Auth(id) => matches!(self, Condition::Auth(aid, _, _) if aid == id),
        }
    }

    pub fn to_link(&self) -> ConditionLink {
        match self {
            Condition::Verifier(verifier) => ConditionLink::Verifier(verifier.get_id()),
            Condition::Badge(ver_spec, _) => ConditionLink::Badge(ver_spec.clone()),
            Condition::NofT(thr, conditions) => ConditionLink::NofT(
                *thr,
                conditions
                    .iter()
                    .map(|cond| cond.to_link())
                    .collect::<Vec<_>>(),
            ),
            // Like Fail, a missing condition can never be fulfilled.
            Condition::NotAvailable => ConditionLink::Fail,
            Condition::Pass => ConditionLink::Pass,
            Condition::Fail => ConditionLink::Fail,
            Condition::Auth(id, _, _) => ConditionLink::Auth(id.clone()),
        }
    }

    pub fn has_verifier(&self, vid: &KeyPairID) -> bool {
        match self {
            Condition::Verifier(verifier) => &verifier.get_id() == vid,
            Condition::Badge(_, badge) => badge.condition.has_verifier(vid),
            Condition::NofT(_, conditions) => conditions.iter().any(|c| c.has_verifier(vid)),
            Condition::NotAvailable => false,
            Condition::Pass => true,
            Condition::Fail => false,
            Condition::Auth(_, _, cond) => cond.has_verifier(vid),
        }
    }

    /// Returns true if the keys `vids` together fulfill this condition.
    pub fn can_sign(&self, vids: &[&KeyPairID]) -> bool {
        match self {
            Condition::Verifier(verifier) => vids.contains(&&verifier.get_id()),
            Condition::Badge(_, badge) => badge.condition.can_sign(vids),
            Condition::Auth(_, _, cond) => cond.can_sign(vids),
            Condition::NofT(nbr, conditions) => {
                conditions.iter().filter(|c| c.can_sign(vids)).count() >= *nbr as usize
            }
            Condition::NotAvailable | Condition::Fail => false,
            Condition::Pass => true,
        }
    }

    pub fn can_signers(&self, vids: &[&Signer]) -> bool {
        let vids = vids.iter().map(|s| s.get_id()).collect::<Vec<_>>();
        self.can_sign(&vids.iter().collect::<Vec<_>>())
    }

    /// Adds the versions of the Auths and Badges in this condition.
    pub fn collect_versions(
        &self,
        auths: &mut BTreeMap<FloAuthID, u32>,
        badges: &mut BTreeMap<BadgeID, u32>,
    ) {
        match self {
            Condition::Badge(_, badge) => {
                badges.insert(badge.id.clone(), badge.version);
                badge.condition.collect_versions(auths, badges);
            }
            Condition::Auth(id, version, cond) => {
                auths.insert(id.clone(), *version);
                cond.collect_versions(auths, badges);
            }
            Condition::NofT(_, conds) => {
                conds.iter().for_each(|c| c.collect_versions(auths, badges))
            }
            Condition::Verifier(_)
            | Condition::NotAvailable
            | Condition::Fail
            | Condition::Pass => {}
        }
    }

    /// All Verifiers in this condition.
    pub fn verifiers(&self) -> Vec<Verifier> {
        match self {
            Condition::Verifier(v) => vec![v.clone()],
            Condition::Badge(_, badge) => badge.condition.verifiers(),
            Condition::Auth(_, _, cond) => cond.verifiers(),
            Condition::NofT(_, conds) => conds.iter().flat_map(|c| c.verifiers()).collect(),
            Condition::NotAvailable | Condition::Fail | Condition::Pass => vec![],
        }
    }
}

impl ConditionSignature {
    /// Prepares a signature for `condition`, recording the versions of its
    /// Auths and Badges.
    pub fn new(condition: Condition) -> Self {
        let mut auths = BTreeMap::new();
        let mut badges = BTreeMap::new();
        condition.collect_versions(&mut auths, &mut badges);
        ConditionSignature {
            signatures: BTreeMap::new(),
            auths,
            badges,
            condition: Some(condition),
        }
    }

    pub fn empty() -> Self {
        ConditionSignature {
            signatures: BTreeMap::new(),
            auths: BTreeMap::new(),
            badges: BTreeMap::new(),
            condition: None,
        }
    }

    /// The resolver of the signer: the condition used to sign, if known.
    pub fn signer_resolver(&self) -> &dyn AuthResolver {
        match &self.condition {
            Some(cond) => cond,
            None => &NoAuths,
        }
    }

    pub fn sign_digest(&mut self, sig: &Signer, digest: &U256) -> anyhow::Result<()> {
        if let Some(cond) = &self.condition {
            if !cond.has_verifier(&sig.get_id()) {
                return Err(SignerError::NoSuchSigner.into());
            }
        }
        let message = self.message(digest);
        self.signatures
            .insert(sig.get_id(), (sig.verifier(), sig.sign(&message.bytes())?));
        Ok(())
    }

    /// What the keys sign: the `digest` and the Auth and Badge versions, so
    /// the versions can't be changed without the signers.
    pub fn message(&self, digest: &U256) -> U256 {
        fn encode<K: AsRef<[u8]>>(versions: &BTreeMap<K, u32>) -> Vec<u8> {
            let mut out = (versions.len() as u32).to_le_bytes().to_vec();
            for (id, version) in versions {
                out.extend_from_slice(id.as_ref());
                out.extend_from_slice(&version.to_le_bytes());
            }
            out
        }
        let (auths, badges) = (encode(&self.auths), encode(&self.badges));
        U256::hash_domain_parts(
            "ican.li.danu.crypto.ConditionSignature",
            &[&digest.bytes(), &auths, &badges],
        )
    }

    pub fn signers_digest(&mut self, signers: &[&Signer], digest: &U256) -> anyhow::Result<()> {
        for sig in signers {
            self.sign_digest(sig, digest)?;
        }
        Ok(())
    }

    /// Returns true if the signatures fulfill `link` for `digest`. Auths and
    /// Badges are looked up with `resolver` at the versions stored in this
    /// signature.
    pub fn verify(&self, link: &ConditionLink, digest: &U256, resolver: &dyn AuthResolver) -> bool {
        self.verify_link(
            link,
            &self.message(digest),
            resolver,
            &mut BadgeGuard::new(),
        )
    }

    /// Like `verify`, for signatures converted from V1: the keys signed only
    /// the `digest`.
    pub fn verify_v1(
        &self,
        link: &ConditionLink,
        digest: &U256,
        resolver: &dyn AuthResolver,
    ) -> bool {
        self.verify_link(link, digest, resolver, &mut BadgeGuard::new())
    }

    fn verify_link(
        &self,
        link: &ConditionLink,
        digest: &U256,
        resolver: &dyn AuthResolver,
        guard: &mut BadgeGuard,
    ) -> bool {
        match link {
            ConditionLink::Verifier(id) => {
                self.signatures.get(id).is_some_and(|(verifier, sig)| {
                    &verifier.get_id() == id && verifier.verify(&digest.bytes(), sig).is_ok()
                })
            }
            ConditionLink::Auth(id) => {
                let Some(&version) = self.auths.get(id) else {
                    return false;
                };
                // Version 0 is the throwaway key used to create the Auth.
                if version == 0 {
                    return false;
                }
                self.verify_resolved(id, resolver.auth_cond(id, version), digest, resolver, guard)
            }
            ConditionLink::Badge(spec) => {
                let id = spec.get_id();
                let Some(&version) = self.badges.get(&id) else {
                    return false;
                };
                if !spec.accepts(version) {
                    return false;
                }
                self.verify_resolved(
                    &id,
                    resolver.badge_cond(&id, version),
                    digest,
                    resolver,
                    guard,
                )
            }
            ConditionLink::NofT(t, links) => {
                links
                    .iter()
                    .filter(|l| self.verify_link(l, digest, resolver, guard))
                    .count()
                    >= *t as usize
            }
            ConditionLink::Pass => true,
            ConditionLink::Fail => false,
        }
    }

    fn verify_resolved(
        &self,
        id: &U256,
        cond: Option<ConditionLink>,
        digest: &U256,
        resolver: &dyn AuthResolver,
        guard: &mut BadgeGuard,
    ) -> bool {
        let Some(cond) = cond else {
            return false;
        };
        if !guard.enter(id) {
            return false;
        }
        let ok = self.verify_link(&cond, digest, resolver, guard);
        guard.leave();
        ok
    }
}

impl<T: Serialize + Clone + AsRef<[u8]>> VersionSpec<T> {
    pub fn id(&self) -> T {
        match self {
            VersionSpec::Minimal(id, _) => id.clone(),
            VersionSpec::Exact(id, _) => id.clone(),
            VersionSpec::Maximal(id, _) => id.clone(),
        }
    }
}

impl BadgeLink {
    pub fn fits_version(&self, ver: VersionSpec<BadgeID>) -> bool {
        ver.get_id() == self.id && ver.accepts(self.version)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use crate::signer_ed25519::SignerEd25519;

    use super::*;

    #[test]
    fn danu_domains() {
        let d = |name: &str| U256::hash_domain_parts(name, &[]);
        assert_eq!(
            d("ican.li.danu.crypto.Condition.Pass"),
            Condition::Pass.hash()
        );
        assert_eq!(
            d("ican.li.danu.crypto.Condition.Fail"),
            Condition::Fail.hash()
        );
        assert_eq!(
            d("ican.li.danu.crypto.Condition.NotAvailable"),
            Condition::NotAvailable.hash()
        );
        let digest = U256::rnd();
        assert_eq!(
            U256::hash_domain_parts(
                "ican.li.danu.crypto.ConditionSignature",
                &[&digest.bytes(), &0u32.to_le_bytes(), &0u32.to_le_bytes()],
            ),
            ConditionSignature::new(Condition::Pass).message(&digest)
        );
    }

    /// A resolver with fixed Auth conditions per version.
    #[derive(Default)]
    struct Auths(HashMap<(FloAuthID, u32), ConditionLink>);

    impl AuthResolver for Auths {
        fn auth_cond(&self, id: &FloAuthID, version: u32) -> Option<ConditionLink> {
            self.0.get(&(id.clone(), version)).cloned()
        }

        fn badge_cond(&self, _: &BadgeID, _: u32) -> Option<ConditionLink> {
            None
        }
    }

    fn signer() -> (Signer, ConditionLink) {
        let s = SignerEd25519::new();
        let link = ConditionLink::Verifier(s.get_id());
        (s, link)
    }

    fn signed(cond: Condition, signers: &[&Signer], digest: &U256) -> ConditionSignature {
        let mut sig = ConditionSignature::new(cond);
        sig.signers_digest(signers, digest).expect("signing");
        sig
    }

    #[test]
    fn verify_verifier() {
        let (s0, l0) = signer();
        let (s1, l1) = signer();
        let digest = U256::rnd();
        let cond0 = Condition::Verifier(s0.verifier());

        let mut sig = ConditionSignature::new(cond0.clone());
        assert!(sig.sign_digest(&s1, &digest).is_err(), "wrong signer");
        assert!(!sig.verify(&l0, &digest, &NoAuths));
        sig.sign_digest(&s0, &digest).unwrap();
        assert!(sig.verify(&l0, &digest, &NoAuths));
        assert!(!sig.verify(&l1, &digest, &NoAuths));
        assert!(!sig.verify(&l0, &U256::rnd(), &NoAuths));
    }

    #[test]
    fn verify_noft() {
        let (s0, l0) = signer();
        let (s1, l1) = signer();
        let (s2, l2) = signer();
        let digest = U256::rnd();
        let one_of = ConditionLink::NofT(1, vec![l0.clone(), l1.clone()]);
        let two_of = ConditionLink::NofT(2, vec![l0.clone(), l1.clone(), l2.clone()]);

        let sig = signed(Condition::Pass, &[&s0], &digest);
        assert!(sig.verify(&one_of, &digest, &NoAuths));
        assert!(!sig.verify(&two_of, &digest, &NoAuths));
        let sig = signed(Condition::Pass, &[&s1, &s2], &digest);
        assert!(sig.verify(&two_of, &digest, &NoAuths));
    }

    #[test]
    fn verify_auth() {
        let (member, member_link) = signer();
        let (attacker, _) = signer();
        let id = FloAuthID::rnd();
        let link = ConditionLink::Auth(id.clone());
        let digest = U256::rnd();
        let mut auths = Auths::default();
        auths.0.insert((id.clone(), 0), ConditionLink::Pass);
        auths.0.insert((id.clone(), 1), member_link.clone());
        auths.0.insert((id.clone(), 2), ConditionLink::Fail);

        let as_auth = |version: u32, signer: &Signer| {
            signed(
                Condition::Auth(
                    id.clone(),
                    version,
                    Box::new(Condition::Verifier(signer.verifier())),
                ),
                &[signer],
                &digest,
            )
        };
        assert!(as_auth(1, &member).verify(&link, &digest, &auths));
        // The condition comes from the resolver, not from the signature.
        assert!(!as_auth(1, &attacker).verify(&link, &digest, &auths));
        assert!(!as_auth(2, &member).verify(&link, &digest, &auths));
        assert!(!as_auth(3, &member).verify(&link, &digest, &auths));
        // Version 0 is the throwaway genesis key.
        assert!(!as_auth(0, &member).verify(&link, &digest, &auths));
        assert!(!as_auth(1, &member).verify(&link, &digest, &NoAuths));
    }

    #[test]
    fn can_sign_several() {
        let (s0, s1, s2) = (signer().0, signer().0, signer().0);
        let v = |s: &Signer| Condition::Verifier(s.verifier());
        let auth = Condition::Auth(FloAuthID::rnd(), 1, Box::new(v(&s1)));
        let both = Condition::NofT(2, vec![v(&s0), auth.clone()]);
        assert!(both.can_signers(&[&s0, &s1]));
        assert!(both.can_signers(&[&s2, &s1, &s0]));
        assert!(!both.can_signers(&[&s0]));
        assert!(!both.can_signers(&[&s0, &s2]));
        assert!(auth.can_signers(&[&s0, &s1]));
        assert!(Condition::NofT(1, vec![Condition::NotAvailable, v(&s0)]).can_signers(&[&s0]));
        assert!(Condition::Pass.can_signers(&[]));
        assert!(!Condition::Fail.can_signers(&[&s0]));
        assert!(!v(&s0).can_signers(&[]));
    }

    #[test]
    fn needs_no_signature() {
        use ConditionLink::*;
        let (_, v) = signer();
        assert!(Pass.needs_no_signature());
        assert!(NofT(0, vec![v.clone()]).needs_no_signature());
        assert!(NofT(1, vec![v.clone(), Pass]).needs_no_signature());
        assert!(!NofT(2, vec![v.clone(), Pass]).needs_no_signature());
        assert!(!v.needs_no_signature());
        assert!(!Fail.needs_no_signature());
        assert!(!Auth(FloAuthID::rnd()).needs_no_signature());
    }

    #[test]
    fn versions_are_signed() {
        let (member, member_link) = signer();
        let id = FloAuthID::rnd();
        let link = ConditionLink::Auth(id.clone());
        let digest = U256::rnd();
        let mut auths = Auths::default();
        auths.0.insert((id.clone(), 1), member_link.clone());
        auths.0.insert((id.clone(), 2), member_link.clone());
        let cond = Condition::Auth(
            id.clone(),
            1,
            Box::new(Condition::Verifier(member.verifier())),
        );

        let mut sig = signed(cond.clone(), &[&member], &digest);
        assert!(sig.verify(&link, &digest, &auths));
        sig.auths.insert(id.clone(), 2);
        assert!(!sig.verify(&link, &digest, &auths), "changed Auth version");

        let mut sig = signed(cond, &[&member], &digest);
        sig.badges.insert(BadgeID::rnd(), 1);
        assert!(!sig.verify(&link, &digest, &auths), "added Badge version");
    }

    #[test]
    fn v1_signs_the_digest() {
        let (s, link) = signer();
        let digest = U256::rnd();
        let id = BadgeID::rnd();
        let mut sig = ConditionSignature::empty();
        sig.badges.insert(id, 1);
        sig.signatures
            .insert(s.get_id(), (s.verifier(), s.sign(&digest.bytes()).unwrap()));
        assert!(sig.verify_v1(&link, &digest, &NoAuths));
        assert!(!sig.verify(&link, &digest, &NoAuths));
    }

    #[test]
    fn verify_auth_cycle_terminates() {
        let (s, _) = signer();
        let id = FloAuthID::rnd();
        let link = ConditionLink::Auth(id.clone());
        let mut auths = Auths::default();
        auths.0.insert((id.clone(), 1), link.clone());
        let digest = U256::rnd();
        let sig = signed(
            Condition::Auth(id, 1, Box::new(Condition::Pass)),
            &[&s],
            &digest,
        );
        assert!(!sig.verify(&link, &digest, &auths));
    }

    #[test]
    fn records_versions() {
        let (s, _) = signer();
        let a = FloAuthID::rnd();
        let b = FloAuthID::rnd();
        let cond = Condition::NofT(
            1,
            vec![
                Condition::Auth(a.clone(), 3, Box::new(Condition::Verifier(s.verifier()))),
                Condition::Auth(
                    b.clone(),
                    5,
                    Box::new(Condition::Auth(a.clone(), 3, Box::new(Condition::Pass))),
                ),
            ],
        );
        let sig = ConditionSignature::new(cond);
        assert_eq!(BTreeMap::from([(a, 3), (b, 5)]), sig.auths);
    }

    #[test]
    fn serialization_is_ordered() -> anyhow::Result<()> {
        let signers: Vec<_> = (0..8).map(|_| SignerEd25519::new()).collect();
        let digest = U256::rnd();
        let sig = signed(
            Condition::Pass,
            &signers.iter().collect::<Vec<_>>(),
            &digest,
        );
        let mut reversed = ConditionSignature::empty();
        for s in signers.iter().rev() {
            reversed.sign_digest(s, &digest)?;
        }
        assert_eq!(sig.to_rmp_bytes(), reversed.to_rmp_bytes());

        let sig2: ConditionSignature = serde_yaml::from_str(&serde_yaml::to_string(&sig)?)?;
        assert_eq!(sig, sig2);
        Ok(())
    }

    #[test]
    fn equal_link_noft() {
        let c = |_| Condition::Verifier(SignerEd25519::new().verifier());
        let (a, b, d) = (c(0), c(1), c(2));
        let noft = Condition::NofT(1, vec![a.clone(), b.clone()]);
        assert!(noft.equal_link(&noft.to_link()));
        assert!(!noft.equal_link(&Condition::NofT(2, vec![a.clone(), b.clone()]).to_link()));
        assert!(!noft.equal_link(&Condition::NofT(1, vec![a.clone(), d.clone()]).to_link()));
        assert!(!noft.equal_link(&Condition::NofT(1, vec![a.clone()]).to_link()));
        assert!(!noft.equal_link(&a.to_link()));
        assert!(!a.equal_link(&noft.to_link()));
    }

    /// A received condition can hold anything, so comparing it must not panic.
    #[test]
    fn equal_link_unavailable_badge() {
        let id = BadgeID::rnd();
        let spec = VersionSpec::Minimal(id.clone(), 0);
        let cond = Condition::Badge(
            spec.clone(),
            Badge {
                id,
                version: 0,
                condition: Box::new(Condition::NotAvailable),
            },
        );
        assert!(cond.equal_link(&ConditionLink::Badge(spec)));
        assert_eq!(Condition::NotAvailable.to_link(), ConditionLink::Fail);
    }

    #[test]
    fn badge_guard_limits() {
        let mut guard = BadgeGuard::new();
        let ids: Vec<_> = (0..=BadgeGuard::MAX_DEPTH).map(|_| U256::rnd()).collect();
        for id in &ids[..BadgeGuard::MAX_DEPTH] {
            assert!(guard.enter(id));
        }
        assert!(!guard.enter(&ids[BadgeGuard::MAX_DEPTH]));

        let mut guard = BadgeGuard::new();
        for _ in 0..BadgeGuard::MAX_BADGES {
            assert!(guard.enter(&U256::rnd()));
            guard.leave();
        }
        assert!(!guard.enter(&U256::rnd()));
    }

    #[tokio::test]
    async fn auth_cycle_resolution_terminates() {
        let id = FloAuthID::rnd();
        let link = ConditionLink::Auth(id.clone());
        let cond = link
            .to_condition(
                &|_: FloAuthID| {
                    let link = link.clone();
                    async move { Some((1, link)) }
                },
                &|_: VersionSpec<BadgeID>| async move { None },
                &|_: KeyPairID| async move { None },
            )
            .await;
        let Condition::Auth(_, 1, inner) = cond else {
            panic!("expected the outer Auth");
        };
        assert_eq!(*inner, Condition::NotAvailable);
    }

    #[tokio::test]
    async fn badge_cycle_terminates() {
        let id = BadgeID::rnd();
        let spec = VersionSpec::Minimal(id.clone(), 0);
        let link = ConditionLink::Badge(spec.clone());
        let badge = BadgeLink {
            id,
            version: 0,
            condition: link.clone(),
        };
        let cond = link
            .to_condition(
                &|_: FloAuthID| async move { None },
                &|_: VersionSpec<BadgeID>| {
                    let badge = badge.clone();
                    async move { Some(badge) }
                },
                &|_: KeyPairID| async move { None },
            )
            .await;
        let Condition::Badge(_, inner) = cond else {
            panic!("expected the outer Badge");
        };
        assert_eq!(*inner.condition, Condition::NotAvailable);
    }
}

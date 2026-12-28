//! The delegation certificate of delegated ROLA (`docs/DELEGATED.md`, §2).
//!
//! An account key and an identity key, both Ed25519 and both used ONCE, sign that from now on
//! a P-256 key — one that lives in a TPM, a Secure Enclave or a passkey — answers for their two
//! addresses. The two keys are then destroyed: the certificate is all
//! that is left of them, and it is public.

use std::collections::BTreeSet;

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use radixdlt_address::{virtual_account_address, virtual_identity_address};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Map, Value};

use crate::canonical::canonical_json;
use crate::signed::SignedError;

/// What every certificate is prefixed with before hashing, so a certificate can never be taken
/// for a ROLA message (those start with the byte `R`) nor for anything else that is signed.
const DOMAIN: &[u8] = b"pamauthority-delegation/v1\n";

/// What an agent may never sign for, whatever its certificate lists: opening the web panel and
/// approving somebody else's request are for people.
const PEOPLE_ONLY: [&str; 2] = ["web", "approve"];

/// Where the delegated P-256 key lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum DelegateKind {
    /// A TPM 2.0 key (Linux, or Windows servers), signing a SHA-256 digest.
    Tpm,
    /// An Apple Secure Enclave key.
    SecureEnclave,
    /// A WebAuthn credential (Windows Hello, a passkey): signs the WebAuthn way.
    Webauthn,
}

/// Who the certificate speaks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Subject {
    /// A person, who signs with a gesture (fingerprint or PIN).
    Person,
    /// A program, which signs by itself and only for the purposes its certificate lists.
    Agent,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Delegate {
    alg: String,
    key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RootSignature {
    #[serde(rename = "publicKey")]
    public_key: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RootSignatures {
    account: RootSignature,
    identity: RootSignature,
}

/// The certificate exactly as it travels. Unknown fields are refused: everything in a
/// certificate is signed, and a field nobody reads is a field nobody checked.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Wire {
    v: u8,
    network: u8,
    account: String,
    identity: String,
    delegate: Delegate,
    kind: DelegateKind,
    #[serde(default, deserialize_with = "present")]
    rp_id: Option<String>,
    subject: Subject,
    #[serde(default, deserialize_with = "present")]
    purposes: Option<Vec<String>>,
    label: String,
    device: String,
    created_at: u64,
    #[serde(default, deserialize_with = "present")]
    attestation: Option<String>,
    signatures: RootSignatures,
}

/// An optional field that is there holds a value: `null` is refused, not read as "absent".
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(field: D) -> Result<Option<T>, D::Error> {
    T::deserialize(field).map(Some)
}

/// Whether the inner objects are objects, and the two names are texts. Serde would also read a list
/// (`["p256", key]`) as an object and `{"tpm": null}` as a name. If `signatures` is a list, it has no
/// `account`.
fn objects_and_texts(certificate: &Value) -> bool {
    let is = |path: &str, kind: fn(&Value) -> bool| certificate.pointer(path).is_some_and(kind);
    ["/delegate", "/signatures/account", "/signatures/identity"]
        .iter()
        .all(|path| is(path, Value::is_object))
        && ["/kind", "/subject"]
            .iter()
            .all(|path| is(path, Value::is_string))
}

/// A delegation certificate whose two signatures have been checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delegation {
    /// The network both addresses live on.
    pub network: u8,
    /// The virtual account it speaks for.
    pub account: String,
    /// The virtual identity (persona) it speaks for.
    pub identity: String,
    /// The delegated key: a compressed SEC1 P-256 point.
    pub delegate_key: [u8; 33],
    /// Where that key lives.
    pub kind: DelegateKind,
    /// The WebAuthn relying party, for `kind = webauthn`.
    pub rp_id: Option<String>,
    /// A person or an agent.
    pub subject: Subject,
    /// What an agent may sign for. Empty for a person, who is not limited by the certificate.
    pub purposes: BTreeSet<String>,
    /// The name of the person or of the agent, for example their user in the operating system.
    pub label: String,
    /// The machine it was created on.
    pub device: String,
    /// When it was created, in Unix seconds.
    pub created_at: u64,
    /// The hardware's own statement about the key (a TPM or WebAuthn attestation), when given.
    pub attestation: Option<String>,
}

impl Delegation {
    /// Checks a certificate and returns what it says.
    ///
    /// # Errors
    /// [`SignedError::Malformed`] when it does not read as a version-1 certificate, and
    /// [`SignedError::RootSignature`] when either signature does not verify or either key
    /// does not derive to the address it signs for.
    pub fn verify(value: &Value) -> Result<Delegation, SignedError> {
        if !objects_and_texts(value) {
            return Err(SignedError::Malformed(
                "delegation: delegate and signatures are objects, kind and subject are texts".into(),
            ));
        }
        let wire: Wire = serde_json::from_value(value.clone())
            .map_err(|e| SignedError::Malformed(format!("delegation: {e}")))?;
        if wire.v != 1 || wire.delegate.alg != "p256" {
            return Err(SignedError::Malformed("delegation: version or algorithm".into()));
        }
        if (wire.kind == DelegateKind::Webauthn) != wire.rp_id.is_some() {
            return Err(SignedError::Malformed(
                "delegation: rpId is for webauthn only".into(),
            ));
        }
        if (wire.subject == Subject::Agent) != wire.purposes.is_some() {
            return Err(SignedError::Malformed(
                "delegation: purposes are for agents only".into(),
            ));
        }
        let delegate_key = delegate_key(&wire.delegate.key)?;
        let digest = digest_of(value)?;
        check_root(
            &wire.signatures.account,
            &digest,
            &wire.account,
            wire.network,
            virtual_account_address,
        )?;
        check_root(
            &wire.signatures.identity,
            &digest,
            &wire.identity,
            wire.network,
            virtual_identity_address,
        )?;
        Ok(Delegation {
            network: wire.network,
            account: wire.account,
            identity: wire.identity,
            delegate_key,
            kind: wire.kind,
            rp_id: wire.rp_id,
            subject: wire.subject,
            purposes: wire.purposes.unwrap_or_default().into_iter().collect(),
            label: wire.label,
            device: wire.device,
            created_at: wire.created_at,
            attestation: wire.attestation,
        })
    }

    /// Whether this certificate may sign for `purpose`: a person for anything, an agent only
    /// for what it lists, and never for what is for people only.
    #[must_use]
    pub fn allows(&self, purpose: &str) -> bool {
        match self.subject {
            Subject::Person => true,
            Subject::Agent => !PEOPLE_ONLY.contains(&purpose) && self.purposes.contains(purpose),
        }
    }
}

/// What a new certificate says, before it is signed.
#[derive(Debug, Clone)]
pub struct Issue<'a> {
    /// Network of the two addresses.
    pub network: u8,
    /// The delegated key, compressed SEC1 (33 bytes).
    pub delegate_key: &'a [u8; 33],
    /// Where that key lives (`"tpm"`, `"secure-enclave"`, `"webauthn"`).
    pub kind: &'a str,
    /// The WebAuthn relying party, for `kind = webauthn` only.
    pub rp_id: Option<&'a str>,
    /// `None` for a person; the purposes an agent may sign for.
    pub agent_purposes: Option<&'a [&'a str]>,
    /// The name of the person or of the agent, for example their user in the operating system.
    pub label: &'a str,
    /// The machine.
    pub device: &'a str,
    /// Unix seconds.
    pub created_at: u64,
}

/// Signs a new certificate with the two one-time keys, which the caller then drops (both
/// zeroize themselves). The addresses are derived here, from those very keys.
///
/// # Errors
/// [`SignedError::Malformed`] when the network is unknown, or `created_at` is more than 2^53 - 1.
pub fn issue(
    spec: &Issue<'_>,
    account_key: &SigningKey,
    identity_key: &SigningKey,
) -> Result<Value, SignedError> {
    let account_pk = hex::encode(account_key.verifying_key().to_bytes());
    let identity_pk = hex::encode(identity_key.verifying_key().to_bytes());
    let unknown = |_| SignedError::Malformed("network".into());
    let mut body = json!({
        "v": 1,
        "network": spec.network,
        "account": virtual_account_address(&account_pk, spec.network).map_err(unknown)?,
        "identity": virtual_identity_address(&identity_pk, spec.network).map_err(unknown)?,
        "delegate": {"alg": "p256", "key": hex::encode(spec.delegate_key)},
        "kind": spec.kind,
        "subject": if spec.agent_purposes.is_some() { "agent" } else { "person" },
        "label": spec.label,
        "device": spec.device,
        "createdAt": spec.created_at,
    });
    if let Some(fields) = body.as_object_mut() {
        if let Some(rp_id) = spec.rp_id {
            fields.insert("rpId".into(), json!(rp_id));
        }
        if let Some(purposes) = spec.agent_purposes {
            fields.insert("purposes".into(), json!(purposes));
        }
    }
    let digest = digest_of(&body)?;
    let signed_by = |key: &SigningKey, pk: String| json!({"publicKey": pk, "signature": hex::encode(key.sign(&digest).to_bytes())});
    if let Some(fields) = body.as_object_mut() {
        fields.insert(
            "signatures".into(),
            json!({
                "account": signed_by(account_key, account_pk),
                "identity": signed_by(identity_key, identity_pk),
            }),
        );
    }
    Ok(body)
}

/// `blake2b_256(DOMAIN ‖ canonical(certificate without its signatures))`.
fn digest_of(certificate: &Value) -> Result<[u8; 32], SignedError> {
    let mut body: Map<String, Value> = certificate
        .as_object()
        .cloned()
        .ok_or_else(|| SignedError::Malformed("delegation: not an object".into()))?;
    body.remove("signatures");
    let text = canonical_json(&Value::Object(body))
        .ok_or_else(|| SignedError::Malformed("delegation: not canonical".into()))?;
    let mut hasher = Blake2b::<U32>::new();
    hasher.update(DOMAIN);
    hasher.update(text.as_bytes());
    Ok(hasher.finalize().into())
}

/// Exactly `N` bytes written in lower-case hex: each value has one spelling, and every verifier of
/// the format accepts the same ones.
pub(crate) fn lower_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    hex::decode(text).ok()?.try_into().ok()
}

fn delegate_key(hex_key: &str) -> Result<[u8; 33], SignedError> {
    let bytes: [u8; 33] = lower_hex(hex_key)
        .ok_or_else(|| SignedError::Malformed("delegation: key is not 33 bytes of lower-case hex".into()))?;
    // `from_sec1_bytes` also reads the 33 bytes of a "compact" point, which start with `05`.
    if !matches!(bytes[0], 0x02 | 0x03) {
        return Err(SignedError::Malformed(
            "delegation: key is not a compressed point".into(),
        ));
    }
    p256::ecdsa::VerifyingKey::from_sec1_bytes(&bytes)
        .map_err(|_| SignedError::Malformed("delegation: key is not a P-256 point".into()))?;
    Ok(bytes)
}

fn check_root(
    root: &RootSignature,
    digest: &[u8; 32],
    address: &str,
    network: u8,
    derive: fn(&str, u8) -> Result<String, radixdlt_address::AddressError>,
) -> Result<(), SignedError> {
    let not_hex =
        || SignedError::Malformed("delegation: signatures need 32 and 64 bytes of lower-case hex".into());
    let key: [u8; 32] = lower_hex(&root.public_key).ok_or_else(not_hex)?;
    let signature: [u8; 64] = lower_hex(&root.signature).ok_or_else(not_hex)?;
    VerifyingKey::from_bytes(&key)
        .map_err(|_| SignedError::RootSignature)?
        .verify_strict(digest, &Signature::from_bytes(&signature))
        .map_err(|_| SignedError::RootSignature)?;
    if derive(&root.public_key, network).ok().as_deref() != Some(address) {
        return Err(SignedError::RootSignature);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const NETWORK: u8 = 2;

    /// A P-256 key "in hardware", and a person's certificate delegating to it.
    pub(crate) fn person() -> (p256::ecdsa::SigningKey, Value) {
        certificate(None, "tpm", None)
    }

    pub(crate) fn certificate(
        purposes: Option<&[&str]>,
        kind: &str,
        rp_id: Option<&str>,
    ) -> (p256::ecdsa::SigningKey, Value) {
        certificate_on(NETWORK, purposes, kind, rp_id)
    }

    pub(crate) fn certificate_on(
        network: u8,
        purposes: Option<&[&str]>,
        kind: &str,
        rp_id: Option<&str>,
    ) -> (p256::ecdsa::SigningKey, Value) {
        let hardware = p256::ecdsa::SigningKey::from_slice(&[5; 32]).unwrap();
        let point = hardware.verifying_key().to_sec1_point(true);
        let delegate_key: [u8; 33] = point.as_bytes().try_into().unwrap();
        let spec = Issue {
            network,
            delegate_key: &delegate_key,
            kind,
            rp_id,
            agent_purposes: purposes,
            label: "eva",
            device: "pc-de-eva",
            created_at: 1_760_000_000,
        };
        let cert = issue(
            &spec,
            &SigningKey::from_bytes(&[1; 32]),
            &SigningKey::from_bytes(&[2; 32]),
        )
        .unwrap();
        (hardware, cert)
    }

    #[test]
    fn an_issued_certificate_verifies_and_says_what_it_was_issued_with() {
        let (hardware, cert) = person();
        let d = Delegation::verify(&cert).unwrap();
        assert_eq!(d.label, "eva");
        assert_eq!(d.device, "pc-de-eva");
        assert_eq!(d.subject, Subject::Person);
        assert_eq!(d.kind, DelegateKind::Tpm);
        assert_eq!(d.network, NETWORK);
        assert_eq!(d.created_at, 1_760_000_000);
        assert!(d.account.starts_with("account_tdx_2_"));
        assert!(d.identity.starts_with("identity_tdx_2_"));
        assert_eq!(
            &d.delegate_key[..],
            hardware.verifying_key().to_sec1_point(true).as_bytes()
        );
    }

    /// Each field is signed: changing any of them, even one nobody would think matters, breaks it.
    #[test]
    fn every_field_is_signed() {
        let (_, cert) = person();
        for (field, other) in [
            ("label", json!("ana")),
            ("device", json!("otro")),
            ("createdAt", json!(1)),
            ("network", json!(1)),
            ("kind", json!("secure-enclave")),
            ("attestation", json!("x")),
        ] {
            let mut bent = cert.clone();
            bent[field] = other;
            assert!(
                Delegation::verify(&bent).is_err(),
                "{field} is not covered by the signatures"
            );
        }
    }

    /// Somebody else's account cannot be put in a certificate: its key must derive to it.
    #[test]
    fn the_addresses_must_belong_to_the_signing_keys() {
        let (_, cert) = person();
        let (_, other) = certificate(Some(&["login"]), "tpm", None);
        let mut bent = cert.clone();
        bent["signatures"]["account"] = other["signatures"]["identity"].clone();
        assert_eq!(Delegation::verify(&bent), Err(SignedError::RootSignature));
        let mut swapped = cert;
        let identity = swapped["signatures"]["identity"].clone();
        swapped["signatures"]["identity"] = swapped["signatures"]["account"].clone();
        swapped["signatures"]["account"] = identity;
        assert_eq!(Delegation::verify(&swapped), Err(SignedError::RootSignature));
    }

    #[test]
    fn an_unknown_field_or_version_is_refused() {
        let (_, cert) = person();
        let mut extra = cert.clone();
        extra["extra"] = json!("x");
        assert!(matches!(
            Delegation::verify(&extra),
            Err(SignedError::Malformed(_))
        ));
        let mut v2 = cert.clone();
        v2["v"] = json!(2);
        assert!(matches!(Delegation::verify(&v2), Err(SignedError::Malformed(_))));
        let mut alg = cert;
        alg["delegate"]["alg"] = json!("ed25519");
        assert!(matches!(Delegation::verify(&alg), Err(SignedError::Malformed(_))));
    }

    /// `signatures` is not signed: a field added there would be one that nobody checked.
    #[test]
    fn an_unknown_field_inside_an_object_is_refused() {
        let (_, cert) = person();
        for path in ["/delegate", "/signatures", "/signatures/account"] {
            let mut bent = cert.clone();
            bent.pointer_mut(path).unwrap()["extra"] = json!("x");
            let refused = Delegation::verify(&signed_again(bent));
            assert!(matches!(refused, Err(SignedError::Malformed(_))), "{path}");
        }
    }

    /// Both would be signed as something else is written: `0`, and the escape that JavaScript keeps.
    #[test]
    fn a_minus_zero_and_half_a_surrogate_pair_are_refused() {
        let (_, mut cert) = person();
        cert["createdAt"] = json!(0);
        let text = signed_again(cert).to_string();
        let verified = |text: &str| {
            let cert = serde_json::from_str(text).ok()?;
            Delegation::verify(&cert).ok()
        };
        assert!(verified(&text).is_some());
        let zero = text.replace("\"createdAt\":0", "\"createdAt\":-0");
        let half = text.replace("\"label\":\"", "\"label\":\"\\ud800");
        for bent in [zero, half] {
            assert_ne!(bent, text);
            assert!(verified(&bent).is_none(), "{bent}");
        }
    }

    #[test]
    fn the_delegated_key_must_be_a_curve_point() {
        let (_, cert) = person();
        let mut bent = cert;
        bent["delegate"]["key"] = json!(format!("02{}", "ff".repeat(32)));
        assert!(matches!(
            Delegation::verify(&bent),
            Err(SignedError::Malformed(_))
        ));
    }

    /// Signs `cert` again after a change, as its two keys would.
    fn signed_again(mut cert: Value) -> Value {
        let digest = digest_of(&cert).unwrap();
        for (who, seed) in [("account", 1), ("identity", 2)] {
            let signature = SigningKey::from_bytes(&[seed; 32]).sign(&digest);
            cert["signatures"][who]["signature"] = json!(hex::encode(signature.to_bytes()));
        }
        cert
    }

    /// Each change is well signed, so only the rule about the form can refuse it.
    #[test]
    fn null_fields_upper_case_hex_and_other_points_are_refused() {
        let (_, cert) = person();
        assert!(Delegation::verify(&signed_again(cert.clone())).is_ok());
        for field in ["rpId", "purposes", "attestation"] {
            let mut bent = cert.clone();
            bent[field] = Value::Null;
            let refused = Delegation::verify(&signed_again(bent));
            assert!(matches!(refused, Err(SignedError::Malformed(_))), "{field}");
        }
        let key = cert["delegate"]["key"].as_str().unwrap();
        for other in [key.to_uppercase(), format!("05{}", &key[2..])] {
            let mut bent = cert.clone();
            bent["delegate"]["key"] = json!(other);
            let refused = Delegation::verify(&signed_again(bent));
            assert!(matches!(refused, Err(SignedError::Malformed(_))), "{other}");
        }
        for (who, field) in [("account", "publicKey"), ("identity", "signature")] {
            let mut bent = cert.clone();
            let upper = bent["signatures"][who][field].as_str().unwrap().to_uppercase();
            bent["signatures"][who][field] = json!(upper);
            assert!(
                matches!(Delegation::verify(&bent), Err(SignedError::Malformed(_))),
                "{who}"
            );
        }
    }

    /// Each change is well signed, so only the rule about the form can refuse it.
    #[test]
    fn a_missing_field_or_a_date_before_1970_is_refused() {
        let (_, cert) = person();
        for field in [
            "v",
            "network",
            "account",
            "identity",
            "delegate",
            "kind",
            "subject",
            "label",
            "device",
            "createdAt",
        ] {
            let mut bent = cert.clone();
            bent.as_object_mut().unwrap().remove(field);
            let refused = Delegation::verify(&signed_again(bent));
            assert!(matches!(refused, Err(SignedError::Malformed(_))), "{field}");
        }
        let mut unsigned = cert.clone();
        unsigned.as_object_mut().unwrap().remove("signatures");
        let refused = Delegation::verify(&unsigned);
        assert!(matches!(refused, Err(SignedError::Malformed(_))));
        let mut early = cert;
        early["createdAt"] = json!(-1);
        let refused = Delegation::verify(&signed_again(early));
        assert!(matches!(refused, Err(SignedError::Malformed(_))));
    }

    #[test]
    fn the_attestation_is_returned_as_it_came() {
        let (_, mut cert) = person();
        assert_eq!(Delegation::verify(&cert).unwrap().attestation, None);
        cert["attestation"] = json!("from the TPM");
        let d = Delegation::verify(&signed_again(cert)).unwrap();
        assert_eq!(d.attestation.as_deref(), Some("from the TPM"));
    }

    /// Serde reads a list as an object, and an object with one key as a name: neither is the format.
    #[test]
    fn a_list_for_an_object_or_an_object_for_a_name_is_refused() {
        let (_, cert) = person();
        for path in [
            "/delegate",
            "/signatures",
            "/signatures/account",
            "/signatures/identity",
        ] {
            let mut bent = cert.clone();
            let part = bent.pointer_mut(path).unwrap();
            // In the order in which the fields are declared, which is how serde reads a list.
            let names: &[&str] = match path {
                "/delegate" => &["alg", "key"],
                "/signatures" => &["account", "identity"],
                _ => &["publicKey", "signature"],
            };
            *part = names.iter().map(|name| part[name].clone()).collect();
            if path == "/delegate" {
                bent = signed_again(bent);
            }
            let refused = Delegation::verify(&bent);
            assert!(matches!(refused, Err(SignedError::Malformed(_))), "{path}");
        }
        for (field, name) in [("kind", "tpm"), ("subject", "person")] {
            let mut bent = cert.clone();
            bent[field] = json!({ name: null });
            let refused = Delegation::verify(&signed_again(bent));
            assert!(matches!(refused, Err(SignedError::Malformed(_))), "{field}");
        }
    }

    /// The point of order one "signs" anything unless the check is strict, and nobody holds its key.
    #[test]
    fn a_small_order_root_key_is_refused() {
        let (_, mut cert) = person();
        let key = format!("01{}", "00".repeat(31));
        cert["account"] = json!(virtual_account_address(&key, NETWORK).unwrap());
        cert = signed_again(cert);
        cert["signatures"]["account"] =
            json!({"signature": format!("{key}{}", "00".repeat(32)), "publicKey": key});
        assert_eq!(Delegation::verify(&cert), Err(SignedError::RootSignature));
    }

    #[test]
    fn rp_id_goes_with_webauthn_and_purposes_with_agents() {
        let (_, cert) = person();
        let mut rp = cert.clone();
        rp["rpId"] = json!("example.com");
        assert!(matches!(Delegation::verify(&rp), Err(SignedError::Malformed(_))));
        let mut purposes = cert;
        purposes["purposes"] = json!(["login"]);
        assert!(matches!(
            Delegation::verify(&purposes),
            Err(SignedError::Malformed(_))
        ));
        for (purposes, kind) in [(None, "webauthn"), (Some(&["login"][..]), "tpm")] {
            let (_, mut bare) = certificate(purposes, kind, (kind == "webauthn").then_some("example.com"));
            let fields = bare.as_object_mut().unwrap();
            fields.remove("rpId");
            fields.remove("purposes");
            let refused = Delegation::verify(&signed_again(bare));
            assert!(matches!(refused, Err(SignedError::Malformed(_))), "{kind}");
        }
    }

    #[test]
    fn an_agent_signs_only_what_it_lists_and_never_for_people() {
        let (_, cert) = certificate(Some(&["login", "web", "approve"]), "tpm", None);
        let agent = Delegation::verify(&cert).unwrap();
        assert_eq!(agent.subject, Subject::Agent);
        assert!(agent.allows("login"));
        assert!(!agent.allows("kube"));
        assert!(!agent.allows("web"));
        assert!(!agent.allows("approve"));
        let person = Delegation::verify(&person().1).unwrap();
        assert!(person.allows("web") && person.allows("approve") && person.allows("kube"));
    }
}

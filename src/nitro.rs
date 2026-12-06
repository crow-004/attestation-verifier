//! Real attestation via the Nitro Security Module device (`/dev/nsm`),
//! which exists only inside an actual running Nitro Enclave. Verified
//! against the real API surface (docs.rs + upstream source of
//! `aws-nitro-enclaves-nsm-api`), not guessed:
//! `nsm_init()` returns `-1` on a missing device rather than panicking, and
//! `nsm_process_request` degrades to `Response::Error` on a bad descriptor
//! — so this whole path fails cleanly, never crashes, when there's no real
//! hardware (e.g. WSL2, or the plain parent EC2 instance outside any
//! enclave).
//!
//! The attestation document NSM returns is a `COSE_Sign1` envelope (a
//! 4-element CBOR array: protected header, unprotected header, payload,
//! signature) wrapping the CBOR-encoded `AttestationDoc`. Parsing it isn't
//! enough on its own — anyone who can intercept the vsock channel could hand
//! us a well-formed but fabricated document. `attestation-doc-validation`
//! (Evervault, MIT/Apache-2.0) closes that gap: it verifies the `COSE_Sign1`
//! signature and walks the certificate chain up to AWS's Nitro root CA
//! (embedded in the crate, checked via `webpki`) before handing back a
//! parsed `AttestationDoc` — so a tampered or unsigned document is rejected
//! here, not trusted.

use crate::cose::{self, AlgorithmPolicy, CoseHeaderError};
use attestation_doc_validation::validate_and_parse_attestation_doc;
use aws_nitro_enclaves_nsm_api::api::{AttestationDoc, Request, Response};
use aws_nitro_enclaves_nsm_api::driver::{nsm_exit, nsm_init, nsm_process_request};

#[derive(Debug, thiserror::Error)]
pub enum NitroAttestationError {
    #[error("/dev/nsm is not available on this machine (not running inside a real enclave)")]
    NoDevice,
    #[error("NSM returned an error response instead of an attestation document")]
    NsmError,
    #[error("NSM response was not an Attestation variant")]
    UnexpectedResponse,
    #[error(
        "attestation document failed cryptographic validation \
         (COSE_Sign1 signature or certificate chain to the AWS Nitro root): {0}"
    )]
    Validation(#[from] attestation_doc_validation::error::AttestError),
    #[error("attestation document has no PCR0")]
    MissingPcr0,
    #[error("COSE envelope: {0}")]
    CoseEnvelope(#[from] CoseHeaderError),
    #[error(
        "the document is signed with {} which is not on the list of accepted signature algorithms ({allowed})",
        cose::algorithm_name(*alg)
    )]
    AlgorithmNotAllowed { alg: i64, allowed: String },
    #[error(
        "the document is signed with {}, which the policy allows but this build cannot verify (it verifies: {verifiable})",
        cose::algorithm_name(*alg)
    )]
    AlgorithmNotVerifiable { alg: i64, verifiable: String },
}

/// The signature algorithms this build can actually verify. A policy may name more (so a configuration can
/// be prepared ahead of a verifier release); a document using one that is not here is refused with
/// `AlgorithmNotVerifiable`, never accepted on the strength of the allowlist alone. A new algorithm is added
/// here together with its verification in `verify_signature_and_parse`.
pub const VERIFIABLE_ALGORITHMS: &[i64] = &[cose::COSE_ES384];

/// The real-hardware facts this module can pull out of a validated NSM
/// attestation document, beyond PCR0 alone.
///
/// `timestamp_secs` and `module_id` exist so that a caller can use a hardware-signed timestamp rather than the
/// enclave's own self-reported clock — this is that value, actually read
/// from real hardware instead of `SystemTime::now()`. `module_id` is the
/// Nitro hypervisor's own per-enclave identifier (assigned at enclave
/// creation, not something code running inside the enclave can choose or
/// fake); comparing it across sessions may let a verifier distinguish "the
/// same still-running enclave asking again" from "a genuinely new enclave
/// instance" in a way a timestamp alone cannot (AWS does not appear to publicly
/// document a formal per-launch-uniqueness guarantee for this field; treat
/// it as a promising lead to confirm with AWS, not yet a relied-upon proof).
#[derive(Debug)]
pub struct AttestationFacts {
    pub pcr0: Vec<u8>,
    /// PCR8, when present: the SHA-384 hash of the enclave image file's
    /// signing certificate -- a "who signed this build" fact, distinct from
    /// PCR0's "what code is this" fact. `None` when the document has no
    /// PCR8 entry at all (an EIF built without `--signing-certificate`, the
    /// common case for a dev/CI build that isn't yet part of a signed
    /// release pipeline -- not an error, just "not present here").
    pub pcr8: Option<Vec<u8>>,
    /// NSM's own `timestamp` field, converted from the wire format
    /// (milliseconds since the Unix epoch, per the NSM API's CDDL schema)
    /// to whole seconds — `kdf_core`'s `issued_at`/`verify_freshness` are
    /// both modeled in seconds, and mixing units here would silently make
    /// every `max_age_seconds` policy meaningless.
    pub timestamp_secs: u64,
    pub module_id: String,
    /// Echoes back the `nonce` this document was requested with, if any --
    /// added 2026-09-30 after a real external review pointed out that
    /// `fetch_raw_document`'s original hardcoded `nonce: None` meant this
    /// crate's own CLI had no way to prove a fetched document was fresh
    /// rather than replayed. `None` when no nonce was requested (the
    /// original, still-default behavior via `fetch_raw_document`) --
    /// `fetch_raw_document_with_nonce` is the new entry point that sets
    /// this.
    pub nonce: Option<Vec<u8>>,
    /// Whether this document came from a `--debug-mode`/`--attach-console`
    /// enclave -- added 2026-10-01 after a real external review flagged its
    /// absence. Detected the way AWS's own docs say to: "Enclaves booted in
    /// debug mode generate attestation documents with PCRs that are made up
    /// entirely of zeros" (docs.aws.amazon.com/enclaves/latest/user/
    /// set-up-attestation.html, quoted verbatim, not paraphrased) -- a
    /// document whose PCR0 is all-zero. A debug enclave's memory is
    /// readable by the host, so this document proves nothing about
    /// confidentiality even though it still cryptographically verifies (the
    /// `COSE_Sign1` signature and cert chain are real; AWS signs these
    /// documents too). Not, by itself, exploitable against a caller who
    /// always supplies a real non-zero `--expect-pcr0` (an all-zero PCR0
    /// simply fails that comparison) -- but explicit rejection is still
    /// worth having: a clear "this is a debug enclave" error beats a
    /// generic PCR0 mismatch, and it closes the edge case of a misconfigured
    /// all-zero expected value silently accepting one.
    pub is_debug: bool,
}

/// Fetches a fresh, RAW attestation document from the real NSM device --
/// deliberately not verified here. Split out from `fetch_attestation_facts`
/// (2026-09-14) so the enclave
/// side of that relay can obtain these bytes to forward over vsock without
/// also needing to verify them locally first (verification happens on the
/// receiving end -- see `verify_and_parse`). Only meaningful inside a real
/// running enclave (`/dev/nsm` present); `NoDevice` off real hardware, same
/// as before.
///
/// Requests no nonce (matches this function's original, still-unchanged
/// signature and behavior, so every existing caller -- `tee-service`'s own
/// self-report, both examples -- is unaffected). Use
/// `fetch_raw_document_with_nonce` for a freshness-provable fetch.
///
/// # Errors
///
/// Returns a [`NitroAttestationError`] if the NSM device is not present or refuses the request.
pub fn fetch_raw_document() -> Result<Vec<u8>, NitroAttestationError> {
    fetch_raw_document_with_optional_nonce(None)
}

/// Same as `fetch_raw_document`, but binds the document to a caller-chosen
/// nonce (up to 512 bytes per the NSM API) -- NSM signs the nonce INTO the
/// document, so a verifier who generated that nonce themselves and checks
/// it comes back unchanged (`AttestationFacts::nonce`) has real, hardware-
/// backed proof this exact document was produced after the nonce existed,
/// not replayed from an earlier, possibly-stale fetch.
///
/// # Errors
///
/// Returns a [`NitroAttestationError`] if the nonce is longer than the NSM API takes, or the NSM device is not present or refuses the request.
pub fn fetch_raw_document_with_nonce(nonce: &[u8]) -> Result<Vec<u8>, NitroAttestationError> {
    fetch_raw_document_with_optional_nonce(Some(nonce))
}

fn fetch_raw_document_with_optional_nonce(nonce: Option<&[u8]>) -> Result<Vec<u8>, NitroAttestationError> {
    let fd = nsm_init();
    if fd < 0 {
        return Err(NitroAttestationError::NoDevice);
    }

    let response = nsm_process_request(
        fd,
        Request::Attestation {
            user_data: None,
            nonce: nonce.map(|n| n.to_vec().into()),
            public_key: None,
        },
    );
    nsm_exit(fd);

    match response {
        Response::Attestation { document } => Ok(document),
        Response::Error(_) => Err(NitroAttestationError::NsmError),
        _ => Err(NitroAttestationError::UnexpectedResponse),
    }
}

/// Cryptographically verifies a raw attestation document (`COSE_Sign1`
/// signature + certificate chain to AWS's Nitro root) and extracts the
/// facts this module cares about. Deliberately takes raw bytes rather than
/// only being reachable via `/dev/nsm` -- this is the reusable half of what
/// `fetch_attestation_facts` used to do all in one step, split out
/// specifically so a PARENT instance (which has no `/dev/nsm` of its own)
/// can independently re-verify bytes an enclave forwarded to it over vsock,
/// rather than trusting the enclave's own unverified claim about what a
/// document says. This matters because `nitro-cli`'s own `EnclaveID` is forgeable by a compromised
/// host, but a `module_id` that only comes out of THIS function -- which
/// demands an actual valid hardware signature -- is not.
///
/// # Errors
///
/// Returns a [`NitroAttestationError`] if the document is malformed, its signature algorithm is not allowed, its signature or certificate chain does not verify, or it carries no PCR0.
pub fn verify_and_parse(document: &[u8]) -> Result<AttestationFacts, NitroAttestationError> {
    verify_and_parse_with_policy(document, &AlgorithmPolicy::default())
}

/// `verify_and_parse` with an explicit allowlist of COSE signature algorithms (default: ES384 only).
///
/// Order matters and is the point: the algorithm is read from the signed (protected) header and checked
/// against `algorithms` BEFORE any cryptography runs, so a document claiming an algorithm nobody agreed to
/// is refused with a precise error instead of being fed to a verifier built for something else. The
/// allowlist is not a substitute for verification: an allowed algorithm this build cannot verify is refused
/// too (`VERIFIABLE_ALGORITHMS`). The reasoning is in `cose.rs`.
///
/// # Errors
///
/// Returns a [`NitroAttestationError`] if the signature algorithm is not in `algorithms` (checked before any cryptography runs), the document is malformed, its signature or certificate chain does not verify, or it carries no PCR0.
pub fn verify_and_parse_with_policy(
    document: &[u8],
    algorithms: &AlgorithmPolicy,
) -> Result<AttestationFacts, NitroAttestationError> {
    let alg = cose::protected_algorithm(document)?;
    if !algorithms.allows(alg) {
        return Err(NitroAttestationError::AlgorithmNotAllowed { alg, allowed: algorithms.to_string() });
    }
    let doc = verify_signature_and_parse(document, alg)?;

    let pcr0 = doc
        .pcrs
        .get(&0)
        .map(|pcr0| pcr0.to_vec())
        .ok_or(NitroAttestationError::MissingPcr0)?;
    let pcr8 = doc.pcrs.get(&8).map(|pcr8| pcr8.to_vec());
    let is_debug = pcr0_indicates_debug_mode(&pcr0);

    Ok(AttestationFacts {
        pcr0,
        pcr8,
        timestamp_secs: doc.timestamp / 1000,
        module_id: doc.module_id,
        nonce: doc.nonce.map(|n| n.to_vec()),
        is_debug,
    })
}

/// The signature and certificate-chain check for the algorithm the header named. One arm per algorithm this
/// build can verify (`VERIFIABLE_ALGORITHMS`); the embedded Nitro root and the `attestation-doc-validation`
/// crate it comes with are ES384 (P-384) only.
fn verify_signature_and_parse(document: &[u8], alg: i64) -> Result<AttestationDoc, NitroAttestationError> {
    match alg {
        cose::COSE_ES384 => Ok(validate_and_parse_attestation_doc(document)?),
        other => Err(NitroAttestationError::AlgorithmNotVerifiable {
            alg: other,
            verifiable: VERIFIABLE_ALGORITHMS.iter().map(|a| cose::algorithm_name(*a)).collect::<Vec<_>>().join(", "),
        }),
    }
}

/// Pure decision for a vsock relay: given whatever
/// `module_id` was previously recorded (`None` on a first-ever check) and a
/// freshly, INDEPENDENTLY VERIFIED one (i.e. already passed through
/// `verify_and_parse` -- this function has no opinion on trust, only on
/// novelty), decide whether this counts as confirmed progress. Kept
/// separate from the I/O around it (reading/writing the state file, the
/// vsock exchange itself) specifically so this decision is unit-testable
/// without any hardware or network -- mirrors `tee-service::state::
/// resume_state`'s same "pure decision, I/O stays at the call site" shape.
#[must_use]
pub fn is_genuinely_new_module_id(previous: Option<&str>, new: &str) -> bool {
    previous != Some(new)
}

/// Pure decision, unit-testable without a real signed document: per AWS's
/// own documentation (quoted in `AttestationFacts::is_debug`'s doc comment),
/// a debug-mode enclave's attestation document has PCR0 made up entirely of
/// zero bytes. A real enclave's PCR0 is a SHA-384 digest of real content --
/// landing on all-zero by chance is cryptographically impossible, so this
/// is a precise, not heuristic, signal.
#[must_use]
pub fn pcr0_indicates_debug_mode(pcr0: &[u8]) -> bool {
    pcr0.iter().all(|&b| b == 0)
}

/// Fetches a fresh attestation document from the real NSM device and
/// cryptographically verifies it (`COSE_Sign1` signature + certificate chain
/// to AWS's Nitro root). Convenience wrapper over `fetch_raw_document` +
/// `verify_and_parse` for the common in-enclave case (fetch and trust your
/// own local hardware in one step) -- unchanged behavior/signature from
/// before this module's split, so every existing caller/test is unaffected.
///
/// # Errors
///
/// Returns a [`NitroAttestationError`] if the NSM device cannot be read or the document it returns does not verify.
pub fn fetch_attestation_facts() -> Result<AttestationFacts, NitroAttestationError> {
    verify_and_parse(&fetch_raw_document()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    // `fetch_attestation_facts` only succeeds inside a real, running Nitro
    // Enclave (`/dev/nsm` present) -- these are `#[ignore]`d so a plain
    // `cargo test -p tee-adapter --features nitro` (WSL2, CI, a bare EC2
    // instance) never fails on missing hardware. Run once, right before
    // tearing the enclave/instance back down, via
    // `scripts/nitro-hardware-test.sh nitro::`.
    #[test]
    #[ignore]
    fn fetch_attestation_facts_succeeds_on_real_hardware() {
        let facts = fetch_attestation_facts()
            .expect("NSM attestation should succeed inside a real, running enclave");

        // Nitro PCRs are SHA384 digests (48 bytes) -- see fold_to_32's doc
        // comment in mod.rs. A different length here means either a parsing
        // regression or AWS having changed the PCR digest algorithm.
        assert_eq!(facts.pcr0.len(), 48, "PCR0 should be a 48-byte SHA384 digest");
        assert!(!facts.module_id.is_empty(), "module_id must be populated by NSM");
        assert!(!facts.is_debug, "a real, non-debug enclave must never have all-zero PCR0");

        // A loose bound on purpose, not a tight one -- it just needs to
        // reject both an unset (0) timestamp and the exact regression this
        // field already had once (NSM's wire timestamp is milliseconds), which would land ~1000x too large.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(
            facts.timestamp_secs > now.saturating_sub(300) && facts.timestamp_secs <= now + 5,
            "timestamp_secs ({}) should be within a few minutes of wall-clock now ({now})",
            facts.timestamp_secs,
        );
    }

    #[test]
    #[ignore]
    fn pcr0_and_module_id_are_stable_across_repeated_calls() {
        // PCR0 measures the enclave image itself and module_id is assigned
        // once at enclave creation -- neither should change between two
        // calls against the same still-running enclave. Only the timestamp
        // is expected to move, and only forward.
        let first = fetch_attestation_facts().expect("first fetch");
        let second = fetch_attestation_facts().expect("second fetch");

        assert_eq!(first.pcr0, second.pcr0, "PCR0 must not change within one enclave's lifetime");
        assert_eq!(
            first.module_id, second.module_id,
            "module_id must not change within one enclave's lifetime"
        );
        assert!(
            second.timestamp_secs >= first.timestamp_secs,
            "timestamp must not go backwards between two calls moments apart"
        );
    }

    // The flip side of the two tests above, and NOT hardware-dependent: off
    // real hardware (WSL2, a bare EC2 instance, CI) this must fail cleanly
    // with the documented error, never panic. Not `#[ignore]`d -- it costs
    // nothing and runs on every `cargo test -p tee-adapter --features nitro`.
    #[test]
    fn fails_cleanly_without_the_nsm_device() {
        match fetch_attestation_facts() {
            Err(NitroAttestationError::NoDevice) => {}
            other => panic!("expected NoDevice off real Nitro hardware, got {other:?}"),
        }
    }

    // verify_and_parse is pure (no /dev/nsm access) -- these run everywhere,
    // no hardware or #[ignore] gate needed, and exercise exactly the path
    // the vsock relay's host side depends on: a corrupted, forged, or
    // truncated document (the shape a compromised or merely buggy peer
    // could send) must be rejected cleanly, never panic and never be
    // silently accepted.
    #[test]
    fn verify_and_parse_rejects_garbage_bytes_without_panicking() {
        let err = verify_and_parse(b"not a valid attestation document").unwrap_err();
        assert!(matches!(err, NitroAttestationError::CoseEnvelope(_)), "got {err:?}");
    }

    #[test]
    fn verify_and_parse_rejects_empty_bytes_without_panicking() {
        let err = verify_and_parse(&[]).unwrap_err();
        assert!(matches!(err, NitroAttestationError::CoseEnvelope(_)), "got {err:?}");
    }

    // The first genuine POSITIVE test this module has ever had -- every test
    // above is negative (garbage/empty input, no hardware present). Captured
    // 2026-10-01 on a real, previously-stopped Nitro EC2
    // instance:
    // a real, non-debug `module-id-report` enclave's actual NSM attestation
    // document, relayed out over real AF_VSOCK via the new
    // `dump_raw_document_host` example, independently re-verified at
    // capture time with the real `attestation-verifier` CLI binary
    // (`RESULT: all checks passed` against the real build's own PCR0).
    //
    // `#[ignore]`d, not a normal always-run test, for a real and disclosed
    // reason: AWS Nitro leaf certificates live only hours, and
    // `attestation-doc-validation` (this function's own dependency for the
    // COSE_Sign1/cert-chain check) offers no way to override the clock it
    // validates against from outside its own test suite -- confirmed
    // against its real source, not assumed (its `FAKETIME` env-var support
    // is `#[cfg(test)]`-gated INSIDE that crate, so it never compiles into
    // the published library this crate depends on; a real captured document
    // still reported `all checks passed` with `FAKETIME=2090844874` set
    // locally, proving it has zero effect here). So this fixture's leaf
    // cert WILL expire a few hours after capture, and this test will then
    // correctly start failing on expired-certificate grounds -- not a
    // regression, just time passing, exactly the failure mode `#[ignore]`
    // exists to keep out of the normal `cargo test` run. Re-run manually
    // (`cargo test -p attestation-verifier -- --ignored
    // real_fixture_from_a_genuinely_running_enclave_verifies_successfully`)
    // only soon after capture, or once a fresh fixture replaces this one.
    #[test]
    #[ignore]
    fn real_fixture_from_a_genuinely_running_enclave_verifies_successfully() {
        const REAL_PCR0_HEX: &str = "1ec798a18ac7b960cbbad87dd9c99e14d7c1ae2cb607d8ad3c6e9ff6e031d5571826c041ab2616fd20273fa512a6a1df";
        let document = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/test-fixtures/real-nitro-document-2026-10-01.bin"))
            .expect("real fixture file should exist");

        let facts = verify_and_parse(&document).expect(
            "a real, freshly-captured document should verify -- if this fails with a \
             certificate-expiry-shaped error, the fixture has simply aged out (see this \
             test's own doc comment); any other failure is a real regression",
        );

        assert!(!facts.is_debug, "this fixture was captured from a NON-debug enclave");
        let actual_pcr0 = facts.pcr0.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(actual_pcr0, REAL_PCR0_HEX, "PCR0 must match the real build-enclave output recorded alongside this fixture");
    }

    // The algorithm gate. Everything below runs without hardware and without a valid
    // document: the gate reads only the protected header, and the real fixture's header is readable even
    // though its certificate has expired.
    fn real_fixture() -> Vec<u8> {
        std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/test-fixtures/real-nitro-document-2026-10-01.bin")).expect("fixture")
    }

    /// `[ <protected>, {}, payload, signature ]` with a junk payload: passes the gate, fails the cryptography.
    fn junk_document_with_alg(alg_header: &[u8]) -> Vec<u8> {
        let mut doc = vec![0x84, 0x40 | alg_header.len() as u8];
        doc.extend_from_slice(alg_header);
        doc.extend_from_slice(&[0xa0, 0x47]);
        doc.extend_from_slice(b"payload");
        doc.extend_from_slice(&[0x49]);
        doc.extend_from_slice(b"signature");
        doc
    }

    #[test]
    fn the_real_nitro_document_claims_es384_in_its_protected_header() {
        assert_eq!(cose::protected_algorithm(&real_fixture()), Ok(cose::COSE_ES384));
    }

    #[test]
    fn the_real_document_is_refused_before_any_crypto_when_es384_is_not_allowed() {
        let only_es256 = AlgorithmPolicy::parse("ES256").unwrap();
        let err = verify_and_parse_with_policy(&real_fixture(), &only_es256).unwrap_err();
        assert!(matches!(err, NitroAttestationError::AlgorithmNotAllowed { alg: -35, .. }), "got {err:?}");
        assert!(err.to_string().contains("ES384 (-35)") && err.to_string().contains("ES256 (-7)"), "{err}");
    }

    #[test]
    fn a_document_naming_another_algorithm_is_refused_by_the_default_policy() {
        let es256 = junk_document_with_alg(&[0xa1, 0x01, 0x26]);
        let err = verify_and_parse(&es256).unwrap_err();
        assert!(matches!(err, NitroAttestationError::AlgorithmNotAllowed { alg: -7, .. }), "got {err:?}");
    }

    #[test]
    fn an_allowed_algorithm_this_build_cannot_verify_is_refused_not_trusted() {
        // The allowlist names it (a configuration prepared ahead of a release) but there is no verifier.
        let allow_all = AlgorithmPolicy::parse("ES384, ES256, -50").unwrap();
        for header in [&[0xa1u8, 0x01, 0x26][..], &[0xa1, 0x01, 0x38, 0x31][..]] {
            let err = verify_and_parse_with_policy(&junk_document_with_alg(header), &allow_all).unwrap_err();
            assert!(matches!(err, NitroAttestationError::AlgorithmNotVerifiable { .. }), "got {err:?}");
            assert!(err.to_string().contains("ES384 (-35)"), "it must say what it can verify: {err}");
        }
    }

    #[test]
    fn an_es384_document_that_passes_the_gate_still_has_to_pass_the_cryptography() {
        let err = verify_and_parse(&junk_document_with_alg(&[0xa1, 0x01, 0x38, 0x22])).unwrap_err();
        assert!(matches!(err, NitroAttestationError::Validation(_)), "got {err:?}");
    }

    #[test]
    fn a_document_without_a_protected_algorithm_is_refused_even_if_unprotected_has_one() {
        let mut doc = vec![0x84, 0x40, 0xa1, 0x01, 0x38, 0x22, 0x47];
        doc.extend_from_slice(b"payload");
        doc.extend_from_slice(&[0x49]);
        doc.extend_from_slice(b"signature");
        let err = verify_and_parse(&doc).unwrap_err();
        assert!(matches!(err, NitroAttestationError::CoseEnvelope(CoseHeaderError::AlgorithmMissing)), "got {err:?}");
    }

    #[test]
    fn first_ever_check_with_no_previous_record_counts_as_new() {
        assert!(is_genuinely_new_module_id(None, "i-abc-enc123"));
    }

    #[test]
    fn a_different_module_id_counts_as_new() {
        assert!(is_genuinely_new_module_id(Some("i-abc-enc111"), "i-abc-enc222"));
    }

    #[test]
    fn the_same_module_id_as_last_time_does_not_count_as_new() {
        // The failure shape this check exists to catch: a
        // genuinely, cryptographically verified module_id that just happens
        // to be identical to the last recorded one -- must not be treated
        // as progress.
        assert!(!is_genuinely_new_module_id(Some("i-abc-enc111"), "i-abc-enc111"));
    }

    #[test]
    fn pcr0_indicates_debug_mode_detects_all_zero_pcr0() {
        assert!(pcr0_indicates_debug_mode(&[0u8; 48]));
    }

    #[test]
    fn pcr0_indicates_debug_mode_rejects_a_real_looking_pcr0() {
        let mut pcr0 = [0u8; 48];
        pcr0[47] = 1; // one nonzero byte is enough to disqualify it
        assert!(!pcr0_indicates_debug_mode(&pcr0));
    }

    #[test]
    fn pcr0_indicates_debug_mode_rejects_a_pcr0_with_only_a_leading_nonzero_byte() {
        // Regression guard: a naive "first byte is zero" check would wrongly
        // call this debug mode. Every byte must be checked.
        let mut pcr0 = [0u8; 48];
        pcr0[0] = 0xff;
        assert!(!pcr0_indicates_debug_mode(&pcr0));
    }
}

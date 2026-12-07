use super::*;
use crate::keymaster::keymint_device::tests::{set_boot_info, test_ta};
use kmr_ta::device::SigningKey;
use kmr_wire::{
    keymint::{
        Algorithm, AttestationKey, DateTime, Digest, EcCurve, KeyParam, KeyPurpose, PaddingMode,
    },
    GenerateKeyRequest, KeySizeInBits, PerformOpReq, PerformOpRsp, RsaExponent, SetHalInfoRequest,
};

fn signer(algo_hint: SigningAlgorithm) -> SigningKeyType {
    SigningKeyType { which: SigningKey::Batch, algo_hint }
}

fn parameters(algorithm: Algorithm, purpose: KeyPurpose) -> Vec<KeyParam> {
    let mut params = vec![
        KeyParam::Algorithm(algorithm),
        KeyParam::Purpose(purpose),
        KeyParam::Digest(Digest::Sha256),
        KeyParam::NoAuthRequired,
        KeyParam::AttestationChallenge(b"request-scoped-signer".to_vec()),
        KeyParam::AttestationApplicationId(b"test".to_vec()),
        KeyParam::CertificateNotBefore(DateTime { ms_since_epoch: 0 }),
        KeyParam::CertificateNotAfter(DateTime { ms_since_epoch: 2_000_000_000_000 }),
    ];
    match algorithm {
        Algorithm::Rsa => params.extend([
            KeyParam::KeySize(KeySizeInBits(2048)),
            KeyParam::RsaPublicExponent(RsaExponent(65537)),
            KeyParam::Padding(PaddingMode::RsaPkcs115Sign),
        ]),
        Algorithm::Ec => params.push(KeyParam::EcCurve(EcCurve::P256)),
        other => panic!("unsupported test algorithm: {other:?}"),
    }
    params
}

fn generate(
    ta: &mut kmr_ta::KeyMintTa,
    scope: Option<Arc<KeyBox>>,
    algorithm: Algorithm,
    purpose: KeyPurpose,
    attestation_key: Option<AttestationKey>,
) -> kmr_wire::keymint::KeyCreationResult {
    let response = with_request_keybox(scope, || {
        ta.process_req(PerformOpReq::DeviceGenerateKey(GenerateKeyRequest {
            key_params: parameters(algorithm, purpose),
            attestation_key,
        }))
    });
    assert_eq!(response.error_code, 0, "{response:?}");
    match response.rsp {
        Some(PerformOpRsp::DeviceGenerateKey(response)) => response.ret,
        other => panic!("unexpected response: {other:?}"),
    }
}

fn assert_signed_by(leaf_der: &[u8], issuer_der: &[u8], algorithm: Algorithm) {
    let (_, leaf) = parse_x509_certificate(leaf_der).unwrap();
    let (_, issuer) = parse_x509_certificate(issuer_der).unwrap();
    assert_eq!(leaf.issuer(), issuer.subject());
    assert_eq!(
        leaf.public_key().algorithm.algorithm.to_id_string(),
        match algorithm {
            Algorithm::Rsa => "1.2.840.113549.1.1.1",
            Algorithm::Ec => "1.2.840.10045.2.1",
            other => panic!("unsupported test algorithm: {other:?}"),
        }
    );
    match issuer.public_key().algorithm.algorithm.to_id_string().as_str() {
        "1.2.840.113549.1.1.1" => {
            assert_eq!(
                leaf.signature_algorithm.algorithm.to_id_string(),
                "1.2.840.113549.1.1.11"
            );
            // Match the existing bundled-RSA fixture tests: its 1024-bit signer
            // needs ring's explicit legacy verifier, only inside the test.
            ring::signature::UnparsedPublicKey::new(
                &ring::signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
                issuer.public_key().subject_public_key.data.as_ref(),
            )
            .verify(leaf.tbs_certificate.as_ref(), leaf.signature_value.data.as_ref())
            .unwrap();
        }
        "1.2.840.10045.2.1" => {
            assert_eq!(
                leaf.signature_algorithm.algorithm.to_id_string(),
                "1.2.840.10045.4.3.2"
            );
            leaf.verify_signature(Some(issuer.public_key())).unwrap();
        }
        other => panic!("unsupported issuer algorithm: {other}"),
    }
}

#[test]
fn scopes_restore_on_nesting_panic_and_another_thread() {
    let special = duck_foreground_keybox().unwrap();
    let primary = KeyboxManager.signing_info(signer(SigningAlgorithm::Ec)).unwrap();
    let primary_identity = current_identity_digest();
    for algorithm in [SigningAlgorithm::Ec, SigningAlgorithm::Rsa] {
        with_request_keybox(Some(Arc::clone(&special)), || {
            assert_eq!(
                KeyboxManager.signing_info(signer(algorithm)).unwrap().identity_digest,
                special.identity_digest()
            );
            with_request_keybox(None, || {
                assert_ne!(
                    KeyboxManager.signing_info(signer(algorithm)).unwrap().identity_digest,
                    special.identity_digest()
                );
            });
            let failed =
                std::panic::catch_unwind(|| with_request_keybox(None, || panic!("probe")));
            assert!(failed.is_err());
            assert_eq!(
                KeyboxManager.signing_info(signer(algorithm)).unwrap().identity_digest,
                special.identity_digest()
            );
            let parallel = std::thread::spawn(move || {
                KeyboxManager.signing_info(signer(algorithm)).unwrap().identity_digest
            })
            .join()
            .unwrap();
            assert_ne!(parallel, special.identity_digest());
        });
    }
    assert_eq!(
        KeyboxManager.signing_info(signer(SigningAlgorithm::Ec)).unwrap().identity_digest,
        primary.identity_digest
    );
    assert_eq!(current_identity_digest(), primary_identity);
}

#[test]
fn ta_cache_interleaving_and_explicit_attestation_keys_keep_their_signers() {
    let special = duck_foreground_keybox().unwrap();
    let primary_identity = current_identity_digest();
    let mut ta = test_ta();
    assert_eq!(set_boot_info(&mut ta), 0);
    assert_eq!(
        ta.process_req(PerformOpReq::SetHalInfo(SetHalInfoRequest {
            os_version: 150000,
            os_patchlevel: 202609,
            vendor_patchlevel: 20260901,
        }))
        .error_code,
        0
    );
    ta.set_sign_info(Some(Box::new(KeyboxManager)));
    for (algorithm, hint) in [
        (Algorithm::Rsa, SigningAlgorithm::Rsa),
        (Algorithm::Ec, SigningAlgorithm::Ec),
    ] {
        let primary_chain = KeyboxManager.signing_info(signer(hint)).unwrap().cert_chain;
        let special_chain = special.signing_info(signer(hint)).unwrap().cert_chain;
        assert_ne!(primary_chain, special_chain);
        for selected in [false, true, false, true, false] {
            let result = generate(
                &mut ta,
                selected.then(|| Arc::clone(&special)),
                algorithm,
                KeyPurpose::Sign,
                None,
            );
            let expected_chain = if selected { &special_chain } else { &primary_chain };
            assert_eq!(result.certificate_chain.len(), expected_chain.len() + 1);
            assert_eq!(&result.certificate_chain[1..], expected_chain);
            assert_signed_by(
                &result.certificate_chain[0].encoded_certificate,
                &expected_chain[0].encoded_certificate,
                algorithm,
            );
        }
        for selected in [false, true] {
            let key = generate(
                &mut ta,
                selected.then(|| Arc::clone(&special)),
                algorithm,
                KeyPurpose::AttestKey,
                None,
            );
            let issuer_der = &key.certificate_chain[0].encoded_certificate;
            let (_, certificate) = parse_x509_certificate(issuer_der).unwrap();
            let issuer_subject = certificate.subject().as_raw().to_vec();
            let result = generate(
                &mut ta,
                (!selected).then(|| Arc::clone(&special)),
                algorithm,
                KeyPurpose::Sign,
                Some(AttestationKey {
                    key_blob: key.key_blob,
                    attest_key_params: vec![],
                    issuer_subject_name: issuer_subject,
                }),
            );
            assert_eq!(result.certificate_chain.len(), 1);
            assert_signed_by(&result.certificate_chain[0].encoded_certificate, issuer_der, algorithm);
        }
    }
    assert_eq!(current_identity_digest(), primary_identity);
}

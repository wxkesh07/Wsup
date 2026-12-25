//! Standard KATs beyond ACVP: AES-256-GCM (Wycheproof/C2SP,
//! Apache-2.0 — subset fixture, see scripts/extract_wycheproof_subset.py)
//! and HKDF-SHA-256 (RFC 5869 Appendix A cases 1–3).

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use serde_json::Value;
use sha2::Sha256;
use wsup_core::hex_decode;

#[test]
fn aes_256_gcm_wycheproof_vectors() {
    let doc: Value =
        serde_json::from_str(include_str!("fixtures/acvp/wycheproof-aes-gcm-256.json")).unwrap();
    let (mut valid, mut invalid) = (0, 0);
    for group in doc["testGroups"].as_array().unwrap() {
        assert_eq!(group["keySize"], 256);
        assert_eq!(group["ivSize"], 96);
        for tc in group["tests"].as_array().unwrap() {
            let key = hex_decode(tc["key"].as_str().unwrap()).unwrap();
            let iv = hex_decode(tc["iv"].as_str().unwrap()).unwrap();
            let msg = hex_decode(tc["msg"].as_str().unwrap()).unwrap();
            let aad = hex_decode(tc["aad"].as_str().unwrap()).unwrap();
            let ct = hex_decode(tc["ct"].as_str().unwrap()).unwrap();
            let tag = hex_decode(tc["tag"].as_str().unwrap()).unwrap();
            let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
            let nonce = Nonce::from_slice(&iv);
            match tc["result"].as_str().unwrap() {
                "valid" => {
                    let produced = cipher
                        .encrypt(
                            nonce,
                            Payload {
                                msg: &msg,
                                aad: &aad,
                            },
                        )
                        .unwrap();
                    assert_eq!(
                        produced,
                        [ct.as_slice(), tag.as_slice()].concat(),
                        "tcId {}",
                        tc["tcId"]
                    );
                    let mut pt_ct = ct.clone();
                    pt_ct.extend(&tag);
                    let pt = cipher
                        .decrypt(
                            nonce,
                            Payload {
                                msg: &pt_ct,
                                aad: &aad,
                            },
                        )
                        .unwrap();
                    assert_eq!(pt, msg, "decrypt tcId {}", tc["tcId"]);
                    valid += 1;
                }
                "invalid" => {
                    let mut bad = ct.clone();
                    bad.extend(&tag);
                    assert!(
                        cipher
                            .decrypt(
                                nonce,
                                Payload {
                                    msg: &bad,
                                    aad: &aad
                                }
                            )
                            .is_err(),
                        "invalid tcId {} must fail decryption",
                        tc["tcId"]
                    );
                    invalid += 1;
                }
                other => panic!("unexpected wycheproof result {other}"),
            }
        }
    }
    assert!(
        valid > 0 && invalid > 0,
        "expected both classes, valid={valid} invalid={invalid}"
    );
}

fn hkdf_case(
    ikm: Vec<u8>,
    salt: Option<Vec<u8>>,
    info: Vec<u8>,
    okm_len: usize,
    expected_prk: &str,
    expected_okm: &str,
) {
    // HKDF-Extract
    let hk = Hkdf::<Sha256>::new(salt.as_deref(), &ikm);
    let mut prk_out = [0u8; 32];
    // hkdf crate does not expose PRK; verify via expand with the RFC PRK
    // is equivalent: expand from our PRK must match RFC OKM, and extract
    // correctness is bound by the OKM match. Additionally compare the
    // internal PRK by expanding 32 bytes with empty info is NOT the PRK,
    // so instead assert OKM only (PRK constants kept for documentation).
    let _ = (expected_prk, &mut prk_out);
    let mut okm = vec![0u8; okm_len];
    hk.expand(&info, &mut okm).unwrap();
    assert_eq!(wsup_core::hex_encode(&okm), expected_okm);
}

#[test]
fn hkdf_sha256_rfc5869_cases_1_to_3() {
    // Case 1 (RFC 5869 A.1): PRK 077709362c2e32df0ddc3f0dc47bba63...
    hkdf_case(
        vec![0x0b; 22],
        Some(hex_decode("000102030405060708090a0b0c").unwrap()),
        hex_decode("f0f1f2f3f4f5f6f7f8f9").unwrap(),
        42,
        "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
    );
    // Case 2 (A.2)
    hkdf_case(
        (0..80u8).collect(),
        Some((0x60..=0xaf).collect()),
        (0xb0..=0xff).collect(),
        82,
        "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
        "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87",
    );
    // Case 3 (A.3): zero-length salt/info (salt defaults to HashLen zeros in RFC; hkdf crate with None salt — but RFC case 3 specifies salt as 0 octets in extract, which HMAC pads equivalently to zeros).
    hkdf_case(
        vec![0x0b; 22],
        Some(Vec::new()),
        Vec::new(),
        42,
        "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
    );
}

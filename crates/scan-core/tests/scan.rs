//! Indicator and hostile-input tests over synthetic modules (see common/).

mod common;

use common::{module, section};
use scan_core::limits::{MAX_CUSTOM_SECTIONS, MAX_MODULE_BYTES};
use scan_core::{KnownBadHashes, RULESET_VERSION, ScanError, parse::parse, scan};
use sha2::{Digest, Sha256};

fn codes(bytes: &[u8]) -> Vec<&'static str> {
    scan(bytes, &KnownBadHashes::default())
        .unwrap()
        .indicators
        .iter()
        .map(|i| i.code)
        .collect()
}

const SPEC: (&str, &[u8]) = ("contractspecv0", b"");

#[test]
fn minimal_contract_reports_only_what_was_not_checked() {
    let r = scan(
        &module(&[], &["hello"], &[SPEC]),
        &KnownBadHashes::default(),
    )
    .unwrap();
    assert!(r.indicators.is_empty());
    assert!(r.claimed_meta.spec_present);
    assert_eq!(r.ruleset_version, RULESET_VERSION);
    assert!(!r.not_checked.is_empty());
    assert_eq!(r.wasm_sha256.len(), 64);
}

#[test]
fn missing_spec_section() {
    let bytes = module(&[], &["hello"], &[]);
    assert_eq!(codes(&bytes), ["S-NO-SPEC"]);
    assert!(
        !scan(&bytes, &KnownBadHashes::default())
            .unwrap()
            .claimed_meta
            .spec_present
    );
}

#[test]
fn upgradeable() {
    assert_eq!(
        codes(&module(&[("l", "6")], &["f"], &[SPEC])),
        ["S-UPGRADEABLE"]
    );
}

#[test]
fn creates_contracts_either_host_function() {
    assert_eq!(
        codes(&module(&[("l", "3")], &[], &[SPEC])),
        ["S-CREATES-CONTRACTS"]
    );
    assert_eq!(
        codes(&module(&[("l", "e")], &[], &[SPEC])),
        ["S-CREATES-CONTRACTS"]
    );
}

#[test]
fn cross_call_either_host_function() {
    assert_eq!(
        codes(&module(&[("d", "_")], &[], &[SPEC])),
        ["S-CROSS-CALL"]
    );
    assert_eq!(
        codes(&module(&[("d", "0")], &[], &[SPEC])),
        ["S-CROSS-CALL"]
    );
}

#[test]
fn lookalike_imports_do_not_match() {
    // Same function code in a different module, and the module code with another name.
    assert!(codes(&module(&[("x", "6"), ("l", "7"), ("d", "1")], &[], &[SPEC])).is_empty());
}

#[test]
fn indicators_are_sorted_and_informational() {
    let r = scan(
        &module(&[("d", "_"), ("l", "6"), ("l", "3")], &[], &[]),
        &KnownBadHashes::default(),
    )
    .unwrap();
    let got: Vec<_> = r.indicators.iter().map(|i| i.code).collect();
    assert_eq!(
        got,
        [
            "S-CREATES-CONTRACTS",
            "S-CROSS-CALL",
            "S-NO-SPEC",
            "S-UPGRADEABLE"
        ]
    );
    assert!(r.indicators.iter().all(|i| i.informational));
}

#[test]
fn known_bad_hash_is_not_informational() {
    let bytes = module(&[], &[], &[SPEC]);
    let sha = scan(&bytes, &KnownBadHashes::default())
        .unwrap()
        .wasm_sha256;
    let list = KnownBadHashes::parse(&format!("\n{sha}\n")).unwrap();
    let r = scan(&bytes, &list).unwrap();
    assert_eq!(r.indicators.len(), 1);
    assert_eq!(r.indicators[0].code, "S-KNOWN-BAD-HASH");
    assert!(!r.indicators[0].informational);
}

#[test]
fn hash_list_rejects_malformed_lines() {
    for bad in ["xyz", &"A".repeat(64), &"a".repeat(63), &"a".repeat(65)] {
        assert_eq!(
            KnownBadHashes::parse(bad).unwrap_err(),
            ScanError::BadHashList,
            "{bad}"
        );
    }
}

#[test]
fn spec_section_is_a_claim_not_inspected() {
    // Garbage inside contractspecv0 is still just "present".
    let r = scan(
        &module(&[], &[], &[("contractspecv0", &[0xff; 64])]),
        &KnownBadHashes::default(),
    )
    .unwrap();
    assert!(r.claimed_meta.spec_present);
}

// ---- S-OLD-SDK: the contractenvmetav0 claim ----

const ENVMETA: &str = "contractenvmetav0";

fn env_meta(kind: u32, protocol: u32, pre_release: u32) -> Vec<u8> {
    [kind, protocol, pre_release]
        .iter()
        .flat_map(|v| v.to_be_bytes())
        .collect()
}

/// A module with a spec section and the given extra sections, scanned.
fn claim_of(customs: &[(&str, &[u8])]) -> scan_core::ScanReport {
    let mut sections: Vec<(&str, &[u8])> = vec![SPEC];
    sections.extend_from_slice(customs);
    scan(&module(&[], &["f"], &sections), &KnownBadHashes::default()).unwrap()
}

#[test]
fn a_current_claim_is_recorded_and_raises_nothing() {
    // 23 and 29 are both claims real testnet modules make today.
    for protocol in [23, 29] {
        let body = env_meta(0, protocol, 0);
        let r = claim_of(&[(ENVMETA, body.as_slice())]);
        assert_eq!(r.claimed_meta.protocol_version, Some(protocol));
        assert!(r.indicators.is_empty(), "{protocol}");
    }
}

#[test]
fn an_old_claim_is_informational_and_carries_the_number() {
    let body = env_meta(0, 20, 0);
    let r = claim_of(&[(ENVMETA, body.as_slice())]);
    assert_eq!(r.indicators.len(), 1);
    let i = &r.indicators[0];
    assert_eq!(i.code, "S-OLD-SDK");
    assert!(i.informational, "must never raise a level alone");
    assert_eq!(i.facts["claimed_protocol_version"], "20");

    // The floor itself is not old; one below it is.
    let at_floor = env_meta(0, scan_core::detectors::OLD_PROTOCOL_FLOOR, 0);
    assert_eq!(
        claim_of(&[(ENVMETA, at_floor.as_slice())]).indicators.len(),
        0
    );

    let pre_release = env_meta(0, 19, 3);
    let r = claim_of(&[(ENVMETA, pre_release.as_slice())]);
    assert_eq!(r.indicators[0].facts["claimed_pre_release"], "3");
    assert_eq!(r.claimed_meta.protocol_version, Some(19));
}

#[test]
fn an_unreadable_claim_is_absent_not_a_guess() {
    let truncated = env_meta(0, 23, 0);
    let wrong_arm = env_meta(1, 23, 0);
    let other = env_meta(0, 12, 0);
    let good = env_meta(0, 23, 0);
    let oversized = [0u8; 4096];
    let cases: Vec<Vec<(&str, &[u8])>> = vec![
        vec![],                                       // no section at all
        vec![(ENVMETA, &truncated.as_slice()[..11])], // cut short
        vec![(ENVMETA, wrong_arm.as_slice())],        // unknown union arm
        vec![(ENVMETA, &oversized)],                  // hostile blob
        // Two sections claiming different protocols.
        vec![(ENVMETA, good.as_slice()), (ENVMETA, other.as_slice())],
    ];
    for customs in cases {
        let r = claim_of(&customs);
        assert_eq!(r.claimed_meta.protocol_version, None, "{customs:?}");
        assert!(
            !r.indicators.iter().any(|i| i.code == "S-OLD-SDK"),
            "{customs:?}"
        );
    }
}

#[test]
fn no_claim_omits_the_field_rather_than_emitting_null() {
    let json = serde_json::to_string(&claim_of(&[])).unwrap();
    assert!(!json.contains("protocol_version"), "{json}");
    assert!(json.contains("\"claimed_meta\":{\"spec_present\":true}"));
}

#[test]
fn deterministic_json() {
    let bytes = module(&[("l", "6"), ("d", "0")], &["a", "b"], &[]);
    let a = serde_json::to_string(&scan(&bytes, &KnownBadHashes::default()).unwrap()).unwrap();
    let b = serde_json::to_string(&scan(&bytes, &KnownBadHashes::default()).unwrap()).unwrap();
    assert_eq!(a, b);
}

// ---- hostile input ----

#[test]
fn rejects_oversized_module_before_parsing() {
    let mut bytes = module(&[], &[], &[]);
    bytes.resize(MAX_MODULE_BYTES + 1, 0);
    assert_eq!(
        scan(&bytes, &KnownBadHashes::default()),
        Err(ScanError::TooLarge)
    );
}

#[test]
fn rejects_garbage_and_truncation() {
    let valid = module(&[("l", "6")], &["f"], &[SPEC]);
    let cases: Vec<Vec<u8>> = vec![
        vec![],
        b"not wasm at all".to_vec(),
        b"\0asm\x02\0\0\0".to_vec(),
        valid[..valid.len() / 2].to_vec(),
    ];
    for bytes in cases {
        assert!(
            scan(&bytes, &KnownBadHashes::default()).is_err(),
            "{bytes:?}"
        );
    }
}

#[test]
fn rejects_invalid_function_reference() {
    // Export points at function index 5, which does not exist.
    let mut m = b"\0asm\x01\0\0\0".to_vec();
    section(7, vec![1, 1, b'f', 0x00, 5], &mut m);
    assert_eq!(
        scan(&m, &KnownBadHashes::default()),
        Err(ScanError::Invalid)
    );
}

#[test]
fn caps_custom_section_count() {
    let many: Vec<(&str, &[u8])> = (0..=MAX_CUSTOM_SECTIONS).map(|_| ("x", &b""[..])).collect();
    assert_eq!(
        scan(&module(&[], &[], &many), &KnownBadHashes::default()),
        Err(ScanError::LimitExceeded("custom_sections"))
    );
}

#[test]
fn caps_name_length() {
    let long = "a".repeat(300);
    assert_eq!(
        scan(
            &module(&[(&long, "6")], &[], &[]),
            &KnownBadHashes::default()
        ),
        Err(ScanError::LimitExceeded("name_length"))
    );
}

#[test]
fn never_panics_on_byte_mutations() {
    let valid = module(&[("l", "6"), ("d", "_")], &["f", "g"], &[SPEC]);
    let mut ok = 0;
    for i in 0..valid.len() {
        for flip in [0x01u8, 0x80, 0xff] {
            let mut m = valid.clone();
            m[i] ^= flip;
            if scan(&m, &KnownBadHashes::default()).is_ok() {
                ok += 1;
            }
        }
    }
    assert!(ok > 0);
}

/// Inputs shorter than the 8-byte preamble must reach a typed error rather than
/// a panic or a half-read module. The control matters as much as the rejections:
/// without a module that does parse, a fixture that never worked in the first
/// place would make every case below pass for free.
#[test]
fn test_truncated_and_invalid_magic() {
    let valid = module(&[], &["f"], &[SPEC]);
    assert_eq!(&valid[..8], b"\0asm\x01\0\0\0");
    assert!(parse(&valid).is_ok(), "the control module must parse");

    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("0 bytes", vec![]),
        ("1 byte", b"\0".to_vec()),
        ("3 bytes of the magic", b"\0as".to_vec()),
        ("4 bytes, the magic alone", b"\0asm".to_vec()),
        ("4 bytes, wrong magic", b"wasm".to_vec()),
        ("7 bytes, preamble cut short", b"\0asm\x01\0\0".to_vec()),
        ("8 bytes, wrong magic", b"wasm\x01\0\0\0".to_vec()),
        ("8 bytes, text", b"not wasm".to_vec()),
    ];
    for (label, bytes) in cases {
        assert_eq!(parse(&bytes).err(), Some(ScanError::Invalid), "{label}");
        assert_eq!(
            scan(&bytes, &KnownBadHashes::default()).err(),
            Some(ScanError::Invalid),
            "{label}",
        );
    }
}

/// Only binary version 1 is a core module. Each case rewrites the version field
/// of one valid module, so the rejection can only come from the version.
#[test]
fn test_unsupported_wasm_version() {
    let valid = module(&[], &["f"], &[SPEC]);
    assert!(parse(&valid).is_ok(), "version 1 must parse");

    for version in [0u32, 2, 3, u32::MAX] {
        let mut bytes = valid.clone();
        bytes[4..8].copy_from_slice(&version.to_le_bytes());
        assert_eq!(
            parse(&bytes).err(),
            Some(ScanError::Invalid),
            "version {version:#x}",
        );
        assert_eq!(
            scan(&bytes, &KnownBadHashes::default()).err(),
            Some(ScanError::Invalid),
            "version {version:#x} via scan",
        );
    }
}
// ---- parse and indicator contract tests ----

fn sha256_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in Sha256::digest(bytes).iter() {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    s
}

#[test]
fn test_trailing_garbage_rejected() {
    let valid = module(&[("l", "6")], &["f"], &[SPEC]);
    let cases: &[&[u8]] = &[
        b"\x00",
        b"\xde\xad\xbe\xef",
        b"trailing garbage after the last valid section",
    ];
    for garbage in cases {
        let mut bytes = valid.clone();
        bytes.extend_from_slice(garbage);
        assert_eq!(
            scan(&bytes, &KnownBadHashes::default()),
            Err(ScanError::Invalid),
            "trailing {garbage:?} must be rejected"
        );
    }
}

#[test]
fn test_no_imports_no_exports_wasm() {
    // Type () -> (), one internal function, one empty body; no import or export section.
    let mut bytes = b"\0asm\x01\0\0\0".to_vec();
    section(1, vec![1, 0x60, 0, 0], &mut bytes);
    section(3, vec![1, 0], &mut bytes);
    section(10, vec![1, 2, 0, 0x0b], &mut bytes);

    let r = scan(&bytes, &KnownBadHashes::default()).expect("valid module must scan");
    let codes: Vec<&str> = r.indicators.iter().map(|i| i.code).collect();
    assert_eq!(codes, ["S-NO-SPEC"]);
    assert!(r.indicators.iter().all(|i| i.informational));
    assert_eq!(
        r.not_checked,
        [
            "NC-AUTH-CHECKS",
            "NC-RUNTIME-BEHAVIOR",
            "NC-SDK-VERSION",
            "NC-SEP41-CONFORMANCE",
            "NC-SOURCE-CODE",
            "NC-UPGRADE-AUTHORITY",
        ]
    );
    assert!(!r.claimed_meta.spec_present);
    assert_eq!(r.claimed_meta.protocol_version, None);
}

#[test]
fn test_known_bad_hash_matching() {
    let bytes = module(&[("l", "6")], &["f"], &[("probe", b"a")]);
    let digest = sha256_hex(&bytes);
    let list = KnownBadHashes::parse(&digest).expect("valid lowercase hex hash");

    let r = scan(&bytes, &list).unwrap();
    assert_eq!(r.wasm_sha256, digest);
    let known_bad: Vec<_> = r
        .indicators
        .iter()
        .filter(|i| i.code == "S-KNOWN-BAD-HASH")
        .collect();
    assert_eq!(known_bad.len(), 1);
    assert!(!known_bad[0].informational);

    // Same module with one payload byte flipped: valid WASM, different SHA-256.
    let mutated = module(&[("l", "6")], &["f"], &[("probe", b"b")]);
    assert_eq!(bytes.len(), mutated.len());
    let diffs = bytes.iter().zip(&mutated).filter(|(a, b)| a != b).count();
    assert_eq!(diffs, 1);
    assert_ne!(sha256_hex(&mutated), digest);

    let r = scan(&mutated, &list).unwrap();
    assert!(
        r.indicators.iter().all(|i| i.code != "S-KNOWN-BAD-HASH"),
        "a 1-byte mutation must not match the known-bad hash"
    );
}

fn xdr_string(s: &str, out: &mut Vec<u8>) {
    out.extend((s.len() as u32).to_be_bytes());
    out.extend_from_slice(s.as_bytes());
    out.extend(std::iter::repeat_n(0u8, (4 - s.len() % 4) % 4));
}

/// One `SCSpecFunctionV0` entry with no inputs and no outputs.
fn spec_function(name: &str) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend(0u32.to_be_bytes()); // SC_SPEC_ENTRY_FUNCTION_V0
    xdr_string("", &mut b); // doc
    xdr_string(name, &mut b);
    b.extend(0u32.to_be_bytes()); // no inputs
    b.extend(0u32.to_be_bytes()); // no outputs
    b
}

fn blocked_terms() -> Vec<String> {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../intel-schemas/blocklist.yaml");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    let mut terms = Vec::new();
    let mut in_terms = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed == "terms:" {
            in_terms = true;
            continue;
        }
        if in_terms {
            match trimmed.strip_prefix("- ") {
                Some(term) => terms.push(term.trim().to_owned()),
                None => in_terms = false,
            }
        }
    }
    assert!(!terms.is_empty(), "no terms parsed from {path:?}");
    terms
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Mirrors Intel's blocklist regex: word-boundary anchored, case-insensitive,
/// with whitespace/`-`/`_` between words, one optional extra letter and a
/// simple suffix (`s`, `es`, `ed`, `ly`, `ing`, `er`, `ers`).
fn contains_blocked_term(text: &str, term: &str) -> bool {
    const SUFFIXES: [&str; 7] = ["ers", "ing", "es", "ed", "er", "ly", "s"];
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let words: Vec<&str> = term.split_whitespace().collect();
    let after_boundary = |i: usize| i >= bytes.len() || !is_word_byte(bytes[i]);
    for start in 0..bytes.len() {
        if start > 0 && is_word_byte(bytes[start - 1]) {
            continue;
        }
        let mut i = start;
        let mut ok = true;
        for (n, word) in words.iter().enumerate() {
            if n > 0 {
                let sep = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_whitespace() || bytes[i] == b'-' || bytes[i] == b'_')
                {
                    i += 1;
                }
                if i == sep {
                    ok = false;
                    break;
                }
            }
            if !bytes[i..].starts_with(word.as_bytes()) {
                ok = false;
                break;
            }
            i += word.len();
        }
        if !ok {
            continue;
        }
        let mut bases = vec![i];
        if i < bytes.len() && bytes[i].is_ascii_lowercase() {
            bases.push(i + 1);
        }
        for base in bases {
            if after_boundary(base) {
                return true;
            }
            for suffix in SUFFIXES {
                let end = base + suffix.len();
                if end <= bytes.len()
                    && &bytes[base..end] == suffix.as_bytes()
                    && after_boundary(end)
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Matches `/\bsafe\b/i` as written in AGENTS.md §3.1.
fn contains_safe_word(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut from = 0;
    while let Some(pos) = lower[from..].find("safe") {
        let start = from + pos;
        let end = start + 4;
        let before = start == 0 || !is_word_byte(bytes[start - 1]);
        let after = end >= bytes.len() || !is_word_byte(bytes[end]);
        if before && after {
            return true;
        }
        from = start + 1;
    }
    false
}

#[test]
fn test_indicator_descriptions_pass_blocklist() {
    let terms = blocked_terms();
    // Sanity-check the matcher so this test cannot pass vacuously.
    assert!(contains_blocked_term("a malicious contract", "malicious"));
    assert!(contains_blocked_term("scammed", "scam"));
    assert!(contains_blocked_term("tries  to", "tries to"));
    assert!(!contains_blocked_term("unsafe", "safe"));
    assert!(contains_safe_word("this is SAFE"));
    assert!(!contains_safe_word("unsafe"));

    // Fixture 1: import, no-spec, old-sdk and known-bad-hash indicators.
    let old_claim = env_meta(0, 20, 0);
    let bytes_a = module(
        &[("l", "6"), ("l", "3"), ("d", "_")],
        &["f"],
        &[(ENVMETA, old_claim.as_slice())],
    );
    let sha_a = scan(&bytes_a, &KnownBadHashes::default())
        .unwrap()
        .wasm_sha256;
    let known_bad = KnownBadHashes::parse(&sha_a).unwrap();
    let report_a = scan(&bytes_a, &known_bad).unwrap();

    // Fixture 2: a token-like spec that does not conform to SEP-41.
    let spec: Vec<u8> = ["allowance", "approve", "balance"]
        .iter()
        .flat_map(|name| spec_function(name))
        .collect();
    let report_b = scan(
        &module(&[], &[], &[("contractspecv0", spec.as_slice())]),
        &KnownBadHashes::default(),
    )
    .unwrap();

    let mut emitted: Vec<&str> = Vec::new();
    for report in [&report_a, &report_b] {
        for indicator in &report.indicators {
            emitted.push(indicator.code);
            let mut strings = vec![indicator.code.to_owned()];
            for (key, value) in &indicator.facts {
                strings.push(key.clone());
                strings.push(value.clone());
            }
            for text in &strings {
                for term in &terms {
                    assert!(
                        !contains_blocked_term(text, term),
                        "{} emits blocked term {term:?} in {text:?}",
                        indicator.code
                    );
                }
                assert!(
                    !contains_safe_word(text),
                    "{} emits the word \"safe\" in {text:?}",
                    indicator.code
                );
            }
        }
    }
    emitted.sort_unstable();
    emitted.dedup();
    assert_eq!(
        emitted,
        [
            "S-CREATES-CONTRACTS",
            "S-CROSS-CALL",
            "S-KNOWN-BAD-HASH",
            "S-NO-SPEC",
            "S-OLD-SDK",
            "S-SEP41-DEVIATION",
            "S-UPGRADEABLE",
        ]
    );
}

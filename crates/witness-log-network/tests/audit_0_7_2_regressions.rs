//! Regressions for the outside audit of 0.7.2 (verification logic): F1
//! split-view resistance counted the subject's own witnesses, F2 signed
//! notes parsed in quadratic time with no size cap on evidence, F3 the
//! staleness policy took its time from any one witness, F4 a proven prefix
//! signed late was called a rollback. The cross-language vectors for F1,
//! F2 and F5 are in `/corpus/15_evidence_and_args.json`.

use base64ct::{Base64, Encoding};
use ed25519_dalek::{Signer, SigningKey};
use std::time::{Duration, Instant};
use witness_log_core::c2sp::{canonical_origin, key_id, SignedNote, VerifierKey, SIG_TYPE_ED25519};
use witness_log_core::identity::IdentityKeypair;
use witness_log_core::log::WitnessLog;
use witness_log_core::sth::SignedTreeHead;
use witness_log_network::tlog_witness::{
    AddCheckpointRequest, EquivocationProof, MAX_CHECKPOINT_TEXT_BYTES, MAX_NOTE_BYTES,
};
use witness_log_network::*;

fn key(b: u8) -> SigningKey {
    SigningKey::from_bytes(&[b; 32])
}

fn hexk(k: &SigningKey) -> String {
    hex::encode(k.verifying_key().to_bytes())
}

// ---------------------------------------------------------------- F1

/// The audit's example: 7 witnesses, 3 run by "Subject Co" and one each
/// by Orgs A-D. History one is cosigned by S1-S3, A and B; history two,
/// of the same identity and size, by S1-S3, C and D.
struct SplitView {
    witnesses: Vec<SigningKey>,
    directory: WitnessDirectory,
    identity: String,
    histories: Vec<Dossier>,
}

fn split_view(log_key_in_directory: bool) -> SplitView {
    let seed = [42u8; 32];
    let id = SigningKey::from_bytes(&seed);
    let witnesses: Vec<SigningKey> = (1..=7u8).map(key).collect();
    let mut entries = Vec::new();
    for (i, k) in witnesses.iter().take(3).enumerate() {
        entries.push(WitnessEntry::independent(
            format!("s{i}"),
            "Subject Co",
            "https://s.example",
            hexk(k),
            None,
        ));
    }
    for (i, org) in ["Org A", "Org B", "Org C", "Org D"].iter().enumerate() {
        entries.push(WitnessEntry::independent(
            format!("w{i}"),
            *org,
            "https://w.example",
            hexk(&witnesses[3 + i]),
            None,
        ));
    }
    if log_key_in_directory {
        // The log's own key is listed as one of Subject Co's witnesses
        // (in place of S3), which names the subject without subject_org.
        entries[2].pubkey = hexk(&id);
    }
    let directory = WitnessDirectory { witnesses: entries };
    let mut histories = Vec::new();
    let mut identity = String::new();
    for (payload, honest) in [
        (b"history one".as_slice(), [3usize, 4]),
        (b"history two", [5, 6]),
    ] {
        let mut log = WitnessLog::resume(IdentityKeypair::from_bytes(&seed), 0);
        log.append_intent(payload);
        let sth = log.checkpoint(&id);
        let signers: Vec<&SigningKey> = [0usize, 1]
            .iter()
            .map(|&i| &witnesses[i])
            .chain(std::iter::once(if log_key_in_directory {
                &id
            } else {
                &witnesses[2]
            }))
            .chain(honest.iter().map(|&i| &witnesses[i]))
            .collect();
        let receipts = signers
            .into_iter()
            .map(|k| WitnessReceipt::sign(k, &sth, 1_700_000_000_000))
            .collect();
        identity = log.identity_pubkey_hex();
        histories.push(Dossier::from_log(&log, sth).with_receipts(receipts));
    }
    assert_ne!(
        histories[0].checkpoint.root_hash,
        histories[1].checkpoint.root_hash
    );
    SplitView {
        witnesses,
        directory,
        identity,
        histories,
    }
}

fn verify_with(sv: &SplitView, d: &Dossier, subject_org: Option<&str>) -> DossierReport {
    d.verify(
        0.66,
        &VerifyContext {
            trusted_directory: Some(&sv.directory),
            expected_identity_pubkey: Some(&sv.identity),
            subject_org,
            ..Default::default()
        },
    )
}

#[test]
fn f1_subject_witnesses_do_not_make_two_histories_split_view_resistant() {
    let sv = split_view(false);
    for d in &sv.histories {
        let r = verify_with(&sv, d, Some("Subject Co"));
        let q = r.quorum.as_ref().unwrap();
        assert_eq!(r.verdict, Verdict::Witnessed, "the gate is still met");
        assert_eq!((q.valid_receipts, q.distinct_independent_operators), (5, 2));
        // 2 of the 4 witnesses not run by Subject Co: not a majority.
        assert!(!q.split_view_resistant);
        assert!(r.split_view_unsafe, "exit 11, not 0");
        // Normalized like every label.
        let r = verify_with(&sv, d, Some("  SUBJECT   co "));
        assert!(r.split_view_unsafe);
    }
}

#[test]
fn f1_the_subject_named_by_the_log_key_in_the_directory_counts_too() {
    let sv = split_view(true);
    for d in &sv.histories {
        let r = verify_with(&sv, d, None);
        assert_eq!(r.verdict, Verdict::Witnessed);
        assert!(r.split_view_unsafe);
    }
}

#[test]
fn f1_without_a_subject_the_rule_is_unchanged() {
    let sv = split_view(false);
    for d in &sv.histories {
        let r = verify_with(&sv, d, None);
        let q = r.quorum.as_ref().unwrap();
        // Nothing says who runs the log: Subject Co is just an operator,
        // and 5 of 7 is a strict majority, as through 0.7.2.
        assert_eq!(q.distinct_independent_operators, 3);
        assert!(q.split_view_resistant && !r.split_view_unsafe);
    }
}

#[test]
fn f1_resistance_needs_both_majorities() {
    let sv = split_view(false);
    let sth = sv.histories[0].checkpoint.clone();
    let with = |idx: &[usize]| {
        let receipts = idx
            .iter()
            .map(|&i| WitnessReceipt::sign(&sv.witnesses[i], &sth, 1_700_000_000_000))
            .collect();
        sv.histories[0].clone().with_receipts(receipts)
    };
    let ctx = |subject_org| VerifyContext {
        trusted_directory: Some(&sv.directory),
        min_receipts: Some(3),
        subject_org,
        ..Default::default()
    };
    // S1-S3, A, B, C: 6 of 7, and 3 of the 4 Subject Co does not run.
    let r = with(&[0, 1, 2, 3, 4, 5]).verify(0.66, &ctx(Some("Subject Co")));
    assert_eq!(r.verdict, Verdict::Witnessed);
    assert!(r.quorum.as_ref().unwrap().split_view_resistant && !r.split_view_unsafe);
    // A, B, C alone: a majority of the four others, but 3 of 7 is no
    // majority of the directory, and naming the subject never grants
    // resistance (it only ever lowers a result).
    let d = with(&[3, 4, 5]);
    for subject in [None, Some("Subject Co")] {
        let r = d.verify(0.66, &ctx(subject));
        assert_eq!(r.verdict, Verdict::Witnessed);
        assert!(r.split_view_unsafe, "{subject:?}");
    }
}

/// Over every subset of the seven witnesses and every way of naming the
/// subject, naming it never turns an unsafe dossier into a resistant one.
#[test]
fn f1_naming_the_subject_never_grants_resistance() {
    let sv = split_view(false);
    let sth = sv.histories[0].checkpoint.clone();
    let all: Vec<WitnessReceipt> = sv
        .witnesses
        .iter()
        .map(|k| WitnessReceipt::sign(k, &sth, 1_700_000_000_000))
        .collect();
    for mask in 0u32..(1 << 7) {
        if mask.count_ones() > 3 {
            continue; // a majority of 7 without a subject: nothing to grant
        }
        let receipts = (0..7)
            .filter(|i| mask & (1 << i) != 0)
            .map(|i| all[i].clone())
            .collect();
        let d = sv.histories[0].clone().with_receipts(receipts);
        let resistant = |subject_org| {
            let ctx = VerifyContext {
                trusted_directory: Some(&sv.directory),
                min_receipts: Some(1),
                subject_org,
                ..Default::default()
            };
            d.verify(0.66, &ctx).quorum.map(|q| q.split_view_resistant)
        };
        let without = resistant(None);
        assert_ne!(without, Some(true), "mask {mask:07b}");
        for subject in ["Subject Co", "Org A"] {
            let with = resistant(Some(subject));
            assert!(
                with.unwrap_or(false) <= without.unwrap_or(false),
                "mask {mask:07b}, {subject}"
            );
        }
    }
}

// ---------------------------------------------------------------- F2

const _: () = assert!(MAX_CHECKPOINT_TEXT_BYTES < MAX_NOTE_BYTES);

fn fast<T>(what: &str, f: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let out = f();
    let took = start.elapsed();
    assert!(took < Duration::from_millis(200), "{what} took {took:?}");
    out
}

#[test]
fn f2_hostile_request_bodies_are_rejected_fast() {
    // The probe's body: at the server's 64 KiB cap, all blank lines.
    let body = format!("old 0\n\n{}x\n", "\n".repeat(64 * 1024 - 16));
    assert!(
        fast("64 KiB of blank lines", || AddCheckpointRequest::parse(
            &body
        ))
        .is_err()
    );
    // Larger notes are refused before they are parsed.
    let body = format!("old 0\n\n{}x\n", "\n".repeat(4 * 1024 * 1024));
    let err = fast("4 MiB note", || AddCheckpointRequest::parse(&body)).unwrap_err();
    assert!(err.to_string().contains("larger than"), "{err}");
}

/// A checkpoint note for `root` signed by the identity of `key`, under its
/// canonical origin, followed by `extra` lines.
fn checkpoint_note(k: &SigningKey, root: u8, extra: &[String]) -> String {
    let origin = canonical_origin(&k.verifying_key());
    let text = format!("{origin}\n3\n{}\n", Base64::encode_string(&[root; 32]));
    let mut payload = key_id(&origin, SIG_TYPE_ED25519, &k.verifying_key().to_bytes()).to_vec();
    payload.extend_from_slice(&k.sign(text.as_bytes()).to_bytes());
    let mut out = format!(
        "{text}\n\u{2014} {origin} {}\n",
        Base64::encode_string(&payload)
    );
    for l in extra {
        out.push_str(l);
        out.push('\n');
    }
    out
}

fn proof(k: &SigningKey, earlier: String, conflicting: String) -> EquivocationProof {
    let origin = canonical_origin(&k.verifying_key());
    EquivocationProof {
        log_vkey: VerifierKey::for_ed25519(&origin, &k.verifying_key()).encode(),
        origin,
        earlier_note: earlier,
        conflicting_note: conflicting,
    }
}

/// `n` unknown-key signature lines of `payload` bytes each.
fn unknown_lines(n: usize, payload: usize) -> Vec<String> {
    (0..n)
        .map(|i| {
            format!(
                "\u{2014} other.example/w{i} {}",
                Base64::encode_string(&vec![i as u8; payload])
            )
        })
        .collect()
}

#[test]
fn f2_evidence_notes_are_capped_before_parsing() {
    let k = key(0x13);
    let good = proof(&k, checkpoint_note(&k, 1, &[]), checkpoint_note(&k, 2, &[]));
    assert!(good.verify());
    // 63 unknown signature lines (the limit is 64 with the log's own)
    // whose size keeps the note just under, then just over, the cap.
    let under = checkpoint_note(&k, 1, &unknown_lines(63, 740));
    let over = checkpoint_note(&k, 1, &unknown_lines(63, 800));
    assert!(under.len() <= MAX_NOTE_BYTES && over.len() > MAX_NOTE_BYTES);
    assert!(SignedNote::parse(&over).is_ok(), "a well-formed note");
    assert!(proof(&k, under, checkpoint_note(&k, 2, &[])).verify());
    assert!(!proof(&k, over, checkpoint_note(&k, 2, &[])).verify());
    // The probe's 200 KB of blank lines, and a 4 MiB one, are refused at once.
    let vk = VerifierKey::for_ed25519(&good.origin, &k.verifying_key());
    for n in [200_000usize, 4 << 20] {
        let p = EquivocationProof {
            earlier_note: format!("{}x\n", "\n".repeat(n)),
            ..good.clone()
        };
        assert!(!fast("hostile evidence note", || p.verify_with_key(&vk)));
    }
}

#[test]
fn f2_a_note_without_its_final_newline_is_refused() {
    let k = key(0x13);
    let a = checkpoint_note(&k, 1, &[]);
    let b = checkpoint_note(&k, 2, &[]);
    assert!(proof(&k, a.clone(), b.clone()).verify());
    let trimmed = a.trim_end_matches('\n').to_string();
    assert!(SignedNote::parse(&trimmed).is_err());
    assert!(!proof(&k, trimmed, b).verify());
}

// ---------------------------------------------------------------- F3

const DAY: u64 = 86_400_000;
const T_OLD: u64 = 1_700_000_000_000;

/// A head signed at T_OLD, cosigned by Orgs A-C at the given times and by
/// the subject's own witness S at `s_at` (none when `None`).
fn staleness_case(a_b_c: [u64; 3], s_at: Option<u64>) -> (DossierReport, u64) {
    let mut log = WitnessLog::new();
    log.append_intent(b"x");
    let id = SigningKey::from_bytes(&log.identity_bytes());
    let sth = SignedTreeHead::sign(
        &id,
        log.tree_size(),
        &log.root_at(log.tree_size()).unwrap(),
        T_OLD,
    );
    let (a, b, c, s) = (key(1), key(2), key(3), key(4));
    let dir = WitnessDirectory {
        witnesses: vec![
            WitnessEntry::independent("a", "Org A", "https://a", hexk(&a), Some("p1".into())),
            WitnessEntry::independent("b", "Org B", "https://b", hexk(&b), Some("p2".into())),
            WitnessEntry::independent("c", "Org C", "https://c", hexk(&c), Some("p3".into())),
            WitnessEntry::independent("s", "Subject Co", "https://s", hexk(&s), Some("p4".into())),
        ],
    };
    let mut receipts = vec![
        WitnessReceipt::sign(&a, &sth, a_b_c[0]),
        WitnessReceipt::sign(&b, &sth, a_b_c[1]),
        WitnessReceipt::sign(&c, &sth, a_b_c[2]),
    ];
    if let Some(at) = s_at {
        receipts.push(WitnessReceipt::sign(&s, &sth, at));
    }
    let d = Dossier::from_log(&log, sth.clone()).with_receipts(receipts);
    let r = d.verify(
        0.66,
        &VerifyContext {
            trusted_directory: Some(&dir),
            subject_org: Some("Subject Co"),
            min_receipts: Some(3),
            ..Default::default()
        },
    );
    assert_eq!(r.verdict, Verdict::Witnessed);
    (r, sth.timestamp_ms)
}

#[test]
fn f3_the_subjects_own_witness_cannot_freshen_a_stale_head() {
    let now = T_OLD + 7 * DAY;
    let (r, cp) = staleness_case([T_OLD; 3], Some(now));
    // The reported newest time is still the subject's fresh receipt...
    assert_eq!(
        r.quorum.as_ref().unwrap().newest_trusted_witness_ms,
        Some(now)
    );
    // ...but staleness is judged by independent operators only.
    let err = WitnessPolicy::production()
        .evaluate(&r, cp, now)
        .unwrap_err();
    assert!(
        err.contains("witness-corroborated") && err.contains("stale"),
        "{err}"
    );
}

#[test]
fn f3_one_independent_witness_cannot_decide_freshness_either() {
    let now = T_OLD + 7 * DAY;
    // Production requires 3 independent operators: the 3rd newest decides.
    let (r, cp) = staleness_case([now, T_OLD, T_OLD], None);
    assert!(WitnessPolicy::production().evaluate(&r, cp, now).is_err());
    let (r, cp) = staleness_case([now, now - 1000, T_OLD], None);
    assert!(WitnessPolicy::production().evaluate(&r, cp, now).is_err());
    let (r, cp) = staleness_case([now, now - 1000, now - 300_000], Some(T_OLD));
    assert_eq!(WitnessPolicy::production().evaluate(&r, cp, now), Ok(()));
    assert_eq!(
        r.quorum.as_ref().unwrap().independent_witness_times_ms,
        vec![now, now - 1000, now - 300_000]
    );
    // A policy asking for one independent operator takes the newest.
    let one = WitnessPolicy {
        min_independent_operators: 1,
        ..WitnessPolicy::production()
    };
    let (r, cp) = staleness_case([now, T_OLD, T_OLD], None);
    assert_eq!(one.evaluate(&r, cp, now), Ok(()));
}

// ---------------------------------------------------------------- F4

#[test]
fn f4_a_proven_prefix_signed_later_is_not_a_rollback() {
    let mut log = WitnessLog::new();
    for i in 0..12u8 {
        log.append_intent(&[i]);
    }
    let id = SigningKey::from_bytes(&log.identity_bytes());
    let big = log.checkpoint(&id);
    // An honest log signs its size-10 head with a later clock reading.
    let mut small = log.checkpoint_at(&id, 10).unwrap();
    if small.timestamp_ms <= big.timestamp_ms {
        small = SignedTreeHead::sign(
            &id,
            small.tree_size,
            &<[u8; 32]>::try_from(hex::decode(&small.root_hash).unwrap()).unwrap(),
            big.timestamp_ms + 5,
        );
    }
    assert!(small.timestamp_ms > big.timestamp_ms);
    let proof = log.consistency_proof_between(10, 12).unwrap();
    for (a, b) in [(&big, &small), (&small, &big)] {
        assert_eq!(
            compare_checkpoints(a, b, Some(&proof)),
            CheckpointRelation::Extends
        );
        // Without a proof, or with one that does not verify, a smaller
        // tree with a later timestamp is still reported.
        assert_eq!(
            compare_checkpoints(a, b, None),
            CheckpointRelation::Rollback
        );
        let wrong = log.consistency_proof_between(9, 12).unwrap();
        assert_eq!(
            compare_checkpoints(a, b, Some(&wrong)),
            CheckpointRelation::Rollback
        );
    }
    // A clock that stepped back: same thing.
    let back = SignedTreeHead::sign(
        &id,
        12,
        &<[u8; 32]>::try_from(hex::decode(&big.root_hash).unwrap()).unwrap(),
        small.timestamp_ms - 10_000,
    );
    assert_eq!(
        compare_checkpoints(&back, &small, Some(&proof)),
        CheckpointRelation::Extends
    );
    // A smaller head that is NOT a prefix stays a rollback, proof or not.
    let forged = SignedTreeHead::sign(&id, 10, &[9u8; 32], small.timestamp_ms);
    assert_eq!(
        compare_checkpoints(&big, &forged, Some(&proof)),
        CheckpointRelation::Rollback
    );
}

// ---------------------------------------------------------------- F5

#[test]
fn f5_an_empty_c2sp_origin_is_a_c2sp_receipt_that_does_not_verify() {
    let mut log = WitnessLog::new();
    log.append_intent(b"x");
    let id = SigningKey::from_bytes(&log.identity_bytes());
    let sth = log.checkpoint(&id);
    let mut r = WitnessReceipt::sign(&key(2), &sth, 1_700_000_000_123);
    assert!(r.verify(&sth).is_ok());
    r.c2sp_origin = Some(String::new());
    assert!(r.verify(&sth).is_err());
    // null is absence: the native receipt.
    let mut v = serde_json::to_value(&r).unwrap();
    v["c2sp_origin"] = serde_json::Value::Null;
    let back: WitnessReceipt = serde_json::from_value(v).unwrap();
    assert!(back.c2sp_origin.is_none() && back.verify(&sth).is_ok());
}

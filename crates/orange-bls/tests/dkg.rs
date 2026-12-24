//! Runs of the DKG and of resharing among in-process participants, with
//! honest and misbehaving dealers and recipients.

use orange_abi::{Decode, DecodeError, Encode};
use orange_bls::dkg::{
    Complaints, Config, Dealer, Dealing, DecryptionKey, Dkg, DkgError, EncryptionKey,
    Justification, Message, Output, Phase, Recipient, RevealedShare, Step,
};
use orange_bls::{Certificate, Error, PublicKeySet, SecretShare, certificate, threshold};

const SESSION: [u8; 32] = [0x5e; 32];
const CHAIN_ID: u64 = 1337;

fn byte(i: u32) -> u8 {
    u8::try_from(i).unwrap()
}

fn decryption_key(j: u32) -> DecryptionKey {
    DecryptionKey::generate(&[byte(j); 32]).unwrap()
}

fn encryption_keys(n: u32) -> Vec<EncryptionKey> {
    (1..=n)
        .map(|j| decryption_key(j).encryption_key())
        .collect()
}

fn config(t: u32, dealers: u32, n: u32, previous: Option<PublicKeySet>) -> Config {
    Config {
        session: SESSION,
        threshold: t,
        dealers,
        recipients: encryption_keys(n),
        shares: Vec::new(),
        weights: Vec::new(),
        previous,
    }
}

#[allow(clippy::unnecessary_wraps)] // roles are passed as options
fn dealer(i: u32, share: Option<SecretShare>) -> Option<Dealer> {
    Some(Dealer {
        index: i,
        seed: [byte(i) + 100; 32],
        share,
    })
}

#[allow(clippy::unnecessary_wraps)] // roles are passed as options
fn recipient(j: u32) -> Option<Recipient> {
    Some(Recipient {
        index: j,
        key: decryption_key(j),
    })
}

/// A fresh run in which participant `i` deals and receives as index `i`.
fn fresh(n: u32, t: u32) -> (Vec<Dkg>, Vec<Message>) {
    let mut nodes = Vec::new();
    let mut dealings = Vec::new();
    for i in 1..=n {
        let (dkg, dealing) =
            Dkg::new(config(t, n, n, None), dealer(i, None), recipient(i)).unwrap();
        nodes.push(dkg);
        dealings.push(dealing.unwrap());
    }
    (nodes, dealings)
}

/// Delivers every message to every node in order and returns, per message,
/// what the first node said (every honest node says the same).
fn deliver(nodes: &mut [Dkg], messages: &[Message]) -> Vec<Result<(), DkgError>> {
    let mut first = Vec::new();
    for m in messages {
        let results: Vec<_> = nodes.iter_mut().map(|n| n.handle(m)).collect();
        assert!(
            results.windows(2).all(|w| w[0] == w[1]),
            "nodes disagree on {m:?}"
        );
        first.push(results[0]);
    }
    first
}

/// Ends the current phase everywhere and gathers the broadcasts.
fn advance(nodes: &mut [Dkg]) -> Vec<Message> {
    let mut out = Vec::new();
    for n in nodes.iter_mut() {
        match n.advance().unwrap() {
            Step::Broadcast(m) => out.push(m),
            Step::Idle => {}
            Step::Finished(o) => panic!("finished early: {o:?}"),
        }
    }
    out
}

/// Ends the last phase everywhere.
fn finish(nodes: &mut [Dkg]) -> Vec<Output> {
    nodes
        .iter_mut()
        .map(|n| match n.advance().unwrap() {
            Step::Finished(o) => o,
            other => panic!("not finished: {other:?}"),
        })
        .collect()
}

/// Runs the remaining phases with `edit` applied to each phase's
/// broadcasts before delivery (phase 0 is the dealings).
fn run(
    nodes: &mut [Dkg],
    mut dealings: Vec<Message>,
    mut edit: impl FnMut(usize, &mut Vec<Message>),
) -> Vec<Output> {
    edit(0, &mut dealings);
    deliver(nodes, &dealings);
    let mut complaints = advance(nodes);
    edit(1, &mut complaints);
    deliver(nodes, &complaints);
    let mut justifications = advance(nodes);
    edit(2, &mut justifications);
    deliver(nodes, &justifications);
    finish(nodes)
}

fn dealing_of(messages: &mut [Message], dealer: u32) -> &mut Dealing {
    messages
        .iter_mut()
        .find_map(|m| match m {
            Message::Dealing(d) if d.dealer == dealer => Some(d),
            _ => None,
        })
        .unwrap()
}

/// Every output agrees, every share matches its public share, and any
/// `t` shares sign a certificate valid under the group key.
fn check(outputs: &[Output], qualified: &[u32]) -> PublicKeySet {
    let keys = outputs[0].key_set.clone();
    for o in outputs {
        assert_eq!(o.key_set, keys);
        assert_eq!(o.qualified, qualified);
    }
    let shares: Vec<&SecretShare> = outputs.iter().filter_map(|o| o.shares.first()).collect();
    for s in &shares {
        assert_eq!(s.public_key(), keys.public_share(s.index()));
    }
    let t = keys.threshold() as usize;
    for window in shares.windows(t) {
        let partials: Vec<_> = window
            .iter()
            .map(|s| certificate::sign_partial(s, CHAIN_ID, 9, &[7; 32]))
            .collect();
        let cert = Certificate::combine(&keys, CHAIN_ID, 9, &[7; 32], &partials).unwrap();
        assert!(cert.verify(CHAIN_ID, &keys.group_key()));
    }
    keys
}

/// The sum of the constant terms of the given dealers' dealings.
fn sum_of_constants(dealings: &mut [Message], dealers: &[u32]) -> orange_bls::PublicKey {
    let sum: orange_bls::curve::G2Projective = dealers
        .iter()
        .map(|&i| {
            let c = dealing_of(dealings, i).commitment[0];
            orange_bls::curve::G2Projective::from(
                orange_bls::PublicKey::from_bytes(&c).unwrap().point(),
            )
        })
        .sum();
    orange_bls::PublicKey::from_bytes(&orange_bls::curve::G2Affine::from(sum).to_compressed())
        .unwrap()
}

#[test]
fn honest_run_produces_one_shared_key() {
    let (mut nodes, mut dealings) = fresh(4, 3);
    let expected = sum_of_constants(&mut dealings, &[1, 2, 3, 4]);
    assert_eq!(nodes[0].phase(), Phase::Dealing);
    let outputs = run(&mut nodes, dealings, |_, _| {});
    assert_eq!(nodes[0].phase(), Phase::Finished);
    let keys = check(&outputs, &[1, 2, 3, 4]);
    assert_eq!(keys.group_key(), expected);
    assert_eq!(keys.threshold(), 3);
    assert_eq!(nodes[0].advance().unwrap_err(), DkgError::WrongPhase);
    // The shares interpolate to the group key.
    let pks: Vec<_> = [2u32, 3, 4]
        .iter()
        .map(|&i| (i, keys.public_share(i)))
        .collect();
    assert_eq!(threshold::interpolate_public(&pks), Ok(keys.group_key()));
}

#[test]
fn a_dealer_who_sends_a_bad_share_and_stays_silent_is_excluded() {
    let (mut nodes, mut dealings) = fresh(4, 3);
    let expected = sum_of_constants(&mut dealings, &[1, 3, 4]);
    let mut complaints_seen = Vec::new();
    let outputs = run(&mut nodes, dealings, |phase, msgs| match phase {
        0 => dealing_of(msgs, 2).shares[2][31] ^= 1,
        1 => complaints_seen.clone_from(msgs),
        _ => msgs.retain(|m| !matches!(m, Message::Justification(j) if j.dealer == 2)),
    });
    assert_eq!(
        complaints_seen,
        vec![Message::Complaints(Complaints {
            session: SESSION,
            accuser: 3,
            dealers: vec![2],
        })]
    );
    let keys = check(&outputs, &[1, 3, 4]);
    assert_eq!(keys.group_key(), expected);
}

/// A recipient's share checks give the same complaints and the same key on
/// one thread as on several (codex ADR 0048).
#[test]
fn share_checks_agree_on_any_number_of_threads() {
    let outcome = |threads: usize| {
        let (mut nodes, mut dealings) = fresh(7, 5);
        for n in &mut nodes {
            n.set_threads(threads);
        }
        dealing_of(&mut dealings, 2).shares[2][31] ^= 1;
        dealing_of(&mut dealings, 6).shares[4][31] ^= 1;
        deliver(&mut nodes, &dealings);
        let complaints = advance(&mut nodes);
        deliver(&mut nodes, &complaints);
        let justifications = advance(&mut nodes);
        deliver(&mut nodes, &justifications);
        let keys = check(&finish(&mut nodes), &[1, 2, 3, 4, 5, 6, 7]);
        (complaints, keys.to_bytes())
    };
    let one = outcome(1);
    assert_eq!(one.0.len(), 2);
    for threads in [0, 2, 3, 16] {
        assert_eq!(outcome(threads), one);
    }
}

#[test]
fn a_dealer_who_answers_a_complaint_with_the_right_share_stays() {
    let (mut nodes, dealings) = fresh(4, 3);
    let mut justified = Vec::new();
    let outputs = run(&mut nodes, dealings, |phase, msgs| match phase {
        0 => dealing_of(msgs, 2).shares[2][31] ^= 1,
        2 => justified.clone_from(msgs),
        _ => {}
    });
    assert!(matches!(
        &justified[..],
        [Message::Justification(Justification { dealer: 2, shares, .. })]
            if shares.len() == 1 && shares[0].index == 3
    ));
    check(&outputs, &[1, 2, 3, 4]);
    assert!(outputs[2].shares.len() == 1);
}

#[test]
fn a_dealer_who_reveals_a_wrong_share_is_excluded() {
    let (mut nodes, dealings) = fresh(4, 3);
    let outputs = run(&mut nodes, dealings, |phase, msgs| match phase {
        0 => dealing_of(msgs, 2).shares[2][31] ^= 1,
        2 => {
            let Message::Justification(j) = &mut msgs[0] else {
                panic!("expected a justification")
            };
            j.shares[0].share[31] ^= 1;
        }
        _ => {}
    });
    check(&outputs, &[1, 3, 4]);
}

#[test]
fn a_false_complaint_costs_the_honest_dealer_nothing() {
    let (mut nodes, dealings) = fresh(4, 3);
    let outputs = run(&mut nodes, dealings, |phase, msgs| {
        if phase == 1 {
            assert!(msgs.is_empty());
            msgs.push(Message::Complaints(Complaints {
                session: SESSION,
                accuser: 4,
                // Dealer 9 does not exist and is ignored.
                dealers: vec![1, 9],
            }));
        }
    });
    check(&outputs, &[1, 2, 3, 4]);
}

#[test]
fn a_justification_that_dodges_the_complaint_disqualifies() {
    let (mut nodes, dealings) = fresh(4, 3);
    let outputs = run(&mut nodes, dealings, |phase, msgs| match phase {
        0 => dealing_of(msgs, 1).shares[3][31] ^= 1,
        2 => {
            let Message::Justification(j) = &mut msgs[0] else {
                panic!("expected a justification")
            };
            // Reveal recipient 2's share instead, then a garbage scalar.
            j.shares[0].index = 2;
            j.shares.push(RevealedShare {
                index: 4,
                share: [0xFF; 32],
            });
        }
        _ => {}
    });
    check(&outputs, &[2, 3, 4]);
}

/// Entries count only in ascending order, one per share index, so that a
/// justification costs at most one Feldman check per share however many
/// entries it repeats (spec 12 §5).
#[test]
fn a_justification_that_repeats_or_reorders_its_shares_counts_the_first_of_each() {
    let justified = |edit: &dyn Fn(&mut Vec<RevealedShare>)| {
        let (mut nodes, dealings) = fresh(4, 3);
        let outputs = run(&mut nodes, dealings, |phase, msgs| match phase {
            0 => {
                let d = dealing_of(msgs, 2);
                d.shares[2][31] ^= 1;
                d.shares[3][31] ^= 1;
            }
            2 => {
                let Message::Justification(j) = &mut msgs[0] else {
                    panic!("expected a justification")
                };
                assert_eq!(j.shares.iter().map(|s| s.index).collect::<Vec<_>>(), [3, 4]);
                edit(&mut j.shares);
            }
            _ => {}
        });
        outputs[0].qualified.contains(&2)
    };
    assert!(justified(&|_| {}));
    // A repeated share changes nothing.
    assert!(justified(&|shares| shares.insert(1, shares[0])));
    // The right share behind a wrong one of the same index is not looked at,
    // nor one below the index before it.
    assert!(!justified(&|shares| {
        let mut wrong = shares[0];
        wrong.share[31] ^= 1;
        shares.insert(0, wrong);
    }));
    assert!(!justified(&|shares| shares.swap(0, 1)));
}

#[test]
fn malformed_and_misaddressed_dealings_are_rejected() {
    let (mut nodes, dealings) = fresh(4, 3);
    let good = dealings[0].clone();
    let Message::Dealing(d) = &good else { panic!() };
    let variants: Vec<(Dealing, DkgError)> = vec![
        (
            Dealing {
                session: [0; 32],
                ..d.clone()
            },
            DkgError::WrongSession,
        ),
        (
            Dealing {
                dealer: 0,
                ..d.clone()
            },
            DkgError::UnknownSender,
        ),
        (
            Dealing {
                dealer: 5,
                ..d.clone()
            },
            DkgError::UnknownSender,
        ),
        (
            Dealing {
                commitment: d.commitment[..2].to_vec(),
                ..d.clone()
            },
            DkgError::Malformed,
        ),
        (
            Dealing {
                shares: d.shares[..3].to_vec(),
                ..d.clone()
            },
            DkgError::Malformed,
        ),
        (
            Dealing {
                ephemeral: [0xFF; 48],
                ..d.clone()
            },
            DkgError::Malformed,
        ),
        (
            Dealing {
                commitment: vec![[0xFF; 96]; 3],
                ..d.clone()
            },
            DkgError::Malformed,
        ),
        (
            Dealing {
                shares: vec![[0xFF; 32]; 4],
                ..d.clone()
            },
            DkgError::Malformed,
        ),
    ];
    for (bad, why) in variants {
        assert_eq!(
            deliver(&mut nodes, &[Message::Dealing(bad)]),
            vec![Err(why)]
        );
    }
    assert_eq!(
        deliver(&mut nodes, &[good.clone(), good]),
        vec![Ok(()), Err(DkgError::Duplicate)]
    );
    // Messages of other phases are refused.
    let complaint = Message::Complaints(Complaints {
        session: SESSION,
        accuser: 1,
        dealers: vec![],
    });
    let justification = Message::Justification(Justification {
        session: SESSION,
        dealer: 1,
        shares: vec![],
    });
    assert_eq!(
        deliver(&mut nodes, &[complaint, justification]),
        vec![Err(DkgError::WrongPhase), Err(DkgError::WrongPhase)]
    );
    // Only dealer 1 dealt: too few qualify.
    advance(&mut nodes);
    advance(&mut nodes);
    for n in &mut nodes {
        assert_eq!(n.advance().unwrap_err(), DkgError::TooFewQualified);
        assert_eq!(n.phase(), Phase::Finished);
    }
    assert_eq!(nodes[0].handle(&dealings[1]), Err(DkgError::WrongPhase));
}

#[test]
fn complaint_and_justification_bookkeeping() {
    let (mut nodes, dealings) = fresh(4, 3);
    deliver(&mut nodes, &dealings);
    assert!(advance(&mut nodes).is_empty());
    let c = |accuser, session| {
        Message::Complaints(Complaints {
            session,
            accuser,
            dealers: vec![3],
        })
    };
    assert_eq!(
        deliver(
            &mut nodes,
            &[
                c(0, SESSION),
                c(5, SESSION),
                c(1, [1; 32]),
                c(1, SESSION),
                c(1, SESSION)
            ]
        ),
        vec![
            Err(DkgError::UnknownSender),
            Err(DkgError::UnknownSender),
            Err(DkgError::WrongSession),
            Ok(()),
            Err(DkgError::Duplicate),
        ]
    );
    let justifications = advance(&mut nodes);
    assert_eq!(justifications.len(), 1);
    let j = |dealer| {
        Message::Justification(Justification {
            session: SESSION,
            dealer,
            shares: vec![],
        })
    };
    // Dealer 2 owes nothing; its empty justification is accepted and ignored.
    let mut all = vec![j(0), j(5), j(2)];
    all.extend(justifications.clone());
    all.extend(justifications);
    assert_eq!(
        deliver(&mut nodes, &all),
        vec![
            Err(DkgError::UnknownSender),
            Err(DkgError::UnknownSender),
            Ok(()),
            Ok(()),
            Err(DkgError::Duplicate),
        ]
    );
    let outputs = finish(&mut nodes);
    check(&outputs, &[1, 2, 3, 4]);
}

#[test]
fn a_lost_complaint_leaves_only_the_accuser_without_a_share() {
    let (mut nodes, dealings) = fresh(4, 3);
    let outputs = run(&mut nodes, dealings, |phase, msgs| match phase {
        0 => dealing_of(msgs, 2).shares[2][31] ^= 1,
        1 => msgs.clear(),
        _ => {}
    });
    check(&outputs, &[1, 2, 3, 4]);
    assert!(outputs[2].shares.is_empty());
    assert!(outputs.iter().filter(|o| o.shares.len() == 1).count() == 3);
}

#[test]
fn observers_and_pure_recipients_follow_the_run() {
    let n = 3;
    let mut nodes = Vec::new();
    let mut dealings = Vec::new();
    // Dealers 1..=3 are not recipients; recipients 1..=3 do not deal.
    for i in 1..=n {
        let (dkg, d) = Dkg::new(config(2, n, n, None), dealer(i, None), None).unwrap();
        nodes.push(dkg);
        dealings.push(d.unwrap());
    }
    for j in 1..=n {
        let (dkg, d) = Dkg::new(config(2, n, n, None), None, recipient(j)).unwrap();
        assert!(d.is_none());
        nodes.push(dkg);
    }
    let (observer, _) = Dkg::new(config(2, n, n, None), None, None).unwrap();
    nodes.push(observer);
    let outputs = run(&mut nodes, dealings, |_, _| {});
    check(&outputs, &[1, 2, 3]);
    assert!(outputs[..3].iter().all(|o| o.shares.is_empty()));
    assert!(outputs[3..6].iter().all(|o| o.shares.len() == 1));
    assert!(outputs[6].shares.is_empty());
}

/// Reshares `outputs` (a 3-of-4 key) to `n_new` recipients with threshold
/// `t_new`, dealt by the old shareholders `dealers`.
fn reshare(
    keys: &PublicKeySet,
    outputs: Vec<Output>,
    dealers: &[u32],
    t_new: u32,
    n_new: u32,
) -> (Vec<Dkg>, Vec<Message>) {
    let cfg = config(t_new, 4, n_new, Some(keys.clone()));
    let mut nodes = Vec::new();
    let mut dealings = Vec::new();
    for o in outputs {
        let share = o.shares.into_iter().next().unwrap();
        let i = share.index();
        if dealers.contains(&i) {
            let (dkg, d) = Dkg::new(cfg.clone(), dealer(i, Some(share)), None).unwrap();
            nodes.push(dkg);
            dealings.push(d.unwrap());
        }
    }
    for j in 1..=n_new {
        nodes.push(Dkg::new(cfg.clone(), None, recipient(j)).unwrap().0);
    }
    (nodes, dealings)
}

#[test]
fn resharing_to_a_new_set_keeps_the_group_key() {
    let (mut nodes, dealings) = fresh(4, 3);
    let outputs = run(&mut nodes, dealings, |_, _| {});
    let keys = check(&outputs, &[1, 2, 3, 4]);
    let (mut next, dealings) = reshare(&keys, outputs, &[1, 2, 3, 4], 4, 5);
    let new_outputs = run(&mut next, dealings, |_, _| {});
    let new_keys = check(&new_outputs[4..], &[1, 2, 3, 4]);
    assert_eq!(new_keys.group_key(), keys.group_key());
    assert_eq!(new_keys.threshold(), 4);
    assert_ne!(new_keys, keys);
    // A certificate from the new set verifies under the old group key.
    let shares: Vec<&SecretShare> = new_outputs[4..]
        .iter()
        .filter_map(|o| o.shares.first())
        .collect();
    let partials: Vec<_> = shares[1..]
        .iter()
        .map(|s| certificate::sign_partial(s, CHAIN_ID, 50, &[1; 32]))
        .collect();
    let cert = Certificate::combine(&new_keys, CHAIN_ID, 50, &[1; 32], &partials).unwrap();
    assert!(cert.verify(CHAIN_ID, &keys.group_key()));
}

#[test]
fn a_resharing_dealer_cannot_change_the_group_key() {
    let (mut nodes, dealings) = fresh(4, 3);
    let outputs = run(&mut nodes, dealings, |_, _| {});
    let keys = check(&outputs, &[1, 2, 3, 4]);
    // Dealer 4 deals with a share it does not hold: its own share plus one.
    let cfg = config(2, 4, 3, Some(keys.clone()));
    let mut forged_bytes = outputs[3].shares.first().unwrap().to_bytes();
    forged_bytes[31] ^= 1;
    let forged = SecretShare::from_bytes(4, &forged_bytes).unwrap();
    let (_, bad) = Dkg::new(cfg, dealer(4, Some(forged)), None).unwrap();
    let (mut next, mut dealings) = reshare(&keys, outputs, &[1, 2, 3], 2, 3);
    dealings.push(bad.unwrap());
    let results = deliver(&mut next, &dealings);
    assert_eq!(results[3], Err(DkgError::ConstantTermMismatch));
    advance(&mut next);
    advance(&mut next);
    let new_outputs = finish(&mut next);
    let new_keys = check(&new_outputs[3..], &[1, 2, 3]);
    assert_eq!(new_keys.group_key(), keys.group_key());
}

#[test]
fn resharing_needs_the_previous_threshold_of_dealers() {
    let (mut nodes, dealings) = fresh(4, 3);
    let outputs = run(&mut nodes, dealings, |_, _| {});
    let keys = check(&outputs, &[1, 2, 3, 4]);
    let (mut next, dealings) = reshare(&keys, outputs, &[1, 2], 2, 3);
    deliver(&mut next, &dealings);
    advance(&mut next);
    advance(&mut next);
    assert_eq!(next[0].advance().unwrap_err(), DkgError::TooFewQualified);
}

#[test]
fn configurations_that_do_not_fit_are_refused() {
    let keys = threshold::deal(
        &orange_bls::SecretKey::generate(&[1; 32], b"").unwrap(),
        2,
        3,
        &[2; 32],
    )
    .unwrap()
    .0;
    let share = || SecretShare::from_bytes(1, &[1; 32]).ok();
    let cases: Vec<(Config, Option<Dealer>, Option<Recipient>)> = vec![
        (config(0, 3, 3, None), None, None),
        (config(4, 3, 3, None), None, None),
        (config(2, 0, 3, None), None, None),
        (config(2, 1, 3, Some(keys.clone())), None, None),
        (config(2, 3, 3, None), dealer(0, None), None),
        (config(2, 3, 3, None), dealer(4, None), None),
        (config(2, 3, 3, None), dealer(1, share()), None),
        (config(2, 3, 3, Some(keys.clone())), dealer(1, None), None),
        (
            config(2, 3, 3, Some(keys.clone())),
            Some(Dealer {
                index: 2,
                seed: [0; 32],
                share: share(),
            }),
            None,
        ),
        (config(2, 3, 3, None), None, recipient(0)),
        (config(2, 3, 3, None), None, recipient(4)),
    ];
    for (cfg, d, r) in cases {
        assert_eq!(Dkg::new(cfg, d, r).err(), Some(DkgError::InvalidConfig));
    }
    assert!(
        Dkg::new(
            config(2, 3, 3, Some(keys)),
            dealer(1, share()),
            recipient(3)
        )
        .is_ok()
    );
}

#[test]
fn keys_and_messages_have_canonical_encodings() {
    let dk = decryption_key(1);
    let ek = dk.encryption_key();
    assert_eq!(EncryptionKey::from_bytes(&ek.to_bytes()), Ok(ek));
    assert_eq!(
        EncryptionKey::from_bytes(&[0xFF; 48]),
        Err(Error::InvalidPoint)
    );
    let identity = orange_bls::curve::G1Affine::identity().to_compressed();
    assert_eq!(
        EncryptionKey::from_bytes(&identity),
        Err(Error::InvalidPoint)
    );
    assert_eq!(
        DecryptionKey::generate(&[0; 31]).unwrap_err(),
        Error::ShortKeyMaterial
    );
    assert_eq!(format!("{dk:?}"), "DecryptionKey(..)");
    let (_, dealings) = fresh(2, 2);
    let messages = vec![
        dealings[0].clone(),
        Message::Complaints(Complaints {
            session: SESSION,
            accuser: 2,
            dealers: vec![1, 2],
        }),
        Message::Justification(Justification {
            session: SESSION,
            dealer: 1,
            shares: vec![RevealedShare {
                index: 2,
                share: [3; 32],
            }],
        }),
    ];
    for m in &messages {
        let bytes = m.to_bytes();
        assert_eq!(Message::from_bytes(&bytes).as_ref(), Ok(m));
        for cut in 0..bytes.len() {
            assert_eq!(
                Message::from_bytes(&bytes[..cut]),
                Err(DecodeError::Truncated),
                "{cut}"
            );
        }
        let mut long = bytes.clone();
        long.push(0);
        assert_eq!(Message::from_bytes(&long), Err(DecodeError::Trailing));
    }
    assert_eq!(Message::from_bytes(&[3]), Err(DecodeError::BadTag(3)));
    // The dealing layout: tag, session, dealer, t points, ephemeral, n scalars.
    let bytes = messages[0].to_bytes();
    assert_eq!(bytes.len(), 1 + 32 + 4 + 1 + 2 * 96 + 48 + 1 + 2 * 32);
    assert_eq!(&bytes[..1], &[0]);
    assert_eq!(&bytes[33..37], &1u32.to_le_bytes());
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .concat()
}

/// The 2-of-2 run of spec 12 §9.3: participant `i` has decryption key
/// `KeyGen([i; 32], "ORANGE-DKG-ENCRYPTION")` and dealer seed `[100 + i; 32]`,
/// in session `[0x5e; 32]`. Pins the coefficient, ephemeral and pad
/// derivations and the message encoding.
#[test]
fn a_pinned_two_party_run() {
    use sha2::{Digest, Sha256};
    let (mut nodes, dealings) = fresh(2, 2);
    assert_eq!(
        hex(&encryption_keys(1)[0].to_bytes()),
        "838c596859a3372c1719fe469f960d68d107ed635b86aecaeb5626cb1910e0ae5cc27ec6cd15172eb0d8d26288274232"
    );
    let digests: Vec<String> = dealings
        .iter()
        .map(|d| hex(&Sha256::digest(d.to_bytes())))
        .collect();
    assert_eq!(
        digests,
        [
            "4e9bbf0d8e6a161d8a04313ad8da95d594adc974f9abf949fdfea7c830ed292a",
            "3ae58affe32e870ef1d11aa61e691463c9a0f35069e7521565e9fa03d5873f10",
        ]
    );
    let outputs = run(&mut nodes, dealings, |_, _| {});
    let keys = check(&outputs, &[1, 2]);
    assert_eq!(
        hex(&keys.group_key().to_bytes()),
        "a1e907f8b3d3f525da3021ff8d62eaa7fa2f001625aad5ada2ca101c5407cc2b34217dadbfdb3a08a242ff3c2515ea95084f49c59dcdcaff6ce064f18bd217383e191d75e3b85e9e88d84dda61d1ca84f4ca998ca0cc5f3b63dfd217bb0a5799"
    );
    let shares: Vec<String> = outputs
        .iter()
        .map(|o| hex(&o.shares.first().unwrap().to_bytes()))
        .collect();
    assert_eq!(
        shares,
        [
            "551b94cc4c07e24d63869f8d5d24c1791d706ba749d1415e58288a9cd5cde5bb",
            "294256446f653ea8c7c7f003ca44b84839124271ed794f20d0f665d35001ea17",
        ]
    );
}

// Weighted shareholders (spec 12 §4–§5): recipients holding several shares,
// dealers weighing their share counts.

/// Recipients 1..=n holding `shares`, dealers 1..=n weighing the same.
fn weighted_config(t: u32, shares: &[u32]) -> Config {
    let n = u32::try_from(shares.len()).unwrap();
    Config {
        session: SESSION,
        threshold: t,
        dealers: n,
        recipients: encryption_keys(n),
        shares: shares.to_vec(),
        weights: shares.to_vec(),
        previous: None,
    }
}

/// A weighted run in which participant `i` deals and receives as index `i`.
fn weighted(t: u32, shares: &[u32]) -> (Vec<Dkg>, Vec<Message>) {
    let mut nodes = Vec::new();
    let mut dealings = Vec::new();
    for i in 1..=u32::try_from(shares.len()).unwrap() {
        let (dkg, dealing) =
            Dkg::new(weighted_config(t, shares), dealer(i, None), recipient(i)).unwrap();
        nodes.push(dkg);
        dealings.push(dealing.unwrap());
    }
    (nodes, dealings)
}

/// Every output agrees; recipient `j` holds exactly its run of indices,
/// each matching its public share; and a set of recipients signs exactly
/// when its shares reach the threshold.
fn check_weighted(outputs: &[Output], shares: &[u32], qualified: &[u32]) -> PublicKeySet {
    let keys = outputs[0].key_set.clone();
    let mut next = 1u32;
    for (o, &m) in outputs.iter().zip(shares) {
        assert_eq!(o.key_set, keys);
        assert_eq!(o.qualified, qualified);
        let indices: Vec<u32> = o.shares.iter().map(SecretShare::index).collect();
        assert_eq!(indices, (next..next + m).collect::<Vec<_>>());
        next += m;
        for s in &o.shares {
            assert_eq!(s.public_key(), keys.public_share(s.index()));
        }
    }
    let t = keys.threshold() as usize;
    for mask in 1u32..(1 << outputs.len()) {
        let partials: Vec<_> = outputs
            .iter()
            .enumerate()
            .filter(|(j, _)| mask & (1 << j) != 0)
            .flat_map(|(_, o)| &o.shares)
            .map(|s| certificate::sign_partial(s, CHAIN_ID, 9, &[7; 32]))
            .collect();
        let cert = Certificate::combine(&keys, CHAIN_ID, 9, &[7; 32], &partials);
        assert_eq!(cert.is_ok(), partials.len() >= t, "recipients {mask:b}");
    }
    keys
}

#[test]
fn a_weighted_run_gives_each_recipient_its_run_of_shares() {
    let shares = [1, 3, 2];
    let (mut nodes, dealings) = weighted(4, &shares);
    let Message::Dealing(d) = &dealings[0] else {
        panic!()
    };
    assert_eq!(d.shares.len(), 6);
    let outputs = run(&mut nodes, dealings, |_, _| {});
    let keys = check_weighted(&outputs, &shares, &[1, 2, 3]);
    assert_eq!(keys.threshold(), 4);
    // Recipients 1 and 3 hold three shares together: one short.
    let partials: Vec<_> = [&outputs[0], &outputs[2]]
        .iter()
        .flat_map(|o| &o.shares)
        .map(|s| certificate::sign_partial(s, CHAIN_ID, 9, &[7; 32]))
        .collect();
    assert_eq!(
        Certificate::combine(&keys, CHAIN_ID, 9, &[7; 32], &partials),
        Err(Error::NotEnoughShares)
    );
}

#[test]
fn a_weighted_complaint_reveals_every_share_of_the_accuser() {
    let shares = [1, 3, 2];
    let (mut nodes, dealings) = weighted(4, &shares);
    let mut seen = Vec::new();
    let outputs = run(&mut nodes, dealings, |phase, msgs| match phase {
        // Dealer 1 spoils share 3, the second of recipient 2's.
        0 => dealing_of(msgs, 1).shares[2][31] ^= 1,
        1 | 2 => seen.extend(msgs.iter().cloned()),
        _ => {}
    });
    assert_eq!(
        seen[0],
        Message::Complaints(Complaints {
            session: SESSION,
            accuser: 2,
            dealers: vec![1],
        })
    );
    assert!(matches!(
        &seen[1],
        Message::Justification(Justification { dealer: 1, shares, .. })
            if shares.iter().map(|s| s.index).collect::<Vec<_>>() == [2, 3, 4]
    ));
    check_weighted(&outputs, &shares, &[1, 2, 3]);
}

#[test]
fn a_weighted_justification_must_answer_every_share_of_the_accuser() {
    let shares = [1, 3, 2];
    let (mut nodes, dealings) = weighted(4, &shares);
    let outputs = run(&mut nodes, dealings, |phase, msgs| match phase {
        0 => dealing_of(msgs, 1).shares[2][31] ^= 1,
        2 => {
            let Message::Justification(j) = &mut msgs[0] else {
                panic!("expected a justification")
            };
            // Drop share 4; add entries for share 0, a share of recipient 3,
            // who did not complain, and a share past the last.
            j.shares.retain(|s| s.index != 4);
            for index in [0, 5, 7] {
                j.shares.push(RevealedShare {
                    index,
                    share: [0; 32],
                });
            }
        }
        _ => {}
    });
    // Dealer 1 is disqualified; dealers 2 and 3 weigh 5 of the threshold 4.
    check_weighted(&outputs, &shares, &[2, 3]);
}

#[test]
fn qualified_dealers_count_by_weight() {
    // Dealer 2 alone weighs 3 of the threshold 3: one qualified dealer is enough.
    let shares = [1, 3];
    let (mut nodes, dealings) = weighted(3, &shares);
    let outputs = run(&mut nodes, dealings, |phase, msgs| {
        if phase == 0 {
            msgs.retain(|m| !matches!(m, Message::Dealing(d) if d.dealer == 1));
        }
    });
    check_weighted(&outputs, &shares, &[2]);
    // Dealer 1 alone weighs 1, below it.
    let (mut nodes, mut dealings) = weighted(3, &shares);
    dealings.retain(|m| !matches!(m, Message::Dealing(d) if d.dealer == 2));
    deliver(&mut nodes, &dealings);
    advance(&mut nodes);
    advance(&mut nodes);
    assert_eq!(nodes[0].advance().unwrap_err(), DkgError::TooFewQualified);
}

#[test]
fn weighted_configurations_that_do_not_fit_are_refused() {
    let keys = threshold::deal(
        &orange_bls::SecretKey::generate(&[1; 32], b"").unwrap(),
        2,
        3,
        &[2; 32],
    )
    .unwrap()
    .0;
    let with = |shares: &[u32], weights: &[u32], t: u32| Config {
        shares: shares.to_vec(),
        weights: weights.to_vec(),
        ..config(t, 2, 2, None)
    };
    let cases = vec![
        with(&[1, 0], &[], 1),
        with(&[1], &[], 1),
        with(&[u32::MAX, 1], &[], 1),
        with(&[1, 2], &[], 4),
        with(&[], &[1], 1),
        with(&[], &[1, 0], 1),
        Config {
            weights: vec![1, 1, 1],
            ..config(2, 3, 3, Some(keys))
        },
    ];
    for cfg in cases {
        assert_eq!(
            Dkg::new(cfg, None, None).err(),
            Some(DkgError::InvalidConfig)
        );
    }
    assert!(Dkg::new(with(&[1, 2], &[2, 1], 3), None, recipient(2)).is_ok());
}

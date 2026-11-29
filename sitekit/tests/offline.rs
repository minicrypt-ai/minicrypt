//! Layer 5, the offline half: what the identity key signs (10.7, 10.8), and that the online
//! machine never holds it.

mod common;

use common::*;
use minicrypt_core::kdf;
use minicrypt_core::layer5::*;
use minicrypt_core::structs::Wire;
use minicrypt_sitekit::offline::*;
use minicrypt_sitekit::{Refused, Site};

fn id_key() -> [u8; 64] {
    identity().identity().unwrap()
}

#[test]
fn a_key_file_reads_back_and_a_damaged_one_is_refused() {
    for key in [identity(), online()] {
        let bytes = key.to_bytes();
        let back = KeyFile::from_bytes(&bytes).unwrap();
        assert_eq!((back.sig_alg, &back.public, back.secret()), (key.sig_alg, &key.public, key.secret()));
        assert_eq!(&bytes[..5], b"MCKF\x01");
        for n in 0..bytes.len() {
            assert!(KeyFile::from_bytes(&bytes[..n]).is_err(), "cut at {n}");
        }
        let mut longer = bytes.to_vec();
        longer.push(0);
        assert!(KeyFile::from_bytes(&longer).is_err());
        let mut other = bytes.to_vec();
        other[4] = 2;
        assert_eq!(KeyFile::from_bytes(&other).err(), Some(Refused::Stored("not a key file of this version")));
        // A `sig_alg` no key has, and a public half of another algorithm's length.
        let mut other = bytes.to_vec();
        other[5] = 9;
        assert!(KeyFile::from_bytes(&other).is_err());
        let mut other = bytes.to_vec();
        other[5] = if key.sig_alg == 1 { 3 } else { 1 };
        assert!(KeyFile::from_bytes(&other).is_err());
    }
}

#[test]
fn a_key_is_made_from_the_seed_its_algorithm_takes() {
    assert_eq!((KeyFile::seed_len(1), KeyFile::seed_len(2), KeyFile::seed_len(3), KeyFile::seed_len(4)), (Some(96), Some(48), Some(48), None));
    assert_eq!(KeyFile::generate(3, &[1; 47]).err(), Some(Refused::Input("the seed of a signing key")));
    assert_eq!(KeyFile::generate(1, &[1; 48]).err(), Some(Refused::Input("the seed of a signing key")));
    assert_eq!(KeyFile::generate(4, &[1; 48]).err(), Some(Refused::Input("the seed of a signing key")));
    let a = KeyFile::generate(3, &[1; 48]).unwrap();
    let b = KeyFile::generate(3, &[1; 48]).unwrap();
    let c = KeyFile::generate(3, &[2; 48]).unwrap();
    assert!(a.public == b.public && a.secret() == b.secret() && a.public != c.public);
    assert_eq!((a.public.len(), identity().public.len()), (32, 64));
    // Only an identity key signs what this file signs.
    assert_eq!(a.identity().err(), Some(Refused::Input("not an identity key")));
    // It is the algorithm that makes an identity key, and not the length of the public half.
    let mut odd = identity().clone();
    assert!(odd.identity().is_ok());
    odd.sig_alg = 2;
    assert_eq!(odd.identity().err(), Some(Refused::Input("not an identity key")));
    assert_eq!(sign_grant(&a, NAME, 1, [1; 16], T0, T0 + 1, &[0; 32]).err(), Some(Refused::Input("not an identity key")));
    assert_eq!(sign_withdrawal(&a, NAME, [1; 32], T0, &[0; 32]).err(), Some(Refused::Input("not an identity key")));
    assert_eq!(sign_certificate(&a, NAME, online(), T0, T0 + 1, &[0; 32]).err(), Some(Refused::Input("not an identity key")));
    let mut f = fields(1);
    f.cert_ids.clear();
    assert_eq!(sign_record(&a, &f, &[], &[0; 32]).err(), Some(Refused::Input("not an identity key")));
}

#[test]
fn a_record_is_signed_under_the_identity_key_with_what_its_fields_say() {
    let signed = SignedRecord::decode(&signed_record(3)).unwrap();
    let r = &signed.record;
    assert!(verify(&id_key(), &r.signed_message(), &signed.signature.0).is_ok());
    assert_eq!((r.site_id.0, r.version, r.issued_at, r.name.0.as_slice(), r.sig_alg, r.identity.0), (kdf::site_id(NAME), 3, T0 - 100, NAME.as_bytes(), 1, id_key()));
    assert_eq!((r.tolerance_f, r.tolerance_t, r.min_centres, r.min_assurance, r.max_age_days, r.modes, r.carriers, r.grants_from), (0, 0, 1, 0, 0, 3, 1, 0));
    assert_eq!(signed.certificates.len(), 1);
    assert_eq!(signed.certificates[0].cert_id(), cert().1);
    // A name that is not canonical (6.9).
    let mut f = fields(3);
    f.name = "Example.com".into();
    assert_eq!(sign_record(identity(), &f, &[], &[0; 32]).err(), Some(Refused::Name));
    // 6.9: no hyphen at the edge of a label, a label of 63 bytes at most, a host of 253.
    let host = |n: usize| vec!["a".repeat(63); n / 64].into_iter().chain([String::from("a").repeat(n % 64)]).filter(|l| !l.is_empty()).collect::<Vec<_>>().join(".");
    assert_eq!((host(253).len(), host(254).len()), (253, 254));
    for (name, taken) in [
        ("a-b.example".to_string(), true),
        ("-ab.example".to_string(), false),
        ("ab-.example".to_string(), false),
        (format!("{}.example", "a".repeat(63)), true),
        (format!("{}.example", "a".repeat(64)), false),
        (host(253), true),
        (host(254), false),
    ] {
        let mut f = fields(3);
        f.name = name.clone();
        if taken {
            let signed = SignedRecord::decode(&sign_record(identity(), &f, &[], &[0; 32]).unwrap()).unwrap();
            assert_eq!(signed.record.name.0, name.as_bytes());
            continue;
        }
        assert_eq!(sign_record(identity(), &f, &[], &[0; 32]).err(), Some(Refused::Name), "{name}");
        assert_eq!(sign_certificate(identity(), &name, online(), T0, T0 + 1, &[0; 32]).err(), Some(Refused::Name), "{name}");
        assert_eq!(sign_grant(identity(), &name, 7, [3; 16], T0, T0 + 1, &[4; 32]).err(), Some(Refused::Name), "{name}");
        assert_eq!(sign_withdrawal(identity(), &name, [6; 32], T0, &[4; 32]).err(), Some(Refused::Name), "{name}");
    }
    // A certificate the record does not list.
    let mut f = fields(3);
    f.cert_ids = vec![[5; 16]];
    assert_eq!(sign_record(identity(), &f, &[cert().0.clone()], &[0; 32]).err(), Some(Refused::CertListed));
    // 10.7: at most eight certificates, and none twice.
    let mut f = fields(3);
    f.cert_ids = (0..9u8).map(|i| [i; 16]).collect();
    assert!(matches!(sign_record(identity(), &f, &[], &[0; 32]), Err(Refused::Malformed(_))));
    f.cert_ids = vec![[1; 16], [1; 16]];
    assert!(matches!(sign_record(identity(), &f, &[], &[0; 32]), Err(Refused::Malformed(_))));
}

#[test]
fn eight_certificates_are_listed_in_order_whatever_order_they_were_given_in() {
    let mut f = fields(3);
    f.cert_ids = (0..8u8).rev().map(|i| [i; 16]).collect();
    let signed = SignedRecord::decode(&sign_record(identity(), &f, &[], &[0; 32]).unwrap()).unwrap();
    assert_eq!(signed.record.cert_ids.iter().map(|c| c.0[0]).collect::<Vec<_>>(), (0..8u8).collect::<Vec<_>>());
}

#[test]
fn a_certificate_names_an_online_key_for_at_most_90_days() {
    let (bytes, id) = cert().clone();
    let c = OnlineKeyCert::decode(&bytes).unwrap();
    assert!(verify(&id_key(), &c.signed_message(), &c.signature.0).is_ok());
    assert_eq!((c.site_id.0, c.sig_alg, c.online_key.0.to_vec(), c.not_before, c.not_after), (kdf::site_id(NAME), 3, online().public.clone(), T0 - 86_400, T0 + 89 * 86_400));
    assert_eq!((cert_id(&bytes), c.cert_id()), (Ok(id), id));
    assert!(cert_id(&bytes[1..]).is_err());
    let day = 86_400;
    // That one runs for 90 days exactly. One second more is refused, and so is a span of
    // nothing, or backwards.
    assert_eq!(sign_certificate(identity(), NAME, online(), T0, T0 + 90 * day + 1, &[0; 32]).err(), Some(Refused::CertSpan));
    assert_eq!(sign_certificate(identity(), NAME, online(), T0, T0, &[0; 32]).err(), Some(Refused::CertSpan));
    assert_eq!(sign_certificate(identity(), NAME, online(), T0, T0 - 1, &[0; 32]).err(), Some(Refused::CertSpan));
    // "It names `sig_alg` 2 or 3": an identity key is not an online key.
    assert_eq!(sign_certificate(identity(), NAME, other_identity(), T0, T0 + 1, &[0; 32]).err(), Some(Refused::Input("not an online key")));
    // It is the algorithm that makes an online key, and not the length of the public half.
    let mut odd = online().clone();
    odd.sig_alg = 1;
    assert_eq!(sign_certificate(identity(), NAME, &odd, T0, T0 + 1, &[0; 32]).err(), Some(Refused::Input("not an online key")));
    assert_eq!(sign_certificate(identity(), "example.com:443", online(), T0, T0 + 1, &[0; 32]).err(), Some(Refused::Name));
}

#[test]
fn a_grant_names_one_account_at_one_centre_until_a_time() {
    let bytes = sign_grant(identity(), NAME, 7, [3; 16], T0, T0 + 1, &[4; 32]).unwrap();
    let g = OperatorGrant::decode(&bytes).unwrap();
    assert!(verify(&id_key(), &g.signed_message(), &g.signature.0).is_ok());
    assert_eq!((g.site_id.0, g.centre_id, g.account_id.0, g.issued_at, g.not_after), (kdf::site_id(NAME), 7, [3; 16], T0, T0 + 1));
    assert_eq!(sign_grant(identity(), NAME, 7, [3; 16], T0, T0, &[4; 32]).err(), Some(Refused::Input("a grant that ends before it begins")));
    assert_eq!(sign_grant(identity(), "", 7, [3; 16], T0, T0 + 1, &[4; 32]).err(), Some(Refused::Name));
}

#[test]
fn a_withdrawal_names_the_announcement_it_objects_to() {
    let bytes = sign_withdrawal(identity(), NAME, [6; 32], T0 + 7 * 86_400, &[4; 32]).unwrap();
    let w = Withdrawal::decode(&bytes).unwrap();
    assert!(verify(&id_key(), &w.signed_message(), &w.signature.0).is_ok());
    assert_eq!((w.site_id.0, w.identity.0, w.pending.0, w.pending_from), (kdf::site_id(NAME), id_key(), [6; 32], T0 + 7 * 86_400));
    // 12.10: "A withdrawal that names zero matches nothing."
    assert_eq!(sign_withdrawal(identity(), NAME, [0; 32], T0, &[4; 32]).err(), Some(Refused::Input("a withdrawal names an announcement")));
    let mut one = [0u8; 32];
    one[31] = 1;
    assert!(sign_withdrawal(identity(), NAME, one, T0, &[4; 32]).is_ok());
    assert_eq!(sign_withdrawal(identity(), "EXAMPLE.com", [6; 32], T0, &[4; 32]).err(), Some(Refused::Name));
    // For the witnesses: the same statement, with the centre it is about.
    let ww = WitnessWithdrawal::decode(&for_witness(9, &bytes).unwrap()).unwrap();
    assert_eq!((ww.centre_id, ww.withdrawal), (9, w));
    assert!(for_witness(9, &bytes[..bytes.len() - 1]).is_err());
}

#[test]
fn an_announcement_is_the_record_with_no_certificates_and_purpose_2() {
    let signed = signed_record(3);
    let reg = SiteRegistration::decode(&announcement(&signed).unwrap()).unwrap();
    let mut want = SignedRecord::decode(&signed).unwrap();
    assert_eq!(want.certificates.len(), 1);
    want.certificates.clear();
    assert_eq!((reg.purpose, reg.signed), (2, want));
    assert!(announcement(&signed[1..]).is_err());
}

#[test]
fn a_signature_is_hedged_with_the_random_bytes_given() {
    let a = sign_grant(identity(), NAME, 7, [3; 16], T0, T0 + 1, &[4; 32]).unwrap();
    let b = sign_grant(identity(), NAME, 7, [3; 16], T0, T0 + 1, &[4; 32]).unwrap();
    let c = sign_grant(identity(), NAME, 7, [3; 16], T0, T0 + 1, &[5; 32]).unwrap();
    assert!(a == b && a != c);
    let g = OperatorGrant::decode(&c).unwrap();
    assert!(verify(&id_key(), &g.signed_message(), &g.signature.0).is_ok());
}

#[test]
fn the_online_machine_never_holds_the_identity_key() {
    // A site that has taken its record and its online key, and paired.
    let mut w = world(1);
    keep(w.site.take_record(&signed_record(2), T0).unwrap());
    keep(w.site.install_online_key(&cert().0, online().secret(), T0).unwrap());
    w.pair();
    let stored = w.site.to_bytes();
    let has = |needle: &[u8]| stored.windows(needle.len()).any(|x| x == needle);
    // The public half is there, and the online key's secret is there. No part of the identity
    // key's secret half is: neither its seed nor its PRF key (FIPS 205: the first two of the
    // four parts of a private key).
    let secret = identity().secret();
    assert_eq!(secret.len(), 128);
    assert!(has(&id_key()) && has(&online().secret()[..32]));
    assert!(!has(&secret[..32]) && !has(&secret[32..64]));
    assert!(Site::from_bytes(&stored).is_ok());
}

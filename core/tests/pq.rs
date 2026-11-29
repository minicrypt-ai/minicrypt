//! Sections 5.5 and 5.6 of Draft 0.8 executed: SLH-DSA with the context string `MC1`, and the
//! hybrid exchange of X25519 and ML-KEM-768. Neither Python model has these.
//!
//! Both are checked against a second implementation. The key exchange is compared with
//! `model/kex_vectors.json`, from OpenSSL through the Python `cryptography` package. The
//! signatures are compared with `model/sig_vectors.json`, from the `openssl` command: the same
//! key pair from the same seed, and the same signature byte for byte, deterministic and hedged.
//! Also checked for the signatures: the sizes of section 5.5, that signing and verifying agree,
//! and that the context string separates them from others.

use minicrypt_core::kdf::{self, PairContext};
use minicrypt_core::pq;
use minicrypt_core::prim::{self, h, Z12};
use minicrypt_core::structs::*;
use minicrypt_core::wire::{from_hex, sig_len, sig_pk_len, Blob, Bytes};
use minicrypt_core::Error;
use serde_json::Value;
use std::time::Instant;

fn fill<const N: usize>(tag: &str) -> [u8; N] {
    let mut out = [0u8; N];
    for (i, chunk) in out.chunks_mut(64).enumerate() {
        let block = h(&[tag.as_bytes(), &[i as u8]].concat());
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
    out
}

fn keypair(sig_alg: u8) -> (Vec<u8>, Vec<u8>) {
    let seed: Vec<u8> = if sig_alg == 1 { fill::<96>("seed").to_vec() } else { fill::<48>("seed").to_vec() };
    let (sk, pk) = pq::sig_keygen(sig_alg, &seed).unwrap();
    (sk.to_vec(), pk)
}

/// The sizes in the table of section 5.5, from the implementation and not from memory.
#[test]
fn signature_and_key_sizes_are_those_of_5_5() {
    for (sig_alg, pk_len, sig_len_) in [(1u8, 64, 29_792), (2, 32, 7_856), (3, 32, 17_088)] {
        let (sk, pk) = keypair(sig_alg);
        let t = Instant::now();
        let sig = pq::sign(sig_alg, &sk, b"message", None).unwrap();
        let signing = t.elapsed();
        let t = Instant::now();
        pq::verify(sig_alg, &pk, b"message", &sig).unwrap();
        println!("sig_alg {sig_alg}: sign and self-verify {signing:?}, verify {:?} (this build, this machine)", t.elapsed());
        assert_eq!((pk.len(), sig.len()), (pk_len, sig_len_), "sig_alg {sig_alg}");
        assert_eq!((sig_pk_len(sig_alg).unwrap(), sig_len(sig_alg).unwrap()), (pk_len, sig_len_));
    }
}

#[test]
fn signatures_verify_only_for_their_message_key_and_context() {
    use slh_dsa::{Sha2_128f, SigningKey};
    let sig_alg = 3; // the fast set, so the test is quick
    let (sk, pk) = keypair(sig_alg);
    let sig = pq::sign(sig_alg, &sk, b"message", None).unwrap();
    assert!(pq::verify(sig_alg, &pk, b"message", &sig).is_ok());
    assert_eq!(pq::verify(sig_alg, &pk, b"massage", &sig), Err(Error::Signature));
    let mut bad = sig.clone();
    bad[100] ^= 1;
    assert_eq!(pq::verify(sig_alg, &pk, b"message", &bad), Err(Error::Signature));
    assert_eq!(pq::verify(sig_alg, &pk, b"message", &sig[..sig.len() - 1]), Err(Error::Signature));
    assert_eq!(pq::verify(2, &pk, b"message", &sig), Err(Error::Signature), "read as another parameter set");
    let (_, other_pk) = pq::sig_keygen(sig_alg, &fill::<48>("another")).unwrap();
    assert_eq!(pq::verify(sig_alg, &other_pk, b"message", &sig), Err(Error::Signature));

    // The same key signing the same message under another context, or none, does not verify here.
    let key = SigningKey::<Sha2_128f>::try_from(&sk[..]).unwrap();
    for ctx in [&b""[..], b"MC2", b"\x03MC1"] {
        let foreign = key.try_sign_with_context(b"message", ctx, None).unwrap().to_vec();
        assert_eq!(pq::verify(sig_alg, &pk, b"message", &foreign), Err(Error::Signature), "context {ctx:?}");
    }
    // deterministic without added randomness, different with it
    assert_eq!(pq::sign(sig_alg, &sk, b"message", None).unwrap(), sig);
    let hedged = pq::sign(sig_alg, &sk, b"message", Some(&[7u8; 16])).unwrap();
    assert_ne!(hedged, sig);
    assert!(pq::verify(sig_alg, &pk, b"message", &hedged).is_ok());
    // wrong seed lengths and unknown algorithms
    assert!(pq::sig_keygen(1, &[0; 48]).is_err() && pq::sig_keygen(2, &[0; 96]).is_err() && pq::sig_keygen(4, &[0; 48]).is_err());
    assert!(pq::sign(0, &sk, b"m", None).is_err() && pq::verify(4, &pk, b"m", &sig).is_err());
}

#[test]
fn hybrid_exchange_agrees_and_has_the_sizes_of_5_6() {
    let dev = pq::device_start(fill("dx"), fill("kem"));
    assert_eq!(dev.share.len(), 32 + 1184);
    let (site_share, site) = pq::site_respond(&dev.share, fill("sx"), fill("m")).unwrap();
    assert_eq!(site_share.len(), 32 + 1088);
    let out = pq::device_finish(&dev, &site_share).unwrap();
    assert_eq!((&*out.y_x, &*out.y_m), (&*site.y_x, &*site.y_m));
    assert_ne!(*out.y_x, *out.y_m);

    // a share altered in either half gives the two sides different outputs
    for i in [0, 40] {
        let mut altered = site_share.clone();
        altered[i] ^= 1;
        let got = pq::device_finish(&dev, &altered).unwrap();
        assert!(*got.y_x != *site.y_x || *got.y_m != *site.y_m, "byte {i}");
    }
}

#[test]
fn hybrid_exchange_refuses_what_5_6_says_to_refuse() {
    let dev = pq::device_start(fill("dx"), fill("kem"));
    let ok = |share: &[u8]| pq::site_respond(share, fill("sx"), fill("m")).map(|_| ());
    assert!(ok(&dev.share).is_ok());

    // FIPS 203 section 7.2, the modulus check: a coefficient of 4095 is not below q = 3329
    let mut bad = dev.share.clone();
    bad[32] = 0xFF;
    bad[33] |= 0x0F;
    assert_eq!(ok(&bad), Err(Error::Kex), "an encapsulation key with a coefficient out of range");
    assert_eq!(ok(&dev.share[..1215]), Err(Error::Kex), "a short share");
    let mut long = dev.share.clone();
    long.push(0);
    assert_eq!(ok(&long), Err(Error::Kex), "a long share");

    // an all-zero X25519 output: the peer sent a point of small order
    let mut zero_point = dev.share.clone();
    zero_point[..32].fill(0);
    assert_eq!(ok(&zero_point), Err(Error::Kex), "an all-zero X25519 public key at the site");
    let (mut site_share, _) = pq::site_respond(&dev.share, fill("sx"), fill("m")).unwrap();
    site_share[..32].fill(0);
    assert!(matches!(pq::device_finish(&dev, &site_share), Err(Error::Kex)), "the same at the device");
    assert!(matches!(pq::device_finish(&dev, &site_share[..1119]), Err(Error::Kex)), "a short site share");
}

#[test]
fn hybrid_exchange_matches_a_second_implementation() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../model/kex_vectors.json"))
        .expect("run `python3 kex_vectors.py` in model/ first");
    let doc: Value = serde_json::from_str(&text).unwrap();
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() >= 4);
    for c in cases {
        let b = |k: &str| from_hex(c[k].as_str().unwrap()).unwrap();
        let dev = pq::device_start(b("device_x_secret").try_into().unwrap(), b("device_kem_seed").try_into().unwrap());
        assert_eq!(dev.share, b("device_share"), "the device's share from the same secrets");
        let out = pq::device_finish(&dev, &b("site_share")).unwrap();
        assert_eq!(out.y_x.to_vec(), b("y_x"));
        assert_eq!(out.y_m.to_vec(), b("y_m"));
        // and in the other direction: our encapsulation to their key is one they could open,
        // which shows here as our own decapsulation agreeing
        let (site_share, site) = pq::site_respond(&b("device_share"), b("site_x_secret").try_into().unwrap(), fill("m")).unwrap();
        assert_eq!(site_share[..32], b("site_share")[..32], "the site's X25519 public key from the same secret");
        assert_eq!(site.y_x.to_vec(), b("y_x"));
        assert_eq!(*pq::device_finish(&dev, &site_share).unwrap().y_m, *site.y_m);
    }
}

/// 5.5 against OpenSSL: the key pair a seed gives, and the signature a key, a message, the
/// context string `MC1` and given randomness give. FIPS 205 fixes all of them, so two
/// implementations that follow it produce the same bytes. A signature OpenSSL made under
/// another context string, or under none, is refused.
#[test]
fn signatures_match_a_second_implementation() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../model/sig_vectors.json"))
        .expect("run `python3 sig_vectors.py` in model/ first");
    let doc: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(from_hex(doc["context"].as_str().unwrap()).unwrap(), pq::SIG_CONTEXT);
    let hex = |v: &Value| from_hex(v.as_str().unwrap()).unwrap();
    let (mut matched, mut refused, mut seen) = (0, 0, Vec::new());
    for c in doc["cases"].as_array().unwrap() {
        let sig_alg = c["sig_alg"].as_u64().unwrap() as u8;
        seen.push(sig_alg);
        let (sk, pk) = pq::sig_keygen(sig_alg, &hex(&c["seed"])).unwrap();
        assert_eq!(sk.to_vec(), hex(&c["signing_key"]), "sig_alg {sig_alg}: the signing key from the same seed");
        assert_eq!(pk, hex(&c["public_key"]), "sig_alg {sig_alg}: the public key from the same seed");
        for s in c["signatures"].as_array().unwrap() {
            let (msg, theirs) = (hex(&s["message"]), hex(&s["signature"]));
            let opt_rand = s["opt_rand"].as_str().map(|r| from_hex(r).unwrap());
            assert_eq!(opt_rand.is_some(), s["variant"] == "hedged");
            let ours = pq::sign(sig_alg, &sk, &msg, opt_rand.as_deref()).unwrap();
            assert!(ours == theirs, "sig_alg {sig_alg}, {}: the two signatures differ", s["variant"]);
            // their public key and their signature, with nothing of ours between them
            pq::verify(sig_alg, &hex(&c["public_key"]), &msg, &theirs).unwrap();
            matched += 1;
        }
        for s in c["refused"].as_array().unwrap() {
            let (msg, sig) = (hex(&s["message"]), hex(&s["signature"]));
            assert_eq!(sig.len(), sig_len(sig_alg).unwrap());
            assert_eq!(pq::verify(sig_alg, &pk, &msg, &sig), Err(Error::Signature), "{}", s["why"]);
            refused += 1;
        }
    }
    seen.sort();
    assert_eq!(seen, [1, 2, 3], "one key pair for each sig_alg");
    assert_eq!((matched, refused), (6, 2), "a deterministic and a hedged signature for each, and two to refuse");
    println!("{matched} signatures and 3 key pairs equal to OpenSSL's, byte for byte, and {refused} refused");
}

/// 5.5: signers use the hedged variant, with randomness the caller supplies. Randomness of
/// another length is refused. The deterministic variant is for vectors.
#[test]
fn hedged_signing_takes_n_bytes_of_randomness() {
    for (sig_alg, n) in [(1u8, 32usize), (2, 16), (3, 16)] {
        let (sk, pk) = keypair(sig_alg);
        for wrong in [0, n - 1, n + 1, 48 - n] {
            assert_eq!(pq::sign(sig_alg, &sk, b"m", Some(&vec![7u8; wrong])), Err(Error::Signature), "sig_alg {sig_alg}, {wrong} bytes");
        }
        if sig_alg == 3 {
            let (one, two) = (pq::sign(sig_alg, &sk, b"m", Some(&vec![1u8; n])).unwrap(), pq::sign(sig_alg, &sk, b"m", Some(&vec![2u8; n])).unwrap());
            assert_ne!(one, two, "fresh randomness, another signature");
            assert!(pq::verify(sig_alg, &pk, b"m", &one).is_ok() && pq::verify(sig_alg, &pk, b"m", &two).is_ok());
        }
    }
}

/// 6.10 and 12.5: a `SiteComponentRequest` signed by an online key. 7,937 bytes with `sig_alg`
/// 2 and 17,169 with `sig_alg` 3.
#[test]
fn site_component_request_with_a_real_signature() {
    for (sig_alg, size) in [(3u8, 17_169usize), (2, 7_937)] {
        let (online_sk, online_pk) = keypair(sig_alg);
        let mut request = SiteComponentRequest {
            centre_id: 1,
            site_id: Bytes(fill("site")),
            cert_id: Bytes(fill("cert")),
            nonce: Bytes(fill("nonce")),
            sent_at: 1_800_000_000,
            sig_alg,
            signature: Blob(vec![]),
        };
        let message = kdf::site_comp_message(&request.before_signature());
        request.signature = Blob(pq::sign(sig_alg, &online_sk, &message, Some(&fill::<16>("hedge"))).unwrap());
        let bytes = request.encode().unwrap();
        assert_eq!(bytes.len(), size, "sig_alg {sig_alg}");

        let got = SiteComponentRequest::decode(&bytes).unwrap();
        pq::verify(got.sig_alg, &online_pk, &kdf::site_comp_message(&got.before_signature()), &got.signature.0).unwrap();
        // the signature covers the time and the nonce, under a label of its own (5.5)
        let later = SiteComponentRequest { sent_at: got.sent_at + 1, ..got.clone() };
        assert_eq!(pq::verify(sig_alg, &online_pk, &kdf::site_comp_message(&later.before_signature()), &later.signature.0), Err(Error::Signature));
        assert_eq!(pq::verify(sig_alg, &online_pk, &got.before_signature(), &got.signature.0), Err(Error::Signature), "the same bytes without the label");
        assert_eq!(pq::verify(sig_alg, &online_pk, &kdf::fc_sig_message(&got.before_signature(), b""), &got.signature.0), Err(Error::Signature));
    }
}

fn claim(level: u8) -> LegClaim {
    LegClaim { level, lineages: 1, kex_alts: 0b10 }
}

/// Section 7.5 in hybrid mode, in the structures of 12.7 and with a real signature, at the
/// points where the key exchange and the signature meet the rest: the device checks the
/// signature before it uses the site's share. Then the refresh of 8.4 for the same pairing.
#[test]
fn hybrid_first_contact_with_a_real_signature() {
    let (site_id, bind, identity_hash): ([u8; 16], [u8; 32], [u8; 32]) = (fill("site"), fill("bind"), fill("idh"));
    let ticket = Ticket { centre_id: 1, site_id: Bytes(site_id), g: 1, e: 500_000, ticket_id: Bytes(fill("tid")), sealed: Bytes(fill("ticket sealed")) };
    let contribution: [u8; 32] = fill("k_c");
    let new_pairing = FcInner { profile: 2, min_centres: 1, tolerance: 0, min_assurance: 1, max_age_days: 0, refresh_of: Bytes([0; 16]), base: 0, ar_hash: Bytes([0; 32]) };

    // device: a new pairing in hybrid mode is mode 1, hybrid_flag 1, kex_bit 1, with a share
    let dev = pq::device_start(fill("dx"), fill("kem"));
    let mut fc = FirstContact {
        site_id: Bytes(site_id),
        bind: Bytes(bind),
        profile: 2,
        mode: mode::HYBRID,
        hybrid_flag: 1,
        kex_bit: KEX_HYBRID,
        tickets: vec![ticket.clone()],
        device_nonce: Bytes(fill("dn")),
        device_share: Some(Blob(dev.share.clone())),
        sealed: Bytes([0; 78]),
    };
    let context = |fc: &FirstContact| {
        PairContext { site_id: &site_id, bind: &bind, profile: fc.profile, mode: fc.mode, identity_hash: &identity_hash, centre_ids: &fc.centre_ids(), tickets: &fc.tickets_bytes(), hybrid_flag: fc.hybrid_flag, kex_bit: fc.kex_bit }.bytes()
    };
    let ctx = context(&fc);
    let k_c = kdf::k_c(&ctx, &[(1, &contribution)]).unwrap();
    fc.sealed = Bytes(prim::seal(&kdf::k_fc_req(&k_c), &Z12, &fc.head(), &new_pairing.encode().unwrap()).try_into().unwrap());
    let request = fc.encode().unwrap();
    assert_eq!((fc.head().len(), request.len()), (91 + 156 + 1_216, 91 + 156 + 1_216 + 78));
    let record = |pairing_id: [u8; 16], fc: &FirstContact| {
        AssuranceRecord {
            pairing_id: Bytes(pairing_id),
            profile: 2,
            mode: fc.mode,
            tolerance: 0,
            min_centres: 1,
            min_assurance: 1,
            max_age_days: 0,
            identity_hash: Bytes(identity_hash),
            established_at: 1_800_000_000,
            hybrid_flag: fc.hybrid_flag,
            kex_bit: fc.kex_bit,
            legs: vec![ArLeg { centre_id: 1, g: 1, e: 500_000, e_eff: 499_998, device_claim: claim(1), site_claim: claim(1) }],
        }
        .encode()
        .unwrap()
    };

    // 12.7: with one ticket and a share the response is 18,455 bytes with sig_alg 3, the
    // default for online keys, and 9,223 with sig_alg 2
    for (sig_alg, size) in [(3u8, 18_455usize), (2, 9_223)] {
        let (online_sk, online_pk) = keypair(sig_alg);

        // site
        let got_fc = FirstContact::decode(&request).unwrap();
        let ctx_site = context(&got_fc);
        let k_c_site = kdf::k_c(&ctx_site, &[(1, &contribution)]).unwrap();
        let inner = FcInner::decode(&prim::open(&kdf::k_fc_req(&k_c_site), &Z12, &got_fc.head(), &got_fc.sealed.0).unwrap()).unwrap();
        assert_eq!(inner.profile, got_fc.profile, "7.5, step 6: the sealed profile is the profile in the head");
        let device_share = &got_fc.device_share.as_ref().unwrap().0;
        let (site_share, site) = pq::site_respond(device_share, fill("sx"), fill("m")).unwrap();
        let k_0_site = kdf::k_0_hybrid(&ctx_site, device_share, &site_share, &bind, &k_c_site, &site.y_x, &site.y_m).unwrap();
        let pairing_id: [u8; 16] = fill("pid");
        let ar = record(pairing_id, &got_fc);
        assert_eq!(ar.len(), 72 + 22);
        let mut resp = FirstContactResponse {
            pairing_id: Bytes(pairing_id),
            site_nonce: Bytes(fill("sn")),
            fc_hash: Bytes(h(&request)),
            cert_id: Bytes(fill("cert")),
            site_share: Some(Blob(site_share)),
            sealed_ar: Blob(vec![]),
            sig_alg,
            signature: Blob(vec![]),
        };
        resp.sealed_ar = Blob(prim::seal(&kdf::k_fc_resp(&k_0_site), &Z12, &resp.head(), &ar));
        assert_eq!(resp.sealed_ar.0.len(), 88 + 22);
        // 5.5: the hedged variant
        resp.signature = Blob(pq::sign(sig_alg, &online_sk, &kdf::fc_sig_message(&resp.head(), &ar), Some(&fill::<16>("hedge"))).unwrap());
        let bytes = resp.encode().unwrap();
        assert_eq!(resp.head().len(), 134 + SITE_SHARE_LEN);
        assert_eq!(bytes.len(), size, "sig_alg {sig_alg}");

        // device: the request hash, then the signature over the head and the record it expects,
        // and only then the key exchange. It knows that it asked for a share (12.1).
        let got = FirstContactResponse::decode(&bytes, fc.hybrid_flag == 1).unwrap();
        assert_eq!(got.fc_hash.0, h(&request));
        let ar = record(got.pairing_id.0, &fc);
        pq::verify(got.sig_alg, &online_pk, &kdf::fc_sig_message(&got.head(), &ar), &got.signature.0).unwrap();
        let share = got.site_share.as_ref().unwrap();
        let out = pq::device_finish(&dev, &share.0).unwrap();
        let k_0_dev = kdf::k_0_hybrid(&ctx, &dev.share, &share.0, &bind, &k_c, &out.y_x, &out.y_m).unwrap();
        assert_eq!(*k_0_dev, *k_0_site);
        assert_eq!(&prim::open(&kdf::k_fc_resp(&k_0_dev), &Z12, &got.head(), &got.sealed_ar.0).unwrap()[..], &ar[..]);
        assert_ne!(*k_0_dev, *k_c, "the pair root is not the contribution root in hybrid mode");

        // a centre that swaps the site's share: the signature fails before the share is used
        let mut swapped = got.clone();
        swapped.site_share.as_mut().unwrap().0[5] ^= 1;
        assert_eq!(pq::verify(sig_alg, &online_pk, &kdf::fc_sig_message(&swapped.head(), &ar), &swapped.signature.0), Err(Error::Signature));
        // a response made for another request: the hash under the signature is not this request's
        let mut other = got.clone();
        other.fc_hash = Bytes(h(b"another request"));
        assert_eq!(pq::verify(sig_alg, &online_pk, &kdf::fc_sig_message(&other.head(), &ar), &other.signature.0), Err(Error::Signature));
        // a different record at the device: the signature fails, as section 7.7 says
        assert_eq!(pq::verify(sig_alg, &online_pk, &kdf::fc_sig_message(&got.head(), &ar[..93]), &got.signature.0), Err(Error::Signature));
    }

    // ---- 8.4: a refresh of this pairing has no hybrid input, and names the mode the pairing
    // was made in, which is hybrid: mode 1, hybrid_flag 0, kex_bit 255, no share.
    let pairing_id: [u8; 16] = fill("pid");
    let mut refresh = FirstContact { hybrid_flag: 0, kex_bit: NO_KEX, device_share: None, device_nonce: Bytes(fill("dn2")), ..fc.clone() };
    assert_eq!(refresh.mode, mode::HYBRID);
    let ar2 = record(pairing_id, &refresh);
    let decoded = AssuranceRecord::decode(&ar2).unwrap();
    assert_eq!((decoded.mode, decoded.hybrid_flag, decoded.kex_bit), (mode::HYBRID, 0, NO_KEX), "9.4: a refresh record");
    let inner = FcInner { refresh_of: Bytes(pairing_id), base: 1, ar_hash: Bytes(kdf::half_hash(&ar2)), ..new_pairing };
    let ctx2 = context(&refresh);
    assert_ne!(ctx2, ctx, "the context of a refresh differs from the first contact's in hybrid_flag and kex_bit");
    let k_c2 = kdf::k_c(&ctx2, &[(1, &contribution)]).unwrap();
    refresh.sealed = Bytes(prim::seal(&kdf::k_fc_req(&k_c2), &Z12, &refresh.head(), &inner.encode().unwrap()).try_into().unwrap());
    let content = RecordContent::Refresh(Box::new(refresh.clone())).encode().unwrap();
    assert_eq!(content.len(), 1 + 91 + 156 + 78);
    let RecordContent::Refresh(got) = RecordContent::decode(&content).unwrap() else { panic!() };
    assert_eq!((got.mode, got.hybrid_flag, got.kex_bit, got.device_share.is_none()), (mode::HYBRID, 0, NO_KEX, true));
    let pk: [u8; 32] = fill("the pair key at generation 1");
    assert!(kdf::refresh(&pairing_id, 2, &got.encode().unwrap(), &ar2, &pk, &kdf::refresh_root(&k_c2)).is_ok());
    // a refresh that carried the share again is refused by the decoder of the record
    assert!(RecordContent::Refresh(Box::new(fc.clone())).encode().is_err());
}

//! Signing and verification time for the three parameter sets of section 5.5, and the hybrid
//! key exchange of 5.6. Run alone, in a release build:
//!
//!     cargo run --release --features pq --example sigbench
//!
//! One thread, wall-clock time, median of the runs. The signing figure excludes the
//! self-verification that `pq::sign` performs, which is reported as the verify figure.
//!
//! Signing is the hedged variant, which section 5.5 of Draft 0.8 requires of signers. The added
//! randomness here is a counter, not random: this measures time and protects nothing.

use minicrypt_core::pq;
use slh_dsa::{ParameterSet, Sha2_128f, Sha2_128s, Sha2_256s, SigningKey, VerifyingKey};
use std::time::{Duration, Instant};

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[v.len() / 2]
}

fn bench<P: ParameterSet>(name: &str, sig_alg: u8, seed_len: usize, runs: usize) {
    let seed: Vec<u8> = (0..seed_len as u8).collect();
    let t = Instant::now();
    let (sk, _) = pq::sig_keygen(sig_alg, &seed).unwrap();
    let keygen = t.elapsed();
    let key = SigningKey::<P>::try_from(&sk[..]).unwrap();
    let vk: &VerifyingKey<P> = key.as_ref();
    let (mut sign, mut verify, mut len) = (vec![], vec![], 0);
    for i in 0..runs {
        let msg = [b"first-contact response ".as_slice(), &[i as u8; 200]].concat();
        let opt_rand = vec![i as u8; seed_len / 3]; // n bytes: 32 for sig_alg 1, 16 for 2 and 3
        let t = Instant::now();
        let sig = key.try_sign_with_context(&msg, pq::SIG_CONTEXT, Some(&opt_rand)).unwrap();
        sign.push(t.elapsed());
        let t = Instant::now();
        vk.try_verify_with_context(&msg, pq::SIG_CONTEXT, &sig).unwrap();
        verify.push(t.elapsed());
        len = sig.to_vec().len();
    }
    println!("| {sig_alg} | {name} | {len} | {keygen:.1?} | {:.1?} | {:.2?} |", median(sign), median(verify));
}

fn main() {
    println!("| sig_alg | set | signature bytes | keygen | sign | verify |");
    println!("| --- | --- | --- | --- | --- | --- |");
    bench::<Sha2_256s>("SLH-DSA-SHA2-256s", 1, 96, 5); // identity keys and roots
    bench::<Sha2_128s>("SLH-DSA-SHA2-128s", 2, 48, 7); // introducers, by default
    bench::<Sha2_128f>("SLH-DSA-SHA2-128f", 3, 48, 21); // online keys, by default

    let (mut start, mut respond, mut finish) = (vec![], vec![], vec![]);
    for i in 0..200u8 {
        let t = Instant::now();
        let dev = pq::device_start([i; 32], [i ^ 0x55; 64]);
        start.push(t.elapsed());
        let t = Instant::now();
        let (share, _) = pq::site_respond(&dev.share, [i ^ 0xAA; 32], [i ^ 0x33; 32]).unwrap();
        respond.push(t.elapsed());
        let t = Instant::now();
        pq::device_finish(&dev, &share).unwrap();
        finish.push(t.elapsed());
    }
    println!();
    println!("hybrid exchange: device share {:.1?}, site response {:.1?}, device finish {:.1?}", median(start), median(respond), median(finish));
}

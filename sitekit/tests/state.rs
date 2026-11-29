//! What survives a crash. The state reads back as it was written at every point of a site's
//! life, a store comes with every change and with nothing else, and a crash on either side of
//! a store leaves a site that goes on.

mod common;

use common::*;
use minicrypt_core::structs::RecordContent;
use minicrypt_core::wire::Blob;
use minicrypt_sitekit::{inspect, Refused, Sessions, Site, Step};

/// Checks a step against the site it came from: a store is the whole new state, and no store
/// means nothing changed. Then restarts the site from what is stored.
fn checked<T>(w: &mut World, stored: &mut Vec<u8>, step: Step<T>) -> T {
    match &step.store {
        Some(bytes) => {
            assert!(*bytes == w.site.to_bytes(), "the store is not the state");
            *stored = bytes.clone();
        }
        None => assert!(w.site.to_bytes() == *stored, "the state changed and nothing was stored"),
    }
    // A crash here: the site comes back from what was stored, byte for byte the same.
    w.site = Site::from_bytes(stored).expect("the stored state reads back");
    assert!(w.site.to_bytes() == *stored);
    step.out
}

#[test]
fn every_change_comes_with_a_store_and_reads_back() {
    let mut w = bare(2);
    let mut stored = w.site.to_bytes();
    // A component over TLS: the request, the reply, a request to activate, its response.
    let request = { let s = w.site.component_request(1, w.now, w.rng.bytes(), w.rng.bytes()).unwrap(); checked(&mut w, &mut stored, s) };
    let reply = w.centres[0].issue_tls(&request, 1, &online().public).unwrap();
    // A second request, built later: each is stored with its own time.
    { let s = w.site.component_request(1, w.now + 7, w.rng.bytes(), w.rng.bytes()).unwrap(); checked(&mut w, &mut stored, s) };
    assert_eq!(w.site.legs()[0].asked, vec![w.now, w.now + 7]);
    { let s = w.site.component_reply(1, &request, &reply, 1, w.now).unwrap(); checked(&mut w, &mut stored, s).unwrap() };
    assert_eq!(w.site.legs()[0].asked, vec![w.now + 7]);
    let request = { let s = w.site.activate_begin(1, w.now, w.rng.bytes()).unwrap(); checked(&mut w, &mut stored, s) };
    let response = w.centres[0].activate(&request).unwrap();
    { let s = w.site.activate_finish(1, &response, w.now).unwrap(); checked(&mut w, &mut stored, s) };
    // A second generation, scheduled: `m` and `sk` are in the state until it takes effect.
    let c = w.centres[0].issue_relay();
    { let s = w.site.component_relayed(1, &c, w.now).unwrap(); checked(&mut w, &mut stored, s) };
    let request = { let s = w.site.activate_begin(1, w.now, w.rng.bytes()).unwrap(); checked(&mut w, &mut stored, s) };
    let response = w.centres[0].activate(&request).unwrap();
    { let s = w.site.activate_finish(1, &response, w.now).unwrap(); checked(&mut w, &mut stored, s) };
    assert!(inspect::scheduled(&w.site, 1).is_some());
    // A pairing, a session, an advance. The clock moves an epoch, and a key of the epoch
    // before is kept.
    let sent = w.contact(&[0], 2, true).build();
    let random = w.random();
    let response = { let s = w.site.first_contact(&sent.bytes, w.now, &random).unwrap(); checked(&mut w, &mut stored, s) };
    let p = sent.finish(&response, &online().public).unwrap();
    let again = { let s = w.site.first_contact(&sent.bytes, w.now, &random).unwrap(); checked(&mut w, &mut stored, s) };
    assert_eq!(again, response);
    let mut ch = w.open(&p).unwrap();
    let record = ch.record(&RecordContent::Advance { base: 0 });
    { let s = w.sessions.record(&mut w.site, &record, w.now).unwrap(); checked(&mut w, &mut stored, s) };
    let record = ch.record(&RecordContent::Data(Blob(vec![1])));
    let step = w.sessions.record(&mut w.site, &record, w.now).unwrap();
    assert!(step.store.is_none());
    checked(&mut w, &mut stored, step);
    w.later(HOUR);
    { let s = w.site.tick(w.now).unwrap(); checked(&mut w, &mut stored, s) };
    assert!(inspect::old_ticket_key(&w.site, 1).is_some());
    { let s = w.site.tick(w.now + 1).unwrap(); assert!(s.store.is_none()); checked(&mut w, &mut stored, s) };
    { let s = w.site.delete_pairing(&p.pairing_id).unwrap(); checked(&mut w, &mut stored, s) };
    { let s = w.site.set_pending_limit(7); checked(&mut w, &mut stored, s) };
}

#[test]
fn state_of_another_version_or_shape_is_refused_and_nothing_panics() {
    let mut w = world(1);
    w.activate(0).unwrap();
    w.paired();
    let bytes = w.site.to_bytes();
    assert!(Site::from_bytes(&bytes).is_ok());
    assert_eq!(&bytes[..5], b"MCSS\x02");
    let mut other = bytes.clone();
    for version in [0, 3, 255] {
        other[4] = version;
        assert_eq!(Site::from_bytes(&other).err(), Some(Refused::Stored("version")));
    }
    other[4] = 2;
    other[0] = b'X';
    assert_eq!(Site::from_bytes(&other).err(), Some(Refused::Stored("not a site's state")));
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(matches!(Site::from_bytes(&longer), Err(Refused::Stored(_))));
    // Cut anywhere, it is refused.
    for n in 0..bytes.len() {
        assert!(matches!(Site::from_bytes(&bytes[..n]), Err(Refused::Stored(_))), "cut at {n}");
    }
    // A count beyond the bytes that follow is refused as a count, before anything is
    // reserved for it.
    let empty = Site::new(NAME, &[1; 64]).unwrap().to_bytes();
    let mut many = empty.clone();
    let at = 5 + 1 + NAME.len() + 64 + 2;
    assert_eq!(many[at..at + 4], [0; 4]);
    many[at..at + 4].copy_from_slice(&100_000u32.to_be_bytes());
    assert_eq!(Site::from_bytes(&many).err(), Some(Refused::Stored("count")));
    assert!(Site::from_bytes(&empty).is_ok());
}

#[test]
fn a_crash_before_the_store_of_an_activation_request_sent_nothing() {
    let mut w = bare(1);
    let c = w.centres[0].issue_relay();
    keep(w.site.component_relayed(1, &c, w.now).unwrap());
    let stored = w.site.to_bytes();
    // The request is built, and the machine stops before the store. Nothing was sent.
    let lost = keep(w.site.activate_begin(1, w.now, [1; 32]).unwrap());
    w.site = Site::from_bytes(&stored).unwrap();
    assert!(w.site.activation_requests(1).is_empty());
    // The site builds its first request again. The centre has seen neither.
    let request = keep(w.site.activate_begin(1, w.now, [2; 32]).unwrap());
    assert_ne!(request, lost);
    let response = w.centres[0].activate(&request).unwrap();
    assert!(w.site.activate_finish(1, &response, w.now).is_ok());
}

#[test]
fn a_crash_after_the_store_of_an_activation_request_resends_it() {
    let mut w = world(1);
    let c = w.centres[0].issue_relay();
    keep(w.site.component_relayed(1, &c, w.now).unwrap());
    let step = w.site.activate_begin(1, w.now, [1; 32]).unwrap();
    let (stored, request) = (step.store.unwrap(), step.out);
    // The centre accepts it. The response is lost with the machine.
    let response = w.centres[0].activate(&request).unwrap();
    w.site = Site::from_bytes(&stored).unwrap();
    // The request is there to send again, and the identical request gets the identical
    // response.
    assert_eq!(w.site.activation_requests(1), vec![request.clone()]);
    assert_eq!(w.centres[0].activate(&request), Some(response.clone()));
    assert!(w.site.activate_finish(1, &response, w.now).is_ok());
}

#[test]
fn a_crash_after_the_store_of_a_first_contact_answers_the_retry_from_the_store() {
    let mut w = world(1);
    let sent = w.contact(&[0], 2, false).build();
    let random = w.random();
    let step = w.site.first_contact(&sent.bytes, w.now, &random).unwrap();
    let (stored, response) = (step.store.unwrap(), step.out);
    // The response never left. The device sends the same bytes again, to a site restarted.
    w.site = Site::from_bytes(&stored).unwrap();
    let other = w.random();
    let again = w.site.first_contact(&sent.bytes, w.now + 5, &other).unwrap();
    assert!(again.store.is_none());
    assert_eq!(again.out, response);
    let p = sent.finish(&again.out, &online().public).unwrap();
    assert_eq!(inspect::pair_key(&w.site, &p.pairing_id), Some(p.pk));
}

#[test]
fn a_crash_before_the_store_of_a_first_contact_made_no_pairing_and_spent_no_ticket() {
    let mut w = world(1);
    let stored = w.site.to_bytes();
    let sent = w.contact(&[0], 2, false).build();
    let random = w.random();
    let lost = keep(w.site.first_contact(&sent.bytes, w.now, &random).unwrap());
    w.site = Site::from_bytes(&stored).unwrap();
    assert!(w.site.pairing_ids().is_empty() && inspect::replay_entries(&w.site).is_empty());
    // The retry is processed as new, and the device finishes on the response it gets.
    let random = w.random();
    let response = keep(w.site.first_contact(&sent.bytes, w.now, &random).unwrap());
    assert_ne!(response, lost);
    let p = sent.finish(&response, &online().public).unwrap();
    assert_eq!(inspect::pair_key(&w.site, &p.pairing_id), Some(p.pk));
}

#[test]
fn a_restart_loses_the_sessions_and_keeps_the_pair_key() {
    let mut w = world(1);
    let (p, mut ch) = w.paired();
    let stored = w.site.to_bytes();
    w.site = Site::from_bytes(&stored).unwrap();
    w.sessions = Sessions::new();
    let record = ch.record(&RecordContent::Data(Blob(vec![1])));
    refuses(&mut w, Refused::Session, |w| w.sessions.record(&mut w.site, &record, w.now));
    // The device opens another under the key it holds.
    let mut ch = w.open(&p).expect("the pair key survived");
    assert!(w.send(&mut ch, &RecordContent::Advance { base: 1 }).is_ok());
}

#[test]
fn a_crash_between_an_advance_and_its_store_leaves_the_generation_the_device_holds() {
    let mut w = world(1);
    let p = w.pair();
    let mut ch = w.open(&p).unwrap();
    let stored = w.site.to_bytes();
    // The advance is processed and the machine stops before the store: no answer left.
    w.send(&mut ch, &RecordContent::Advance { base: 0 }).unwrap();
    w.site = Site::from_bytes(&stored).unwrap();
    w.sessions = Sessions::new();
    // The device heard nothing, so it still holds generation 0, and so does the site.
    assert!(w.open(&p).is_ok());
    assert_eq!(w.open(&p.advanced()).err(), Some(Refused::Sid));
}

#[test]
fn the_readings_at_witnesses_are_stored_and_a_state_written_before_them_is_read() {
    use minicrypt_core::layer5::SiteEntry;
    use minicrypt_core::structs::Wire;
    let mut w = world(1);
    keep(w.site.pin_manifest(&manifest(1, T0 - 5000, [0; 64]).to_bytes_unchecked()).unwrap());
    let before = w.site.to_bytes();
    // Version 2 ends with the readings held: here none, a count of zero.
    assert_eq!((before[4], &before[before.len() - 4..]), (2, &[0u8; 4][..]));
    // Version 1 is the same bytes without them. It is read, with no reading held, and is
    // written back as version 2.
    let mut v1 = before[..before.len() - 4].to_vec();
    v1[4] = 1;
    let read = Site::from_bytes(&v1).expect("a state of version 1 is read");
    assert!(read.to_bytes() == before);
    // Version 1 has nothing after what version 1 wrote, and version 2 does not end early.
    let mut v1_long = before.clone();
    v1_long[4] = 1;
    assert!(matches!(Site::from_bytes(&v1_long), Err(Refused::Stored(_))));
    let mut v2_short = v1.clone();
    v2_short[4] = 2;
    assert!(matches!(Site::from_bytes(&v2_short), Err(Refused::Stored(_))));
    // A reading comes with a store, and reads back.
    let m = manifest(1, T0 - 5000, [0; 64]);
    let e: SiteEntry = entry(w.site.identity_hash(), 0, 0, [0; 16]);
    let l = leaves(&[([0x10; 16], entry([1; 32], 1, 5, [2; 16])), (w.site.site_id(), e), ([0xF0; 16], entry([3; 32], 1, 5, [4; 16]))]);
    let s = snapshot(1, 3, T0 - 100, [0; 64], &l, &m, None);
    let mut stored = before.clone();
    let step = w.site.read_witness(2, 1, &snapshot_message(&s, &m, &[1]), &witness_answer(1, 3, &l, &w.site.site_id())).unwrap();
    assert!(step.store.is_some());
    checked(&mut w, &mut stored, step);
    assert!(stored != before && stored.len() > before.len());
    assert_eq!(w.site.alerts(w.now).iter().filter(|a| matches!(a, minicrypt_sitekit::Alert::WitnessUnread { .. })).count(), 3);
    for n in before.len() - 4..stored.len() {
        assert!(matches!(Site::from_bytes(&stored[..n]), Err(Refused::Stored(_))), "cut at {n}");
    }
}

/// A host of exactly `n` bytes, in labels of at most 63.
fn host_of(n: usize) -> String {
    let mut host = String::new();
    while host.len() < n {
        if !host.is_empty() {
            host.push('.');
        }
        let label = (n - host.len()).min(63);
        host.push_str(&"a".repeat(label));
    }
    assert_eq!(host.len(), n);
    host
}

#[test]
fn a_site_is_made_under_a_canonical_name_and_no_other() {
    let key = [1u8; 64];
    // 6.9: a label of 63 bytes, a host of 253, and a hyphen inside a label.
    let label_63 = format!("{}.example", "a".repeat(63));
    let host_253 = host_of(253);
    let name_255 = format!("{}:1", host_of(253));
    let inside = format!("a{}a.example", "-".repeat(61));
    assert_eq!(name_255.len(), 255);
    let taken = [
        "example.com", "a.b-c.example", "localhost", "xn--bcher-kva.example", "a--b.example", "1a.2b", "example.com:8443", "example.com:1", "example.com:65535", "example.com:444",
        "example.com:442", "10.0.0.1", label_63.as_str(), host_253.as_str(), name_255.as_str(), inside.as_str(),
    ];
    for name in taken {
        let site = Site::new(name, &key).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!((site.name(), site.site_id()), (name, minicrypt_core::kdf::site_id(name)));
    }
    let label_64 = format!("{}.example", "a".repeat(64));
    let last_label_64 = format!("example.{}", "a".repeat(64));
    let host_254 = host_of(254);
    let host_254_port = format!("{}:1", host_of(254));
    // 12.10: a record's name is 1 to 255 bytes. This one is in the form of 6.9.
    let name_256 = format!("{}:10", host_of(253));
    assert!(minicrypt_sitekit::canonical_name(&name_256) && name_256.len() == 256);
    let refused = [
        "",
        // Not lower-case, a trailing dot, an empty label, a character no host has.
        "Example.com",
        "example.com.",
        "example..com",
        ".example.com",
        "exa mple.com",
        "example_1.com",
        "b\u{fc}cher.example",
        "example.com\n",
        // "neither begins nor ends with a hyphen".
        "-example.com",
        "example-.com",
        "example.-com",
        "example.com-",
        "-",
        // "A label is 1 to 63", and a host is "253 bytes at most".
        label_64.as_str(),
        last_label_64.as_str(),
        host_254.as_str(),
        host_254_port.as_str(),
        name_256.as_str(),
        // "`port` is omitted when it is 443."
        "example.com:443",
        // A port that is not a number from 1 to 65535 written the one way.
        "example.com:",
        "example.com:0",
        "example.com:08443",
        "example.com:0443",
        "example.com:65536",
        "example.com:84a3",
        "example.com:+8443",
        "example.com:80:80",
        ":8443",
        // "An IPv6 address does not, and names no service."
        "[::1]:8443",
        "[::1]",
        "::1",
    ];
    for name in refused {
        assert_eq!(Site::new(name, &key).err(), Some(Refused::Name), "{name}");
    }
}

/// `names.txt` is what the key centre's check of 6.9 says of each of some thousands of names
/// (`names.exs` writes it from the centre's own function). The two accept the same names.
#[test]
fn a_site_and_a_centre_take_the_same_names() {
    let (mut taken, mut refused) = (0, 0);
    for line in include_str!("names.txt").lines() {
        let (verdict, hex) = line.split_once(' ').unwrap();
        let bytes: Vec<u8> = (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
        // A name that is not UTF-8 is no `&str`, and the centre refuses it too.
        let mine = std::str::from_utf8(&bytes).is_ok_and(minicrypt_sitekit::canonical_name);
        assert_eq!(mine, verdict == "1", "{:?}", String::from_utf8_lossy(&bytes));
        if mine {
            taken += 1;
        } else {
            refused += 1;
        }
    }
    assert_eq!((taken, refused), (437, 5538));
}

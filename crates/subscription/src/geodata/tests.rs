use super::*;
use penguin_config::schema::rule::Leaf;

// Первые 19 байт geosite.dat R1XON (категория 0X0).
const RECORDED: &[u8] = b"\x0a\x11\x0a\x030X0\x12\x0a\x08\x02\x12\x060x0.st";

fn field(id: u8, value: &[u8]) -> Vec<u8> {
    assert!(value.len() < 128);
    [vec![id << 3 | 2, value.len() as u8], value.to_vec()].concat()
}

fn group(tag: &str, values: &[&[u8]]) -> Vec<u8> {
    let mut entry = field(1, tag.as_bytes());
    for data in values {
        entry.extend(field(2, data));
    }
    field(1, &entry)
}

#[test]
fn selects_only_requested_groups_and_preserves_domain_types() {
    let mixed = group(
        "MIXED",
        &[
            b"\x12\x03ads",
            b"\x08\x01\x12\x03^a$",
            b"\x08\x02\x12\x03b.c",
            b"\x08\x03\x12\x03x.y",
        ],
    );
    let file = [RECORDED, &mixed, &group("skip", &[b"malformed"])].concat();
    let mut found = site_sets(&file, &["0x0", "MixED"]).unwrap();
    assert_eq!(found.len(), 2);
    assert_eq!(
        found.remove("0x0"),
        Some(Condition::Leaf(Leaf::DomainSuffix(vec!["0x0.st".into()])))
    );
    assert_eq!(
        found.remove("MixED"),
        Some(Condition::Any {
            any: vec![
                Condition::Leaf(Leaf::DomainKeyword(vec!["ads".into()])),
                Condition::Leaf(Leaf::DomainRegex(vec!["^a$".into()])),
                Condition::Leaf(Leaf::DomainSuffix(vec!["b.c".into()])),
                Condition::Leaf(Leaf::Domain(vec!["x.y".into()])),
            ]
        })
    );
    assert_eq!(sites(&file, "none"), Err(GeoError::Missing));
    assert_eq!(site_sets(&file, &["0x0", "none"]), Err(GeoError::Missing));
}

#[test]
fn reads_ipv4_ipv6_and_default_prefix() {
    let file = group(
        "RU",
        &[
            b"\x0a\x04\x0a\x0a\x22\x00\x10\x18",
            b"\x0a\x10\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\0\x10\x80\x01",
            b"\x0a\x04\0\0\0\0",
        ],
    );
    assert_eq!(
        ips(&file, "ru").unwrap(),
        Condition::Leaf(Leaf::DestIp(vec![
            "10.10.34.0/24".into(),
            "2001:db8::/128".into(),
            "0.0.0.0/0".into(),
        ]))
    );
}

#[test]
fn malformed_lengths_types_and_ambiguous_groups_are_rejected() {
    for len in 0..RECORDED.len() {
        assert!(sites(&RECORDED[..len], "0x0").is_err());
    }
    for data in [
        &[0xff; 12][..],
        b"\x0a\xff\xff\xff\xff\xff\xff\xff\xff\xff\x02",
        b"\x00\x00",
        b"\x0b",
        b"\x0a\x04\x0a\x03xy",
    ] {
        assert_eq!(sites(data, "x"), Err(GeoError::Invalid));
    }
    for record in [
        &b"\x08\x04\x12\x01x"[..],
        b"\x12\x00",
        b"\x12\x01\xff",
        b"\x12\x01\r",
        b"\x08\x01",
    ] {
        assert_eq!(sites(&group("x", &[record]), "x"), Err(GeoError::Invalid));
    }
    for record in [&b"\x0a\x03abc"[..], b"\x0a\x04abcd\x10\x21", b"\x10\x08"] {
        assert_eq!(ips(&group("x", &[record]), "x"), Err(GeoError::Invalid));
    }
    assert_eq!(sites(&RECORDED.repeat(2), "0x0"), Err(GeoError::Invalid));
    assert_eq!(sites(RECORDED, ""), Err(GeoError::Invalid));
    assert_eq!(
        sites(&vec![0; MAX_DAT_BYTES + 1], "x"),
        Err(GeoError::Limit)
    );
}

#[test]
fn special_fields_and_selection_limits_do_not_widen_a_rule() {
    let mut entry = field(2, b"\x0a\x04\x0a\0\0\0\x10\x08");
    entry.extend(field(1, b"LAN"));
    entry.extend([0x25, 0, 0, 0, 0]);
    assert_eq!(
        ips(&field(1, &entry), "lan"),
        Ok(Condition::Leaf(Leaf::DestIp(vec!["10.0.0.0/8".into()])))
    );
    entry.extend([0x18, 1]);
    assert_eq!(ips(&field(1, &entry), "lan"), Err(GeoError::Invalid));
    assert_eq!(
        site_sets(RECORDED, &["x"; MAX_SETS + 1]),
        Err(GeoError::Limit)
    );
    assert_eq!(entry::sites(&RECORDED[2..], &mut 0), Err(GeoError::Limit));
}

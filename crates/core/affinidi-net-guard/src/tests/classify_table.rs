//! Table-driven classification against the IANA IPv4 and IPv6
//! special-purpose address registries (and the IPv6 address space registry):
//! for every range, addresses at both ends inside it and just outside it.
//!
//! Each row is `(address, expected)`, where `expected` is the [`IpClass`]
//! `Display` form: a class name, or `"<inner> via <embedding>"`.

use std::net::IpAddr;

use crate::{classify, is_globally_routable};

const V4: &[(&str, &str)] = &[
    // 0.0.0.0/8 this network
    ("0.0.0.0", "this-network"),
    ("0.255.255.255", "this-network"),
    ("1.0.0.0", "global"),
    // 10.0.0.0/8
    ("9.255.255.255", "global"),
    ("10.0.0.0", "private"),
    ("10.255.255.255", "private"),
    ("11.0.0.0", "global"),
    // 100.64.0.0/10 shared address space
    ("100.63.255.255", "global"),
    ("100.64.0.0", "shared-cgnat"),
    ("100.127.255.255", "shared-cgnat"),
    ("100.128.0.0", "global"),
    // 127.0.0.0/8
    ("126.255.255.255", "global"),
    ("127.0.0.0", "loopback"),
    ("127.255.255.255", "loopback"),
    ("128.0.0.0", "global"),
    // 169.254.0.0/16
    ("169.253.255.255", "global"),
    ("169.254.0.0", "link-local"),
    ("169.254.169.254", "link-local"),
    ("169.254.255.255", "link-local"),
    ("169.255.0.0", "global"),
    // 172.16.0.0/12
    ("172.15.255.255", "global"),
    ("172.16.0.0", "private"),
    ("172.31.255.255", "private"),
    ("172.32.0.0", "global"),
    // 192.0.0.0/24 IETF protocol assignments (incl. Oracle metadata .192)
    ("191.255.255.255", "global"),
    ("192.0.0.0", "protocol-assignment"),
    ("192.0.0.192", "protocol-assignment"),
    ("192.0.0.255", "protocol-assignment"),
    ("192.0.1.0", "global"),
    // 192.0.2.0/24 TEST-NET-1
    ("192.0.1.255", "global"),
    ("192.0.2.0", "documentation"),
    ("192.0.2.255", "documentation"),
    ("192.0.3.0", "global"),
    // 192.31.196.0/24 AS112-v4, 192.52.193.0/24 AMT, 192.175.48.0/24 AS112
    // direct delegation: globally reachable per IANA
    ("192.31.196.1", "global"),
    ("192.52.193.1", "global"),
    ("192.175.48.1", "global"),
    // 192.88.99.0/24 deprecated 6to4 relay anycast (RFC 7526)
    ("192.88.98.255", "global"),
    ("192.88.99.0", "reserved"),
    ("192.88.99.1", "reserved"),
    ("192.88.99.2", "reserved"),
    ("192.88.99.255", "reserved"),
    ("192.88.100.0", "global"),
    // 192.168.0.0/16
    ("192.167.255.255", "global"),
    ("192.168.0.0", "private"),
    ("192.168.255.255", "private"),
    ("192.169.0.0", "global"),
    // 198.18.0.0/15 benchmarking
    ("198.17.255.255", "global"),
    ("198.18.0.0", "benchmarking"),
    ("198.19.255.255", "benchmarking"),
    ("198.20.0.0", "global"),
    // 198.51.100.0/24 TEST-NET-2
    ("198.51.99.255", "global"),
    ("198.51.100.0", "documentation"),
    ("198.51.100.255", "documentation"),
    ("198.51.101.0", "global"),
    // 203.0.113.0/24 TEST-NET-3
    ("203.0.112.255", "global"),
    ("203.0.113.0", "documentation"),
    ("203.0.113.255", "documentation"),
    ("203.0.114.0", "global"),
    // 224.0.0.0/4 multicast
    ("223.255.255.255", "global"),
    ("224.0.0.0", "multicast"),
    ("239.255.255.255", "multicast"),
    // 240.0.0.0/4 reserved, 255.255.255.255/32 limited broadcast
    ("240.0.0.0", "reserved"),
    ("255.255.255.254", "reserved"),
    ("255.255.255.255", "broadcast"),
    // ordinary public
    ("8.8.8.8", "global"),
    ("1.1.1.1", "global"),
];

const V6: &[(&str, &str)] = &[
    // ::/128, ::1/128
    ("::", "this-network"),
    ("::1", "loopback"),
    // ::/96 IPv4-compatible (deprecated)
    ("::2", "this-network via v4-compatible"),
    ("::8.8.8.8", "global via v4-compatible"),
    ("::192.88.99.1", "reserved via v4-compatible"),
    ("::169.254.169.254", "link-local via v4-compatible"),
    ("::1:0:0", "reserved"),
    // ::ffff:0:0/96 IPv4-mapped
    ("::ffff:0.0.0.0", "this-network via v4-mapped"),
    ("::ffff:8.8.8.8", "global via v4-mapped"),
    ("::ffff:192.88.99.1", "reserved via v4-mapped"),
    ("::ffff:255.255.255.255", "broadcast via v4-mapped"),
    ("::fffe:808:808", "reserved"),
    ("::1:ffff:808:808", "reserved"),
    // ::ffff:0:0:0/96 SIIT IPv4-translated: outside 2000::/3, not routable
    ("::ffff:0:808:808", "reserved"),
    // 64:ff9b::/96 NAT64 well-known prefix
    ("64:ff9b::808:808", "global via nat64"),
    ("64:ff9b::c058:6301", "reserved via nat64"),
    ("64:ff9b::a9fe:a9fe", "link-local via nat64"),
    ("64:ff9b::ffff:ffff", "broadcast via nat64"),
    ("64:ff9b::1:808:808", "reserved"),
    ("64:ff9a:ffff:ffff:ffff:ffff:ffff:ffff", "reserved"),
    // 64:ff9b:1::/48 local-use NAT64
    ("64:ff9b:1::808:808", "global via nat64-local-use"),
    ("64:ff9b:1::c058:6301", "reserved via nat64-local-use"),
    ("64:ff9b:1::a00:1", "private via nat64-local-use"),
    ("64:ff9b:1:1::808:808", "reserved"),
    ("64:ff9b:1:ffff:ffff:ffff:ffff:ffff", "reserved"),
    ("64:ff9b:2::808:808", "reserved"),
    // 100::/64 discard-only, 100:0:0:1::/64 dummy prefix (RFC 9780)
    ("100::", "reserved"),
    ("100::ffff:ffff:ffff:ffff", "reserved"),
    ("100:0:0:1::", "reserved"),
    ("100:0:0:1:ffff:ffff:ffff:ffff", "reserved"),
    ("100:0:0:2::", "reserved"),
    // 2001::/23 IETF protocol assignments
    ("2001:1::", "protocol-assignment"),
    ("2001:1::1", "global"),
    ("2001:1::2", "global"),
    ("2001:1::3", "global"),
    ("2001:1::4", "protocol-assignment"),
    ("2001:2::", "benchmarking"),
    ("2001:2:0:ffff:ffff:ffff:ffff:ffff", "benchmarking"),
    ("2001:2:1::", "protocol-assignment"),
    ("2001:3::1", "global"),
    ("2001:4:112::1", "global"),
    ("2001:4:113::", "protocol-assignment"),
    ("2001:10::1", "protocol-assignment"),
    ("2001:1f::1", "protocol-assignment"),
    ("2001:20::1", "global"),
    ("2001:2f:ffff::", "global"),
    ("2001:30::1", "global"),
    ("2001:3f:ffff::", "global"),
    ("2001:40::", "protocol-assignment"),
    (
        "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff",
        "protocol-assignment",
    ),
    ("2001:200::", "global"),
    ("2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "global"),
    // 2001::/32 Teredo: client IPv4 stored inverted in the low 32 bits
    ("2001:0:4136:e378:8000:63bf:f7f7:f7f7", "global via teredo"),
    (
        "2001:0:4136:e378:8000:63bf:3fa7:9cfe",
        "reserved via teredo",
    ),
    ("2001:0:4136:e378:8000:63bf:f5ff:fffe", "private via teredo"),
    (
        "2001:0:4136:e378:8000:63bf:80ff:fffe",
        "loopback via teredo",
    ),
    // 2001:db8::/32 documentation
    ("2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", "global"),
    ("2001:db8::", "documentation"),
    ("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", "documentation"),
    ("2001:db9::", "global"),
    // 2002::/16 6to4: IPv4 in bits 16..48
    ("2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "global"),
    ("2002:808:808::1", "global via 6to4"),
    ("2002:c058:6300::", "reserved via 6to4"),
    ("2002:c058:6301::1", "reserved via 6to4"),
    (
        "2002:c058:63ff:ffff:ffff:ffff:ffff:ffff",
        "reserved via 6to4",
    ),
    ("2002:c058:62ff::", "global via 6to4"),
    ("2002:c058:6400::", "global via 6to4"),
    ("2002:7f00:1::", "loopback via 6to4"),
    ("2002:a00:1::", "private via 6to4"),
    ("2002:a9fe:a9fe::", "link-local via 6to4"),
    ("2002::", "this-network via 6to4"),
    ("2003::", "global"),
    // 3fff::/20 documentation
    ("3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "global"),
    ("3fff::", "documentation"),
    ("3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", "documentation"),
    ("3fff:1000::", "global"),
    // 2000::/3 global unicast boundary; outside it is unassigned
    ("1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "reserved"),
    ("2000::", "global"),
    ("3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "global"),
    ("4000::", "reserved"),
    ("e000::", "reserved"),
    ("1::1", "reserved"),
    // 5f00::/16 SRv6 SIDs
    ("5eff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "reserved"),
    ("5f00::", "reserved"),
    ("5f00:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "reserved"),
    // fc00::/7 unique local
    ("fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "reserved"),
    ("fc00::", "unique-local"),
    ("fd00:ec2::254", "unique-local"),
    ("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "unique-local"),
    ("fe00::", "reserved"),
    // fe80::/10 link-local
    ("fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "reserved"),
    ("fe80::", "link-local"),
    ("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "link-local"),
    // fec0::/10 site-local (deprecated)
    ("fec0::", "site-local"),
    ("feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "site-local"),
    // ff00::/8 multicast
    ("ff00::", "multicast"),
    ("ff02::1", "multicast"),
    ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "multicast"),
    // ordinary public
    ("2606:4700:4700::1111", "global"),
    ("2001:4860:4860::8888", "global"),
];

fn check(rows: &[(&str, &str)]) {
    let mut failures = Vec::new();
    for (input, expected) in rows {
        let ip: IpAddr = input.parse().unwrap_or_else(|_| panic!("{input} parses"));
        let class = classify(ip);
        let got = class.to_string();
        if got != *expected {
            failures.push(format!("{input}: expected {expected}, got {got}"));
        }
        let routable = *expected == "global" || expected.starts_with("global via ");
        if is_globally_routable(ip) != routable || class.is_globally_routable() != routable {
            failures.push(format!("{input}: expected routable={routable}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn ipv4_special_purpose_registry() {
    check(V4);
}

#[test]
fn ipv6_special_purpose_registry() {
    check(V6);
}

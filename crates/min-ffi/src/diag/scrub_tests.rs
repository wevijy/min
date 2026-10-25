// SPDX-License-Identifier: Apache-2.0
//! [`scrub`]: what it replaces and what it keeps.

use super::scrub::scrub;

/// A pseudonym function that shows which value it was given.
fn tag(value: &str) -> String {
    format!("@<{value}>")
}

fn s(text: &str) -> String {
    scrub(text, &tag)
}

#[test]
fn an_address_becomes_a_pseudonym() {
    let dest = "7c29218020b8c526e4287bde7889230e4fcd7e97c45abb8d";
    assert_eq!(s(&format!("to {dest} ok")), format!("to @<{dest}> ok"));
    assert_eq!(s("link 3F1A2B3C4D5E6F70"), "link @<3f1a2b3c4d5e6f70>");
}

#[test]
fn short_hex_and_counts_stay() {
    assert_eq!(s("subtype 0x13 len 1601"), "subtype 0x13 len 1601");
    assert_eq!(s("took 12345678 us"), "took 12345678 us");
    assert_eq!(s("hash deadbeef"), "hash @<deadbeef>");
    assert_eq!(s("ts 1760531234567"), "ts @<1760531234567>");
    assert_eq!(
        s("file 550e8400-e29b-41d4-a716-446655440000"),
        "file @<550e8400-e29b-41d4-a716-446655440000>"
    );
    assert_eq!(s("min-node retry -1"), "min-node retry -1");
}

#[test]
fn ip_addresses_are_replaced_and_ports_kept() {
    assert_eq!(
        s("connect 192.168.1.5:4242 failed"),
        "connect <ip4>:4242 failed"
    );
    assert_eq!(s("peer tcp:127.0.0.1:4242."), "peer tcp:<ip4>:4242.");
    assert_eq!(s("via fe80::1%wlan0"), "via <ip6>");
    assert_eq!(s("[2001:db8::7]:4242"), "[<ip6>]:4242");
    assert_eq!(
        s("full 2001:0db8:85a3:0000:0000:8a2e:0370:7334"),
        "full <ip6>"
    );
}

#[test]
fn mac_addresses_are_replaced() {
    assert_eq!(s("ble AA:BB:CC:DD:EE:0F up"), "ble <mac> up");
    assert_eq!(s("ble aa-bb-cc-dd-ee-0f up"), "ble <mac> up");
}

#[test]
fn quoted_text_is_replaced() {
    assert_eq!(
        s(r#"Os { message: "No such file: /x/Alice" }"#),
        "Os { message: <q> }"
    );
    assert_eq!(s(r#"name "Bob"#), "name <q>");
}

/// TASK-464: the derived `Debug` of `[u8; N]` or `Vec<u8>` is a list of
/// decimal bytes — an address the hex rule never sees.
#[test]
fn a_decimal_byte_list_is_replaced() {
    assert_eq!(s("Ble([3, 10, 17, 24, 31, 38, 45, 52])"), "Ble(<bytes>)");
    assert_eq!(s("key [255,0,  7, 128] gone"), "key <bytes> gone");
    assert_eq!(s("Foo { id: [1, 2, 3, 4, 5] }"), "Foo { id: <bytes> }");
}

/// The counterfactual arms: short lists, non-bytes and empty lists stay.
#[test]
fn short_or_wide_lists_stay() {
    assert_eq!(s("ports [4242, 4243]"), "ports [4242, 4243]");
    assert_eq!(s("pair [1, 2]"), "pair [1, 2]");
    assert_eq!(s("ids [300, 1, 2, 3]"), "ids [300, 1, 2, 3]");
    assert_eq!(s("empty []"), "empty []");
    assert_eq!(s("[link] up"), "[link] up");
}

#[test]
fn words_times_and_versions_stay() {
    assert_eq!(s("link closed: timeout"), "link closed: timeout");
    assert_eq!(s("at 12:30:45"), "at 12:30:45");
    assert_eq!(s("version 0.0.16"), "version 0.0.16");
    assert_eq!(s("ратчет не открыт"), "ратчет не открыт");
}

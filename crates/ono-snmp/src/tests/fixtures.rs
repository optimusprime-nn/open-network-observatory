//! Synthetic MIB contents for the fake agent: a Cisco-like L3 switch.

use std::collections::BTreeMap;

use crate::ber::{Oid, Value};

pub type Mib = BTreeMap<Oid, Value>;

pub fn put(m: &mut Mib, oid: &str, v: Value) {
    m.insert(oid.parse().unwrap(), v);
}

pub fn s(v: &str) -> Value {
    Value::OctetString(v.as_bytes().to_vec())
}

pub fn b(v: &[u8]) -> Value {
    Value::OctetString(v.to_vec())
}

pub fn i(v: i64) -> Value {
    Value::Integer(v)
}

pub fn system_only() -> Mib {
    let mut m = Mib::new();
    put(&mut m, "1.3.6.1.2.1.1.1.0", s("Cisco IOS Software, C2960X"));
    put(
        &mut m,
        "1.3.6.1.2.1.1.2.0",
        Value::ObjectId("1.3.6.1.4.1.9.1.1208".parse().unwrap()),
    );
    put(&mut m, "1.3.6.1.2.1.1.3.0", Value::TimeTicks(123_456));
    put(&mut m, "1.3.6.1.2.1.1.4.0", s("noc@example.net"));
    put(&mut m, "1.3.6.1.2.1.1.5.0", s("core-sw1"));
    put(&mut m, "1.3.6.1.2.1.1.6.0", s("Rack 1"));
    put(&mut m, "1.3.6.1.2.1.1.7.0", i(6));
    m
}

pub fn switch() -> Mib {
    let mut m = system_only();
    let p = &mut m;
    // ifTable
    let ift = "1.3.6.1.2.1.2.2.1";
    put(p, &format!("{ift}.1.1"), i(1));
    put(p, &format!("{ift}.1.2"), i(2));
    put(p, &format!("{ift}.2.1"), s("GigabitEthernet1/0/1"));
    put(p, &format!("{ift}.2.2"), s("Vlan1"));
    put(p, &format!("{ift}.3.1"), i(6));
    put(p, &format!("{ift}.3.2"), i(53));
    put(p, &format!("{ift}.4.1"), i(1500));
    put(p, &format!("{ift}.4.2"), i(1500));
    put(p, &format!("{ift}.5.1"), Value::Gauge32(1_000_000_000));
    put(p, &format!("{ift}.5.2"), Value::Gauge32(u32::MAX));
    put(
        p,
        &format!("{ift}.6.1"),
        b(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x01]),
    );
    put(p, &format!("{ift}.6.2"), b(&[]));
    put(p, &format!("{ift}.7.1"), i(1));
    put(p, &format!("{ift}.7.2"), i(1));
    put(p, &format!("{ift}.8.1"), i(1));
    put(p, &format!("{ift}.8.2"), i(2));
    put(p, &format!("{ift}.10.1"), Value::Counter32(100));
    put(p, &format!("{ift}.10.2"), Value::Counter32(5));
    put(p, &format!("{ift}.14.1"), Value::Counter32(3));
    put(p, &format!("{ift}.16.1"), Value::Counter32(200));
    put(p, &format!("{ift}.20.1"), Value::Counter32(0));
    // ifXTable
    let ifx = "1.3.6.1.2.1.31.1.1.1";
    put(p, &format!("{ifx}.1.1"), s("Gi1/0/1"));
    put(p, &format!("{ifx}.1.2"), s("Vl1"));
    put(p, &format!("{ifx}.6.1"), Value::Counter64(5_000_000_000));
    put(p, &format!("{ifx}.10.1"), Value::Counter64(6_000_000_000));
    put(p, &format!("{ifx}.15.1"), Value::Gauge32(1000));
    put(p, &format!("{ifx}.15.2"), Value::Gauge32(10_000));
    put(p, &format!("{ifx}.18.1"), s("uplink"));
    put(p, &format!("{ifx}.18.2"), s(""));
    // ipForwarding.0 = forwarding
    put(p, "1.3.6.1.2.1.4.1.0", i(1));
    // ipAddrTable
    let ipa = "1.3.6.1.2.1.4.20.1";
    put(
        p,
        &format!("{ipa}.1.10.0.0.2"),
        Value::IpAddress([10, 0, 0, 2]),
    );
    put(p, &format!("{ipa}.2.10.0.0.2"), i(2));
    put(
        p,
        &format!("{ipa}.3.10.0.0.2"),
        Value::IpAddress([255, 255, 255, 0]),
    );
    put(p, &format!("{ipa}.2.192.168.1.1"), i(1));
    put(
        p,
        &format!("{ipa}.3.192.168.1.1"),
        Value::IpAddress([255, 0, 255, 0]),
    );
    // ipAddressTable
    let v6 = "254.128.0.0.0.0.0.0.0.0.0.0.0.0.0.1"; // fe80::1
    let ipx = "1.3.6.1.2.1.4.34.1";
    put(p, &format!("{ipx}.3.2.16.{v6}"), i(2));
    put(p, &format!("{ipx}.4.2.16.{v6}"), i(1));
    put(
        p,
        &format!("{ipx}.5.2.16.{v6}"),
        Value::ObjectId(
            format!("1.3.6.1.2.1.4.32.1.5.2.2.16.{v6}.64")
                .parse()
                .unwrap(),
        ),
    );
    put(p, &format!("{ipx}.3.1.4.10.0.0.2"), i(2));
    put(p, &format!("{ipx}.4.1.4.10.0.0.2"), i(1));
    put(
        p,
        &format!("{ipx}.5.1.4.10.0.0.2"),
        Value::ObjectId("1.3.6.1.2.1.4.32.1.5.2.1.4.10.0.0.0.24".parse().unwrap()),
    );
    put(p, &format!("{ipx}.3.1.4.10.0.0.255"), i(2));
    put(p, &format!("{ipx}.4.1.4.10.0.0.255"), i(3)); // broadcast: skipped
    // ipNetToMediaTable
    let ntm = "1.3.6.1.2.1.4.22.1";
    put(
        p,
        &format!("{ntm}.2.2.10.0.0.1"),
        b(&[0xaa, 0xbb, 0xcc, 0, 0, 1]),
    );
    put(p, &format!("{ntm}.4.2.10.0.0.1"), i(3));
    put(
        p,
        &format!("{ntm}.2.2.10.0.0.9"),
        b(&[0xaa, 0xbb, 0xcc, 0, 0, 9]),
    );
    put(p, &format!("{ntm}.4.2.10.0.0.9"), i(2)); // invalid: skipped
    // ipNetToPhysicalTable
    let ntp = "1.3.6.1.2.1.4.35.1";
    put(
        p,
        &format!("{ntp}.4.2.1.4.10.0.0.1"),
        b(&[0xaa, 0xbb, 0xcc, 0, 0, 1]),
    );
    put(p, &format!("{ntp}.6.2.1.4.10.0.0.1"), i(3));
    let v6n = "254.128.0.0.0.0.0.0.0.0.0.0.0.0.0.5";
    put(
        p,
        &format!("{ntp}.4.2.2.16.{v6n}"),
        b(&[0xaa, 0xbb, 0xcc, 0, 0, 5]),
    );
    put(p, &format!("{ntp}.6.2.2.16.{v6n}"), i(3));
    // LLDP-MIB
    let rem = "1.0.8802.1.1.2.1.4.1.1";
    put(p, &format!("{rem}.4.0.1.1"), i(4));
    put(
        p,
        &format!("{rem}.5.0.1.1"),
        b(&[0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]),
    );
    put(p, &format!("{rem}.6.0.1.1"), i(5));
    put(p, &format!("{rem}.7.0.1.1"), s("eth0"));
    put(p, &format!("{rem}.8.0.1.1"), s("uplink to core"));
    put(p, &format!("{rem}.9.0.1.1"), s("server1"));
    put(p, &format!("{rem}.10.0.1.1"), s("Linux"));
    put(p, &format!("{rem}.11.0.1.1"), b(&[0x28, 0x00]));
    put(p, &format!("{rem}.12.0.1.1"), b(&[0x20, 0x00]));
    put(p, &format!("{rem}.4.0.2.3"), i(7));
    put(p, &format!("{rem}.5.0.2.3"), s("SW-B"));
    put(p, &format!("{rem}.6.0.2.3"), i(3));
    put(p, &format!("{rem}.7.0.2.3"), b(&[0x02, 0, 0, 0, 0, 0x42]));
    let loc = "1.0.8802.1.1.2.1.3.7.1";
    put(p, &format!("{loc}.2.1"), i(5));
    put(p, &format!("{loc}.3.1"), s("Gi1/0/1"));
    put(p, &format!("{loc}.4.1"), s("GigabitEthernet1/0/1"));
    put(p, &format!("{loc}.2.2"), i(3));
    put(
        p,
        &format!("{loc}.3.2"),
        b(&[0, 0x11, 0x22, 0x33, 0x44, 0x02]),
    );
    put(p, &format!("{loc}.4.2"), s("GigabitEthernet1/0/2"));
    let man = "1.0.8802.1.1.2.1.4.2.1";
    put(p, &format!("{man}.3.0.1.1.2.16.{v6}"), i(2));
    put(p, &format!("{man}.3.0.1.1.1.4.192.168.1.10"), i(2));
    // CISCO-CDP-MIB
    let cdp = "1.3.6.1.4.1.9.9.23.1.2.1.1";
    put(p, &format!("{cdp}.3.3.1"), i(1));
    put(p, &format!("{cdp}.4.3.1"), b(&[10, 0, 0, 5]));
    put(p, &format!("{cdp}.6.3.1"), s("R1.example"));
    put(p, &format!("{cdp}.7.3.1"), s("GigabitEthernet0/0"));
    put(p, &format!("{cdp}.8.3.1"), s("cisco ISR4331"));
    put(p, &format!("{cdp}.9.3.1"), b(&[0, 0, 0, 0x29]));
    // BRIDGE-MIB base ports and Q-BRIDGE FDB
    put(p, "1.3.6.1.2.1.17.1.4.1.2.1", i(1));
    put(p, "1.3.6.1.2.1.17.1.4.1.2.2", i(2));
    let q = "1.3.6.1.2.1.17.7.1.2.2.1";
    put(p, &format!("{q}.2.1.0.17.34.51.68.85"), i(1));
    put(p, &format!("{q}.3.1.0.17.34.51.68.85"), i(3));
    put(p, &format!("{q}.2.1.0.17.34.51.68.1"), i(2));
    put(p, &format!("{q}.3.1.0.17.34.51.68.1"), i(4)); // self: skipped
    put(p, &format!("{q}.2.1.0.17.34.51.68.99"), i(0)); // port 0: skipped
    put(p, &format!("{q}.2.20.2.0.0.0.0.1"), i(2));
    put(p, &format!("{q}.3.20.2.0.0.0.0.1"), i(3));
    let vl = "1.3.6.1.2.1.17.7.1.4.2.1";
    put(p, &format!("{vl}.3.0.1"), Value::Gauge32(1));
    put(p, &format!("{vl}.3.0.30"), Value::Gauge32(20));
    m
}

//! NetFlow v9 field type numbers used by the decoder (RFC 3954 section 8).

pub const IN_BYTES: u16 = 1;
pub const IN_PKTS: u16 = 2;
pub const PROTOCOL: u16 = 4;
pub const SRC_TOS: u16 = 5;
pub const TCP_FLAGS: u16 = 6;
pub const L4_SRC_PORT: u16 = 7;
pub const IPV4_SRC_ADDR: u16 = 8;
pub const SRC_MASK: u16 = 9;
pub const INPUT_SNMP: u16 = 10;
pub const L4_DST_PORT: u16 = 11;
pub const IPV4_DST_ADDR: u16 = 12;
pub const DST_MASK: u16 = 13;
pub const OUTPUT_SNMP: u16 = 14;
pub const IPV4_NEXT_HOP: u16 = 15;
pub const LAST_SWITCHED: u16 = 21;
pub const FIRST_SWITCHED: u16 = 22;
pub const IPV6_SRC_ADDR: u16 = 27;
pub const IPV6_DST_ADDR: u16 = 28;
pub const IPV6_SRC_MASK: u16 = 29;
pub const IPV6_DST_MASK: u16 = 30;
pub const SAMPLING_INTERVAL: u16 = 34;
pub const SAMPLING_ALGORITHM: u16 = 35;
pub const FLOW_SAMPLER_ID: u16 = 48;
pub const FLOW_SAMPLER_MODE: u16 = 49;
pub const FLOW_SAMPLER_RANDOM_INTERVAL: u16 = 50;
pub const SRC_VLAN: u16 = 58;
pub const DIRECTION: u16 = 61;
pub const IPV6_NEXT_HOP: u16 = 62;

/// Options scope field types (RFC 3954 section 6.1).
pub mod scope {
    pub const SYSTEM: u16 = 1;
    pub const INTERFACE: u16 = 2;
    pub const LINE_CARD: u16 = 3;
    pub const CACHE: u16 = 4;
    pub const TEMPLATE: u16 = 5;
}

//! IANA IPFIX Information Element identifiers used by the decoder
//! (<https://www.iana.org/assignments/ipfix/ipfix.xhtml>, RFC 7012). IDs below
//! 128 share their numbering with NetFlow v9 field types ([`super::field`]).

pub const OCTET_DELTA_COUNT: u16 = 1;
pub const PACKET_DELTA_COUNT: u16 = 2;
pub const PROTOCOL_IDENTIFIER: u16 = 4;
pub const IP_CLASS_OF_SERVICE: u16 = 5;
pub const TCP_CONTROL_BITS: u16 = 6;
pub const SOURCE_TRANSPORT_PORT: u16 = 7;
pub const SOURCE_IPV4_ADDRESS: u16 = 8;
pub const SOURCE_IPV4_PREFIX_LENGTH: u16 = 9;
pub const INGRESS_INTERFACE: u16 = 10;
pub const DESTINATION_TRANSPORT_PORT: u16 = 11;
pub const DESTINATION_IPV4_ADDRESS: u16 = 12;
pub const DESTINATION_IPV4_PREFIX_LENGTH: u16 = 13;
pub const EGRESS_INTERFACE: u16 = 14;
pub const IP_NEXT_HOP_IPV4_ADDRESS: u16 = 15;
pub const FLOW_END_SYS_UP_TIME: u16 = 21;
pub const FLOW_START_SYS_UP_TIME: u16 = 22;
pub const SOURCE_IPV6_ADDRESS: u16 = 27;
pub const DESTINATION_IPV6_ADDRESS: u16 = 28;
pub const SOURCE_IPV6_PREFIX_LENGTH: u16 = 29;
pub const DESTINATION_IPV6_PREFIX_LENGTH: u16 = 30;
pub const SAMPLING_INTERVAL: u16 = 34;
pub const SAMPLING_ALGORITHM: u16 = 35;
pub const SAMPLER_ID: u16 = 48;
pub const SAMPLER_MODE: u16 = 49;
pub const SAMPLER_RANDOM_INTERVAL: u16 = 50;
pub const VLAN_ID: u16 = 58;
pub const FLOW_DIRECTION: u16 = 61;
pub const IP_NEXT_HOP_IPV6_ADDRESS: u16 = 62;
pub const OCTET_TOTAL_COUNT: u16 = 85;
pub const PACKET_TOTAL_COUNT: u16 = 86;
pub const FLOW_START_SECONDS: u16 = 150;
pub const FLOW_END_SECONDS: u16 = 151;
pub const FLOW_START_MILLISECONDS: u16 = 152;
pub const FLOW_END_MILLISECONDS: u16 = 153;
pub const FLOW_START_DELTA_MICROSECONDS: u16 = 158;
pub const FLOW_END_DELTA_MICROSECONDS: u16 = 159;
pub const SYSTEM_INIT_TIME_MILLISECONDS: u16 = 160;
pub const SELECTOR_ID: u16 = 302;
pub const SAMPLING_PACKET_INTERVAL: u16 = 305;
pub const SAMPLING_PACKET_SPACE: u16 = 306;
pub const SAMPLING_SIZE: u16 = 309;
pub const SAMPLING_POPULATION: u16 = 310;

/// Common scope IEs for options templates.
pub const LINE_CARD_ID: u16 = 141;
pub const METERING_PROCESS_ID: u16 = 143;
pub const EXPORTING_PROCESS_ID: u16 = 144;
pub const TEMPLATE_ID: u16 = 145;
pub const OBSERVATION_DOMAIN_ID: u16 = 149;

/// Field length meaning "variable length" (RFC 7011 section 7).
pub const VARIABLE_LENGTH: u16 = 65535;
/// Enterprise bit of a field specifier's Information Element ID.
pub const ENTERPRISE_BIT: u16 = 0x8000;

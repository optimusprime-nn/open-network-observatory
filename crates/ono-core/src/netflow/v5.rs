//! NetFlow v5 datagram validation.
//!
//! Layout (Cisco "NetFlow Export Datagram Format", version 5): a 24-byte
//! header followed by `count` fixed 48-byte flow records, 1 <= count <= 30.
//!
//! ```text
//! header: version(2)=5 count(2) sys_uptime(4) unix_secs(4) unix_nsecs(4)
//!         flow_sequence(4) engine_type(1) engine_id(1) sampling(2)
//! record: srcaddr(4) dstaddr(4) nexthop(4) input(2) output(2) dPkts(4)
//!         dOctets(4) first(4) last(4) srcport(2) dstport(2) pad1(1)
//!         tcp_flags(1) prot(1) tos(1) src_as(2) dst_as(2) src_mask(1)
//!         dst_mask(1) pad2(2)
//! ```
//!
//! `flow_sequence` counts flows exported before this datagram, so the next
//! datagram is expected at `flow_sequence + count`. The sampling field holds
//! a 2-bit mode and a 14-bit interval; interval 0 means unknown.

use super::*;

pub(super) const HEADER_LEN: usize = 24;
pub(super) const RECORD_LEN: usize = 48;
pub(super) const MAX_RECORDS: u16 = 30;

impl Decoder {
    pub(super) fn validate_v5(
        &self,
        exporter: SocketAddr,
        packet: &[u8],
    ) -> Result<(Packet, Staged), DecodeError> {
        if packet.len() < HEADER_LEN {
            return Err(DecodeError::TruncatedHeader);
        }
        let count = be16(&packet[2..]);
        if count == 0 || count > MAX_RECORDS {
            return Err(DecodeError::InvalidRecordCount { count });
        }
        let declared = HEADER_LEN + RECORD_LEN * usize::from(count);
        if declared != packet.len() {
            return Err(DecodeError::InvalidLength {
                declared,
                actual: packet.len(),
            });
        }
        let engine_type = packet[20];
        let engine_id = packet[21];
        let sampling = be16(&packet[22..]);
        let mut header = PacketHeader::new(
            count,
            be32(&packet[4..]),
            be32(&packet[8..]),
            be32(&packet[16..]),
            (u32::from(engine_type) << 8) | u32::from(engine_id),
        );
        header.unix_nsecs = Some(be32(&packet[12..]));
        header.engine_type = Some(engine_type);
        header.engine_id = Some(engine_id);
        header.sampling_mode = Some((sampling >> 14) as u8);
        let interval = sampling & 0x3fff;
        let sampling_interval = (interval != 0).then_some(u64::from(interval));

        let domain: DomainKey = (FlowProtocol::NetflowV5, exporter.ip(), header.source_id);
        let obs = Observation {
            sequence: header.sequence,
            uptime_ms: Some(header.sys_uptime_ms),
            records: Some(u32::from(count)),
        };
        let status = self.pre_classify(&domain, obs, SequenceUnit::Records);
        let staged = Staged::new(
            domain,
            SequenceUnit::Records,
            obs,
            status == SequenceStatus::Restart,
        );
        let mut out = Packet::new(exporter, FlowProtocol::NetflowV5, header);
        out.sequence = status;
        for r in packet[HEADER_LEN..].as_chunks::<RECORD_LEN>().0 {
            self.check_record_limit(&out)?;
            let mut f = Flow::empty(exporter, &header, 0, FlowProtocol::NetflowV5);
            f.src = Some(ipv4(&r[0..4]));
            f.dst = Some(ipv4(&r[4..8]));
            f.next_hop = Some(ipv4(&r[8..12]));
            f.input_if = Some(u64::from(be16(&r[12..])));
            f.output_if = Some(u64::from(be16(&r[14..])));
            f.packets = Some(u64::from(be32(&r[16..])));
            f.bytes = Some(u64::from(be32(&r[20..])));
            f.first_switched_ms = Some(be32(&r[24..]));
            f.last_switched_ms = Some(be32(&r[28..]));
            f.src_port = Some(be16(&r[32..]));
            f.dst_port = Some(be16(&r[34..]));
            f.tcp_flags = Some(r[37]);
            f.protocol = Some(r[38]);
            f.tos = Some(r[39]);
            f.src_mask = Some(r[44]);
            f.dst_mask = Some(r[45]);
            f.sampling_interval = sampling_interval;
            out.flows.push(f);
        }
        Ok((out, staged))
    }
}

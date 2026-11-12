//! IPFIX (RFC 7011) message validation.
//!
//! * Message header (section 3.1): version 10, length (whole message),
//!   export time, sequence number (data records sent before this message,
//!   per observation domain), observation domain ID.
//! * Set header (section 3.3.2): Set ID 2 = Template Set, 3 = Options
//!   Template Set, >= 256 = Data Set; 0, 1 and 4..=255 are not used for data.
//! * Field specifier (section 3.2): bit 15 of the IE ID marks an
//!   enterprise-specific IE followed by a 4-byte Private Enterprise Number.
//! * Variable-length fields (section 7) are declared with length 65535 and
//!   carry a 1-byte length, or 255 and a 2-byte length.
//! * Template withdrawal (section 8.1): field count 0; template ID equal to
//!   the Set ID (2 or 3) withdraws every template of that kind.

use super::*;

pub(super) const HEADER_LEN: usize = 16;

/// N for a "select `selected` out of every `total`" ratio, when it is an
/// exact 1-in-N interval. Inexact ratios stay unknown rather than rounded.
fn exact_interval(selected: Option<u64>, total: Option<u64>) -> Option<u64> {
    let (s, t) = (selected?, total?);
    (s > 0 && t.is_multiple_of(s)).then(|| t / s)
}

impl Decoder {
    pub(super) fn validate_ipfix(
        &self,
        exporter: SocketAddr,
        packet: &[u8],
    ) -> Result<(Packet, Staged), DecodeError> {
        if packet.len() < HEADER_LEN {
            return Err(DecodeError::TruncatedHeader);
        }
        let declared = usize::from(be16(&packet[2..]));
        if declared != packet.len() {
            return Err(DecodeError::InvalidLength {
                declared,
                actual: packet.len(),
            });
        }
        let header = PacketHeader::new(
            0,
            0,
            be32(&packet[4..]),
            be32(&packet[8..]),
            be32(&packet[12..]),
        );
        let domain: DomainKey = (FlowProtocol::Ipfix, exporter.ip(), header.source_id);
        let obs = Observation {
            sequence: header.sequence,
            uptime_ms: None,
            records: None,
        };
        let pre = self.pre_classify(&domain, obs, SequenceUnit::Records);
        let mut staged = Staged::new(
            domain,
            SequenceUnit::Records,
            obs,
            pre == SequenceStatus::Restart,
        );
        let mut out = Packet::new(exporter, FlowProtocol::Ipfix, header);
        let mut offset = HEADER_LEN;
        while offset < packet.len() {
            if packet.len() - offset < 4 {
                return Err(DecodeError::TruncatedFlowSetHeader { offset });
            }
            let id = be16(&packet[offset..]);
            let length = usize::from(be16(&packet[offset + 2..]));
            if length < 4 || length > packet.len() - offset {
                return Err(DecodeError::InvalidFlowSetLength { offset, length });
            }
            let body = &packet[offset + 4..offset + length];
            match id {
                2 | 3 => self.parse_ipfix_templates(body, offset, id, &mut staged, &mut out)?,
                0..=255 => staged.reserved_flowsets += 1,
                _ => self.parse_ipfix_data(body, offset, id, &mut staged, &mut out)?,
            }
            offset += length;
        }
        // The sequence counts data records; it is only knowable when every
        // Data Set's template was known.
        let records = (out.unknown_template_flowsets == 0)
            .then(|| u32::try_from(out.flows.len() + out.options.len()).unwrap_or(u32::MAX));
        staged.obs.records = records;
        out.sequence = if pre == SequenceStatus::Restart {
            pre
        } else {
            self.pre_classify(&domain, staged.obs, SequenceUnit::Records)
        };
        Ok((out, staged))
    }

    fn parse_ipfix_templates(
        &self,
        body: &[u8],
        flowset_offset: usize,
        set_id: u16,
        staged: &mut Staged,
        out: &mut Packet,
    ) -> Result<(), DecodeError> {
        let domain = staged.domain;
        let options = set_id == 3;
        let mut p = 0;
        while body.len() - p >= 4 && !all_zero(&body[p..]) {
            let template_id = be16(&body[p..]);
            let count = usize::from(be16(&body[p + 2..]));
            let invalid = |reason| DecodeError::InvalidTemplate {
                template_id,
                reason,
            };
            if count == 0 {
                if template_id == set_id {
                    staged.ops.push(TemplateOp::RemoveAll { domain, options });
                } else if template_id >= 256 {
                    staged.ops.push(TemplateOp::Remove((
                        domain.0,
                        domain.1,
                        domain.2,
                        template_id,
                    )));
                } else {
                    return Err(invalid("withdrawal of a reserved template ID"));
                }
                out.template_withdrawals += 1;
                p += 4;
                continue;
            }
            if template_id < 256 {
                return Err(invalid("template IDs below 256 are reserved"));
            }
            if count > self.config.max_fields {
                return Err(invalid("field count out of range"));
            }
            let mut q = p + 4;
            let kind = if options {
                if body.len() - q < 2 {
                    return Err(DecodeError::TruncatedTemplate { flowset_offset });
                }
                let scope = usize::from(be16(&body[q..]));
                q += 2;
                if scope == 0 || scope > count {
                    return Err(invalid("scope field count out of range"));
                }
                TemplateKind::Options {
                    scope_fields: scope,
                }
            } else {
                TemplateKind::Data
            };
            let mut fields = Vec::with_capacity(count);
            let mut min_length = 0usize;
            for _ in 0..count {
                if body.len() - q < 4 {
                    return Err(DecodeError::TruncatedTemplate { flowset_offset });
                }
                let raw_id = be16(&body[q..]);
                let width = be16(&body[q + 2..]);
                q += 4;
                let enterprise = if raw_id & ie::ENTERPRISE_BIT != 0 {
                    if body.len() - q < 4 {
                        return Err(DecodeError::TruncatedTemplate { flowset_offset });
                    }
                    let pen = be32(&body[q..]);
                    q += 4;
                    pen
                } else {
                    0
                };
                let width = match width {
                    0 => return Err(invalid("zero-width field")),
                    ie::VARIABLE_LENGTH => None,
                    w => Some(usize::from(w)),
                };
                min_length += width.unwrap_or(1);
                fields.push(FieldSpec {
                    id: raw_id & !ie::ENTERPRISE_BIT,
                    enterprise,
                    width,
                });
            }
            if min_length > self.config.max_record_len {
                return Err(invalid("record too wide"));
            }
            staged.ops.push(TemplateOp::Insert(
                (domain.0, domain.1, domain.2, template_id),
                Template {
                    kind,
                    fields,
                    min_length,
                    last_seen: Instant::now(),
                },
            ));
            out.templates_learned += 1;
            p = q;
        }
        // RFC 7011 section 3.3.1: padding is shorter than any record and
        // should be zero; its content is not checked, only counted.
        if !all_zero(&body[p..]) {
            out.nonzero_padding += 1;
        }
        Ok(())
    }

    fn parse_ipfix_data(
        &self,
        body: &[u8],
        flowset_offset: usize,
        template_id: u16,
        staged: &mut Staged,
        out: &mut Packet,
    ) -> Result<(), DecodeError> {
        let domain = staged.domain;
        let key = (domain.0, domain.1, domain.2, template_id);
        let Some(template) = self.lookup(staged, &key).cloned() else {
            out.unknown_template_flowsets += 1;
            return Ok(());
        };
        staged.touched.push(key);
        let mut values = Vec::with_capacity(template.fields.len());
        let mut p = 0;
        // RFC 7011 section 3.3.1: padding is shorter than any record.
        while body.len() - p >= template.min_length {
            self.check_record_limit(out)?;
            let Some(n) = split_record(&template, &body[p..], &mut values) else {
                if all_zero(&body[p..]) {
                    break;
                }
                return Err(DecodeError::TruncatedRecord { flowset_offset });
            };
            match template.kind {
                TemplateKind::Data => {
                    let flow = self.ipfix_flow(out, template_id, &values, staged);
                    out.flows.push(flow);
                }
                TemplateKind::Options { scope_fields } => {
                    let rec = ipfix_options(out, template_id, scope_fields, &values);
                    self.stage_sampling(staged, &rec);
                    out.options.push(rec);
                }
            }
            p += n;
        }
        // RFC 7011 section 3.3.1: padding is shorter than any record and
        // should be zero; its content is not checked, only counted.
        if !all_zero(&body[p..]) {
            out.nonzero_padding += 1;
        }
        Ok(())
    }

    fn ipfix_flow(
        &self,
        out: &Packet,
        template_id: u16,
        values: &[(&FieldSpec, &[u8])],
        staged: &Staged,
    ) -> Flow {
        let mut flow = Flow::empty(out.exporter, &out.header, template_id, FlowProtocol::Ipfix);
        let mut total_bytes = None;
        let mut total_packets = None;
        let (mut start_s, mut end_s) = (None, None);
        let (mut start_ms, mut end_ms) = (None, None);
        let (mut start_delta_us, mut end_delta_us) = (None, None);
        let mut selector = None;
        let (mut pkt_interval, mut pkt_space) = (None, None);
        let (mut size, mut population) = (None, None);
        for &(spec, v) in values {
            if spec.enterprise != 0 {
                continue; // enterprise-specific IEs are skipped by length
            }
            match (spec.id, v.len()) {
                (ie::TCP_CONTROL_BITS, 2) => flow.tcp_flags = Some(v[1]),
                (ie::OCTET_TOTAL_COUNT, _) => total_bytes = number(v),
                (ie::PACKET_TOTAL_COUNT, _) => total_packets = number(v),
                (ie::FLOW_START_SECONDS, 4) => start_s = Some(u64::from(be32(v))),
                (ie::FLOW_END_SECONDS, 4) => end_s = Some(u64::from(be32(v))),
                (ie::FLOW_START_MILLISECONDS, 8) => start_ms = Some(be64(v)),
                (ie::FLOW_END_MILLISECONDS, 8) => end_ms = Some(be64(v)),
                (ie::FLOW_START_DELTA_MICROSECONDS, 4) => start_delta_us = Some(be32(v)),
                (ie::FLOW_END_DELTA_MICROSECONDS, 4) => end_delta_us = Some(be32(v)),
                (ie::SELECTOR_ID, _) => selector = number(v),
                (ie::SAMPLING_PACKET_INTERVAL, _) => pkt_interval = number(v),
                (ie::SAMPLING_PACKET_SPACE, _) => pkt_space = number(v),
                (ie::SAMPLING_SIZE, _) => size = number(v),
                (ie::SAMPLING_POPULATION, _) => population = number(v),
                (id, _) if id < 128 => apply_common_field(&mut flow, id, v),
                _ => {}
            }
        }
        // Delta counters are preferred; totals (running counts since the
        // flow began) are used only when no delta was exported.
        if flow.bytes.is_none() {
            flow.bytes = total_bytes;
        }
        if flow.packets.is_none() {
            flow.packets = total_packets;
        }
        if flow.sampler_id.is_none() {
            flow.sampler_id = selector;
        }
        if flow.sampling_interval.is_none() {
            flow.sampling_interval = exact_interval(
                pkt_interval,
                pkt_interval
                    .zip(pkt_space)
                    .and_then(|(i, s)| i.checked_add(s)),
            )
            .or_else(|| exact_interval(size, population))
            .or_else(|| self.sampling_interval(staged, flow.sampler_id));
        }
        let export_ms = u64::from(out.header.unix_secs) * 1000;
        let init = self.system_init_ms(staged);
        let absolute = |ms: Option<u64>, s: Option<u64>, delta_us: Option<u32>, up: Option<u32>| {
            ms.or_else(|| s.map(|s| s * 1000))
                .or_else(|| delta_us.and_then(|d| export_ms.checked_sub(u64::from(d) / 1000)))
                .or_else(|| init.zip(up).and_then(|(i, u)| i.checked_add(u64::from(u))))
        };
        flow.start_ms = absolute(start_ms, start_s, start_delta_us, flow.first_switched_ms);
        flow.end_ms = absolute(end_ms, end_s, end_delta_us, flow.last_switched_ms);
        flow
    }
}

fn ipfix_options(
    out: &Packet,
    template_id: u16,
    scope_fields: usize,
    values: &[(&FieldSpec, &[u8])],
) -> OptionsRecord {
    let mut rec = empty_options(out, template_id, scope_fields);
    let (mut pkt_interval, mut pkt_space) = (None, None);
    let (mut size, mut population) = (None, None);
    for (i, &(spec, v)) in values.iter().enumerate() {
        if i < scope_fields {
            rec.scope.push((spec.id, number(v)));
            continue;
        }
        if spec.enterprise != 0 {
            continue;
        }
        match (spec.id, v.len()) {
            (ie::SELECTOR_ID, _) => rec.selector_id = number(v),
            (ie::SYSTEM_INIT_TIME_MILLISECONDS, 8) => rec.system_init_ms = Some(be64(v)),
            (ie::SAMPLING_PACKET_INTERVAL, _) => pkt_interval = number(v),
            (ie::SAMPLING_PACKET_SPACE, _) => pkt_space = number(v),
            (ie::SAMPLING_SIZE, _) => size = number(v),
            (ie::SAMPLING_POPULATION, _) => population = number(v),
            (id, _) => apply_common_option(&mut rec, id, v),
        }
    }
    if rec.sampling_interval.is_none() {
        rec.sampling_interval = exact_interval(
            pkt_interval,
            pkt_interval
                .zip(pkt_space)
                .and_then(|(i, s)| i.checked_add(s)),
        )
        .or_else(|| exact_interval(size, population));
    }
    // A record scoped to a sampler or selector describes that sampler, not
    // the whole observation domain.
    for &(id, value) in &rec.scope {
        match id {
            ie::SAMPLER_ID if rec.sampler_id.is_none() => rec.sampler_id = value,
            ie::SELECTOR_ID if rec.selector_id.is_none() => rec.selector_id = value,
            _ => {}
        }
    }
    rec
}

//! NetFlow v9 (RFC 3954) datagram validation.

use super::*;

impl Decoder {
    /// Parse and validate a whole v9 datagram without changing any state.
    pub(super) fn validate_v9(
        &self,
        exporter: SocketAddr,
        packet: &[u8],
    ) -> Result<(Packet, Staged), DecodeError> {
        if packet.len() < 2 || be16(packet) != 9 {
            return Err(DecodeError::NotNetflowV9);
        }
        if packet.len() < 20 {
            return Err(DecodeError::TruncatedHeader);
        }
        // RFC 3954 section 5.1: version, count, sysUpTime, UNIX secs,
        // package sequence (counts export packets), source ID.
        let header = PacketHeader::new(
            be16(&packet[2..]),
            be32(&packet[4..]),
            be32(&packet[8..]),
            be32(&packet[12..]),
            be32(&packet[16..]),
        );
        let domain: DomainKey = (FlowProtocol::NetflowV9, exporter.ip(), header.source_id);
        let obs = Observation {
            sequence: header.sequence,
            uptime_ms: Some(header.sys_uptime_ms),
            records: None,
        };
        let sequence = self.pre_classify(&domain, obs, SequenceUnit::Packets);
        let mut staged = Staged::new(
            domain,
            SequenceUnit::Packets,
            obs,
            sequence == SequenceStatus::Restart,
        );
        let mut out = Packet::new(exporter, FlowProtocol::NetflowV9, header);
        out.sequence = sequence;
        let mut reserved = 0u32;
        let mut offset = 20;
        while offset < packet.len() {
            if packet.len() - offset < 4 {
                return Err(DecodeError::TruncatedFlowSetHeader { offset });
            }
            let id = be16(&packet[offset..]);
            let length = be16(&packet[offset + 2..]) as usize;
            if length < 4 || length > packet.len() - offset {
                return Err(DecodeError::InvalidFlowSetLength { offset, length });
            }
            let body = &packet[offset + 4..offset + length];
            match id {
                0 => self.parse_v9_templates(body, offset, &mut staged, &mut out)?,
                1 => self.parse_v9_options_templates(body, offset, &mut staged, &mut out)?,
                2..=255 => reserved += 1,
                _ => self.parse_v9_data(body, offset, id, &mut staged, &mut out)?,
            }
            offset += length;
        }
        if out.unknown_template_flowsets == 0 && reserved == 0 {
            let decoded = out.templates_learned as usize + out.flows.len() + out.options.len();
            out.count_mismatch = decoded != header.count as usize;
        }
        staged.reserved_flowsets = reserved;
        Ok((out, staged))
    }

    fn check_v9_fields(
        &self,
        template_id: u16,
        raw: &[u8],
    ) -> Result<(Vec<FieldSpec>, usize), DecodeError> {
        let invalid = |reason| DecodeError::InvalidTemplate {
            template_id,
            reason,
        };
        let mut fields = Vec::with_capacity(raw.len() / 4);
        let mut size = 0usize;
        for f in raw.as_chunks::<4>().0 {
            let width = be16(&f[2..]) as usize;
            if width == 0 {
                return Err(invalid("zero-width field"));
            }
            if width == 65535 {
                return Err(invalid("variable-length fields are not NetFlow v9"));
            }
            size = size.checked_add(width).ok_or(invalid("record overflow"))?;
            fields.push(FieldSpec {
                id: be16(f),
                enterprise: 0,
                width: Some(width),
            });
        }
        if size == 0 {
            return Err(invalid("empty record"));
        }
        if size > self.config.max_record_len {
            return Err(invalid("record too wide"));
        }
        Ok((fields, size))
    }

    fn parse_v9_templates(
        &self,
        body: &[u8],
        flowset_offset: usize,
        staged: &mut Staged,
        out: &mut Packet,
    ) -> Result<(), DecodeError> {
        let domain = staged.domain;
        let mut p = 0;
        while body.len() - p >= 4 && !all_zero(&body[p..]) {
            let template_id = be16(&body[p..]);
            let count = be16(&body[p + 2..]) as usize;
            if template_id < 256 {
                return Err(DecodeError::InvalidTemplate {
                    template_id,
                    reason: "template IDs below 256 are reserved",
                });
            }
            if count == 0 || count > self.config.max_fields {
                return Err(DecodeError::InvalidTemplate {
                    template_id,
                    reason: "field count out of range",
                });
            }
            let n = count * 4;
            if body.len() - p - 4 < n {
                return Err(DecodeError::TruncatedTemplate { flowset_offset });
            }
            let (fields, length) = self.check_v9_fields(template_id, &body[p + 4..p + 4 + n])?;
            staged.ops.push(TemplateOp::Insert(
                (domain.0, domain.1, domain.2, template_id),
                Template {
                    kind: TemplateKind::Data,
                    fields,
                    min_length: length,
                    last_seen: Instant::now(),
                },
            ));
            out.templates_learned += 1;
            p += 4 + n;
        }
        // Shorter than a template header: padding, whatever its content.
        if !all_zero(&body[p..]) {
            out.nonzero_padding += 1;
        }
        Ok(())
    }

    fn parse_v9_options_templates(
        &self,
        body: &[u8],
        flowset_offset: usize,
        staged: &mut Staged,
        out: &mut Packet,
    ) -> Result<(), DecodeError> {
        let domain = staged.domain;
        let mut p = 0;
        while body.len() - p >= 6 && !all_zero(&body[p..]) {
            let template_id = be16(&body[p..]);
            let scope_len = be16(&body[p + 2..]) as usize;
            let option_len = be16(&body[p + 4..]) as usize;
            let invalid = |reason| DecodeError::InvalidTemplate {
                template_id,
                reason,
            };
            if template_id < 256 {
                return Err(invalid("template IDs below 256 are reserved"));
            }
            if !scope_len.is_multiple_of(4) || !option_len.is_multiple_of(4) {
                return Err(invalid("options lengths must be multiples of 4"));
            }
            if scope_len == 0 {
                return Err(invalid("options template without scope"));
            }
            let n = scope_len + option_len;
            if n / 4 > self.config.max_fields {
                return Err(invalid("field count out of range"));
            }
            if body.len() - p - 6 < n {
                return Err(DecodeError::TruncatedTemplate { flowset_offset });
            }
            let (fields, length) = self.check_v9_fields(template_id, &body[p + 6..p + 6 + n])?;
            staged.ops.push(TemplateOp::Insert(
                (domain.0, domain.1, domain.2, template_id),
                Template {
                    kind: TemplateKind::Options {
                        scope_fields: scope_len / 4,
                    },
                    fields,
                    min_length: length,
                    last_seen: Instant::now(),
                },
            ));
            out.templates_learned += 1;
            p += 6 + n;
        }
        // Shorter than a template header: padding, whatever its content.
        if !all_zero(&body[p..]) {
            out.nonzero_padding += 1;
        }
        Ok(())
    }

    fn parse_v9_data(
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
            // Normal when collection starts mid-stream; the template arrives later.
            out.unknown_template_flowsets += 1;
            return Ok(());
        };
        staged.touched.push(key);
        let mut values = Vec::with_capacity(template.fields.len());
        let mut p = 0;
        while body.len() - p >= template.min_length {
            self.check_record_limit(out)?;
            let Some(n) = split_record(&template, &body[p..], &mut values) else {
                return Err(DecodeError::InvalidPadding { flowset_offset });
            };
            match template.kind {
                TemplateKind::Data => {
                    let mut flow =
                        Flow::empty(out.exporter, &out.header, template_id, out.protocol);
                    for &(spec, v) in &values {
                        apply_common_field(&mut flow, spec.id, v);
                    }
                    if flow.sampling_interval.is_none() {
                        flow.sampling_interval = self.sampling_interval(staged, flow.sampler_id);
                    }
                    out.flows.push(flow);
                }
                TemplateKind::Options { scope_fields } => {
                    let mut rec = empty_options(out, template_id, scope_fields);
                    for (i, &(spec, v)) in values.iter().enumerate() {
                        if i < scope_fields {
                            rec.scope.push((spec.id, number(v)));
                        } else {
                            apply_common_option(&mut rec, spec.id, v);
                        }
                    }
                    self.stage_sampling(staged, &rec);
                    out.options.push(rec);
                }
            }
            p += n;
        }
        // What is left is shorter than a record: padding. RFC 3954 asks the
        // exporter to zero it, but some (MikroTik) send leftover bytes, so its
        // content is not checked, only counted. For records narrower than four
        // bytes, zero records and padding are indistinguishable and are
        // decoded as records.
        if !all_zero(&body[p..]) {
            out.nonzero_padding += 1;
        }
        Ok(())
    }
}

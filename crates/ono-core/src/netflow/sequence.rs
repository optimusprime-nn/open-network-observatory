//! Per-domain export sequence diagnostics, shared by every flow protocol.
//!
//! What a sequence number counts differs by protocol:
//!
//! * NetFlow v9 (RFC 3954 section 5.1) and sFlow v5 count export datagrams,
//!   so the next expected value is the previous one plus one
//!   ([`SequenceUnit::Packets`]).
//! * NetFlow v5 (`flow_sequence`) and IPFIX (RFC 7011 section 3.1) count
//!   flow / data records sent *before* this datagram, so the next expected
//!   value is the previous one plus the previous datagram's record count
//!   ([`SequenceUnit::Records`]).
//!
//! A gap is a diagnostic: it does not say exactly how many records were lost.
//! Arithmetic is modular so wraparound at 2^32 is an ordinary step.

use std::collections::VecDeque;

/// How a packet's sequence number relates to what the exporter sent before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SequenceStatus {
    /// First packet seen from this exporter and observation domain.
    First,
    InOrder,
    /// Sequence jumped ahead; `missing` units (packets for NetFlow v9 and
    /// sFlow, flow records for NetFlow v5 and IPFIX) were not (yet) seen.
    Gap {
        missing: u32,
    },
    /// Arrived after newer packets, within the reorder window. `behind` is
    /// measured in the protocol's sequence unit.
    Late {
        behind: u32,
    },
    /// Same sequence number (and, for record-counting protocols, the same
    /// non-zero record count) as a recently seen packet.
    Duplicate,
    /// Uptime went backwards or sequence jumped far back: state was reset.
    Restart,
}

/// What one step of the sequence number represents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SequenceUnit {
    Packets,
    Records,
}

/// One datagram's sequence evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Observation {
    pub sequence: u32,
    /// Exporter uptime, when the protocol carries one (IPFIX does not).
    pub uptime_ms: Option<u32>,
    /// Records in this datagram (record-counting protocols). `None` when the
    /// count is not knowable, e.g. IPFIX data for a template not yet learned.
    pub records: Option<u32>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct SequenceState {
    /// Newest accepted sequence number.
    last: u32,
    /// Expected next sequence number; `None` after a datagram whose record
    /// count was unknown, until the stream resynchronises.
    next: Option<u32>,
    uptime_ms: Option<u32>,
    /// Recently seen (sequence, record count) pairs.
    recent: VecDeque<(u32, Option<u32>)>,
}

/// Uptime counters wrap after about 49.7 days; a drop from near the top to
/// near zero is a wrap, not a reboot.
fn uptime_wrapped(previous: u32, current: u32) -> bool {
    const SLACK: u32 = 10 * 60 * 1000;
    previous > u32::MAX - SLACK && current < SLACK
}

fn step(unit: SequenceUnit, records: Option<u32>) -> Option<u32> {
    match unit {
        SequenceUnit::Packets => Some(1),
        SequenceUnit::Records => records,
    }
}

impl SequenceState {
    /// How far back (in sequence units) a packet may be and still be late.
    fn late_span(&self, unit: SequenceUnit, window: u32) -> u64 {
        match unit {
            SequenceUnit::Packets => u64::from(window),
            SequenceUnit::Records => {
                let span: u64 = self
                    .recent
                    .iter()
                    .map(|(_, n)| u64::from(n.unwrap_or(0)))
                    .sum();
                span.max(u64::from(window))
            }
        }
    }
}

pub(crate) fn classify(
    previous: Option<&SequenceState>,
    obs: Observation,
    unit: SequenceUnit,
    window: u32,
) -> SequenceStatus {
    let Some(prev) = previous else {
        return SequenceStatus::First;
    };
    let duplicate = match unit {
        SequenceUnit::Packets => prev.recent.iter().any(|(s, _)| *s == obs.sequence),
        SequenceUnit::Records => {
            // Several datagrams without data records legitimately share a
            // sequence number, so only a repeated non-empty one is a duplicate.
            obs.records.is_some_and(|n| n > 0)
                && prev
                    .recent
                    .iter()
                    .any(|&(s, n)| s == obs.sequence && n == obs.records)
        }
    };
    if duplicate {
        return SequenceStatus::Duplicate;
    }
    // Reference point: the expected next value, or (when unknown) one past
    // the newest sequence number.
    let (reference, resync) = match prev.next {
        Some(n) => (n, false),
        None => (prev.last, true),
    };
    let ahead = obs.sequence.wrapping_sub(reference);
    if ahead == 0 {
        return SequenceStatus::InOrder;
    }
    let back = reference.wrapping_sub(obs.sequence);
    let late_back = match unit {
        // In packet units the newest packet is one behind `next`.
        SequenceUnit::Packets if !resync => back.checked_sub(1),
        _ => Some(back),
    };
    if let Some(behind) = late_back
        && behind != 0
        && u64::from(behind) <= prev.late_span(unit, window)
    {
        return SequenceStatus::Late { behind };
    }
    if let (Some(before), Some(now)) = (prev.uptime_ms, obs.uptime_ms)
        && now < before
        && !uptime_wrapped(before, now)
    {
        return SequenceStatus::Restart;
    }
    if ahead < 1 << 31 {
        if resync {
            // The previous datagram's size was unknown; any forward step is
            // accepted without claiming a gap.
            return SequenceStatus::InOrder;
        }
        return SequenceStatus::Gap { missing: ahead };
    }
    SequenceStatus::Restart
}

impl SequenceState {
    pub(crate) fn update(
        &mut self,
        status: SequenceStatus,
        obs: Observation,
        unit: SequenceUnit,
        window: u32,
    ) {
        match status {
            SequenceStatus::Duplicate => return,
            SequenceStatus::Late { .. } => {}
            SequenceStatus::Restart => {
                self.recent.clear();
                self.advance(obs, unit);
            }
            SequenceStatus::First | SequenceStatus::InOrder | SequenceStatus::Gap { .. } => {
                self.advance(obs, unit);
            }
        }
        self.recent.push_back((obs.sequence, obs.records));
        while self.recent.len() > window.max(1) as usize {
            self.recent.pop_front();
        }
    }

    fn advance(&mut self, obs: Observation, unit: SequenceUnit) {
        self.last = obs.sequence;
        self.next = step(unit, obs.records).map(|n| obs.sequence.wrapping_add(n));
        if obs.uptime_ms.is_some() {
            self.uptime_ms = obs.uptime_ms;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_unit(
        unit: SequenceUnit,
        steps: &[(u32, Option<u32>, Option<u32>)],
    ) -> Vec<SequenceStatus> {
        let mut state: Option<SequenceState> = None;
        let mut out = Vec::new();
        for &(sequence, uptime_ms, records) in steps {
            let obs = Observation {
                sequence,
                uptime_ms,
                records,
            };
            let status = classify(state.as_ref(), obs, unit, 8);
            state
                .get_or_insert_with(SequenceState::default)
                .update(status, obs, unit, 8);
            out.push(status);
        }
        out
    }

    fn run(steps: &[(u32, u32)]) -> Vec<SequenceStatus> {
        let steps: Vec<_> = steps.iter().map(|&(s, u)| (s, Some(u), None)).collect();
        run_unit(SequenceUnit::Packets, &steps)
    }

    #[test]
    fn in_order_gap_late_duplicate() {
        use SequenceStatus::*;
        assert_eq!(
            run(&[
                (10, 100),
                (11, 200),
                (14, 300),
                (12, 250),
                (12, 250),
                (15, 400)
            ]),
            vec![
                First,
                InOrder,
                Gap { missing: 2 },
                Late { behind: 2 },
                Duplicate,
                InOrder
            ]
        );
    }

    #[test]
    fn wraparound_is_in_order() {
        use SequenceStatus::*;
        assert_eq!(
            run(&[(u32::MAX - 1, 1), (u32::MAX, 2), (0, 3), (1, 4)]),
            vec![First, InOrder, InOrder, InOrder]
        );
    }

    #[test]
    fn uptime_reset_is_restart_but_uptime_wrap_is_not() {
        use SequenceStatus::*;
        assert_eq!(run(&[(500, 900_000), (1, 50)]), vec![First, Restart]);
        assert_eq!(run(&[(7, u32::MAX - 5), (8, 20)]), vec![First, InOrder]);
    }

    #[test]
    fn far_backwards_jump_is_restart() {
        use SequenceStatus::*;
        assert_eq!(run(&[(1000, 100), (3, 200)]), vec![First, Restart]);
    }

    /// NetFlow v5 / IPFIX: the sequence number counts records sent before
    /// this datagram, so 100 (30 records) is followed by 130.
    #[test]
    fn record_counting_sequences() {
        use SequenceStatus::*;
        let r = |s, n| (s, None, Some(n));
        assert_eq!(
            run_unit(
                SequenceUnit::Records,
                &[
                    r(100, 30),
                    r(130, 10),
                    r(150, 5), // 140..150 missing
                    r(140, 10),
                    r(140, 10),
                    r(155, 0), // template-only datagram
                    r(155, 4), // shares the sequence number: not a duplicate
                    r(159, 1),
                ]
            ),
            vec![
                First,
                InOrder,
                Gap { missing: 10 },
                Late { behind: 15 },
                Duplicate,
                InOrder,
                InOrder,
                InOrder
            ]
        );
    }

    #[test]
    fn unknown_record_count_resynchronises() {
        use SequenceStatus::*;
        assert_eq!(
            run_unit(
                SequenceUnit::Records,
                &[
                    (10, None, Some(5)),
                    (15, None, None),
                    (40, None, Some(2)),
                    (42, None, Some(1))
                ]
            ),
            vec![First, InOrder, InOrder, InOrder]
        );
    }

    #[test]
    fn record_wraparound() {
        use SequenceStatus::*;
        assert_eq!(
            run_unit(
                SequenceUnit::Records,
                &[(u32::MAX - 9, None, Some(20)), (10, None, Some(1))]
            ),
            vec![First, InOrder]
        );
    }
}

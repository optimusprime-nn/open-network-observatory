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

/// One run of sequence numbers. An exporter normally has one; some send
/// several interleaved runs under the same source ID and address (OPNsense's
/// NetFlow export, one per interface, through one socket).
#[derive(Debug, Clone, Default)]
struct Lane {
    /// Newest accepted sequence number.
    last: u32,
    /// Expected next sequence number; `None` after a datagram whose record
    /// count was unknown, until the stream resynchronises.
    next: Option<u32>,
    /// Recently seen (sequence, record count) pairs.
    recent: VecDeque<(u32, Option<u32>)>,
    /// Datagrams accepted, to replace the least used lane when all are taken.
    used: u64,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct SequenceState {
    lanes: Vec<Lane>,
    /// Newest exporter uptime seen (all lanes share one exporter clock).
    uptime_ms: Option<u32>,
}

/// Most interleaved sequence runs followed per exporter and source ID.
const MAX_LANES: usize = 8;

/// A forward jump larger than this (in the protocol's unit) is not taken as
/// a gap of an existing run but as another run, when the protocol carries
/// uptime. Runs that start closer together than this are taken for one run
/// with a gap, once; OPNsense's are thousands apart.
fn max_gap(unit: SequenceUnit) -> u32 {
    match unit {
        SequenceUnit::Packets => 1024,
        SequenceUnit::Records => 32 * 1024,
    }
}

/// Uptime may go back this far between interleaved runs (their datagrams are
/// timestamped and sent independently) before it counts as a restart.
const UPTIME_SLACK_MS: u32 = 10_000;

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

/// How a datagram fits one lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fit {
    Duplicate,
    InOrder,
    Late(u32),
    Gap(u32),
    /// Forward without a known previous size: accepted, no gap claimed.
    Resync,
    /// Far behind or far ahead: not this lane.
    Far,
}

impl Lane {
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

    fn fit(&self, obs: Observation, unit: SequenceUnit, window: u32) -> Fit {
        let duplicate = match unit {
            SequenceUnit::Packets => self.recent.iter().any(|(s, _)| *s == obs.sequence),
            SequenceUnit::Records => {
                // Several datagrams without data records legitimately share a
                // sequence number, so only a repeated non-empty one is a
                // duplicate.
                obs.records.is_some_and(|n| n > 0)
                    && self
                        .recent
                        .iter()
                        .any(|&(s, n)| s == obs.sequence && n == obs.records)
            }
        };
        if duplicate {
            return Fit::Duplicate;
        }
        // Reference point: the expected next value, or (when unknown) the
        // newest sequence number.
        let (reference, resync) = match self.next {
            Some(n) => (n, false),
            None => (self.last, true),
        };
        let ahead = obs.sequence.wrapping_sub(reference);
        if ahead == 0 {
            return Fit::InOrder;
        }
        let back = reference.wrapping_sub(obs.sequence);
        let late_back = match unit {
            // In packet units the newest packet is one behind `next`.
            SequenceUnit::Packets if !resync => back.checked_sub(1),
            _ => Some(back),
        };
        if let Some(behind) = late_back
            && behind != 0
            && u64::from(behind) <= self.late_span(unit, window)
        {
            return Fit::Late(behind);
        }
        if ahead < 1 << 31 {
            return if resync { Fit::Resync } else { Fit::Gap(ahead) };
        }
        Fit::Far
    }

    fn accept(&mut self, fit: Fit, obs: Observation, unit: SequenceUnit, window: u32) {
        if fit == Fit::Duplicate {
            return;
        }
        if !matches!(fit, Fit::Late(_)) {
            self.last = obs.sequence;
            self.next = step(unit, obs.records).map(|n| obs.sequence.wrapping_add(n));
        }
        self.used += 1;
        self.recent.push_back((obs.sequence, obs.records));
        while self.recent.len() > window.max(1) as usize {
            self.recent.pop_front();
        }
    }
}

/// The decision for one datagram: its status and the lane it belongs to
/// (`None`: a new lane, or every lane reset on a restart).
fn decide(
    state: &SequenceState,
    obs: Observation,
    unit: SequenceUnit,
    window: u32,
) -> (SequenceStatus, Option<usize>) {
    if state.lanes.is_empty() {
        return (SequenceStatus::First, None);
    }
    let went_back = match (state.uptime_ms, obs.uptime_ms) {
        (Some(before), Some(now)) if now < before && !uptime_wrapped(before, now) => {
            Some(before - now)
        }
        _ => None,
    };
    // A clear step back of the exporter's clock is a restart, whatever the
    // sequence number says.
    if went_back.is_some_and(|d| d > UPTIME_SLACK_MS) {
        return (SequenceStatus::Restart, None);
    }
    // Without uptime (IPFIX) there is one lane and the sequence alone decides.
    if obs.uptime_ms.is_none() {
        let fit = state.lanes[0].fit(obs, unit, window);
        let status = match fit {
            Fit::Duplicate => SequenceStatus::Duplicate,
            Fit::InOrder | Fit::Resync => SequenceStatus::InOrder,
            Fit::Late(behind) => SequenceStatus::Late { behind },
            Fit::Gap(missing) => SequenceStatus::Gap { missing },
            Fit::Far => return (SequenceStatus::Restart, None),
        };
        return (status, Some(0));
    }
    // The lane the datagram fits best: a duplicate, in order, the least late,
    // then the smallest gap.
    let rank = |f: Fit| match f {
        Fit::Duplicate => Some((0, 0)),
        Fit::InOrder | Fit::Resync => Some((1, 0)),
        Fit::Late(b) => Some((2, b)),
        Fit::Gap(m) if m <= max_gap(unit) => Some((3, m)),
        _ => None,
    };
    let best = state
        .lanes
        .iter()
        .enumerate()
        .filter_map(|(i, l)| {
            let f = l.fit(obs, unit, window);
            rank(f).map(|r| (r, i, f))
        })
        .min_by_key(|&(r, i, _)| (r, i));
    match best {
        Some((_, i, fit)) => {
            let status = match fit {
                Fit::Duplicate => SequenceStatus::Duplicate,
                Fit::InOrder | Fit::Resync => SequenceStatus::InOrder,
                Fit::Late(behind) => SequenceStatus::Late { behind },
                Fit::Gap(missing) => SequenceStatus::Gap { missing },
                Fit::Far => unreachable!("not ranked"),
            };
            (status, Some(i))
        }
        // Another run of sequence numbers under the same exporter and source
        // ID: follow it in its own lane, without claiming a gap.
        None => (SequenceStatus::First, None),
    }
}

pub(crate) fn classify(
    previous: Option<&SequenceState>,
    obs: Observation,
    unit: SequenceUnit,
    window: u32,
) -> SequenceStatus {
    match previous {
        None => SequenceStatus::First,
        Some(state) => decide(state, obs, unit, window).0,
    }
}

impl SequenceState {
    /// Record a datagram `classify` judged (it is judged again here, with
    /// the same result, to find its lane).
    pub(crate) fn update(
        &mut self,
        status: SequenceStatus,
        obs: Observation,
        unit: SequenceUnit,
        window: u32,
    ) {
        let (decided, lane) = decide(self, obs, unit, window);
        debug_assert!(self.lanes.is_empty() || decided == status);
        let fit_for = |lane: &Lane| lane.fit(obs, unit, window);
        if status == SequenceStatus::Restart {
            self.lanes.clear();
            self.uptime_ms = None;
        }
        match lane {
            Some(i) => {
                let fit = fit_for(&self.lanes[i]);
                self.lanes[i].accept(fit, obs, unit, window);
            }
            None => {
                if self.lanes.len() >= MAX_LANES
                    && let Some(least) = self
                        .lanes
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, l)| l.used)
                        .map(|(i, _)| i)
                {
                    self.lanes.remove(least);
                }
                let mut fresh = Lane::default();
                fresh.accept(Fit::InOrder, obs, unit, window);
                self.lanes.push(fresh);
            }
        }
        if let Some(now) = obs.uptime_ms {
            let newer = match self.uptime_ms {
                None => true,
                Some(before) => now > before || uptime_wrapped(before, now),
            };
            if newer {
                self.uptime_ms = Some(now);
            }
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
    fn far_backwards_jump_with_uptime_moving_on_is_another_run() {
        use SequenceStatus::*;
        // The exporter's clock went on: not a restart, a second run of
        // sequence numbers under the same source ID.
        assert_eq!(
            run(&[(1000, 100), (3, 200), (1001, 300), (4, 400)]),
            vec![First, First, InOrder, InOrder]
        );
    }

    #[test]
    fn far_backwards_jump_without_uptime_is_restart() {
        use SequenceStatus::*;
        // IPFIX carries no uptime: the sequence alone decides.
        assert_eq!(
            run_unit(
                SequenceUnit::Records,
                &[(1000, None, Some(10)), (3, None, Some(10))]
            ),
            vec![First, Restart]
        );
    }

    /// OPNsense (seen on a test firewall): one NetFlow v9 export per
    /// interface, all from one socket with source ID 0 and the same uptime
    /// clock, so two sequence runs interleave: LAN 0x0ffb.. and WAN 0x0623..
    #[test]
    fn interleaved_runs_from_one_exporter() {
        use SequenceStatus::*;
        let up = 0x344d_c928;
        let steps = [
            (0x0ffb, up),
            (0x0ffc, up),
            (0x0623, up),
            (0x0ffd, up + 1000),
            (0x0624, up + 1000),
            (0x0ffe, up + 1000),
            (0x0fff, up + 1000),
            (0x1000, up + 1000),
            (0x0625, up + 1000),
            (0x1001, up + 1000),
            (0x1003, up + 2000), // 0x1002 lost
            (0x0626, up + 2000),
            (0x1002, up + 2000), // and late
            (0x0628, up + 2000), // 0x0627 lost
        ];
        assert_eq!(
            run(&steps),
            vec![
                First,
                InOrder,
                First,
                InOrder,
                InOrder,
                InOrder,
                InOrder,
                InOrder,
                InOrder,
                InOrder,
                Gap { missing: 1 },
                InOrder,
                Late { behind: 1 },
                Gap { missing: 1 },
            ]
        );
    }

    #[test]
    fn interleaved_runs_with_clock_jitter_are_not_restarts() {
        use SequenceStatus::*;
        // Datagrams of two runs may leave slightly out of uptime order.
        assert_eq!(
            run(&[(100, 50_000), (9000, 50_400), (101, 50_100), (9001, 50_500)]),
            vec![First, First, InOrder, InOrder]
        );
    }

    #[test]
    fn restart_resets_every_run() {
        use SequenceStatus::*;
        assert_eq!(
            run(&[
                (100, 900_000),
                (9000, 900_000),
                (101, 901_000),
                (1, 2_000), // reboot: uptime far back
                (2, 3_000),
                (5102, 4_000), // the old WAN run, far away: a new run
            ]),
            vec![First, First, InOrder, Restart, InOrder, First]
        );
    }

    #[test]
    fn at_most_eight_runs_are_followed() {
        use SequenceStatus::*;
        // Nine runs, each far from the others; the least used is replaced.
        let mut steps = Vec::new();
        for r in 0..9u32 {
            steps.push((r * 100_000, 1000 + r));
        }
        let got = run(&steps);
        assert!(got.iter().all(|s| *s == First), "{got:?}");
        let mut state = SequenceState::default();
        for &(s, u) in &steps {
            let obs = Observation {
                sequence: s,
                uptime_ms: Some(u),
                records: None,
            };
            let st = classify(
                Some(&state).filter(|x| !x.lanes.is_empty()),
                obs,
                SequenceUnit::Packets,
                8,
            );
            state.update(st, obs, SequenceUnit::Packets, 8);
        }
        assert_eq!(state.lanes.len(), MAX_LANES);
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

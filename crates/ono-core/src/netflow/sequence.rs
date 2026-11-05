//! Per-exporter export-packet sequence diagnostics.
//!
//! NetFlow v9 sequence numbers count export packets per observation domain.
//! A gap is a diagnostic: it does not say exactly how many flow records were
//! lost. Arithmetic is modular so wraparound at 2^32 is an ordinary step.

use std::collections::VecDeque;

/// How a packet's sequence number relates to what the exporter sent before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SequenceStatus {
    /// First packet seen from this exporter and source ID.
    First,
    InOrder,
    /// Sequence jumped ahead; `missing` packets were not (yet) seen.
    Gap {
        missing: u32,
    },
    /// Arrived after newer packets, within the reorder window.
    Late {
        behind: u32,
    },
    /// Same sequence number as a recently seen packet.
    Duplicate,
    /// Uptime went backwards or sequence jumped far back: state was reset.
    Restart,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct SequenceState {
    last: u32,
    uptime_ms: u32,
    recent: VecDeque<u32>,
}

/// Uptime counters wrap after about 49.7 days; a drop from near the top to
/// near zero is a wrap, not a reboot.
fn uptime_wrapped(previous: u32, current: u32) -> bool {
    const SLACK: u32 = 10 * 60 * 1000;
    previous > u32::MAX - SLACK && current < SLACK
}

pub(crate) fn classify(
    previous: Option<&SequenceState>,
    sequence: u32,
    uptime_ms: u32,
    window: u32,
) -> SequenceStatus {
    let Some(prev) = previous else {
        return SequenceStatus::First;
    };
    if prev.recent.contains(&sequence) {
        return SequenceStatus::Duplicate;
    }
    let behind = prev.last.wrapping_sub(sequence);
    if behind != 0 && behind <= window {
        return SequenceStatus::Late { behind };
    }
    if uptime_ms < prev.uptime_ms && !uptime_wrapped(prev.uptime_ms, uptime_ms) {
        return SequenceStatus::Restart;
    }
    match sequence.wrapping_sub(prev.last) {
        1 => SequenceStatus::InOrder,
        ahead if ahead < 1 << 31 => SequenceStatus::Gap { missing: ahead - 1 },
        _ => SequenceStatus::Restart,
    }
}

impl SequenceState {
    pub(crate) fn update(
        &mut self,
        status: SequenceStatus,
        sequence: u32,
        uptime_ms: u32,
        window: u32,
    ) {
        match status {
            SequenceStatus::Duplicate => return,
            SequenceStatus::Late { .. } => {}
            SequenceStatus::Restart => {
                self.recent.clear();
                self.last = sequence;
                self.uptime_ms = uptime_ms;
            }
            SequenceStatus::First | SequenceStatus::InOrder | SequenceStatus::Gap { .. } => {
                self.last = sequence;
                self.uptime_ms = uptime_ms;
            }
        }
        self.recent.push_back(sequence);
        while self.recent.len() > window.max(1) as usize {
            self.recent.pop_front();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(steps: &[(u32, u32)]) -> Vec<SequenceStatus> {
        let mut state: Option<SequenceState> = None;
        let mut out = Vec::new();
        for &(seq, up) in steps {
            let status = classify(state.as_ref(), seq, up, 8);
            state
                .get_or_insert_with(SequenceState::default)
                .update(status, seq, up, 8);
            out.push(status);
        }
        out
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
}

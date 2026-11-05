//! Deterministic mutation fuzzing helper for parser tests.
//!
//! A fixed-seed xorshift generator mutates valid seed inputs (bit flips,
//! byte overwrites with boundary values, truncation, insertion, deletion,
//! chunk duplication) so every run exercises the same inputs.

pub(crate) struct Rng(u64);

impl Rng {
    pub(crate) fn new(seed: u64) -> Self {
        Rng(seed | 1)
    }

    pub(crate) fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    pub(crate) fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

const INTERESTING: [u8; 10] = [0x00, 0x01, 0x3f, 0x40, 0x7f, 0x80, 0xc0, 0xc1, 0xfe, 0xff];

/// `count` mutated copies of each seed, plus every truncation prefix of each
/// seed, passed to `check` (which must not panic).
pub(crate) fn mutate_each(seeds: &[&[u8]], count: usize, seed: u64, mut check: impl FnMut(&[u8])) {
    let mut rng = Rng::new(seed);
    for s in seeds {
        for len in 0..=s.len() {
            check(&s[..len]);
        }
        for _ in 0..count {
            let mut v = s.to_vec();
            let ops = 1 + rng.below(4);
            for _ in 0..ops {
                match rng.below(6) {
                    0 if !v.is_empty() => {
                        let i = rng.below(v.len());
                        v[i] ^= 1 << rng.below(8);
                    }
                    1 if !v.is_empty() => {
                        let i = rng.below(v.len());
                        v[i] = INTERESTING[rng.below(INTERESTING.len())];
                    }
                    2 => {
                        let len = rng.below(v.len() + 1);
                        v.truncate(len);
                    }
                    3 => {
                        let i = rng.below(v.len() + 1);
                        v.insert(i, rng.next() as u8);
                    }
                    4 if !v.is_empty() => {
                        let i = rng.below(v.len());
                        v.remove(i);
                    }
                    _ if !v.is_empty() => {
                        let a = rng.below(v.len());
                        let b = (a + 1 + rng.below(16)).min(v.len());
                        let chunk = v[a..b].to_vec();
                        let at = rng.below(v.len() + 1);
                        v.splice(at..at, chunk);
                    }
                    _ => v.push(rng.next() as u8),
                }
            }
            check(&v);
        }
        // Pure noise of the same length.
        let noise: Vec<u8> = (0..s.len()).map(|_| rng.next() as u8).collect();
        check(&noise);
    }
}

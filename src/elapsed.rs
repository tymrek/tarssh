use std::fmt;
use std::time::{Duration, Instant};

/// A tiny type for tracking approximate Durations from a known starting point
/// Wraps every 13.6 years, precision of 1 decisecond (100ms)
#[derive(Copy, Clone)]
pub struct Elapsed(u32);

impl From<Instant> for Elapsed {
    fn from(start: Instant) -> Self {
        let duration = start.elapsed();
        let decis = duration
            .as_secs()
            .saturating_mul(10)
            .saturating_add(u64::from(duration.subsec_millis() / 100));
        Self(decis.min(u64::from(u32::MAX)) as u32)
    }
}

impl From<Elapsed> for Duration {
    fn from(elapsed: Elapsed) -> Self {
        Duration::from_millis(elapsed.0 as u64 * 100)
    }
}

impl Elapsed {
    pub fn elapsed(&self, start: Instant) -> Duration {
        start.elapsed().saturating_sub(Duration::from(*self))
    }
}

impl fmt::Debug for Elapsed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Duration::from(*self).fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elapsed_saturates_if_start_is_later_than_recorded() {
        let now = Instant::now();
        let future = Elapsed(1000);
        assert_eq!(future.elapsed(now), Duration::ZERO);
    }

    #[test]
    fn decisecond_duration_conversion() {
        assert_eq!(Duration::from(Elapsed(0)), Duration::ZERO);
        assert_eq!(Duration::from(Elapsed(15)), Duration::from_millis(1500));
    }
}

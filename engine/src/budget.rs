//! Limit on the processor time one transaction may take.
//!
//! An nginx worker does nothing else while a request is inspected, so one that
//! takes long delays everybody. The time is that of the thread, not of the
//! clock on the wall: on a busy machine a harmless request must not fail
//! because the worker had to wait for its turn.

/// Reading the clock takes about as long as examining 200 bytes, so it is read
/// once per this many bytes. Small requests never get there. What passes before
/// the first reading is not counted: with CRS 4 that is less than 1 ms.
const BYTES_PER_READING: usize = 16 * 1024;
/// For the work around each examined text, so that many tiny ones count too.
const BYTES_PER_TEXT: usize = 64;

use std::time::Duration;

#[derive(Default)]
pub struct Budget {
    /// Nanoseconds, 0 for no limit. The time is counted all the same, for the
    /// transaction that may come after this one.
    limit: u64,
    spent: u64,
    since: Option<u64>,
    bytes: usize,
    /// Small requests are timed as well, for statistics.
    pub exact: bool,
    pub over: bool,
}

fn thread_time() -> u64 {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: the call writes to `t` and nothing else. If it fails, `t` stays
    // zero, and no time seems to pass.
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) };
    (t.tv_sec as u64).wrapping_mul(1_000_000_000).wrapping_add(t.tv_nsec as u64)
}

impl Budget {
    /// The time that is already spent still counts. Nothing resets `over`: what
    /// was cut short has not been made up for.
    pub fn limit(&mut self, limit: Duration) {
        self.limit = limit.as_nanos().try_into().unwrap_or(u64::MAX);
        self.add(0);
    }

    /// Time that this request took elsewhere.
    pub fn add(&mut self, nanoseconds: u64) {
        self.spent = self.spent.saturating_add(nanoseconds);
        self.over |= self.limit > 0 && self.spent > self.limit;
    }

    pub fn spent(&self) -> u64 {
        self.spent
    }

    /// A call into the engine begins, `pause` ends it.
    pub fn resume(&mut self) {
        if self.exact {
            self.read();
        }
    }

    /// `bytes` are about to be examined.
    #[inline]
    pub fn take(&mut self, bytes: usize) {
        self.bytes += bytes + BYTES_PER_TEXT;
        if self.bytes >= BYTES_PER_READING {
            self.read();
        }
    }

    #[cold]
    fn read(&mut self) {
        self.bytes = 0;
        let now = thread_time();
        if let Some(since) = self.since {
            self.add(now.saturating_sub(since));
        }
        self.since = Some(now);
    }

    /// Between two calls into the engine the worker serves other requests.
    pub fn pause(&mut self) {
        if self.since.is_some() {
            self.read();
            self.since = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limited(ms: u64) -> Budget {
        let mut b = Budget::default();
        b.limit(Duration::from_millis(ms));
        b
    }

    fn work(b: &mut Budget) {
        let until = thread_time() + 5_000_000;
        while thread_time() < until {
            b.take(BYTES_PER_READING);
        }
    }

    #[test]
    fn counts_work_but_not_waiting() {
        let mut b = limited(3);
        b.take(BYTES_PER_READING);
        std::thread::sleep(Duration::from_millis(20));
        b.take(BYTES_PER_READING);
        b.pause();
        assert!(!b.over);
        work(&mut b);
        assert!(b.over);
        let (mut free, mut paused) = (Budget::default(), limited(3));
        work(&mut free);
        paused.take(BYTES_PER_READING);
        paused.pause();
        work(&mut Budget::default());
        paused.take(BYTES_PER_READING);
        assert!(!free.over && !paused.over);
    }

    #[test]
    fn small_requests_count_only_if_asked_to() {
        for exact in [false, true] {
            let mut b = Budget { exact, ..Budget::default() };
            b.resume();
            let until = thread_time() + 100_000;
            while thread_time() < until {}
            b.take(10);
            b.pause();
            assert_eq!(b.spent() >= 100_000, exact);
        }
    }

    #[test]
    fn a_new_limit_does_not_forgive() {
        let mut b = limited(50);
        work(&mut b);
        b.pause();
        assert!(!b.over && b.spent() >= 4_000_000);
        let mut next = Budget::default();
        next.add(b.spent());
        next.limit(Duration::from_millis(50));
        assert!(!next.over);
        next.limit(Duration::from_millis(1));
        assert!(next.over);
        next.limit(Duration::ZERO);
        assert!(next.over);
    }
}

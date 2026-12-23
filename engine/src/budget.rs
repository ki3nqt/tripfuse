//! Limit on the processor time one transaction may take.
//!
//! An nginx worker does nothing else while a request is inspected, so one that
//! takes long delays everybody. The time is that of the thread, not of the
//! clock on the wall: on a busy machine a harmless request must not fail
//! because the worker had to wait for its turn.

/// Reading the clock takes about as long as examining 200 bytes, so it is read
/// once per this many bytes. Small requests never get there.
const BYTES_PER_READING: usize = 16 * 1024;
/// For the work around each examined text, so that many tiny ones count too.
const BYTES_PER_TEXT: usize = 64;

#[derive(Default)]
pub struct Budget {
    /// Nanoseconds, 0 for no limit.
    limit: u64,
    spent: u64,
    since: Option<u64>,
    bytes: usize,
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
    pub fn new(limit: std::time::Duration) -> Budget {
        Budget { limit: limit.as_nanos().try_into().unwrap_or(u64::MAX), ..Budget::default() }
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
        if self.limit == 0 {
            return;
        }
        let now = thread_time();
        if let Some(since) = self.since {
            self.spent += now.saturating_sub(since);
            self.over |= self.spent > self.limit;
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
    use std::time::Duration;

    fn work(b: &mut Budget) {
        let until = thread_time() + 5_000_000;
        while thread_time() < until {
            b.take(BYTES_PER_READING);
        }
    }

    #[test]
    fn counts_work_but_not_waiting() {
        let mut b = Budget::new(Duration::from_millis(3));
        b.take(BYTES_PER_READING);
        std::thread::sleep(Duration::from_millis(20));
        b.take(BYTES_PER_READING);
        b.pause();
        assert!(!b.over);
        work(&mut b);
        assert!(b.over);
        let (mut free, mut paused) = (Budget::default(), Budget::new(Duration::from_millis(3)));
        work(&mut free);
        paused.take(BYTES_PER_READING);
        paused.pause();
        work(&mut Budget::default());
        paused.take(BYTES_PER_READING);
        assert!(!free.over && !paused.over);
    }
}

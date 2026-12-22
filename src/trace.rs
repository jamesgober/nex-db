//! Tests only: named spans of time, recorded per thread while a test has
//! [`start`]ed a recording, to find what a slow operation waited on.
//! Outside tests the [`span!`] macro expands to nothing.

use std::{
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

static ON: AtomicBool = AtomicBool::new(false);
static SPANS: Mutex<Vec<Span>> = Mutex::new(Vec::new());

/// One recorded span: its name, the thread it ran on, and when it began
/// and ended.
#[derive(Clone, Debug)]
pub(crate) struct Span {
    pub(crate) name: &'static str,
    pub(crate) thread: String,
    pub(crate) began: Instant,
    pub(crate) ended: Instant,
}

/// Records a span from its creation to its drop.
pub(crate) struct Open {
    name: &'static str,
    began: Option<Instant>,
}

impl Open {
    pub(crate) fn new(name: &'static str) -> Self {
        Self {
            name,
            began: ON.load(Ordering::Relaxed).then(Instant::now),
        }
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        if let Some(began) = self.began {
            let span = Span {
                name: self.name,
                thread: std::thread::current().name().unwrap_or("?").to_owned(),
                began,
                ended: Instant::now(),
            };
            SPANS
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(span);
        }
    }
}

/// Start recording, dropping what was recorded before.
pub(crate) fn start() {
    SPANS.lock().unwrap_or_else(PoisonError::into_inner).clear();
    ON.store(true, Ordering::Release);
}

/// Stop recording and return the spans recorded.
pub(crate) fn stop() -> Vec<Span> {
    ON.store(false, Ordering::Release);
    std::mem::take(&mut *SPANS.lock().unwrap_or_else(PoisonError::into_inner))
}

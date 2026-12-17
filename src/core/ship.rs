//! Recent committed records, kept for shipping to read replicas.
//!
//! A commit's record is already in memory as an `Arc<[u8]>` when it is
//! applied; once the database has shipped once, the apply step keeps a
//! clone of that `Arc` here, so shipping recent commits reads no file and
//! copies nothing at commit time. The buffer holds at most
//! [`SHIP_BUFFER`] bytes of records and drops the oldest past it; a
//! replica further behind is sent records read from the log instead.
//!
//! With each record the buffer keeps the accounts whose data keys a
//! replica needs to apply it, noted by the engines as they applied it
//! ([`Engine::apply_noting`](crate::engine::Engine::apply_noting)). A
//! shipment finds those keys from the notes: the sections need not be
//! opened again, and a record sealed under keys a finished re-key has
//! dropped is still shipped with its keys.
//!
//! Cost: none until the first [`Database::ship`](crate::Database::ship);
//! after it, one lock and one `Arc` clone per commit, 24 bytes per noted
//! account, and up to [`SHIP_BUFFER`] bytes of memory held.

use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
};

use super::record::Seq;
use crate::engine::ShipNote;

/// Bytes of records the buffer holds at most.
pub(crate) const SHIP_BUFFER: usize = 32 * 1024 * 1024;

/// The heap a kept record holds besides its bytes, estimated: its slot in
/// the queue, the shared allocation's counts, and the allocator's own
/// overhead.
const RECORD_OVERHEAD: usize = 64;

/// A kept record: its sequence number, its bytes, and the accounts whose
/// keys it needs (`None` when it needs none).
pub(crate) type Kept = (Seq, Arc<[u8]>, Option<Arc<[ShipNote]>>);

#[derive(Debug, Default)]
struct Held {
    records: VecDeque<Kept>,
    bytes: usize,
}

/// The buffer of recent records.
#[derive(Debug, Default)]
pub(crate) struct ShipBuffer {
    on: AtomicBool,
    held: Mutex<Held>,
}

impl ShipBuffer {
    /// Start keeping records: from the next commit on.
    pub(crate) fn start(&self) {
        self.on.store(true, Ordering::Release);
    }

    /// True once [`start`](Self::start) was called. The apply step reads
    /// it before it applies a commit, and notes the commit's accounts and
    /// [`push`](Self::push)es it only when it is true, so every record
    /// the buffer holds has its notes.
    pub(crate) fn is_on(&self) -> bool {
        self.on.load(Ordering::Acquire)
    }

    /// Keep the record of commit `seq` and the accounts whose keys it
    /// needs, called in commit order once [`is_on`](Self::is_on).
    pub(crate) fn push(&self, seq: Seq, record: &Arc<[u8]>, notes: Vec<ShipNote>) {
        let notes = (!notes.is_empty()).then(|| Arc::<[ShipNote]>::from(notes));
        let size = record.len() + notes.as_ref().map_or(0, |n| size_of_val(&**n));
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        // A gap (a record kept before a restart of the buffer) is never
        // bridged: the buffer only ever holds consecutive records.
        if held
            .records
            .back()
            .is_some_and(|(last, ..)| *last + 1 != seq)
        {
            held.records.clear();
            held.bytes = 0;
        }
        held.bytes += size;
        held.records.push_back((seq, Arc::clone(record), notes));
        while held.bytes > SHIP_BUFFER && held.records.len() > 1 {
            if let Some((_, old, notes)) = held.records.pop_front() {
                held.bytes -= old.len() + notes.as_ref().map_or(0, |n| size_of_val(&**n));
            }
        }
    }

    /// The heap the buffer holds, estimated: its records' bytes, their
    /// notes, and [`RECORD_OVERHEAD`] each. 0 until the first shipment.
    pub(crate) fn heap_bytes(&self) -> usize {
        let held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        held.bytes + held.records.len() * RECORD_OVERHEAD
    }

    /// The records from `from` on, if the buffer holds `from` itself, in
    /// order; `None` when `from` is older than the buffer (or newer than
    /// its last record).
    pub(crate) fn from(&self, from: Seq) -> Option<Vec<Kept>> {
        let held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let first = held.records.front()?.0;
        let index = usize::try_from(from.checked_sub(first)?).ok()?;
        if index >= held.records.len() {
            return None;
        }
        Some(held.records.iter().skip(index).cloned().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(len: usize) -> Arc<[u8]> {
        vec![7u8; len].into()
    }

    #[test]
    fn test_nothing_is_kept_before_start() {
        let buffer = ShipBuffer::default();
        assert!(!buffer.is_on());
        assert!(buffer.from(1).is_none());
        assert_eq!(buffer.heap_bytes(), 0);
        buffer.start();
        assert!(buffer.is_on());
        buffer.push(2, &record(10), Vec::new());
        buffer.push(3, &record(10), Vec::new());
        assert_eq!(buffer.heap_bytes(), 2 * (10 + RECORD_OVERHEAD));
        let got: Vec<Seq> = buffer.from(2).unwrap().iter().map(|(s, ..)| *s).collect();
        assert_eq!(got, [2, 3]);
        assert_eq!(buffer.from(3).unwrap().len(), 1);
        assert!(buffer.from(1).is_none() && buffer.from(4).is_none());
    }

    #[test]
    fn test_the_oldest_records_go_past_the_bound_and_a_gap_clears() {
        let buffer = ShipBuffer::default();
        buffer.start();
        let big = SHIP_BUFFER / 4 + 1;
        for seq in 1..=5 {
            buffer.push(seq, &record(big), Vec::new());
        }
        // Four would pass the bound: the oldest two are gone.
        assert!(buffer.from(2).is_none());
        assert_eq!(buffer.from(3).unwrap().len(), 3);
        buffer.push(9, &record(1), Vec::new());
        assert!(buffer.from(5).is_none());
        assert_eq!(buffer.from(9).unwrap().len(), 1);
    }

    #[test]
    fn test_a_record_keeps_its_notes_and_they_count_against_the_bound() {
        let buffer = ShipBuffer::default();
        buffer.start();
        let note = ShipNote {
            engine: crate::engine::EngineId(2),
            collection: 7,
            account: [9; 16],
        };
        buffer.push(1, &record(10), vec![note, note]);
        buffer.push(2, &record(10), Vec::new());
        let held = buffer.from(1).unwrap();
        assert_eq!(held[0].2.as_deref(), Some(&[note, note][..]));
        assert!(held[1].2.is_none());
        assert_eq!(
            buffer.heap_bytes(),
            20 + 2 * size_of::<ShipNote>() + 2 * RECORD_OVERHEAD
        );
    }
}

//! What the chain store remembers of older versions (spec 22 §3.4): for each
//! version, what the keys its span wrote held before, packed together; and
//! with each key the versions that wrote it last, which say where to look.

use redb::{ReadOnlyTable, ReadableTable, Table, TableDefinition};

use crate::disk::{StoreError, ok, read};

/// `(version, batch, first key)` -> records in key order, back to back.
pub(crate) const PAST: TableDefinition<(u64, u32, &[u8]), &[u8]> = TableDefinition::new("past");

/// A key the state no longer holds that a kept version may have held -> its
/// marks, its deletion the last.
pub(crate) const GONE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("gone");

pub(crate) type PastTable<'txn> = Table<'txn, (u64, u32, &'static [u8]), &'static [u8]>;
pub(crate) type PastRead = ReadOnlyTable<(u64, u32, &'static [u8]), &'static [u8]>;
pub(crate) type GoneTable<'txn> = Table<'txn, &'static [u8], &'static [u8]>;

/// Bytes of a key's marks.
pub(crate) const MARKS: usize = 12;

/// Versions in a bucket of marks.
const BUCKET: u64 = 64;

/// Bytes of records after which a run closes, unless it holds one record
/// alone: with its key, a page's worth.
const RUN: usize = 3_900;

/// The versions that wrote a key, among the 64 around its last write; none
/// for a key that only the genesis or a loaded snapshot wrote.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Marks {
    bucket: u32,
    bits: u64,
}

impl Marks {
    /// Whether `version` wrote the key.
    pub(crate) fn has(self, version: u64) -> bool {
        u64::from(self.bucket) == version / BUCKET && self.bits >> (version % BUCKET) & 1 == 1
    }

    /// The marks once `version`, no older than any marked, wrote the key.
    pub(crate) fn with(self, version: u64) -> Marks {
        let bucket = u32::try_from(version / BUCKET).expect("a height below 2^38");
        let bits = if bucket == self.bucket { self.bits } else { 0 };
        Marks {
            bucket,
            bits: bits | 1 << (version % BUCKET),
        }
    }

    /// The last version that wrote the key; 0 when none is marked.
    pub(crate) fn last(self) -> u64 {
        u64::from(self.bucket) * BUCKET + u64::from(self.bits.checked_ilog2().unwrap_or(0))
    }

    /// The first marked version above `at`, and whether every marked version
    /// is, so that an older bucket may hold an earlier one above `at` too.
    fn after(self, at: u64) -> Option<(u64, bool)> {
        let start = u64::from(self.bucket) * BUCKET;
        let above = match (at + 1).saturating_sub(start) {
            skip @ 0..BUCKET => self.bits >> skip << skip,
            _ => 0,
        };
        let first = start + u64::from(above.trailing_zeros());
        (above != 0).then_some((first, above == self.bits))
    }

    pub(crate) fn encode(self) -> [u8; MARKS] {
        let mut out = [0; MARKS];
        out[..4].copy_from_slice(&self.bucket.to_le_bytes());
        out[4..].copy_from_slice(&self.bits.to_le_bytes());
        out
    }

    /// The marks that `bytes` starts with.
    pub(crate) fn decode(bytes: &[u8]) -> Marks {
        Marks {
            bucket: u32::from_le_bytes(bytes[..4].try_into().expect("4 bytes")),
            bits: u64::from_le_bytes(bytes[4..MARKS].try_into().expect("8 bytes")),
        }
    }
}

/// What a key held before a span first wrote it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Record<'a> {
    pub(crate) key: &'a [u8],
    /// `None` for a key that was absent.
    pub(crate) old: Option<&'a [u8]>,
    /// The key's marks then.
    pub(crate) marks: Marks,
}

/// Bytes of a record before its key and value: the key's length, the value's
/// length, whether there was a value, the marks.
const HEAD: usize = 4 + 4 + 1 + MARKS;

impl Record<'_> {
    fn len(&self) -> usize {
        HEAD + self.key.len() + self.old.map_or(0, <[u8]>::len)
    }

    fn write(&self, out: &mut Vec<u8>) {
        for part in [self.key, self.old.unwrap_or(&[])] {
            let len = u32::try_from(part.len()).expect("a key or value the state takes");
            out.extend_from_slice(&len.to_le_bytes());
        }
        out.push(u8::from(self.old.is_some()));
        out.extend_from_slice(&self.marks.encode());
        out.extend_from_slice(self.key);
        out.extend_from_slice(self.old.unwrap_or(&[]));
    }
}

/// The records of a run.
pub(crate) fn records(mut run: &[u8]) -> impl Iterator<Item = Record<'_>> {
    let len = |bytes: &[u8]| u32::from_le_bytes(bytes.try_into().expect("4 bytes")) as usize;
    std::iter::from_fn(move || {
        if run.is_empty() {
            return None;
        }
        let (head, rest) = run.split_at(HEAD);
        let (key, rest) = rest.split_at(len(&head[..4]));
        let (old, rest) = rest.split_at(len(&head[4..8]));
        run = rest;
        Some(Record {
            key,
            old: (head[8] == 1).then_some(old),
            marks: Marks::decode(&head[9..]),
        })
    })
}

/// Packs the records of one transaction's part of a span into runs.
pub(crate) struct Runs {
    version: u64,
    batch: u32,
    first: Vec<u8>,
    run: Vec<u8>,
    /// Records packed, and bytes of keys and runs written.
    pub(crate) count: u64,
    pub(crate) bytes: u64,
}

impl Runs {
    /// The next batch of `version`'s span.
    pub(crate) fn next(table: &PastTable<'_>, version: u64) -> Result<Runs, StoreError> {
        let mut written = ok(table.range((version, 0, &[][..])..(version + 1, 0, &[][..])))?;
        let batch = match written.next_back() {
            Some(row) => ok(row)?.0.value().1 + 1,
            None => 0,
        };
        Ok(Runs {
            version,
            batch,
            first: Vec::new(),
            run: Vec::new(),
            count: 0,
            bytes: 0,
        })
    }

    /// Adds a record, whose key is above the one before.
    pub(crate) fn add(
        &mut self,
        table: &mut PastTable<'_>,
        record: &Record<'_>,
    ) -> Result<(), StoreError> {
        if self.run.len() + record.len() > RUN {
            self.close(table)?;
        }
        if self.run.is_empty() {
            self.first = record.key.to_vec();
        }
        record.write(&mut self.run);
        self.count += 1;
        Ok(())
    }

    /// Writes the run that is open, if any.
    pub(crate) fn close(&mut self, table: &mut PastTable<'_>) -> Result<(), StoreError> {
        if !self.run.is_empty() {
            let key = (self.version, self.batch, self.first.as_slice());
            ok(table.insert(key, self.run.as_slice()))?;
            self.bytes += (12 + self.first.len() + self.run.len()) as u64;
            self.run.clear();
        }
        Ok(())
    }
}

/// What a key held at a version, as [`before`] finds it.
pub(crate) enum Then {
    /// What it holds now, or is absent as it is now: nothing wrote it since.
    Same,
    /// Another value, or none.
    Was(Option<Vec<u8>>),
}

/// What `key`, whose marks are `marks`, held when version `at` was sealed.
pub(crate) fn before(table: &PastRead, key: &[u8], at: u64, mut marks: Marks) -> Then {
    let mut found = Then::Same;
    while let Some((version, all)) = marks.after(at) {
        let (old, earlier) = find(table, key, version).expect("a record its key's marks name");
        found = Then::Was(old);
        if !all {
            break;
        }
        marks = earlier;
    }
    found
}

/// The record of `key` in the span of `version`: the value and the marks.
fn find(table: &PastRead, key: &[u8], version: u64) -> Option<(Option<Vec<u8>>, Marks)> {
    // In each batch, the last one first, only the last run that starts at or
    // below the key can hold it.
    let mut batch = u32::MAX;
    loop {
        let mut runs = read(table.range((version, 0, &[][..])..=(version, batch, key)));
        let (at, run) = read(runs.next_back()?);
        let (_, found, first) = at.value();
        if first <= key {
            if let Some(r) = records(run.value()).find(|r| r.key == key) {
                return Some((r.old.map(<[u8]>::to_vec), r.marks));
            }
            batch = found.checked_sub(1)?;
        } else {
            batch = found;
        }
    }
}

/// Forgets what only reading as a version below `oldest` needs: the records
/// of the versions up to it, and the marks of the keys among them that were
/// deleted at or before it and not written since.
pub(crate) fn forget(
    past: &mut PastTable<'_>,
    gone: &mut GoneTable<'_>,
    oldest: u64,
) -> Result<(), StoreError> {
    let below = (0, 0, &[][..])..(oldest + 1, 0, &[][..]);
    for row in ok(past.extract_from_if(below, |_, _| true))? {
        let (_, run) = ok(row)?;
        for record in records(run.value()) {
            let last = ok(gone.get(record.key))?.map(|m| Marks::decode(m.value()).last());
            if last.is_some_and(|last| last <= oldest) {
                ok(gone.remove(record.key))?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn marks(versions: &[u64]) -> Marks {
        versions.iter().fold(Marks::default(), |m, v| m.with(*v))
    }

    #[test]
    fn marks_tell_the_last_bucket_of_writes() {
        let none = Marks::default();
        assert_eq!((none.last(), none.after(0), none.has(0)), (0, None, false));
        // Both ends of a bucket, and the first of the next.
        let m = marks(&[1, 63]);
        assert!(m.has(1) && m.has(63) && !m.has(2) && !m.has(65) && !m.has(127));
        assert_eq!(m.last(), 63);
        assert_eq!(m.after(0), Some((1, true)));
        assert_eq!(m.after(1), Some((63, false)));
        assert_eq!(m.after(62), Some((63, false)));
        assert_eq!(m.after(63), None);
        let m = m.with(64);
        assert!(m.has(64) && !m.has(63) && !m.has(0));
        assert_eq!((m.last(), m.after(0)), (64, Some((64, true))));
        assert_eq!((m.after(63), m.after(64)), (Some((64, true)), None));
        let m = m.with(127);
        assert_eq!((m.last(), m.after(64)), (127, Some((127, false))));
        assert_eq!((m.after(126), m.after(127)), (Some((127, false)), None));
        // A jump over several buckets, and one version marked twice.
        let m = m.with(1_000).with(1_000);
        assert_eq!((m.last(), m.after(127)), (1_000, Some((1_000, true))));
        assert_eq!(m.after(u64::MAX - 1), None);
        assert_eq!(Marks::decode(&m.encode()), m);
        assert_eq!(Marks::decode(&[&m.encode()[..], b"value"].concat()), m);
    }

    #[test]
    fn records_come_back_from_their_run() {
        let all = [
            Record {
                key: b"",
                old: Some(b"of no key"),
                marks: marks(&[7]),
            },
            Record {
                key: b"absent",
                old: None,
                marks: Marks::default(),
            },
            Record {
                key: b"empty",
                old: Some(b""),
                marks: marks(&[64, 90]),
            },
        ];
        let mut run = Vec::new();
        for record in &all {
            record.write(&mut run);
        }
        assert_eq!(run.len(), all.iter().map(Record::len).sum::<usize>());
        assert_eq!(records(&run).collect::<Vec<_>>(), all);
        assert_eq!(records(&[]).count(), 0);
    }

    #[test]
    fn a_record_is_found_in_whatever_run_and_batch_has_it() {
        use redb::{Database, ReadableDatabase, backends::InMemoryBackend};
        let db = Database::builder()
            .create_with_backend(InMemoryBackend::new())
            .unwrap();
        let txn = db.begin_write().unwrap();
        let key = |i: u32| i.to_be_bytes();
        {
            let mut past = txn.open_table(PAST).unwrap();
            // Two batches of version 5: the even keys, then the odd ones
            // from 101 on; and a version on each side.
            for (version, from, step) in [(4, 0, 1), (5, 0, 2), (5, 101, 2), (6, 0, 1)] {
                let mut runs = Runs::next(&past, version).unwrap();
                for i in (from..1_000u32).step_by(step) {
                    let old = [version.to_be_bytes(), u64::from(i).to_be_bytes()].concat();
                    let record = Record {
                        key: &key(i),
                        old: Some(&old),
                        marks: marks(&[version - 1]),
                    };
                    runs.add(&mut past, &record).unwrap();
                }
                runs.close(&mut past).unwrap();
                assert!(runs.bytes > 0 && runs.count >= 400);
            }
            assert_eq!(Runs::next(&past, 5).unwrap().batch, 2);
            assert_eq!(Runs::next(&past, 7).unwrap().batch, 0);
        }
        txn.commit().unwrap();
        let table = db.begin_read().unwrap().open_table(PAST).unwrap();
        assert!(read(table.iter()).count() > 20, "many runs");
        for i in 0..1_000u32 {
            let found = find(&table, &key(i), 5);
            let want = (i % 2 == 0 || i >= 101)
                .then(|| [5u64.to_be_bytes(), u64::from(i).to_be_bytes()].concat())
                .map(|old| (Some(old), marks(&[4])));
            assert_eq!(found, want, "{i}");
        }
        assert_eq!(find(&table, b"", 5), None);
        assert_eq!(find(&table, &key(1), 7), None);
    }
}

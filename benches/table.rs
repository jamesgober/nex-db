//! Benchmarks of the session table's fixed-key table on its own, at sizes
//! the auth engine's own benchmark does not build through commits.
//!
//! ```text
//! cargo bench --bench table
//! NEX_BENCH_LARGE=1 cargo bench --bench table   # also 10 and 100 million
//! ```

#[path = "../src/table/mod.rs"]
mod table;

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use table::Table;

/// Slot words and extension words as the session table uses them.
type Sessions = Table<14, 25>;

/// A key spread like a MAC output.
fn key(n: u64) -> [u8; 32] {
    let mut x = n.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut k = [0; 32];
    for chunk in k.chunks_exact_mut(8) {
        x ^= x >> 30;
        x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x ^= x >> 27;
        x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
        x ^= x >> 31;
        chunk.copy_from_slice(&x.to_le_bytes());
    }
    k
}

fn get_hit(c: &mut Criterion) {
    let mut sizes = vec![1_000_000u64];
    if std::env::var_os("NEX_BENCH_LARGE").is_some() {
        sizes.extend([10_000_000, 100_000_000]);
    }
    for n in sizes {
        let table = Sessions::new(16, 512, n as usize);
        for i in 0..n {
            let _ = table.insert(&key(i), &[i; 14], None, i).unwrap();
        }
        // Memory per entry, slots and control bytes included.
        eprintln!(
            "table/memory: {n} entries, {} bytes each",
            table.memory() / n as usize
        );
        // Up to a million keys spread over the whole table, old and new.
        let sample = n.min(1 << 20);
        let keys: Vec<[u8; 32]> = (0..sample).map(|j| key(j * (n / sample))).collect();
        let misses: Vec<[u8; 32]> = (0..sample).map(|j| key(n + j)).collect();
        let mut i = 0usize;
        let mut group = c.benchmark_group("table/get_hit");
        let _ = group.bench_function(format!("{n}"), |b| {
            b.iter(|| {
                i = (i + 7_919) % keys.len();
                black_box(table.get(black_box(&keys[i])))
            });
        });
        group.finish();
        let mut group = c.benchmark_group("table/get_miss");
        let _ = group.bench_function(format!("{n}"), |b| {
            b.iter(|| {
                i = (i + 7_919) % misses.len();
                black_box(table.get(black_box(&misses[i])))
            });
        });
        group.finish();
        // The comparison: the standard map behind a read-write lock, the
        // same keys and values.
        let mut map = std::collections::HashMap::with_capacity(n as usize);
        for i in 0..n {
            let _ = map.insert(key(i), [i; 14]);
        }
        let map = std::sync::RwLock::new(map);
        let mut group = c.benchmark_group("table/std_hashmap_rwlock_hit");
        let _ = group.bench_function(format!("{n}"), |b| {
            b.iter(|| {
                i = (i + 7_919) % keys.len();
                let map = map.read().unwrap();
                black_box(map.get(black_box(&keys[i])).copied())
            });
        });
        group.finish();
        // Eight threads reading at once, 10,000 reads each per iteration:
        // the table's readers write nothing shared, the lock's readers all
        // write its count.
        const THREADS: usize = 8;
        const READS: usize = 10_000;
        let mut group = c.benchmark_group("table/get_hit_8_threads");
        let _ = group.throughput(criterion::Throughput::Elements((THREADS * READS) as u64));
        let _ = group.bench_function(format!("{n}"), |b| {
            b.iter(|| {
                std::thread::scope(|s| {
                    for t in 0..THREADS {
                        let (table, keys) = (&table, &keys);
                        s.spawn(move || {
                            let mut j = t * 104_729;
                            for _ in 0..READS {
                                j = (j + 7_919) % keys.len();
                                black_box(table.get(&keys[j]));
                            }
                        });
                    }
                });
            });
        });
        group.finish();
        let mut group = c.benchmark_group("table/std_hashmap_rwlock_hit_8_threads");
        let _ = group.throughput(criterion::Throughput::Elements((THREADS * READS) as u64));
        let _ = group.bench_function(format!("{n}"), |b| {
            b.iter(|| {
                std::thread::scope(|s| {
                    for t in 0..THREADS {
                        let (map, keys) = (&map, &keys);
                        s.spawn(move || {
                            let mut j = t * 104_729;
                            for _ in 0..READS {
                                j = (j + 7_919) % keys.len();
                                let map = map.read().unwrap();
                                black_box(map.get(&keys[j]).copied());
                            }
                        });
                    }
                });
            });
        });
        group.finish();
        // Readers and writers at once, as sessions are validated while
        // others are issued and revoked: each writer inserts a new key and
        // removes it again, 1,000 times per iteration, so the size stays
        // `n`; each reader reads 10,000 existing keys. Throughput counts
        // reads and writes. The table's writers lock one shard and its
        // readers never wait; the map's writers take the whole lock.
        const WRITES: usize = 1_000;
        for writers in [1usize, 4] {
            let readers = THREADS - writers;
            let elements = (readers * READS + writers * WRITES * 2) as u64;
            let name = format!("{n}/{readers}r{writers}w");
            let mut group = c.benchmark_group("table/mixed_8_threads");
            let _ = group.throughput(criterion::Throughput::Elements(elements));
            let mut round = 0u64;
            let _ = group.bench_function(&name, |b| {
                b.iter(|| {
                    round += 1;
                    std::thread::scope(|s| {
                        for t in 0..readers {
                            let (table, keys) = (&table, &keys);
                            s.spawn(move || {
                                let mut j = t * 104_729;
                                for _ in 0..READS {
                                    j = (j + 7_919) % keys.len();
                                    black_box(table.get(&keys[j]));
                                }
                            });
                        }
                        for w in 0..writers {
                            let table = &table;
                            s.spawn(move || {
                                let base = n + (round * 16 + w as u64) * WRITES as u64;
                                for j in 0..WRITES as u64 {
                                    let at =
                                        table.insert(&key(base + j), &[j; 14], None, j).unwrap();
                                    assert!(table.remove(at));
                                }
                            });
                        }
                    });
                });
            });
            group.finish();
            let mut group = c.benchmark_group("table/std_hashmap_rwlock_mixed_8_threads");
            let _ = group.throughput(criterion::Throughput::Elements(elements));
            let mut round = 0u64;
            let _ = group.bench_function(&name, |b| {
                b.iter(|| {
                    round += 1;
                    std::thread::scope(|s| {
                        for t in 0..readers {
                            let (map, keys) = (&map, &keys);
                            s.spawn(move || {
                                let mut j = t * 104_729;
                                for _ in 0..READS {
                                    j = (j + 7_919) % keys.len();
                                    let map = map.read().unwrap();
                                    black_box(map.get(&keys[j]).copied());
                                }
                            });
                        }
                        for w in 0..writers {
                            let map = &map;
                            s.spawn(move || {
                                let base = n + (round * 16 + w as u64) * WRITES as u64;
                                for j in 0..WRITES as u64 {
                                    let k = key(base + j);
                                    let _ = map.write().unwrap().insert(k, [j; 14]);
                                    assert!(map.write().unwrap().remove(&k).is_some());
                                }
                            });
                        }
                    });
                });
            });
            group.finish();
        }
    }
}

criterion_group!(benches, get_hit);
criterion_main!(benches);

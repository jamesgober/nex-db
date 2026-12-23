//! A commit log segment file, opened and replayed as the database opens its log.
//! Inputs past 1048576 bytes are cut (`nex_db::fuzz::run_named`).

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    nex_db::fuzz::run_named("log_segment", data);
});

//! A backup's store dump, read as a restore reads it.
//! Inputs past 1048576 bytes are cut (`nex_db::fuzz::run_named`).

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    nex_db::fuzz::run_named("dump", data);
});

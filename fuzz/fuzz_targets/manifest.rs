//! A backup manifest.
//! Inputs past 65536 bytes are cut (`nex_db::fuzz::run_named`).

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    nex_db::fuzz::run_named("manifest", data);
});

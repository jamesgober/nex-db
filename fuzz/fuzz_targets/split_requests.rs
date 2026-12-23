//! Request frames to the auth process, each handled by an auth process on a database of its own.
//! Inputs past 262144 bytes are cut (`nex_db::fuzz::run_named`).

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    nex_db::fuzz::run_named("split_requests", data);
});

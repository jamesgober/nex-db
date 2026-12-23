//! The application's readers of the auth process's replies.
//! Inputs past 262144 bytes are cut (`nex_db::fuzz::run_named`).

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    nex_db::fuzz::run_named("split_replies", data);
});

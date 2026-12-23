//! A shipment past its seal: head, keys, and records, as a replica reads them.
//! Inputs past 1048576 bytes are cut (`nex_db::fuzz::run_named`).

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    nex_db::fuzz::run_named("shipment", data);
});

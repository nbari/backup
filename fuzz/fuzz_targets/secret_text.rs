#![no_main]

use backup::format1::fuzz;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    fuzz::browse(data);
    fuzz::writer(data);
    fuzz::key_file(data);
});

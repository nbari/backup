#![no_main]

use backup::format1::fuzz;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    fuzz::recipient_text(data);
    fuzz::reference_text(data);
    fuzz::catalog_code(data);
});

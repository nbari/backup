#![no_main]

use backup::format1::fuzz;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| fuzz::piece(data, std::path::Path::new(".")));

#![no_main]

use std::path::Path;

use backup::format1::fuzz;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| fuzz::sealed_stream(data, Path::new(".")));

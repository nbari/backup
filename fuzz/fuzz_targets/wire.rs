#![no_main]

use backup::format1::fuzz;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    fuzz::recipient_key(data);
    fuzz::encapsulation(data);
    fuzz::founder_signing_key(data);
    fuzz::writer_signing_key(data);
    fuzz::signature(data);
    fuzz::session_wrap(data);
    fuzz::export_wrap(data);
    fuzz::slot(data);
    fuzz::head(data);
    fuzz::backup_id(data);
    fuzz::term_salt(data);
    fuzz::manifest_salt(data);
    fuzz::destination_id(data);
    fuzz::session_ident(data);
    fuzz::export_id(data);
    fuzz::key_ident(data);
    fuzz::piece_key(data);
});

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let _ = scourge_parser_fuzz::bundle_manifest(input);
});

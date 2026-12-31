#![no_main]

use libfuzzer_sys::fuzz_target;
use stanzad::xml::XmlReader;

fuzz_target!(|data: &[u8]| {
    // Whole-buffer pass
    let mut reader = XmlReader::new();
    let _ = reader.feed(data, true);

    // 1-byte chunked pass (exercises cross-chunk UTF-8 and partial tokens)
    let mut chunked = XmlReader::new();
    for byte in data {
        if chunked.feed(std::slice::from_ref(byte), false).is_err() {
            break;
        }
    }
    let _ = chunked.feed(&[], true);
});

//! What arrives over the service's connection. The service runs with more
//! rights than its callers, so a caller's bytes are hostile input, and so
//! are the service's bytes to a caller that cannot be sure who answered.
//!
//! The fuzzer's bytes are taken for a stream. Frames are read from it
//! until it ends, and each is read as a message of either side. A frame
//! that is no message is an error; the stream goes on with the next
//! frame, as a connection does.

#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use warden_ipc::frame::read_frame;
use warden_ipc::{ClientMessage, MAX_FRAME, ServerMessage};

fuzz_target!(|data: &[u8]| {
    let mut stream = Cursor::new(data);
    let mut frame = Vec::new();
    while read_frame(&mut stream, &mut frame).is_ok() {
        assert!(!frame.is_empty() && frame.len() <= MAX_FRAME);
        // A message that was read can be written again.
        if let Ok(message) = serde_json::from_slice::<ClientMessage>(&frame) {
            serde_json::to_vec(&message).expect("a message that was read can be written");
        }
        if let Ok(message) = serde_json::from_slice::<ServerMessage>(&frame) {
            serde_json::to_vec(&message).expect("a message that was read can be written");
        }
    }
});

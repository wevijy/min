// SPDX-License-Identifier: Apache-2.0
//! TASK-330 #3: sealing and opening a file take memory independent of its
//! size. 100 MiB go through `seal_file` into a pipe and out of
//! `FileOpener::open_file` into a checking sink; the process peak RSS
//! (`VmHWM`) must not grow by anything like the file. Linux only: the
//! instrument is `/proc/self/status`. nextest runs each test in its own
//! process, so the peak belongs to this test alone.
#![cfg(target_os = "linux")]

use std::io::{Read, Write};

use min_crypto::file_seal::{seal_file, FileOpener, FILE_CHUNK_LEN};

const SIZE: u64 = 100 * 1024 * 1024;
const MIB: u64 = 1024 * 1024;

/// Deterministic plaintext, generated on the fly so the test holds none of it.
struct Stream {
    state: u64,
    left: u64,
}

impl Stream {
    fn new(len: u64) -> Self {
        Self {
            state: 0x9e37_79b9_7f4a_7c15,
            left: len,
        }
    }

    fn next_byte(&mut self) -> u8 {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        self.state as u8
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(self.left as usize);
        for byte in &mut buf[..n] {
            *byte = self.next_byte();
        }
        self.left -= n as u64;
        Ok(n)
    }
}

/// A sink that compares what it gets with the same stream regenerated.
struct Check {
    expected: Stream,
    seen: u64,
}

impl Write for Check {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        for (i, byte) in buf.iter().enumerate() {
            assert_eq!(
                *byte,
                self.expected.next_byte(),
                "byte {}",
                self.seen + i as u64
            );
        }
        self.seen += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Peak resident set of this process, bytes.
fn peak_rss() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("/proc/self/status");
    let line = status
        .lines()
        .find(|line| line.starts_with("VmHWM:"))
        .expect("VmHWM line");
    let kib: u64 = line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse().ok())
        .expect("VmHWM value");
    kib * 1024
}

#[test]
#[allow(clippy::print_stderr)] // the two peaks are the reading, printed on green too
fn hundred_mib_seal_and_open_in_constant_memory() {
    let file_key = [0x5a; 32];
    let file_id = [0xa5; 32];
    let before = peak_rss();

    let (reader, writer) = std::io::pipe().expect("pipe");
    let sealer = std::thread::spawn(move || {
        seal_file(
            &file_key,
            &file_id,
            FILE_CHUNK_LEN,
            Stream::new(SIZE),
            writer,
        )
    });
    let mut sink = Check {
        expected: Stream::new(SIZE),
        seen: 0,
    };
    FileOpener::new(&file_key, &file_id, FILE_CHUNK_LEN, SIZE)
        .expect("opener")
        .open_file(reader, &mut sink)
        .expect("open");
    let sealed = sealer.join().expect("sealer thread").expect("seal");
    assert_eq!(sealed, SIZE);
    assert_eq!(sink.seen, SIZE);
    let grown = peak_rss().saturating_sub(before);
    assert!(
        grown < 8 * MIB,
        "peak RSS grew by {} KiB over a {} MiB file",
        grown / 1024,
        SIZE / MIB
    );

    // Live control: the same instrument must see a buffer the size of the
    // file, or the bound above says nothing.
    let after = peak_rss();
    let whole = std::hint::black_box(vec![1u8; SIZE as usize]);
    let control = peak_rss().saturating_sub(after);
    assert!(
        control >= SIZE * 9 / 10,
        "VmHWM grew by only {} KiB for a {} MiB buffer",
        control / 1024,
        SIZE / MIB
    );
    eprintln!(
        "file_seal memory: sealed+opened {} MiB, peak grew {} KiB; control buffer grew it {} KiB",
        SIZE / MIB,
        grown / 1024,
        control / 1024
    );
    drop(whole);
}

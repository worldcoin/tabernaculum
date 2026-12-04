//! Drains captured worker output into a bounded channel, one line per message, tagged by worker.
//!
//! The drain never blocks on its consumer: when the channel is full, lines are dropped and
//! counted, so slow or absent readers cannot stall workers on a full pipe.

use std::{
    io,
    os::fd::OwnedFd,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use tokio::{
    io::{AsyncRead, AsyncReadExt},
    net::unix::pipe,
    sync::mpsc,
};

use super::{WorkerId, core::lock};

/// Longest line delivered whole; longer output arrives in chunks of this size.
pub const MAX_OUTPUT_LINE_BYTES: usize = 64 * 1024;

/// Which worker stream a line came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputStream {
    /// The worker's stdout.
    Stdout,
    /// The worker's stderr.
    Stderr,
}

/// One line of captured worker output, without its trailing newline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputLine {
    /// The worker that wrote it.
    pub worker: WorkerId,
    /// The stream it was written to.
    pub stream: OutputStream,
    /// At most [`MAX_OUTPUT_LINE_BYTES`] bytes.
    pub line: Vec<u8>,
    /// More of this line follows in the stream's next message.
    pub continued: bool,
}

/// The channel every drain task fills, and the count of lines it had to drop.
pub(crate) struct Drain {
    sender: mpsc::Sender<OutputLine>,
    receiver: Mutex<Option<mpsc::Receiver<OutputLine>>>,
    dropped: Arc<AtomicU64>,
}

impl Drain {
    /// A drain whose channel holds `capacity` lines; `capacity` must be positive and at most
    /// [`tokio::sync::Semaphore::MAX_PERMITS`].
    pub(crate) fn new(capacity: usize) -> Self {
        let (sender, receiver) = mpsc::channel(capacity);
        Self {
            sender,
            receiver: Mutex::new(Some(receiver)),
            dropped: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Drains a new worker's pipes on two tasks until they reach EOF at its exit. Must run
    /// inside a tokio runtime with I/O enabled.
    pub(crate) fn add(&self, worker: WorkerId, stdout: OwnedFd, stderr: OwnedFd) -> io::Result<()> {
        let streams = [
            (OutputStream::Stdout, pipe::Receiver::from_owned_fd(stdout)?),
            (OutputStream::Stderr, pipe::Receiver::from_owned_fd(stderr)?),
        ];
        for (stream, reader) in streams {
            let line = Line {
                worker,
                stream,
                partial: Vec::new(),
            };
            tokio::spawn(drain(
                line,
                reader,
                self.sender.clone(),
                Arc::clone(&self.dropped),
            ));
        }
        Ok(())
    }

    /// The receiving end, handed out once.
    pub(crate) fn take_receiver(&self) -> Option<mpsc::Receiver<OutputLine>> {
        lock(&self.receiver).take()
    }

    /// Lines lost to a full or dropped receiver.
    pub(crate) fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

/// One stream's line in progress.
struct Line {
    worker: WorkerId,
    stream: OutputStream,
    /// Bytes after the last newline.
    partial: Vec<u8>,
}

/// Reads one pipe until EOF, delivering lines without ever waiting on the receiver.
async fn drain(
    mut line: Line,
    mut reader: impl AsyncRead + Unpin,
    sender: mpsc::Sender<OutputLine>,
    dropped: Arc<AtomicU64>,
) {
    let mut deliver = |output: OutputLine| {
        if sender.try_send(output).is_err() {
            dropped.fetch_add(1, Ordering::Relaxed);
        }
    };
    let mut buffer = vec![0; MAX_OUTPUT_LINE_BYTES];
    loop {
        match reader.read(&mut buffer).await {
            Ok(0) => break,
            Ok(length) => split(&mut line, &buffer[..length], &mut deliver),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => {
                tracing::warn!(dependency = "worker_output", worker = %line.worker, %error, "worker output read failed");
                break;
            }
        }
    }
    // The worker exited mid-line: the rest still arrives.
    if !line.partial.is_empty() {
        emit(&mut line, false, &mut deliver);
    }
}

/// Emits every complete line and every full chunk; keeps the rest for the next read.
fn split(line: &mut Line, bytes: &[u8], deliver: &mut impl FnMut(OutputLine)) {
    for piece in bytes.split_inclusive(|&byte| byte == b'\n') {
        let complete = piece.last() == Some(&b'\n');
        let mut body = if complete {
            &piece[..piece.len() - 1]
        } else {
            piece
        };
        while line.partial.len() + body.len() > MAX_OUTPUT_LINE_BYTES {
            let take = MAX_OUTPUT_LINE_BYTES - line.partial.len();
            line.partial.extend_from_slice(&body[..take]);
            body = &body[take..];
            emit(line, true, deliver);
        }
        line.partial.extend_from_slice(body);
        if complete {
            emit(line, false, deliver);
        }
    }
}

/// Delivers the line in progress and starts a new one.
fn emit(line: &mut Line, continued: bool, deliver: &mut impl FnMut(OutputLine)) {
    deliver(OutputLine {
        worker: line.worker,
        stream: line.stream,
        line: std::mem::take(&mut line.partial),
        continued,
    });
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncWriteExt, DuplexStream, duplex};

    use super::*;

    const WORKER: WorkerId = WorkerId {
        slot: 1,
        generation: 7,
    };

    /// A complete line from the test worker.
    fn line(stream: OutputStream, bytes: &[u8]) -> OutputLine {
        OutputLine {
            worker: WORKER,
            stream,
            line: bytes.to_vec(),
            continued: false,
        }
    }

    /// Drains one in-memory stream, as `Drain::add` does for each pipe.
    fn drained(drain: &Drain, stream: OutputStream) -> DuplexStream {
        let (writer, reader) = duplex(4 * MAX_OUTPUT_LINE_BYTES);
        let line = Line {
            worker: WORKER,
            stream,
            partial: Vec::new(),
        };
        tokio::spawn(drain_task(drain, line, reader));
        writer
    }

    /// The drain future for one stream, built as `Drain::add` builds it.
    fn drain_task(
        drain: &Drain,
        line: Line,
        reader: DuplexStream,
    ) -> impl std::future::Future<Output = ()> + use<> {
        super::drain(
            line,
            reader,
            drain.sender.clone(),
            Arc::clone(&drain.dropped),
        )
    }

    /// The next line, failing after two seconds.
    async fn receive(receiver: &mut mpsc::Receiver<OutputLine>) -> OutputLine {
        tokio::time::timeout(Duration::from_secs(2), receiver.recv())
            .await
            .expect("a line in time")
            .expect("an open channel")
    }

    #[tokio::test]
    async fn lines_are_tagged_and_split_and_flushed_at_eof() {
        let drain = Drain::new(64);
        let mut receiver = drain.take_receiver().unwrap();
        assert!(drain.take_receiver().is_none());
        let mut stdout = drained(&drain, OutputStream::Stdout);
        let mut stderr = drained(&drain, OutputStream::Stderr);

        stdout.write_all(b"one\ntwo\npar").await.unwrap();
        assert_eq!(
            receive(&mut receiver).await,
            line(OutputStream::Stdout, b"one")
        );
        assert_eq!(
            receive(&mut receiver).await,
            line(OutputStream::Stdout, b"two")
        );
        stdout.write_all(b"tial\n").await.unwrap();
        assert_eq!(
            receive(&mut receiver).await,
            line(OutputStream::Stdout, b"partial")
        );

        stderr.write_all(b"\n").await.unwrap();
        assert_eq!(
            receive(&mut receiver).await,
            line(OutputStream::Stderr, b"")
        );
        // The worker exits mid-line: the rest still arrives.
        stderr.write_all(b"last words").await.unwrap();
        drop((stdout, stderr));
        assert_eq!(
            receive(&mut receiver).await,
            line(OutputStream::Stderr, b"last words")
        );
        assert_eq!(drain.dropped(), 0);
        drop(drain);
        assert!(
            tokio::time::timeout(Duration::from_secs(2), receiver.recv())
                .await
                .expect("channel to close in time")
                .is_none()
        );
    }

    #[tokio::test]
    async fn long_lines_arrive_in_bounded_chunks() {
        let drain = Drain::new(64);
        let mut receiver = drain.take_receiver().unwrap();
        let mut stdout = drained(&drain, OutputStream::Stdout);
        // A line of exactly two chunks ends with a full-size chunk that is not continued.
        let writer = tokio::spawn(async move {
            for length in [2 * MAX_OUTPUT_LINE_BYTES + 5, 2 * MAX_OUTPUT_LINE_BYTES] {
                let mut bytes = vec![b'z'; length];
                bytes.push(b'\n');
                stdout.write_all(&bytes).await.unwrap();
            }
        });
        let mut chunks = Vec::new();
        for _ in 0..5 {
            let line = receive(&mut receiver).await;
            chunks.push((line.line.len(), line.continued));
        }
        writer.await.unwrap();
        let full = MAX_OUTPUT_LINE_BYTES;
        assert_eq!(
            chunks,
            [
                (full, true),
                (full, true),
                (5, false),
                (full, true),
                (full, false)
            ]
        );
    }

    #[tokio::test]
    async fn a_full_channel_drops_lines_instead_of_blocking_the_worker() {
        let drain = Drain::new(1);
        let mut stdout = drained(&drain, OutputStream::Stdout);
        // Far more than the stream buffers: this only finishes because the drain keeps reading.
        for _ in 0..10_000 {
            stdout.write_all(&[b'x'; 99]).await.unwrap();
            stdout.write_all(b"\n").await.unwrap();
        }
        drop(stdout);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while drain.dropped() < 9_999 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "dropped {}",
                drain.dropped()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let mut receiver = drain.take_receiver().unwrap();
        assert!(receiver.try_recv().is_ok());
        assert!(receiver.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_dropped_receiver_still_drains_without_blocking() {
        let drain = Drain::new(1);
        drop(drain.take_receiver().unwrap());
        let mut stdout = drained(&drain, OutputStream::Stdout);
        for _ in 0..10_000 {
            stdout.write_all(&[b'x'; 99]).await.unwrap();
            stdout.write_all(b"\n").await.unwrap();
        }
        drop(stdout);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while drain.dropped() < 10_000 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "dropped {}",
                drain.dropped()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

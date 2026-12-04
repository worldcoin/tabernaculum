//! `SOCK_SEQPACKET` Unix sockets with optional `SCM_RIGHTS` file-descriptor passing.

use std::{
    io, mem,
    os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd},
    ptr,
};

use tokio::io::{Interest, unix::AsyncFd};

/// Most descriptors one message carries: a worker's IPC socket plus its stdout and stderr.
pub(crate) const MAX_PASSED_FDS: usize = 3;

/// Ancillary space for [`MAX_PASSED_FDS`] descriptors, aligned for `cmsghdr`.
#[repr(C, align(8))]
struct Control([u8; 32]);

/// One end of a `SOCK_SEQPACKET` pair capable of sending and receiving up to
/// [`MAX_PASSED_FDS`] file descriptors alongside each message.
pub(crate) struct SeqPacket(OwnedFd);

impl SeqPacket {
    /// Creates a connected, close-on-exec `SOCK_SEQPACKET` pair.
    pub(crate) fn pair() -> io::Result<(Self, Self)> {
        let mut fds = [0; 2];
        // SAFETY: socketpair writes two descriptors into this owned array on success.
        if unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: Both descriptors are new and owned only here.
        Ok(unsafe {
            (
                Self(OwnedFd::from_raw_fd(fds[0])),
                Self(OwnedFd::from_raw_fd(fds[1])),
            )
        })
    }

    /// Makes sends and receives return `WouldBlock` instead of waiting.
    fn set_nonblocking(&self) -> io::Result<()> {
        // SAFETY: fcntl reads and updates only this owned descriptor's status flags.
        let flags = unsafe { libc::fcntl(self.0.as_raw_fd(), libc::F_GETFL) };
        if flags < 0
            || unsafe { libc::fcntl(self.0.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) }
                < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Sends one message and up to [`MAX_PASSED_FDS`] descriptors without raising `SIGPIPE`.
    pub(crate) fn send(&self, bytes: &[u8], pass: &[BorrowedFd<'_>]) -> io::Result<()> {
        if pass.len() > MAX_PASSED_FDS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "too many descriptors for one message",
            ));
        }
        let mut iov = libc::iovec {
            iov_base: bytes.as_ptr().cast_mut().cast(),
            iov_len: bytes.len(),
        };
        let mut control = Control([0; 32]);
        // SAFETY: An all-zero msghdr is valid; the fields set below point at live locals.
        let mut message: libc::msghdr = unsafe { mem::zeroed() };
        message.msg_iov = &raw mut iov;
        message.msg_iovlen = 1;
        if !pass.is_empty() {
            // SAFETY: `control` outlives `message` and is not moved before `sendmsg` returns.
            unsafe { attach_fds(&mut message, &mut control, pass) };
        }
        retry_intr(|| {
            // SAFETY: The message points at live buffers for the duration of the call.
            unsafe { libc::sendmsg(self.0.as_raw_fd(), &raw const message, libc::MSG_NOSIGNAL) }
        })?;
        Ok(())
    }

    /// Receives one message and up to [`MAX_PASSED_FDS`] close-on-exec file descriptors.
    /// Returns `UnexpectedEof` on peer close and `InvalidData` on truncated messages or
    /// excess descriptors.
    pub(crate) fn recv(&self, buffer: &mut [u8]) -> io::Result<(usize, Vec<OwnedFd>)> {
        let mut iov = libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: buffer.len(),
        };
        let mut control = Control([0; 32]);
        // SAFETY: An all-zero msghdr is valid; the fields set below point at live locals.
        let mut message: libc::msghdr = unsafe { mem::zeroed() };
        message.msg_iov = &raw mut iov;
        message.msg_iovlen = 1;
        message.msg_control = control.0.as_mut_ptr().cast();
        message.msg_controllen = control.0.len() as _;
        let length = retry_intr(|| {
            // SAFETY: The message points at live buffers for the duration of the call.
            unsafe { libc::recvmsg(self.0.as_raw_fd(), &raw mut message, libc::MSG_CMSG_CLOEXEC) }
        })?;
        // SAFETY: `message` was populated by `recvmsg` and its descriptors are extracted once.
        let passed = unsafe { extract_fds(&message) };
        if length == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
            || passed.len() > MAX_PASSED_FDS
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected message size",
            ));
        }
        Ok((length, passed))
    }
}

/// A nonblocking [`SeqPacket`] driven by the tokio reactor.
pub(crate) struct AsyncSeqPacket(AsyncFd<SeqPacket>);

impl AsyncSeqPacket {
    /// Registers `socket` with the current runtime. Panics outside a runtime with I/O enabled.
    pub(crate) fn new(socket: SeqPacket) -> io::Result<Self> {
        socket.set_nonblocking()?;
        // SAFETY: `SeqPacket` owns its descriptor and closes it only on drop, so it stays open,
        // and `as_raw_fd` returns the same descriptor, for the `AsyncFd`'s whole lifetime.
        let registered = unsafe { AsyncFd::register(socket) };
        Ok(Self(registered.map_err(io::Error::from)?))
    }

    /// Sends one message without a descriptor.
    pub(crate) async fn send(&self, bytes: &[u8]) -> io::Result<()> {
        self.0
            .async_io(Interest::WRITABLE, |socket| socket.send(bytes, &[]))
            .await
    }

    /// Receives one message and its descriptors, as [`SeqPacket::recv`].
    pub(crate) async fn recv(&self, buffer: &mut [u8]) -> io::Result<(usize, Vec<OwnedFd>)> {
        self.0
            .async_io(Interest::READABLE, |socket| socket.recv(buffer))
            .await
    }
}

impl AsRawFd for AsyncSeqPacket {
    /// The registered socket's descriptor.
    fn as_raw_fd(&self) -> RawFd {
        self.0.get_ref().as_raw_fd()
    }
}

impl AsRawFd for SeqPacket {
    /// The socket's descriptor.
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

/// Retries a syscall returning `ssize_t` while interrupted by `EINTR`.
fn retry_intr(mut op: impl FnMut() -> libc::ssize_t) -> io::Result<usize> {
    loop {
        let result = op();
        if result >= 0 {
            return Ok(result as usize);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Populates `message`'s ancillary header in `control` to pass `pass` via `SCM_RIGHTS`.
///
/// # Safety
/// `control` must remain alive and unmoved while `message` is passed to `sendmsg`, and `pass`
/// must hold at most [`MAX_PASSED_FDS`] descriptors.
unsafe fn attach_fds(message: &mut libc::msghdr, control: &mut Control, pass: &[BorrowedFd<'_>]) {
    let fd_bytes = (pass.len() * mem::size_of::<RawFd>()) as u32;
    // SAFETY: The control buffer holds CMSG_SPACE(fd_bytes) bytes, and CMSG_FIRSTHDR returns its
    // aligned start; the descriptors are written unaligned into CMSG_DATA.
    unsafe {
        let space = libc::CMSG_SPACE(fd_bytes) as usize;
        assert!(space <= control.0.len(), "control buffer too small");
        message.msg_control = control.0.as_mut_ptr().cast();
        message.msg_controllen = space as _;
        let header = libc::CMSG_FIRSTHDR(ptr::from_ref(message));
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(fd_bytes) as _;
        let data = libc::CMSG_DATA(header).cast::<RawFd>();
        for (index, fd) in pass.iter().enumerate() {
            data.add(index).write_unaligned(fd.as_raw_fd());
        }
    }
}

/// Takes ownership of all `SCM_RIGHTS` file descriptors received in `message`.
///
/// # Safety
/// `message` must have been populated by `recvmsg` and must not have its descriptors extracted
/// more than once.
unsafe fn extract_fds(message: &libc::msghdr) -> Vec<OwnedFd> {
    let mut passed = Vec::new();
    // SAFETY: The kernel initialized msg_controllen bytes of control messages; the iteration
    // macros stay within them, and each SCM_RIGHTS payload holds whole descriptors.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(ptr::from_ref(message));
        while !header.is_null() {
            if (*header).cmsg_level == libc::SOL_SOCKET && (*header).cmsg_type == libc::SCM_RIGHTS {
                let data = libc::CMSG_DATA(header).cast::<RawFd>();
                let count = ((*header).cmsg_len as usize)
                    .saturating_sub(libc::CMSG_LEN(0) as usize)
                    / mem::size_of::<RawFd>();
                for index in 0..count {
                    passed.push(OwnedFd::from_raw_fd(data.add(index).read_unaligned()));
                }
            }
            header = libc::CMSG_NXTHDR(ptr::from_ref(message), header);
        }
    }
    passed
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        os::{fd::AsFd, unix::net::UnixStream},
    };

    use super::*;

    #[test]
    fn round_trips_messages_and_descriptors() {
        let (left, right) = SeqPacket::pair().unwrap();
        let (mut writers, readers): (Vec<_>, Vec<_>) = (0..MAX_PASSED_FDS)
            .map(|_| UnixStream::pair().unwrap())
            .unzip();
        let to_send: Vec<_> = readers.iter().map(AsFd::as_fd).collect();

        left.send(b"hello", &to_send).unwrap();
        drop(readers);

        let mut buf = [0; 16];
        let (len, passed) = right.recv(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"hello");
        assert_eq!(passed.len(), MAX_PASSED_FDS);

        for (index, (writer, fd)) in writers.iter_mut().zip(passed).enumerate() {
            let tag = [b'a' + index as u8; 4];
            writer.write_all(&tag).unwrap();
            let mut received = UnixStream::from(fd);
            let mut data = [0; 4];
            received.read_exact(&mut data).unwrap();
            assert_eq!(data, tag);
        }
    }

    #[test]
    fn refuses_to_send_too_many_descriptors() {
        let (left, _right) = SeqPacket::pair().unwrap();
        let (one, _) = UnixStream::pair().unwrap();
        let error = left
            .send(b"x", &[one.as_fd(); MAX_PASSED_FDS + 1])
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn rejects_truncated_messages() {
        let (left, right) = SeqPacket::pair().unwrap();
        left.send(b"too long", &[]).unwrap();

        let mut buf = [0; 4];
        let error = right.recv(&mut buf).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn reports_eof_when_peer_closes() {
        let (left, right) = SeqPacket::pair().unwrap();
        drop(left);

        let mut buf = [0; 4];
        let error = right.recv(&mut buf).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }
}

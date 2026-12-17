use std::io::{self, Read, Write};
use std::os::fd::{AsFd, BorrowedFd};

/// Coalescing notifications. Both ends are close-on-exec and nonblocking.
pub struct WakePipe {
    reader: io::PipeReader,
    writer: io::PipeWriter,
}

impl WakePipe {
    pub fn new() -> io::Result<Self> {
        let (reader, writer) = io::pipe()?;
        crate::set_nonblocking(reader.as_fd(), true)?;
        crate::set_nonblocking(writer.as_fd(), true)?;
        Ok(Self { reader, writer })
    }

    pub fn read_fd(&self) -> BorrowedFd<'_> {
        self.reader.as_fd()
    }

    pub fn wake(&self) -> io::Result<()> {
        match (&self.writer).write_all(&[1]) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
            result => result,
        }
    }

    pub fn drain(&self) -> io::Result<()> {
        let mut buf = [0; 4096];
        loop {
            match (&self.reader).read(&mut buf) {
                Ok(0) => return Ok(()),
                Ok(_) => (),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => (),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(e) => return Err(e),
            }
        }
    }
}

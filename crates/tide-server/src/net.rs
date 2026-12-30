use std::io;

use monoio::io::{AsyncReadRent, AsyncWriteRentExt};
use monoio::net::TcpStream;
use monoio_rustls::{ServerTlsStream, TlsAcceptor};
use std::time::Duration;

pub async fn accept_tls(
    acceptor: &TlsAcceptor,
    stream: TcpStream,
    timeout: Duration,
) -> io::Result<ServerTlsStream<TcpStream>> {
    match monoio::time::timeout(timeout, acceptor.accept(stream)).await {
        Ok(Ok(tls)) => Ok(tls),
        Ok(Err(error)) => Err(io::Error::other(error.to_string())),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "TLS handshake timed out",
        )),
    }
}

pub enum Conn {
    Plain(TcpStream),
    Tls(Box<ServerTlsStream<TcpStream>>),
    Empty,
}

impl Conn {
    pub fn plain(stream: TcpStream) -> Self {
        Self::Plain(stream)
    }

    pub async fn read(&mut self, buffer: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
        match self {
            Self::Plain(stream) => stream.read(buffer).await,
            Self::Tls(stream) => stream.read(buffer).await,
            Self::Empty => (
                Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "connection closed",
                )),
                buffer,
            ),
        }
    }

    pub async fn write_all(&mut self, buffer: Vec<u8>) -> io::Result<()> {
        match self {
            Self::Plain(stream) => {
                let (result, _) = stream.write_all(buffer).await;
                result.map(|_| ())
            }
            Self::Tls(stream) => {
                let (result, _) = stream.write_all(buffer).await;
                result.map(|_| ())
            }
            Self::Empty => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "connection closed",
            )),
        }
    }
}

pub struct BufferedConn {
    conn: Conn,
    buffer: Vec<u8>,
    start: usize,
    read_buf: Vec<u8>,
    eof: bool,
    keep_alive: bool,
    cors_origin: Option<String>,
}

impl BufferedConn {
    pub fn new(conn: Conn) -> Self {
        Self {
            conn,
            buffer: Vec::new(),
            start: 0,
            read_buf: vec![0u8; 16 * 1024],
            eof: false,
            keep_alive: false,
            cors_origin: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn from_bytes(bytes: &[u8]) -> Self {
        let mut conn = Self::new(Conn::Empty);
        conn.buffer = bytes.to_vec();
        conn.eof = true;
        conn
    }

    pub fn set_keep_alive(&mut self, keep_alive: bool) {
        self.keep_alive = keep_alive;
    }

    pub fn set_cors_origin(&mut self, origin: Option<String>) {
        self.cors_origin = origin;
    }

    pub fn cors_origin(&self) -> Option<&str> {
        self.cors_origin.as_deref()
    }

    pub fn keep_alive(&self) -> bool {
        self.keep_alive
    }

    fn compact(&mut self) {
        if self.start == 0 {
            return;
        }
        if self.start >= self.buffer.len() {
            self.reset_buffer();
        } else if self.start >= 64 * 1024 {
            self.buffer.drain(..self.start);
            self.start = 0;
            if self.buffer.capacity() > 1024 * 1024 && self.buffer.len() < 64 * 1024 {
                self.buffer.shrink_to(64 * 1024);
            }
        }
    }

    fn reset_buffer(&mut self) {
        self.buffer.clear();
        self.start = 0;
        if self.buffer.capacity() > 64 * 1024 {
            self.buffer.shrink_to(64 * 1024);
        }
    }

    pub async fn fill(&mut self) -> io::Result<usize> {
        if self.eof {
            return Ok(0);
        }
        self.compact();
        let chunk = std::mem::take(&mut self.read_buf);
        let (result, returned) = self.conn.read(chunk).await;
        let read = result?;
        self.read_buf = returned;
        if read == 0 {
            self.eof = true;
        } else {
            self.buffer.extend_from_slice(&self.read_buf[..read]);
        }
        Ok(read)
    }

    pub async fn read_line(&mut self, max: usize) -> io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(position) = self.buffer[self.start..]
                .iter()
                .position(|byte| *byte == b'\n')
            {
                let end = self.start + position;
                let mut line = self.buffer[self.start..=end].to_vec();
                while line
                    .last()
                    .is_some_and(|byte| *byte == b'\n' || *byte == b'\r')
                {
                    line.pop();
                }
                self.start = end + 1;
                if self.start >= self.buffer.len() {
                    self.reset_buffer();
                }
                return Ok(Some(line));
            }
            if self.buffer.len() - self.start > max {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
            }
            if self.eof {
                if self.start >= self.buffer.len() {
                    return Ok(None);
                }
                let line = self.buffer[self.start..].to_vec();
                self.reset_buffer();
                return Ok(Some(line));
            }
            self.fill().await?;
        }
    }

    pub async fn read_exact(&mut self, length: usize, max: usize) -> io::Result<Vec<u8>> {
        if length > max {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "body too large"));
        }
        while self.buffer.len() - self.start < length {
            if self.eof {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected eof",
                ));
            }
            self.fill().await?;
        }
        let end = self.start + length;
        let data = self.buffer[self.start..end].to_vec();
        self.start = end;
        if self.start >= self.buffer.len() {
            self.reset_buffer();
        }
        Ok(data)
    }

    pub async fn read_headers(&mut self, max: usize) -> io::Result<Vec<u8>> {
        loop {
            if let Some(position) = find_header_end(&self.buffer[self.start..]) {
                let end = self.start + position;
                let headers = self.buffer[self.start..end].to_vec();
                self.start = end;
                if self.start >= self.buffer.len() {
                    self.reset_buffer();
                }
                return Ok(headers);
            }
            if self.buffer.len() - self.start > max {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "headers too large",
                ));
            }
            if self.eof {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed before headers",
                ));
            }
            self.fill().await?;
        }
    }

    pub async fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.conn.write_all(bytes.to_vec()).await
    }

    pub async fn write_owned(&mut self, bytes: Vec<u8>) -> io::Result<()> {
        self.conn.write_all(bytes).await
    }

    pub async fn start_tls(&mut self, acceptor: &TlsAcceptor, timeout: Duration) -> io::Result<()> {
        self.buffer.clear();
        self.start = 0;
        let conn = std::mem::replace(&mut self.conn, Conn::Empty);
        match conn {
            Conn::Plain(stream) => {
                let tls = accept_tls(acceptor, stream, timeout).await?;
                self.conn = Conn::Tls(Box::new(tls));
                Ok(())
            }
            other => {
                self.conn = other;
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "TLS already active",
                ))
            }
        }
    }
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    if let Some(position) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
        return Some(position + 4);
    }
    bytes
        .windows(2)
        .position(|window| window == b"\n\n")
        .map(|position| position + 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_lines_without_draining_buffer() {
        let mut conn = BufferedConn::new(Conn::Empty);
        conn.buffer = b"one\r\ntwo\r\nthree".to_vec();
        conn.eof = true;
        assert_eq!(
            futures::executor::block_on(conn.read_line(1024))
                .unwrap()
                .unwrap(),
            b"one"
        );
        assert_eq!(
            futures::executor::block_on(conn.read_line(1024))
                .unwrap()
                .unwrap(),
            b"two"
        );
        assert_eq!(
            futures::executor::block_on(conn.read_line(1024))
                .unwrap()
                .unwrap(),
            b"three"
        );
        assert!(
            futures::executor::block_on(conn.read_line(1024))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn reads_exact_and_headers_from_offset() {
        let mut conn = BufferedConn::new(Conn::Empty);
        conn.buffer = b"head\r\n\r\nbody".to_vec();
        assert_eq!(
            futures::executor::block_on(conn.read_headers(1024)).unwrap(),
            b"head\r\n\r\n"
        );
        assert_eq!(
            futures::executor::block_on(conn.read_exact(4, 1024)).unwrap(),
            b"body"
        );
    }

    #[test]
    fn releases_large_connection_buffers() {
        let mut conn = BufferedConn::new(Conn::Empty);
        conn.buffer.reserve(1024 * 1024);
        conn.buffer.extend_from_slice(b"x\r\n");
        conn.eof = true;
        assert_eq!(
            futures::executor::block_on(conn.read_line(1024))
                .unwrap()
                .unwrap(),
            b"x"
        );
        assert!(conn.buffer.capacity() <= 128 * 1024);
    }
}

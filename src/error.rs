use std::fmt;
use std::io;

use async_unix::Stop;

#[derive(Clone, Debug, PartialEq)]
pub enum Error {
    Io(io::ErrorKind),
    Tls(rustls::Error),
    Truncated,
    Timeout,
    Config(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(k) => write!(f, "io: {k}"),
            Error::Tls(e) => write!(f, "tls: {e}"),
            Error::Truncated => f.write_str("connection closed without close_notify"),
            Error::Timeout => f.write_str("handshake timed out"),
            Error::Config(s) => write!(f, "config: {s}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Error {
        Error::Io(e.kind())
    }
}

impl From<rustls::Error> for Error {
    fn from(e: rustls::Error) -> Error {
        Error::Tls(e)
    }
}

impl From<Stop> for Error {
    fn from(s: Stop) -> Error {
        match s {
            Stop::Error(k) => Error::Io(k),
            Stop::ConsumerLeft | Stop::Closed => Error::Io(io::ErrorKind::BrokenPipe),
        }
    }
}

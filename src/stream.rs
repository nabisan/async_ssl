use std::cell::RefCell;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::rc::Rc;

use async_unix::Handle;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConnection, Connection as Tls, ProtocolVersion, ServerConnection};
use time_ns::Span;

use crate::config::{ClientConfig, ServerConfig};
use crate::error::Error;

const RECORD: usize = 16 * 1024;
const MAX: usize = 64 * 1024 * 1024;

struct Shared {
    tls: Tls,
    net: async_unix::Writer,
    failed: Option<Error>,
}

struct Out<'a>(&'a async_unix::Writer);

impl Write for Out<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0
            .write(b)
            .map(|()| b.len())
            .map_err(|s| io::Error::new(io::ErrorKind::BrokenPipe, s))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Shared {
    fn check(&self) -> Result<(), Error> {
        self.failed.clone().map_or(Ok(()), Err)
    }

    fn fail(&mut self, e: Error) -> Error {
        self.failed.get_or_insert(e).clone()
    }

    fn pump_out(&mut self) -> Result<(), Error> {
        while self.tls.wants_write() {
            if let Err(e) = self.tls.write_tls(&mut Out(&self.net)) {
                return Err(self.fail(e.into()));
            }
        }
        Ok(())
    }

    fn feed(&mut self, net: &mut async_unix::Reader) -> Result<(), Error> {
        while self.tls.wants_read() && !net.data().is_empty() {
            let mut data = net.data();
            let n = match self.tls.read_tls(&mut data) {
                Ok(n) => n,
                Err(e) => return Err(self.fail(e.into())),
            };
            net.consume(n);
            if let Err(e) = self.tls.process_new_packets() {
                let _ = self.pump_out();
                return Err(self.fail(e.into()));
            }
        }
        self.pump_out()
    }
}

async fn ciphertext(net: &mut async_unix::Reader, s: &RefCell<Shared>) -> Result<(), Error> {
    if net.data().is_empty() {
        let n = match net.fill().await {
            Ok(n) => n,
            Err(e) => return Err(s.borrow_mut().fail(e.into())),
        };
        if n == 0 {
            let mut s = s.borrow_mut();
            if let Err(e) = s.tls.read_tls(&mut io::empty()) {
                return Err(s.fail(e.into()));
            }
            return match s.tls.process_new_packets() {
                Ok(_) => Ok(()),
                Err(e) => Err(s.fail(e.into())),
            };
        }
    }
    s.borrow_mut().feed(net)
}

async fn handshake(net: &mut async_unix::Reader, s: &RefCell<Shared>) -> Result<(), Error> {
    loop {
        {
            let mut s = s.borrow_mut();
            s.pump_out()?;
            if !s.tls.is_handshaking() {
                return Ok(());
            }
        }
        if net.is_eof() {
            return Err(s.borrow_mut().fail(Error::Truncated));
        }
        ciphertext(net, s).await?;
    }
}

pub struct Reader {
    s: Rc<RefCell<Shared>>,
    net: async_unix::Reader,
    buf: Vec<u8>,
    start: usize,
    end: usize,
    scanned: usize,
    pending: usize,
    eof: bool,
}

impl Reader {
    pub fn data(&self) -> &[u8] {
        &self.buf[self.start..self.end]
    }

    pub fn consume(&mut self, n: usize) {
        assert!(
            n <= self.end - self.start,
            "consume {n} of {} bytes",
            self.end - self.start
        );
        self.start += n;
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
            self.scanned = 0;
        }
    }

    pub fn is_eof(&self) -> bool {
        self.eof && self.start == self.end
    }

    fn settle(&mut self) {
        let n = std::mem::take(&mut self.pending);
        if n > 0 {
            self.consume(n);
        }
    }

    fn reserve(&mut self, need: usize) -> Result<(), Error> {
        if self.buf.len() - self.end >= need {
            return Ok(());
        }
        if self.start > 0 {
            self.buf.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.scanned = self.scanned.saturating_sub(self.start);
            self.start = 0;
        }
        let want = self.end + need;
        if self.buf.len() >= want {
            return Ok(());
        }
        if want > MAX {
            return Err(Error::Io(io::ErrorKind::InvalidData));
        }
        self.buf.resize(want.next_power_of_two().min(MAX), 0);
        Ok(())
    }

    pub async fn fill(&mut self) -> Result<usize, Error> {
        self.settle();
        if self.eof {
            return Ok(0);
        }
        self.reserve(RECORD)?;
        loop {
            {
                let mut s = self.s.borrow_mut();
                s.check()?;
                match s.tls.reader().read(&mut self.buf[self.end..]) {
                    Ok(0) => {
                        self.eof = true;
                        return Ok(0);
                    }
                    Ok(n) => {
                        self.end += n;
                        return Ok(n);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                        return Err(s.fail(Error::Truncated));
                    }
                    Err(e) => return Err(s.fail(e.into())),
                }
            }
            ciphertext(&mut self.net, &self.s).await?;
        }
    }

    pub async fn read_until(&mut self, delim: u8) -> Result<Option<&[u8]>, Error> {
        self.settle();
        loop {
            let from = self.scanned.max(self.start);
            if let Some(i) = self.buf[from..self.end].iter().position(|&b| b == delim) {
                let at = from + i;
                self.pending = at + 1 - self.start;
                self.scanned = at + 1;
                return Ok(Some(&self.buf[self.start..at]));
            }
            self.scanned = self.end;
            if self.fill().await? == 0 {
                return if self.start == self.end {
                    Ok(None)
                } else {
                    Err(Error::Truncated)
                };
            }
        }
    }
}

pub struct Writer {
    s: Rc<RefCell<Shared>>,
    net: async_unix::Writer,
}

impl Writer {
    pub fn write(&self, bytes: &[u8]) -> Result<(), Error> {
        let mut s = self.s.borrow_mut();
        s.check()?;
        if let Err(e) = s.tls.writer().write_all(bytes) {
            return Err(s.fail(e.into()));
        }
        s.pump_out()
    }

    pub async fn flushed(&self) -> Result<(), Error> {
        self.s.borrow().check()?;
        self.net.flushed().await.map_err(Error::from)
    }

    pub async fn close(&self) -> Result<(), Error> {
        {
            let mut s = self.s.borrow_mut();
            s.check()?;
            s.tls.send_close_notify();
            s.pump_out()?;
        }
        self.net.close().await.map_err(Error::from)
    }
}

#[derive(Clone, Debug)]
pub struct Connection {
    pub version: Option<ProtocolVersion>,
    pub alpn: Option<Vec<u8>>,
    pub peer_certificates: Vec<CertificateDer<'static>>,
}

async fn establish(
    h: &Handle,
    mut net_r: async_unix::Reader,
    net_w: async_unix::Writer,
    mut tls: Tls,
    timeout: Span,
) -> Result<(Reader, Writer, Connection), Error> {
    tls.set_buffer_limit(None);
    let s = Rc::new(RefCell::new(Shared {
        tls,
        net: net_w.clone(),
        failed: None,
    }));
    h.time_source()
        .with_timeout(timeout, handshake(&mut net_r, &s))
        .await
        .map_err(|_| Error::Timeout)??;
    let conn = {
        let s = s.borrow();
        Connection {
            version: s.tls.protocol_version(),
            alpn: s.tls.alpn_protocol().map(<[u8]>::to_vec),
            peer_certificates: s
                .tls
                .peer_certificates()
                .map(|c| c.iter().map(|c| c.clone().into_owned()).collect())
                .unwrap_or_default(),
        }
    };
    let r = Reader {
        s: s.clone(),
        net: net_r,
        buf: Vec::new(),
        start: 0,
        end: 0,
        scanned: 0,
        pending: 0,
        eof: false,
    };
    Ok((r, Writer { s, net: net_w }, conn))
}

pub async fn wrap_client(
    h: &Handle,
    r: async_unix::Reader,
    w: async_unix::Writer,
    name: &str,
    cfg: &ClientConfig,
    timeout: Span,
) -> Result<(Reader, Writer, Connection), Error> {
    let name =
        ServerName::try_from(name.to_owned()).map_err(|e| Error::Config(format!("{name}: {e}")))?;
    let tls = ClientConnection::new(cfg.0.clone(), name)?;
    establish(h, r, w, tls.into(), timeout).await
}

pub async fn wrap_server(
    h: &Handle,
    r: async_unix::Reader,
    w: async_unix::Writer,
    cfg: &ServerConfig,
    timeout: Span,
) -> Result<(Reader, Writer, Connection), Error> {
    let tls = ServerConnection::new(cfg.0.clone())?;
    establish(h, r, w, tls.into(), timeout).await
}

pub async fn connect(
    h: &Handle,
    addr: SocketAddr,
    name: &str,
    cfg: &ClientConfig,
    timeout: Span,
) -> Result<(Reader, Writer, Connection), Error> {
    let (r, w) = match async_unix::connect(h, addr, timeout).await {
        Ok(rw) => rw,
        Err(e) if e.kind() == io::ErrorKind::TimedOut => return Err(Error::Timeout),
        Err(e) => return Err(e.into()),
    };
    wrap_client(h, r, w, name, cfg, timeout).await
}

impl fmt::Debug for Reader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reader")
            .field("net", &self.net)
            .field("buffered", &(self.end - self.start))
            .field("eof", &self.eof)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Writer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Writer")
            .field("net", &self.net)
            .finish_non_exhaustive()
    }
}

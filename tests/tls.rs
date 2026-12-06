use std::net::SocketAddr;

use async_ssl::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use async_ssl::rustls::{self, ProtocolVersion};
use async_ssl::{ClientConfig, Error, Reader, Roots, ServerConfig, Writer, connect, wrap_server};
use async_unix::{Config, Handle, Runtime, listen};
use time_ns::Span;

const T: Span = Span::seconds(5);

struct Certs {
    server: ServerConfig,
    client: ClientConfig,
    der: CertificateDer<'static>,
}

fn certs(alpn: &[&[u8]]) -> Certs {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("cert");
    let der: CertificateDer<'static> = ck.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    Certs {
        server: ServerConfig::new(vec![der.clone()], key, alpn).expect("server config"),
        client: ClientConfig::new(&Roots::Certs(vec![der.clone()]), alpn).expect("client config"),
        der,
    }
}

fn any_port() -> SocketAddr {
    "127.0.0.1:0".parse().expect("addr")
}

fn run<T: 'static>(f: impl AsyncFnOnce(Handle) -> T + 'static) -> T {
    let mut rt = Runtime::new(&Config::default()).expect("runtime");
    let h = rt.handle();
    rt.block_on(async move { f(h).await }).expect("runs")
}

fn serve(
    h: &Handle,
    cfg: ServerConfig,
    session: impl AsyncFnOnce(Reader, Writer) + 'static,
) -> SocketAddr {
    let mut lst = listen(h, any_port(), 16).expect("listen");
    let addr = lst.local_addr().expect("addr");
    let h2 = h.clone();
    drop(h.spawn(async move {
        let (r, w, _) = lst.accept().await.expect("accept");
        let (r, w, _) = wrap_server(&h2, r, w, &cfg, T)
            .await
            .expect("server handshake");
        session(r, w).await;
    }));
    addr
}

async fn echo(mut r: Reader, w: Writer) {
    while let Some(line) = r.read_until(b'\n').await.expect("server read") {
        let mut out = line.to_vec();
        out.push(b'\n');
        w.write(&out).expect("server write");
    }
    w.close().await.expect("server close");
}

#[test]
fn echo_lines() {
    let c = certs(&[b"x"]);
    let (count, conn) = run(async move |h| {
        let addr = serve(&h, c.server, echo);
        let (mut r, w, conn) = connect(&h, addr, "localhost", &c.client, T)
            .await
            .expect("connect");
        for i in 0..1000 {
            w.write(format!("line {i}\n").as_bytes()).expect("write");
        }
        w.close().await.expect("close");
        let mut count = 0;
        while let Some(line) = r.read_until(b'\n').await.expect("read") {
            assert_eq!(line, format!("line {count}").as_bytes());
            count += 1;
        }
        assert!(r.is_eof());
        (count, conn)
    });
    assert_eq!(count, 1000);
    assert_eq!(conn.version, Some(ProtocolVersion::TLSv1_3));
    assert_eq!(conn.alpn.as_deref(), Some(&b"x"[..]));
    assert_eq!(conn.peer_certificates.len(), 1);
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).expect("fits")
    }
}

#[test]
fn random_chunking() {
    for seed in 1..=8u64 {
        let c = certs(&[]);
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let len = 1 + rng.below(300_000);
        let payload: Vec<u8> = (0..len).map(|_| rng.next().to_le_bytes()[0]).collect();
        let sent = payload.clone();
        let got = run(async move |h| {
            let mut srng = Rng(seed);
            let addr = serve(&h, c.server, async move |mut r, w| {
                loop {
                    if r.data().is_empty() && r.fill().await.expect("server fill") == 0 {
                        break;
                    }
                    let n = 1 + srng.below(r.data().len());
                    w.write(&r.data()[..n]).expect("server write");
                    r.consume(n);
                }
                w.close().await.expect("server close");
            });
            let (mut r, w, _) = connect(&h, addr, "localhost", &c.client, T)
                .await
                .expect("connect");
            let mut at = 0;
            while at < sent.len() {
                let n = (1 + rng.below(70_000)).min(sent.len() - at);
                w.write(&sent[at..at + n]).expect("write");
                at += n;
                if rng.below(4) == 0 {
                    w.flushed().await.expect("flushed");
                }
            }
            w.close().await.expect("close");
            let mut got = Vec::new();
            while r.fill().await.expect("fill") > 0 {
                got.extend_from_slice(r.data());
                let n = r.data().len();
                r.consume(n);
            }
            got
        });
        assert_eq!(got.len(), payload.len(), "seed {seed}");
        assert!(got == payload, "seed {seed}");
    }
}

#[test]
fn large_single_write() {
    let c = certs(&[]);
    let payload: Vec<u8> = (0..4u32 << 20)
        .map(|i| u8::try_from(i % 251).expect("fits"))
        .collect();
    let want = payload.len();
    let got = run(async move |h| {
        let addr = serve(&h, c.server, async move |mut r, w| {
            let mut n = 0;
            while r.fill().await.expect("server fill") > 0 {
                n += r.data().len();
                let k = r.data().len();
                r.consume(k);
            }
            w.write(format!("{n}\n").as_bytes()).expect("server write");
            w.close().await.expect("server close");
        });
        let (mut r, w, _) = connect(&h, addr, "localhost", &c.client, T)
            .await
            .expect("connect");
        w.write(&payload).expect("write");
        w.close().await.expect("close");
        let line = r.read_until(b'\n').await.expect("read").expect("line");
        String::from_utf8(line.to_vec()).expect("utf8")
    });
    assert_eq!(got, want.to_string());
}

#[test]
fn half_close() {
    let c = certs(&[]);
    let got = run(async move |h| {
        let addr = serve(&h, c.server, async move |mut r, w| {
            let mut n = 0;
            while r.fill().await.expect("server fill") > 0 {
                n += r.data().len();
                let k = r.data().len();
                r.consume(k);
            }
            w.write(format!("got {n}\n").as_bytes())
                .expect("server write");
            w.close().await.expect("server close");
        });
        let (mut r, w, _) = connect(&h, addr, "localhost", &c.client, T)
            .await
            .expect("connect");
        w.write(b"hello").expect("write");
        w.close().await.expect("close");
        let line = r
            .read_until(b'\n')
            .await
            .expect("read")
            .expect("line")
            .to_vec();
        assert_eq!(r.read_until(b'\n').await.expect("eof"), None);
        line
    });
    assert_eq!(got, b"got 5");
}

#[test]
fn truncated_without_close_notify() {
    let c = certs(&[]);
    let got = run(async move |h| {
        let addr = serve(&h, c.server, async move |r, w| {
            w.write(b"partial").expect("server write");
            w.flushed().await.expect("flushed");
            drop((r, w));
        });
        let (mut r, _w, _) = connect(&h, addr, "localhost", &c.client, T)
            .await
            .expect("connect");
        let mut seen = Vec::new();
        loop {
            match r.fill().await {
                Ok(0) => return (seen, Ok(())),
                Ok(_) => {
                    seen.extend_from_slice(r.data());
                    let n = r.data().len();
                    r.consume(n);
                }
                Err(e) => return (seen, Err(e)),
            }
        }
    });
    assert_eq!(got.0, b"partial");
    assert_eq!(got.1, Err(Error::Truncated));
}

#[test]
fn error_is_sticky() {
    let c = certs(&[]);
    let got = run(async move |h| {
        let addr = serve(&h, c.server, async move |r, w| drop((r, w)));
        let (mut r, w, _) = connect(&h, addr, "localhost", &c.client, T)
            .await
            .expect("connect");
        let first = r.fill().await;
        (first, r.fill().await, w.write(b"x"))
    });
    assert_eq!(got.0, Err(Error::Truncated));
    assert_eq!(got.1, Err(Error::Truncated));
    assert_eq!(got.2, Err(Error::Truncated));
}

#[test]
fn handshake_timeout() {
    let c = certs(&[]);
    let got = run(async move |h| {
        let mut l = listen(&h, any_port(), 16).expect("listen");
        let addr = l.local_addr().expect("addr");
        drop(h.spawn(async move {
            let held = l.accept().await.expect("accept");
            std::future::pending::<()>().await;
            drop(held);
        }));
        connect(&h, addr, "localhost", &c.client, Span::milliseconds(200))
            .await
            .map(|_| ())
    });
    assert_eq!(got, Err(Error::Timeout));
}

fn handshake_error(name: &str, trust: bool) -> Error {
    let c = certs(&[]);
    let roots = if trust {
        Roots::Certs(vec![c.der])
    } else {
        Roots::Bundled
    };
    let client = ClientConfig::new(&roots, &[]).expect("client config");
    let name = name.to_owned();
    run(async move |h| {
        let mut l = listen(&h, any_port(), 16).expect("listen");
        let addr = l.local_addr().expect("addr");
        let h2 = h.clone();
        let server = c.server;
        drop(h.spawn(async move {
            let (r, w, _) = l.accept().await.expect("accept");
            drop(wrap_server(&h2, r, w, &server, T).await);
        }));
        match connect(&h, addr, &name, &client, T).await {
            Ok(_) => panic!("handshake must fail"),
            Err(e) => e,
        }
    })
}

#[test]
fn wrong_hostname() {
    let e = handshake_error("example.com", true);
    assert!(
        matches!(
            e,
            Error::Tls(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForNameContext { .. }
            ))
        ),
        "{e}"
    );
}

#[test]
fn unknown_issuer() {
    let e = handshake_error("localhost", false);
    assert_eq!(
        e,
        Error::Tls(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer
        ))
    );
}

#[test]
fn bad_config() {
    let missing = ClientConfig::new(&Roots::PemFile("/nonexistent.pem".into()), &[]);
    assert!(matches!(missing, Err(Error::Config(_))));
    let c = certs(&[]);
    let got = run(async move |h| {
        let addr = serve(&h, c.server, async move |r, w| drop((r, w)));
        connect(&h, addr, "not a name!", &c.client, T)
            .await
            .map(|_| ())
    });
    assert!(matches!(got, Err(Error::Config(_))), "{got:?}");
}

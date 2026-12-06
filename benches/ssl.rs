use std::net::SocketAddr;
use std::time::Instant;

use async_ssl::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use async_ssl::{ClientConfig, Roots, ServerConfig, connect, wrap_server};
use async_unix::{Config, Runtime, listen};
use time_ns::Span;

const T: Span = Span::seconds(5);
const ROUND_TRIPS: u64 = 100_000;
const BYTES: usize = 256 << 20;
const CHUNK: usize = 64 << 10;
const HANDSHAKES: u64 = 500;

fn report(name: &str, calls: u64, start: Instant) {
    let tenths = start.elapsed().as_nanos() * 10 / u128::from(calls);
    println!("{name:<40} {:>9}.{} ns/op", tenths / 10, tenths % 10);
}

fn report_rate(name: &str, bytes: usize, start: Instant) {
    let mib = f64::from(u32::try_from(bytes >> 20).expect("fits"));
    let rate = mib / start.elapsed().as_secs_f64();
    println!("{name:<40} {rate:>11.1} MiB/s");
}

fn addr() -> SocketAddr {
    "127.0.0.1:0".parse().expect("addr")
}

fn configs() -> (ServerConfig, ClientConfig) {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).expect("cert");
    let der = ck.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    (
        ServerConfig::new(vec![der.clone()], key, &[]).expect("server"),
        ClientConfig::new(&Roots::Certs(vec![der]), &[]).expect("client"),
    )
}

fn tcp_ping_pong(size: usize) {
    let mut rt = Runtime::new(&Config::default()).expect("runtime");
    let h = rt.handle();
    let start = Instant::now();
    rt.block_on(async move {
        let mut lst = listen(&h, addr(), 64).expect("listen");
        let at = lst.local_addr().expect("addr");
        drop(h.spawn(async move {
            let (mut r, w, _) = lst.accept().await.expect("accept");
            while r.fill().await.expect("fill") > 0 {
                while r.data().len() >= size {
                    w.write(&r.data()[..size]).expect("write");
                    r.consume(size);
                }
            }
        }));
        let (mut r, w) = async_unix::connect(&h, at, T).await.expect("connect");
        let msg = vec![7u8; size];
        for _ in 0..ROUND_TRIPS {
            w.write(&msg).expect("write");
            while r.data().len() < size {
                r.fill().await.expect("fill");
            }
            r.consume(size);
        }
    })
    .expect("runs");
    report(
        &format!("tcp ping-pong round trip, {size} B"),
        ROUND_TRIPS,
        start,
    );
}

fn tls_ping_pong(size: usize) {
    let (scfg, ccfg) = configs();
    let mut rt = Runtime::new(&Config::default()).expect("runtime");
    let h = rt.handle();
    let start = rt
        .block_on(async move {
            let mut lst = listen(&h, addr(), 64).expect("listen");
            let at = lst.local_addr().expect("addr");
            let h2 = h.clone();
            drop(h.spawn(async move {
                let (r, w, _) = lst.accept().await.expect("accept");
                let (mut r, w, _) = wrap_server(&h2, r, w, &scfg, T).await.expect("server");
                while r.fill().await.expect("fill") > 0 {
                    while r.data().len() >= size {
                        w.write(&r.data()[..size]).expect("write");
                        r.consume(size);
                    }
                }
            }));
            let (mut r, w, _) = connect(&h, at, "localhost", &ccfg, T)
                .await
                .expect("connect");
            let msg = vec![7u8; size];
            let start = Instant::now();
            for _ in 0..ROUND_TRIPS {
                w.write(&msg).expect("write");
                while r.data().len() < size {
                    r.fill().await.expect("fill");
                }
                r.consume(size);
            }
            start
        })
        .expect("runs");
    report(
        &format!("tls ping-pong round trip, {size} B"),
        ROUND_TRIPS,
        start,
    );
}

fn tcp_stream() {
    let mut rt = Runtime::new(&Config::default()).expect("runtime");
    let h = rt.handle();
    let start = Instant::now();
    let n = rt
        .block_on(async move {
            let mut lst = listen(&h, addr(), 64).expect("listen");
            let at = lst.local_addr().expect("addr");
            drop(h.spawn(async move {
                let (_r, w, _) = lst.accept().await.expect("accept");
                let chunk = vec![1u8; CHUNK];
                for _ in 0..BYTES / CHUNK {
                    w.send(&chunk).await.expect("send");
                }
                w.close().await.expect("close");
            }));
            let (mut r, _w) = async_unix::connect(&h, at, T).await.expect("connect");
            let mut n = 0;
            while r.fill().await.expect("fill") > 0 {
                n += r.data().len();
                let k = r.data().len();
                r.consume(k);
            }
            n
        })
        .expect("runs");
    assert_eq!(n, BYTES);
    report_rate("tcp stream, 64 KiB writes", BYTES, start);
}

fn tls_stream() {
    let (scfg, ccfg) = configs();
    let mut rt = Runtime::new(&Config::default()).expect("runtime");
    let h = rt.handle();
    let (n, start) = rt
        .block_on(async move {
            let mut lst = listen(&h, addr(), 64).expect("listen");
            let at = lst.local_addr().expect("addr");
            let h2 = h.clone();
            drop(h.spawn(async move {
                let (r, w, _) = lst.accept().await.expect("accept");
                let (_r, w, _) = wrap_server(&h2, r, w, &scfg, T).await.expect("server");
                let chunk = vec![1u8; CHUNK];
                for _ in 0..BYTES / CHUNK {
                    w.write(&chunk).expect("write");
                    w.flushed().await.expect("flushed");
                }
                w.close().await.expect("close");
            }));
            let (mut r, _w, _) = connect(&h, at, "localhost", &ccfg, T)
                .await
                .expect("connect");
            let start = Instant::now();
            let mut n = 0;
            while r.fill().await.expect("fill") > 0 {
                n += r.data().len();
                let k = r.data().len();
                r.consume(k);
            }
            (n, start)
        })
        .expect("runs");
    assert_eq!(n, BYTES);
    report_rate("tls stream, 64 KiB writes", BYTES, start);
}

fn handshakes() {
    let (scfg, ccfg) = configs();
    let mut rt = Runtime::new(&Config::default()).expect("runtime");
    let h = rt.handle();
    let start = Instant::now();
    rt.block_on(async move {
        let mut lst = listen(&h, addr(), 64).expect("listen");
        let at = lst.local_addr().expect("addr");
        let h2 = h.clone();
        drop(h.spawn(async move {
            loop {
                let (r, w, _) = lst.accept().await.expect("accept");
                let (_r, w, _) = wrap_server(&h2, r, w, &scfg, T).await.expect("server");
                let _ = w.close().await;
            }
        }));
        for _ in 0..HANDSHAKES {
            let (_r, w, _) = connect(&h, at, "localhost", &ccfg, T)
                .await
                .expect("connect");
            w.close().await.expect("close");
        }
    })
    .expect("runs");
    report("tcp connect + tls handshake", HANDSHAKES, start);
}

fn main() {
    tcp_ping_pong(64);
    tls_ping_pong(64);
    tcp_stream();
    tls_stream();
    handshakes();
}

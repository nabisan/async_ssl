use std::io::Write;
use std::net::ToSocketAddrs;
use std::path::PathBuf;

use async_ssl::{ClientConfig, Roots, connect};
use async_unix::{Config, Runtime};
use time_ns::Span;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        eprintln!("usage: fetch HOST PORT PATH [CA.pem]");
        std::process::exit(2);
    }
    let (host, port, path) = (args[1].clone(), &args[2], args[3].clone());
    let roots = args
        .get(4)
        .map_or(Roots::Bundled, |p| Roots::PemFile(PathBuf::from(p)));
    let cfg = ClientConfig::new(&roots, &[b"http/1.1"]).expect("config");
    let addr = (host.as_str(), port.parse::<u16>().expect("port"))
        .to_socket_addrs()
        .expect("resolve")
        .next()
        .expect("address");
    let mut rt = Runtime::new(&Config::default()).expect("runtime");
    let h = rt.handle();
    let out = rt
        .block_on(async move {
            let (mut r, w, conn) = connect(&h, addr, &host, &cfg, Span::seconds(10)).await?;
            eprintln!(
                "{:?} alpn={:?}",
                conn.version,
                conn.alpn.as_deref().map(String::from_utf8_lossy)
            );
            let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
            w.write(req.as_bytes())?;
            let mut out = Vec::new();
            loop {
                match r.fill().await {
                    Ok(0) => break,
                    Ok(_) => {
                        out.extend_from_slice(r.data());
                        let n = r.data().len();
                        r.consume(n);
                    }
                    Err(async_ssl::Error::Truncated) if !out.is_empty() => {
                        eprintln!("peer closed without close_notify");
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
            Ok(out)
        })
        .expect("runs");
    match out {
        Ok(body) => std::io::stdout().write_all(&body).expect("stdout"),
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}

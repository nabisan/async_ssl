use std::io::Write;
use std::net::ToSocketAddrs;
use std::num::NonZero;
use std::path::PathBuf;
use std::rc::Rc;

use async_ssl::{ClientConfig, Roots, connect};
use async_unix::{Config, Runtime};
use log_syntax::{Level, debug, display, error, info, warn};
use thread_log::{Log, Text};
use time_ns::{Span, WallClock};

fn stderr_log() -> Log {
    let capacity = NonZero::new(256).expect("nonzero");
    Log::new(
        WallClock,
        Level::Info,
        capacity,
        vec![Box::new(Text::stderr())],
        |_| {},
    )
    .expect("log")
}

fn main() {
    let log = Rc::new(stderr_log());
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        error!(*log, "usage: fetch HOST PORT PATH [CA.pem]");
        log.flush();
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
        .block_on({
            let log = Rc::clone(&log);
            async move {
                let (mut r, w, conn) = connect(&h, addr, &host, &cfg, Span::seconds(10)).await?;
                info!(
                    *log,
                    "connected",
                    addr = display(addr),
                    version = debug(conn.version),
                    alpn = debug(conn.alpn.as_deref().map(String::from_utf8_lossy))
                );
                let req =
                    format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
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
                            warn!(*log, "peer closed without close_notify");
                            break;
                        }
                        Err(e) => return Err(e),
                    }
                }
                Ok(out)
            }
        })
        .expect("runs");
    match out {
        Ok(body) => std::io::stdout().write_all(&body).expect("stdout"),
        Err(e) => {
            error!(*log, "fetch failed", error = display(e));
            log.flush();
            std::process::exit(1);
        }
    }
}

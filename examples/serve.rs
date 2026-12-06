use std::num::NonZero;
use std::path::Path;
use std::rc::Rc;

use async_ssl::{ServerConfig, wrap_server};
use async_unix::{Config, Runtime, listen};
use log_syntax::{Level, debug, display, error, info};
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
    if args.len() != 4 {
        error!(*log, "usage: serve PORT CERT.pem KEY.pem");
        log.flush();
        std::process::exit(2);
    }
    let cfg =
        ServerConfig::from_pem(Path::new(&args[2]), Path::new(&args[3]), &[]).expect("config");
    let addr = format!("127.0.0.1:{}", args[1]).parse().expect("addr");
    let mut rt = Runtime::new(&Config::default()).expect("runtime");
    let h = rt.handle();
    rt.block_on({
        let log = Rc::clone(&log);
        async move {
            let mut lst = listen(&h, addr, 16).expect("listen");
            let (r, w, peer) = lst.accept().await.expect("accept");
            let (mut r, w, conn) = wrap_server(&h, r, w, &cfg, Span::seconds(10))
                .await
                .expect("handshake");
            info!(
                *log,
                "accepted",
                peer = display(peer),
                version = debug(conn.version)
            );
            let line = r
                .read_until(b'\n')
                .await
                .expect("read")
                .unwrap_or_default()
                .to_vec();
            w.write(b"echo: ").expect("write");
            w.write(&line).expect("write");
            w.write(b"\n").expect("write");
            w.close().await.expect("close");
        }
    })
    .expect("runs");
}

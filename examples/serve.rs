use std::path::Path;

use async_ssl::{ServerConfig, wrap_server};
use async_unix::{Config, Runtime, listen};
use time_ns::Span;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        eprintln!("usage: serve PORT CERT.pem KEY.pem");
        std::process::exit(2);
    }
    let cfg =
        ServerConfig::from_pem(Path::new(&args[2]), Path::new(&args[3]), &[]).expect("config");
    let addr = format!("127.0.0.1:{}", args[1]).parse().expect("addr");
    let mut rt = Runtime::new(&Config::default()).expect("runtime");
    let h = rt.handle();
    rt.block_on(async move {
        let mut lst = listen(&h, addr, 16).expect("listen");
        let (r, w, _) = lst.accept().await.expect("accept");
        let (mut r, w, conn) = wrap_server(&h, r, w, &cfg, Span::seconds(10))
            .await
            .expect("handshake");
        eprintln!("{:?}", conn.version);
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
    })
    .expect("runs");
}

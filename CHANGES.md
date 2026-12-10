## Unreleased

## Release v0.1.1

- Depend on async_unix v0.3.1, which bounds an idle wait by the time left to
  the nearest alarm.

## Release v0.1.0

- Initial release: `connect`, `wrap_client` and `wrap_server` over
  async_unix, returning `Reader`, `Writer` and `Connection`.
- `ClientConfig` with bundled Mozilla roots, a PEM CA file or given
  certificates; ALPN. `ServerConfig` from DER or PEM.
- rustls 0.23 with aws-lc-rs; X25519MLKEM768 preferred.
- TCP EOF without close_notify is `Error::Truncated`; errors are sticky.

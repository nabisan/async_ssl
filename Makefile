OPENSSL ?= openssl
TMP := $(shell mktemp -d)

check:
	cargo fmt --check
	cargo clippy --all-targets --all-features -- -D warnings
	cargo test --all-features
	RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features

bench:
	cargo bench --bench ssl

interop:
	cargo build -q --examples
	$(OPENSSL) req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
	  -subj /CN=localhost -addext subjectAltName=DNS:localhost \
	  -addext basicConstraints=critical,CA:FALSE \
	  -keyout $(TMP)/key.pem -out $(TMP)/cert.pem 2>/dev/null
	$(OPENSSL) s_server -accept 18443 -cert $(TMP)/cert.pem -key $(TMP)/key.pem -www -quiet & \
	  pid=$$!; sleep 1; \
	  target/debug/examples/fetch localhost 18443 / $(TMP)/cert.pem | head -1 | grep -q '200 ok'; \
	  rc=$$?; kill $$pid; exit $$rc
	target/debug/examples/serve 18444 $(TMP)/cert.pem $(TMP)/key.pem & \
	  sleep 0.5; \
	  echo interop | $(OPENSSL) s_client -connect localhost:18444 -CAfile $(TMP)/cert.pem \
	    -verify_return_error -quiet 2>/dev/null | grep -qx 'echo: interop'
	@echo interop ok

smoke:
	cargo run -q --example fetch -- test.deribit.com 443 /api/v2/public/get_time

.PHONY: check bench interop smoke

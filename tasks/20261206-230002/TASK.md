# Evaluate the rustls unbuffered API

- STATUS: OPEN
- PRIORITY: 40
- TAGS:

The buffered API copies each byte twice per direction (net -> rustls ->
Reader, Writer -> rustls -> net). Loopback, 64 KiB writes:
M4: tls 1275 MiB/s vs tcp 5577 MiB/s; 64 B round trip 23.7 us vs 21.8 us.
EC2 Xeon 8488C (shared, nice 19): tls 852 vs tcp 2060 MiB/s; 20.7 vs 15.5 us.
Switch only if a venue profile shows the copy.

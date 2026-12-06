# Handshake cost

- STATUS: OPEN
- PRIORITY: 30
- TAGS:

tcp connect + handshake on loopback: 871 us M4, 1740 us EC2 (shared);
ECDSA P-256 cert, X25519MLKEM768. Profile: key exchange, certificate verification, or the
round trips. Matters for reconnect storms, not steady state.

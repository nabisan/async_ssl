# Move to async_unix v0.3.1

- STATUS: CLOSED
- PRIORITY: 70
- TAGS: release

async_unix v0.3.1 fixes a timer that fired one max_wait late after an early
wake of the kernel timer (its task 20261210-460001). The pin moves from
v0.2.0. No code change; make check passes. First of the crates to move;
async_http, async_websocket and the venue crates follow.

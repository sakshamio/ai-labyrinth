"""Tiny TCP forwarder: expose the loopback-only Populace gateway to Docker
containers (ARTEX) without rebinding the production gateway.

The Populace gateway listens on 127.0.0.1:8091 only. ARTEX's panel reaches the
host as host.docker.internal, which resolves to the docker bridge gateway
(172.17.0.1). This forwards <bridge>:8091 -> 127.0.0.1:8091 so the panel's LLM
calls land on the gateway. Bind is the docker bridge IP, not 0.0.0.0, so it is
reachable from containers and the host but not the LAN. The gateway still
requires its bearer token.

  python3 -m aws_labyrinth.gw_forward --listen 172.17.0.1:8091 --to 127.0.0.1:8091
"""
import argparse
import socket
import threading

_CLOSE_LOCK = threading.Lock()


def pipe(a, b, state):
    # Relay a -> b. On a's EOF, half-close only b's WRITE side, so the other
    # direction (b -> a) keeps flowing. Tearing down both sockets here would cut
    # a keep-alive client's in-flight response ("unexpected EOF" in Go's HTTP
    # transport, which reuses and half-closes connections). Close both sockets
    # only once BOTH directions have finished.
    try:
        while True:
            data = a.recv(65536)
            if not data:
                break
            b.sendall(data)
    except OSError:
        pass
    try:
        b.shutdown(socket.SHUT_WR)
    except OSError:
        pass
    with _CLOSE_LOCK:
        peer_done = state["done"]
        state["done"] = True
    if peer_done:                # the other direction already finished
        for s in (a, b):
            try:
                s.close()
            except OSError:
                pass


def handle(client, to_host, to_port):
    try:
        up = socket.create_connection((to_host, to_port), timeout=10)
    except OSError:
        client.close()
        return
    # create_connection leaves a 10s timeout on the socket; clear it, or a
    # relay direction that stays silent longer than 10s (e.g. an LLM server's
    # long prefill before the first streamed token) would raise socket.timeout
    # and tear the connection down ("Remote end closed without response").
    up.settimeout(None)
    client.settimeout(None)
    state = {"done": False}
    threading.Thread(target=pipe, args=(client, up, state), daemon=True).start()
    threading.Thread(target=pipe, args=(up, client, state), daemon=True).start()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="172.17.0.1:8091")
    ap.add_argument("--to", default="127.0.0.1:8091")
    a = ap.parse_args()
    lh, lp = a.listen.rsplit(":", 1)
    th, tp = a.to.rsplit(":", 1)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((lh, int(lp)))
    srv.listen(128)
    print(f"forwarding {a.listen} -> {a.to}", flush=True)
    while True:
        client, _ = srv.accept()
        threading.Thread(target=handle, args=(client, th, int(tp)), daemon=True).start()


if __name__ == "__main__":
    main()

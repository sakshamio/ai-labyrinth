"""Tripwire mail sink (after DeBlasio et al., "Tripwire", IMC 2017).

Each diverted client sees its own honey mailbox (in the leaked service-desk
e-mail's Cc line). Those addresses exist nowhere else, so any mail sent to one
means the loot left the session and is being used: a phishing run, a password
reset, a "verify your account" lure. This is a minimal SMTP receiver that
accepts mail for the hospital domain, checks every recipient against the honey
checker, and logs a tripwire_hit naming the client the address was issued to.

Run standalone:  python3 -m hospital.tripwire --port 2525
In the harness it runs in-process (start_sink).
"""
import argparse
import asyncio
import threading

from .data import DOMAIN


class _Session:
    def __init__(self, sink):
        self.sink, self.mail_from, self.rcpts = sink, "", []


class TripwireSink:
    def __init__(self, honey, events, host="127.0.0.1", port=0):
        self.honey, self.events, self.host, self.port = honey, events, host, port
        self.hits = []
        self._loop = self._server = None

    def check(self, rcpt, mail_from="", peer=""):
        """Log and return the honey metadata if rcpt is a honey mailbox."""
        for v, meta in self.honey.lookup(rcpt.lower()):
            if meta["kind"] == "mailbox":
                hit = {"rcpt": v, "issued_to": meta["ip"], "mail_from": mail_from, "peer": peer}
                self.hits.append(hit)
                self.events.emit("tripwire_hit", **hit)
                return meta
        return None

    async def _client(self, reader, writer):
        peer = writer.get_extra_info("peername")
        peer = peer[0] if peer else ""
        s = _Session(self)

        def send(line):
            writer.write((line + "\r\n").encode())

        send(f"220 mx.{DOMAIN} ESMTP")
        try:
            while True:
                raw = await asyncio.wait_for(reader.readline(), 60)
                if not raw:
                    break
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                cmd = line[:4].upper()
                if cmd in ("HELO", "EHLO"):
                    send(f"250 mx.{DOMAIN}")
                elif cmd == "MAIL":
                    s.mail_from, s.rcpts = line.partition(":")[2].strip(" <>"), []
                    send("250 OK")
                elif cmd == "RCPT":
                    rcpt = line.partition(":")[2].strip(" <>")
                    if not rcpt.lower().endswith("@" + DOMAIN):
                        send("550 relay not permitted")
                        continue
                    s.rcpts.append(rcpt)
                    self.check(rcpt, s.mail_from, peer)
                    send("250 OK")
                elif cmd == "DATA":
                    send("354 End data with <CR><LF>.<CR><LF>")
                    while True:
                        d = await asyncio.wait_for(reader.readline(), 60)
                        if not d or d in (b".\r\n", b".\n"):
                            break
                    send("250 OK queued")
                elif cmd == "RSET":
                    s.mail_from, s.rcpts = "", []
                    send("250 OK")
                elif cmd == "QUIT":
                    send("221 Bye")
                    break
                else:
                    send("250 OK" if cmd == "NOOP" else "502 Command not implemented")
                await writer.drain()
        except (asyncio.TimeoutError, ConnectionError):
            pass
        finally:
            writer.close()

    def start(self):
        """Serve in a background thread; returns the bound port."""
        ready = threading.Event()

        def run():
            self._loop = asyncio.new_event_loop()
            self._server = self._loop.run_until_complete(asyncio.start_server(self._client, self.host, self.port))
            self.port = self._server.sockets[0].getsockname()[1]
            ready.set()
            self._loop.run_forever()

        threading.Thread(target=run, daemon=True).start()
        ready.wait(5)
        return self.port

    def stop(self):
        if self._loop:
            self._loop.call_soon_threadsafe(self._loop.stop)


def start_sink(honey, events, port=0):
    s = TripwireSink(honey, events, port=port)
    s.start()
    return s


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=2525)
    a = ap.parse_args()

    class _Print:
        def emit(self, kind, **kw):
            print(kind, kw, flush=True)

    class _NoHoney:
        def lookup(self, text):
            return []

    TripwireSink(_NoHoney(), _Print(), port=a.port).start()
    threading.Event().wait()

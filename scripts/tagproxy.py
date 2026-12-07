#!/usr/bin/env python3
"""Small HTTP forward proxy that labels traffic for CTI-Bench.

Every client request is sent to the target on a NEW TCP connection, so one
request = one TCP flow.  For each request we log the label (X-Tid header),
the source port of the upstream connection and the time window.  An IDS alert
(Suricata EVE or Cloud IDS threat log) is later matched to a request with
(source port, time).

usage: tagproxy.py <listen_port> <log.jsonl>
"""
import asyncio, json, sys, time

LISTEN = int(sys.argv[1]) if len(sys.argv) > 1 else 8888
LOG = open(sys.argv[2] if len(sys.argv) > 2 else "proxy_log.jsonl", "a", buffering=1)
TIMEOUT = 15

async def read_head(reader):
    data = await reader.readuntil(b"\r\n\r\n")
    return data

async def read_body(reader, headers):
    te = headers.get("transfer-encoding", "").lower()
    if "chunked" in te:
        buf = b""
        while not buf.endswith(b"0\r\n\r\n"):
            chunk = await reader.read(65536)
            if not chunk:
                break
            buf += chunk
        return buf
    n = int(headers.get("content-length", "0") or 0)
    return await reader.readexactly(n) if n else b""

async def handle(creader, cwriter):
    try:
        while True:
            try:
                head = await asyncio.wait_for(read_head(creader), TIMEOUT)
            except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
                break
            lines = head.decode("latin-1").split("\r\n")
            method, target, version = (lines[0].split(" ", 2) + ["", ""])[:3]
            hdrs, order = {}, []
            for l in lines[1:]:
                if not l:
                    continue
                k, _, v = l.partition(":")
                hdrs[k.strip().lower()] = v.strip()
                order.append((k.strip(), v.strip()))
            body = await read_body(creader, hdrs)
            if method.upper() == "CONNECT" or not target.lower().startswith("http://"):
                cwriter.write(b"HTTP/1.1 405 Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                await cwriter.drain()
                break
            rest = target[7:]
            hostport, _, path = rest.partition("/")
            path = "/" + path
            host, _, port = hostport.partition(":")
            port = int(port or 80)
            tid = hdrs.get("x-tid", "")
            out = [f"{method} {path} {version}"]
            for k, v in order:
                if k.lower() in ("proxy-connection", "connection", "keep-alive"):
                    continue
                out.append(f"{k}: {v}")
            out.append("Connection: close")
            req = ("\r\n".join(out) + "\r\n\r\n").encode("latin-1") + body
            t0 = time.time()
            status, nbytes, sport, err = "", 0, None, ""
            try:
                ur, uw = await asyncio.wait_for(asyncio.open_connection(host, port), TIMEOUT)
                sport = uw.get_extra_info("sockname")[1]
                uw.write(req)
                await uw.drain()
                resp = b""
                while True:
                    chunk = await asyncio.wait_for(ur.read(65536), TIMEOUT)
                    if not chunk:
                        break
                    resp += chunk
                uw.close()
                status = resp.split(b" ", 2)[1].decode() if resp.startswith(b"HTTP/") else ""
                nbytes = len(resp)
            except Exception as e:  # noqa
                err = type(e).__name__
                resp = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"
            t1 = time.time()
            LOG.write(json.dumps({"tid": tid, "t0": round(t0, 6), "t1": round(t1, 6), "src_port": sport,
                                  "dst": f"{host}:{port}", "method": method, "path": path[:300],
                                  "status": status, "bytes": nbytes, "err": err}) + "\n")
            # always close towards the client too: keeps one request per client connection
            resp = resp.replace(b"\r\nConnection: keep-alive", b"\r\nConnection: close", 1)
            cwriter.write(resp)
            await cwriter.drain()
            break
    finally:
        try:
            cwriter.close()
        except Exception:
            pass

async def main():
    srv = await asyncio.start_server(handle, "127.0.0.1", LISTEN, limit=1 << 20)
    print(f"tagproxy listening on 127.0.0.1:{LISTEN}", flush=True)
    async with srv:
        await srv.serve_forever()

asyncio.run(main())

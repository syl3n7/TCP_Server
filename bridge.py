#!/usr/bin/env python3
"""Stdlib-only WebSocket <-> TLS TCP bridge for syl3n7/TCP_Server."""
import asyncio
import base64
import codecs
import hashlib
import json
import os
import pathlib
import ssl
import struct
from urllib.parse import urlparse

BASE_DIR = pathlib.Path(__file__).resolve().parent
PINS = pathlib.Path.home() / ".tcpchat_pins.json"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

TCP_HOST = os.environ.get("TCP_HOST", "127.0.0.1")
TCP_PORT = int(os.environ.get("TCP_PORT", "8443"))
LISTEN_HOST = os.environ.get("LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "8765"))
MAX_FRAME = 64 * 1024      # biggest WS message accepted from a browser
MAX_SESSIONS = 100         # concurrent browser connections
HANDSHAKE_TIMEOUT = 10     # seconds for HTTP request / TLS to server
PING_EVERY = 30            # keeps idle sockets alive through proxies/NAT
sessions = 0
LOOPBACK = TCP_HOST in ("127.0.0.1", "::1", "localhost")


def trusted(key: str, cert: bytes) -> bool:
    """Trust-on-first-use pin. Skipped for loopback (cert is rotated by deploys)."""
    if LOOPBACK:
        return True
    fp = hashlib.sha256(cert).hexdigest()
    try:
        pins = json.loads(PINS.read_text())
    except Exception:
        pins = {}
    if key not in pins:
        pins[key] = fp
        try:
            PINS.write_text(json.dumps(pins))
        except Exception as e:
            print(f"warning: could not write pin file: {e}", flush=True)
        return True
    return pins[key] == fp


async def read_http_request(reader: asyncio.StreamReader):
    data = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), HANDSHAKE_TIMEOUT)
    head = data.decode("latin1")
    lines = head.split("\r\n")
    request_line = lines[0]
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return request_line, headers


async def send_ws_frame(writer: asyncio.StreamWriter, opcode: int, payload: bytes = b""):
    header = bytearray([0x80 | opcode])
    n = len(payload)
    if n < 126:
        header.append(n)
    elif n < 65536:
        header.append(126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", n))
    writer.write(bytes(header) + payload)
    await writer.drain()


async def read_ws_frame(reader: asyncio.StreamReader):
    b1, b2 = await reader.readexactly(2)
    fin = bool(b1 & 0x80)
    opcode = b1 & 0x0F
    masked = bool(b2 & 0x80)
    length = b2 & 0x7F
    if length == 126:
        length = struct.unpack("!H", await reader.readexactly(2))[0]
    elif length == 127:
        length = struct.unpack("!Q", await reader.readexactly(8))[0]
    if length > MAX_FRAME:
        raise ValueError("frame too large")
    mask = await reader.readexactly(4) if masked else None
    payload = await reader.readexactly(length) if length else b""
    if mask and payload:
        key = (mask * (len(payload) // 4 + 1))[: len(payload)]
        payload = (int.from_bytes(payload, "big") ^ int.from_bytes(key, "big")).to_bytes(len(payload), "big")
    return fin, opcode, payload


async def bridge_session(ws_reader, ws_writer):
    tcp_writer = None
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # certificate is pinned below

        try:
            tcp_reader, tcp_writer = await asyncio.open_connection(
                TCP_HOST, TCP_PORT, ssl=ctx,
                ssl_handshake_timeout=HANDSHAKE_TIMEOUT,
            )
        except Exception as e:
            await send_ws_frame(ws_writer, 0x1, f"* bridge error: {e}".encode())
            return

        ssl_obj = tcp_writer.get_extra_info("ssl_object")
        if ssl_obj is not None:
            cert = ssl_obj.getpeercert(binary_form=True)
            if cert and not trusted(f"{TCP_HOST}:{TCP_PORT}", cert):
                await send_ws_frame(ws_writer, 0x1, b"* server certificate changed, refusing")
                return

        send_lock = asyncio.Lock()

        async def ws_send(opcode: int, payload: bytes = b""):
            async with send_lock:
                await send_ws_frame(ws_writer, opcode, payload)

        async def ws_to_tcp():
            frag = b""
            while True:
                try:
                    fin, opcode, payload = await read_ws_frame(ws_reader)
                except Exception:
                    return
                if opcode == 0x8:  # close
                    try:
                        await ws_send(0x8, b"")
                    except Exception:
                        pass
                    return
                if opcode == 0x9:  # ping
                    await ws_send(0xA, payload)
                    continue
                if opcode == 0xA:  # pong
                    continue
                if opcode in (0x1, 0x2):
                    if fin:
                        data = payload
                    else:
                        frag = payload
                        continue
                elif opcode == 0x0:
                    frag += payload
                    if not fin:
                        continue
                    data = frag
                    frag = b""
                else:
                    continue
                if data:
                    # 1 WebSocket frame = 1 server command. Server frames on '\n',
                    # so strip embedded newlines and terminate the line ourselves.
                    data = data.replace(b"\r", b"").replace(b"\n", b" ") + b"\n"
                    tcp_writer.write(data)
                    await tcp_writer.drain()

        async def tcp_to_ws():
            decoder = codecs.getincrementaldecoder("utf-8")("replace")
            while True:
                try:
                    data = await tcp_reader.read(4096)
                except Exception:
                    data = b""
                if not data:
                    tail = decoder.decode(b"", final=True)
                    if tail:
                        await ws_send(0x1, tail.encode("utf-8"))
                    try:
                        await ws_send(0x8, b"")
                    except Exception:
                        pass
                    return
                text = decoder.decode(data, final=False)
                if text:
                    await ws_send(0x1, text.encode("utf-8"))

        async def keepalive():
            while True:
                await asyncio.sleep(PING_EVERY)
                await ws_send(0x9, b"")

        tasks = {asyncio.create_task(f()) for f in (ws_to_tcp, tcp_to_ws, keepalive)}
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, *done, return_exceptions=True)  # also reaps errors
    finally:
        if tcp_writer is not None:
            tcp_writer.close()
            try:
                await tcp_writer.wait_closed()
            except Exception:
                pass


async def handle_client(reader, writer):
    global sessions
    counted = False
    try:
        request_line, headers = await read_http_request(reader)
        parts = request_line.split()
        if len(parts) < 2:
            writer.close()
            return
        method, raw_path = parts[0], parts[1]
        path = raw_path.split("?", 1)[0]

        if method != "GET":
            writer.write(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            writer.close()
            return

        if path in ("/", "/index.html"):
            index_path = BASE_DIR / "index.html"
            if not index_path.exists():
                writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
                writer.close()
                return
            body = index_path.read_bytes()
            response = (
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/html; charset=utf-8\r\n"
                f"Content-Length: {len(body)}\r\n"
                "Cache-Control: no-cache\r\n"
                "Connection: close\r\n\r\n"
            ).encode() + body
            writer.write(response)
            await writer.drain()
            writer.close()
            return

        if path != "/ws":
            writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            writer.close()
            return

        # Block other websites from opening this socket in a visitor's browser.
        origin = headers.get("origin")
        if origin and urlparse(origin).netloc != headers.get("host", ""):
            writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            writer.close()
            return

        if sessions >= MAX_SESSIONS:
            writer.write(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            writer.close()
            return
        sessions += 1
        counted = True

        key = headers.get("sec-websocket-key")
        if not key:
            writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            writer.close()
            return

        accept = base64.b64encode(
            hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
        ).decode("ascii")
        writer.write(
            (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
            ).encode("ascii")
        )
        await writer.drain()

        await bridge_session(reader, writer)
    except Exception as e:
        print(f"client error: {e!r}", flush=True)
    finally:
        if counted:
            sessions -= 1
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def main():
    server = await asyncio.start_server(handle_client, LISTEN_HOST, LISTEN_PORT)
    print(
        f"bridge listening on {LISTEN_HOST}:{LISTEN_PORT} -> {TCP_HOST}:{TCP_PORT}",
        flush=True,
    )
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())

#!/usr/bin/env python3
"""Tiny GUI client for syl3n7/TCP_Server (TLS, port 8443). Stdlib only."""
import codecs, hashlib, json, pathlib, socket, ssl, tkinter as tk
from tkinter import messagebox, scrolledtext

PINS = pathlib.Path.home() / ".tcpchat_pins.json"  # trusted cert fingerprints
sock = None
decoder = None

def show(text):
    log.config(state="normal")
    log.insert("end", text.rstrip() + "\n")
    log.config(state="disabled")
    log.see("end")

def trusted(key, cert):
    """Self-signed cert: trust on first use, then require the same one."""
    fp = hashlib.sha256(cert).hexdigest()
    pins = json.loads(PINS.read_text()) if PINS.exists() else {}
    if pins.get(key) == fp:
        return True
    title = "CERTIFICATE CHANGED" if key in pins else "New server"
    if not messagebox.askyesno(title, f"{key}\nSHA-256:\n{fp}\n\nTrust it?"):
        return False
    pins[key] = fp
    PINS.write_text(json.dumps(pins))
    return True

def connect(command):
    global sock, decoder
    disconnect()
    h, p, u, pw = (e.get().strip() for e in (host, port, user, password))
    if not u or not pw or ":" in u + pw:
        return show("* user and password required, no ':' allowed")
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # checked by pin below
        sock = ctx.wrap_socket(socket.create_connection((h, int(p)), timeout=5))
        if not trusted(f"{h}:{p}", sock.getpeercert(binary_form=True)):
            return disconnect()
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        show(decoder.decode(sock.recv(4096)))  # welcome
        send(f"/{command} {u}:{pw}")
        sock.setblocking(False)
    except (OSError, ValueError) as e:
        show(f"* connect failed: {e}")
        disconnect()

def disconnect():
    global sock
    if sock:
        sock.close()
        sock = None

def send(text):
    if not sock:
        return show("* not connected")
    try:
        sock.settimeout(5)
        sock.sendall(text.encode() + b"\n")  # server frames on newline
        sock.setblocking(False)
    except OSError as e:
        show(f"* send failed: {e}")
        disconnect()

def on_enter(_=None):
    text = entry.get().strip()
    if text:
        send(text)
        entry.delete(0, "end")

def poll():
    try:
        while sock:
            data = sock.recv(4096)
            if not data:
                show("* server closed connection")
                disconnect()
                break
            show(decoder.decode(data))
    except (ssl.SSLWantReadError, BlockingIOError):
        pass
    except OSError as e:
        show(f"* connection lost: {e}")
        disconnect()
    root.after(100, poll)

root = tk.Tk()
root.title("TCP Chat")
root.geometry("760x500")
top = tk.Frame(root)
top.pack(fill="x", padx=6, pady=6)

def field(label, default="", width=12, **kw):
    tk.Label(top, text=label).pack(side="left")
    e = tk.Entry(top, width=width, **kw)
    e.insert(0, default)
    e.pack(side="left", padx=(2, 8))
    return e

host = field("Host", "127.0.0.1")
port = field("Port", "8443", 5)
user = field("User", width=10)
password = field("Pass", width=10, show="*")
tk.Button(top, text="Login", command=lambda: connect("login")).pack(side="left")
tk.Button(top, text="Register", command=lambda: connect("register")).pack(side="left")

bar = tk.Frame(root)
bar.pack(fill="x", padx=6)
for c in ("/list-rooms", "/users", "/help"):
    tk.Button(bar, text=c, command=lambda c=c: send(c)).pack(side="left")

bottom = tk.Frame(root)
bottom.pack(side="bottom", fill="x", padx=6, pady=6)
entry = tk.Entry(bottom)
entry.pack(side="left", fill="x", expand=True)
entry.bind("<Return>", on_enter)
tk.Button(bottom, text="Send", command=on_enter).pack(side="left")

log = scrolledtext.ScrolledText(root, state="disabled", wrap="word")
log.pack(fill="both", expand=True, padx=6, pady=6)

poll()
root.mainloop()

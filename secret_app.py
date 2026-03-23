#!/usr/bin/env python3
"""Secret app for encrypting, decrypting, one-time secret sharing, and a browser UI."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import html
import json
import os
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs


PBKDF2_ROUNDS = 250_000
SALT_SIZE = 16
NONCE_SIZE = 16
DEFAULT_STORE_DIR = Path(".secret_store")


@dataclass
class TokenParts:
    salt: bytes
    nonce: bytes
    ciphertext: bytes


def _derive_key(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS, dklen=32)


def _keystream_block(key: bytes, nonce: bytes, counter: int) -> bytes:
    msg = nonce + counter.to_bytes(8, "big")
    return hmac.new(key, msg, hashlib.sha256).digest()


def _xor_with_keystream(data: bytes, key: bytes, nonce: bytes) -> bytes:
    output = bytearray(len(data))
    counter = 0
    offset = 0

    while offset < len(data):
        block = _keystream_block(key, nonce, counter)
        chunk = data[offset : offset + len(block)]
        for i, b in enumerate(chunk):
            output[offset + i] = b ^ block[i]
        offset += len(chunk)
        counter += 1

    return bytes(output)


def encrypt_message(message: str, password: str) -> str:
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = _derive_key(password, salt)

    ciphertext = _xor_with_keystream(message.encode("utf-8"), key, nonce)
    token = {
        "salt": base64.urlsafe_b64encode(salt).decode("ascii"),
        "nonce": base64.urlsafe_b64encode(nonce).decode("ascii"),
        "ct": base64.urlsafe_b64encode(ciphertext).decode("ascii"),
    }
    return base64.urlsafe_b64encode(json.dumps(token, separators=(",", ":")).encode("utf-8")).decode("ascii")


def _parse_token(token: str) -> TokenParts:
    try:
        payload_bytes = base64.urlsafe_b64decode(token.encode("ascii"))
        payload = json.loads(payload_bytes.decode("utf-8"))
        salt = base64.urlsafe_b64decode(payload["salt"].encode("ascii"))
        nonce = base64.urlsafe_b64decode(payload["nonce"].encode("ascii"))
        ciphertext = base64.urlsafe_b64decode(payload["ct"].encode("ascii"))
    except Exception as exc:  # noqa: BLE001
        raise ValueError("Invalid encrypted token format.") from exc

    if len(salt) != SALT_SIZE or len(nonce) != NONCE_SIZE:
        raise ValueError("Invalid token values.")

    return TokenParts(salt=salt, nonce=nonce, ciphertext=ciphertext)


def decrypt_message(token: str, password: str) -> str:
    parts = _parse_token(token)
    key = _derive_key(password, parts.salt)
    plaintext_bytes = _xor_with_keystream(parts.ciphertext, key, parts.nonce)

    try:
        return plaintext_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Wrong password or corrupted token.") from exc


def store_secret(message: str, password: str, store_dir: Path = DEFAULT_STORE_DIR) -> str:
    """Encrypt message and store it for one-time reading."""
    store_dir.mkdir(parents=True, exist_ok=True)
    secret_id = base64.urlsafe_b64encode(os.urandom(9)).decode("ascii").rstrip("=")
    secret_path = store_dir / f"{secret_id}.token"
    secret_path.write_text(encrypt_message(message, password), encoding="utf-8")
    return secret_id


def read_secret(secret_id: str, password: str, store_dir: Path = DEFAULT_STORE_DIR) -> str:
    """Read and delete a secret. Message is burned after successful decrypt."""
    secret_path = store_dir / f"{secret_id}.token"

    if not secret_path.exists():
        raise ValueError("Secret not found or already read.")

    token = secret_path.read_text(encoding="utf-8").strip()
    message = decrypt_message(token, password)
    secret_path.unlink()
    return message


def _render_page(result: str = "") -> str:
    result_html = f"<p><strong>{html.escape(result)}</strong></p>" if result else ""
    return f"""<!doctype html>
<html>
<head>
  <meta charset=\"utf-8\"> 
  <title>Secret App</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 2rem; max-width: 860px; }}
    form {{ border: 1px solid #ddd; border-radius: 8px; padding: 1rem; margin-bottom: 1rem; }}
    label {{ display: block; margin-top: .5rem; }}
    input, textarea {{ width: 100%; margin-top: .25rem; padding: .5rem; }}
    button {{ margin-top: .75rem; padding: .5rem .75rem; }}
  </style>
</head>
<body>
  <h1>Secret App</h1>
  <p>Create a one-time secret, share the secret ID, and let the second party read it once.</p>

  <form method=\"post\" action=\"/send\">
    <h2>Send secret</h2>
    <label>Message <textarea name=\"message\" rows=\"4\" required></textarea></label>
    <label>Password <input name=\"password\" type=\"password\" required></label>
    <button type=\"submit\">Create one-time secret</button>
  </form>

  <form method=\"post\" action=\"/read\">
    <h2>Read secret</h2>
    <label>Secret ID <input name=\"secret_id\" required></label>
    <label>Password <input name=\"password\" type=\"password\" required></label>
    <button type=\"submit\">Read and burn secret</button>
  </form>

  {result_html}
</body>
</html>"""


def run_web_app(host: str, port: int, store_dir: Path = DEFAULT_STORE_DIR) -> None:
    class SecretHandler(BaseHTTPRequestHandler):
        def _write_html(self, content: str, status: int = 200) -> None:
            body = content.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            if self.path != "/":
                self._write_html(_render_page("Not Found"), status=404)
                return
            self._write_html(_render_page())

        def do_POST(self) -> None:  # noqa: N802
            content_len = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(content_len).decode("utf-8")
            form = parse_qs(body)

            if self.path == "/send":
                message = form.get("message", [""])[0]
                password = form.get("password", [""])[0]
                if not message or not password:
                    self._write_html(_render_page("Message and password are required."), status=400)
                    return
                secret_id = store_secret(message, password, store_dir)
                self._write_html(_render_page(f"Secret created. Share this ID: {secret_id}"))
                return

            if self.path == "/read":
                secret_id = form.get("secret_id", [""])[0]
                password = form.get("password", [""])[0]
                if not secret_id or not password:
                    self._write_html(_render_page("Secret ID and password are required."), status=400)
                    return
                try:
                    message = read_secret(secret_id, password, store_dir)
                    self._write_html(_render_page(f"Message: {message}"))
                except ValueError as exc:
                    self._write_html(_render_page(f"Error: {exc}"), status=400)
                return

            self._write_html(_render_page("Not Found"), status=404)

    server = HTTPServer((host, port), SecretHandler)
    print(f"Secret App running at http://{host}:{port}")
    print("Press Ctrl+C to stop.")
    server.serve_forever()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Secret app: encrypt/decrypt, one-time secret sharing, and browser mode.")
    sub = parser.add_subparsers(dest="command", required=True)

    enc = sub.add_parser("encrypt", help="Encrypt plain text.")
    enc.add_argument("message", help="Message to encrypt.")
    enc.add_argument("--password", "-p", required=True, help="Password used to encrypt.")

    dec = sub.add_parser("decrypt", help="Decrypt an encrypted token.")
    dec.add_argument("token", help="Encrypted token.")
    dec.add_argument("--password", "-p", required=True, help="Password used to decrypt.")

    send = sub.add_parser("send", help="Store a one-time secret for the second party.")
    send.add_argument("message", help="Message to store.")
    send.add_argument("--password", "-p", required=True, help="Password the second party will use.")
    send.add_argument("--store-dir", default=str(DEFAULT_STORE_DIR), help="Directory where one-time secrets are stored.")

    read = sub.add_parser("read", help="Read and auto-delete a one-time secret.")
    read.add_argument("secret_id", help="Secret id returned by the send command.")
    read.add_argument("--password", "-p", required=True, help="Password used to decrypt and burn the secret.")
    read.add_argument("--store-dir", default=str(DEFAULT_STORE_DIR), help="Directory where one-time secrets are stored.")

    serve = sub.add_parser("serve", help="Run local web UI in your browser.")
    serve.add_argument("--host", default="127.0.0.1", help="Host interface to bind (default: 127.0.0.1).")
    serve.add_argument("--port", type=int, default=8000, help="Port to bind (default: 8000).")
    serve.add_argument("--store-dir", default=str(DEFAULT_STORE_DIR), help="Directory where one-time secrets are stored.")

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "encrypt":
        print(encrypt_message(args.message, args.password))
        return

    if args.command == "decrypt":
        try:
            print(decrypt_message(args.token, args.password))
        except ValueError as exc:
            parser.exit(status=1, message=f"Error: {exc}\n")
        return

    if args.command == "send":
        secret_id = store_secret(args.message, args.password, Path(args.store_dir))
        print(secret_id)
        return

    if args.command == "read":
        try:
            message = read_secret(args.secret_id, args.password, Path(args.store_dir))
            print(message)
        except ValueError as exc:
            parser.exit(status=1, message=f"Error: {exc}\n")
        return

    if args.command == "serve":
        run_web_app(args.host, args.port, Path(args.store_dir))


if __name__ == "__main__":
    main()

# Secret App

A tiny command-line app for **encrypting** and **decrypting** messages, with optional **one-time secret sharing** and a browser UI.

## Requirements

- Python 3.10+

## Basic usage

Encrypt a message:

```bash
python secret_app.py encrypt "Meet at gate 4" --password "my-passphrase"
```

Decrypt a token:

```bash
python secret_app.py decrypt "<TOKEN>" --password "my-passphrase"
```

## One-time secret flow (auto-delete after read)

Send a secret to the second party:

```bash
python secret_app.py send "Vault code is 1234" --password "shared-pass"
```

The command returns a `secret_id` that you share with the second party.

Second party reads it once:

```bash
python secret_app.py read "<SECRET_ID>" --password "shared-pass"
```

After a successful read, the stored secret is automatically deleted.

## Open in your browser

Run the local web server:

```bash
python secret_app.py serve --host 127.0.0.1 --port 8000
```

Then open:

```text
http://127.0.0.1:8000
```

## Run tests

```bash
python -m pytest -q
```

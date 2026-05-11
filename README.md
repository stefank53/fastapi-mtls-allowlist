# FastAPI mTLS Allowlist

An example implementation of mutual TLS authentication with an
application-layer allowlist using FastAPI.

The TLS layer (uvicorn) ensures every connecting client presents a
certificate signed by the local CA. On top of that, a FastAPI dependency
hashes the presented certificate with SHA-256 and rejects anything whose
fingerprint isn't on an explicit allowlist. This means two clients can be
issued from the same CA but only one is admitted to the API.

This repository contains:

- End-to-end commands for setting up a Python virtual environment
- OpenSSL recipes for generating the certificate chain for the server and
  two clients
- A minimal FastAPI server that requires mTLS and enforces a fingerprint
  allowlist
- Two Python clients (`client1.py`, `client2.py`) for testing the two
  outcomes: one whose fingerprint is on the allowlist, one whose isn't

## Quick start

For visitors who just want to see it run:

```bash
git clone https://github.com/stefank53/fastapi-mtls-allowlist
cd fastapi-mtls-allowlist
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

Then follow **section 2** to generate the certificate chain, **section 3**
to populate the allowlist, and **section 4** to start the server and
exercise the `/ping` endpoint with both clients.

## Background

Cloudflare has an excellent write-up on the mTLS handshake process:
[What is mutual TLS (mTLS)?](https://www.cloudflare.com/learning/access-management/what-is-mutual-tls/)

The section titled *"Certificate authorities in mTLS"* is particularly
worth reading — it's where I've seen the most mistakes made.

This example uses a single local CA to sign the server certificate and
both client certificates. A plain mTLS setup would then admit any client
signed by that CA — both `client1` and `client2` would be able to call
the API. That's often not what you want: real deployments typically need
to authorize specific clients, not just "anyone signed by our CA".

To make that distinction, this repo layers an application-level allowlist
on top of mTLS. The server keeps a dict of SHA-256 fingerprints of the
client certificates it accepts; the FastAPI dependency
`require_allowed_client` looks up the presenting certificate's fingerprint
and returns 403 if it isn't on the list. The TLS handshake still does the
heavy lifting (proving the client holds a CA-signed cert), and the
allowlist decides which of the CA's clients are actually authorized.

Fingerprints are pinned (rather than Common Name or serial number) because
the SHA-256 hash covers the entire signed certificate — public key,
subject, validity, and signature included — so a different certificate
cannot collide with it without also forging the CA signature.

Have fun with the exercises below!

## Roadmap

Planned additions are tracked as
[GitHub Issues](https://github.com/stefank53/fastapi-mtls-allowlist/issues).

## Prerequisites

These instructions assume the following are already installed and
available on your `PATH`:

- **Python 3** (3.10 or newer recommended; tested on 3.12)
- **`python3-venv`** for creating virtual environments
- **OpenSSL** for generating keys and certificates
- **curl** (optional, for the curl-based test in section 4)

On Ubuntu 24.04 these come from the default repositories:

```bash
sudo apt update
sudo apt install python3 python3-venv openssl curl
```

Verify the versions:

```bash
python3 --version
openssl version
```

The commands and config files in this repo have been tested with Python
3.12 and OpenSSL 3.0.x. Older OpenSSL 1.1.x will work but the `-ext` flag
used in the EKU verification step is OpenSSL 3.0+ only — substitute
`-text | grep -A1 "Extended Key Usage"` if you're on 1.1.x.

## Files

| File | Purpose |
| --- | --- |
| `main.py` | FastAPI server that listens on port 8443, requires mTLS, and enforces the fingerprint allowlist. Exposes a single `/ping` endpoint that returns `{"message": "pong", "client": "<id>"}` for authorized clients. |
| `client1.py` | Python client using `client1.pem` / `client1.key`. Its fingerprint is on the allowlist, so it should receive a 200. |
| `client2.py` | Python client using `client2.pem` / `client2.key`. Its certificate is signed by the same CA but its fingerprint is **not** on the allowlist, so it should receive a 403. |
| `check_tls.py` | Diagnostic script that exercises the mTLS handshake at the raw stdlib `ssl` layer, bypassing httpx. Useful for isolating TLS issues from HTTP client issues. |
| `ca.cfg` | OpenSSL config defining the Root CA's subject and extensions (basic constraints marking it as a CA, key usage, identifiers). |
| `server.cfg` | OpenSSL config for the server certificate. Contains the `serverAuth` EKU and the `subjectAltName` entries (`localhost`, `127.0.0.1`, `::1`). |
| `client1.cfg` | OpenSSL config for `client1`'s certificate. Contains the `clientAuth` EKU. |
| `client2.cfg` | OpenSSL config for `client2`'s certificate. Contains the `clientAuth` EKU. |
| `requirements.txt` | Pinned Python dependencies (`fastapi`, `httpx`, `httptools`, `uvicorn`). |
| `.gitignore` | Excludes the virtual environment, Python caches, and all certificate/key material from version control. |

Generated files (created by following the steps below, not committed to
the repo): `ca.key`, `ca.pem`, `server.key`, `server.csr`, `server.pem`,
`client1.key`, `client1.csr`, `client1.pem`, `client2.key`, `client2.csr`,
`client2.pem`, and `ca.srl`.

---

## 1. Environment Setup

### 1.1 Create the virtual environment

Creates an isolated Python environment in `.venv/` so project dependencies
don't affect the system Python.

```bash
python3 -m venv .venv
```

### 1.2 Activate the virtual environment

Switches the current shell to use the venv's Python and pip. The shell
prompt will show `(.venv)` while it's active.

```bash
source .venv/bin/activate
```

### 1.3 Install Python packages

Installs the FastAPI framework, the uvicorn ASGI server that runs it, the
`httptools` HTTP parser (required by the custom `MTLSProtocol` subclass in
`main.py`), and the httpx HTTP client used by the test clients.

```bash
pip install -r requirements.txt
```

or

```bash
pip install fastapi uvicorn httptools httpx
```

---

## 2. Certificate Creation

All commands below assume the OpenSSL config files (`ca.cfg`, `server.cfg`,
`client1.cfg`, `client2.cfg`) are in the current directory and contain the
relevant `extendedKeyUsage` and `subjectAltName` extensions.

Certificate lifetimes are set via the `-days` flag on the command line.
OpenSSL ignores `days` when set inside a config file's `[ req ]` section,
so the flag is required to get anything other than the 30-day default.

### 2.1 Generate a self-signed Root CA

Creates a new RSA private key (`ca.key`) and a self-signed root certificate
(`ca.pem`) valid for 10 years. This CA will sign the server certificate
and both client certificates.

```bash
openssl req -x509 -new -nodes -days 3650 \
    -keyout ca.key -out ca.pem -config ca.cfg
```

### 2.2 Create a CSR for the server

Generates the server's private key (`server.key`) and a Certificate Signing
Request (`server.csr`). The CSR carries the subject and extension requests
defined in `server.cfg`.

```bash
openssl req -new -newkey rsa:2048 -nodes \
    -keyout server.key -out server.csr -config server.cfg
```

### 2.3 Sign the server certificate with the CA

The CA signs the CSR to produce `server.pem`, valid for 825 days (the
maximum lifetime accepted by Apple/Chrome for publicly-trusted certs, and
a sensible default for private chains too). The `-extfile` and
`-extensions` flags carry the `serverAuth` EKU and SAN entries from the
config file into the final certificate — without these, the extensions
would be dropped.

```bash
openssl x509 -req -in server.csr \
    -CA ca.pem -CAkey ca.key -CAcreateserial \
    -out server.pem -days 825 \
    -extfile server.cfg -extensions v3_req
```

### 2.4 Verify the server cert has the serverAuth EKU

Confirms the Extended Key Usage extension was applied correctly. Expected
output: `TLS Web Server Authentication`.

```bash
openssl x509 -in server.pem -noout -ext extendedKeyUsage
```

### 2.5 Create a CSR for client1

Same pattern as the server CSR, but using `client1.cfg` (which requests
the `clientAuth` EKU instead).

```bash
openssl req -new -newkey rsa:2048 -nodes \
    -keyout client1.key -out client1.csr -config client1.cfg
```

### 2.6 Sign the client1 certificate with the CA

Produces `client1.pem`, signed by the same CA as the server cert and
valid for 825 days.

```bash
openssl x509 -req -in client1.csr \
    -CA ca.pem -CAkey ca.key -CAcreateserial \
    -out client1.pem -days 825 \
    -extfile client1.cfg -extensions v3_req
```

### 2.7 Create a CSR for client2

```bash
openssl req -new -newkey rsa:2048 -nodes \
    -keyout client2.key -out client2.csr -config client2.cfg
```

### 2.8 Sign the client2 certificate with the CA

```bash
openssl x509 -req -in client2.csr \
    -CA ca.pem -CAkey ca.key -CAcreateserial \
    -out client2.pem -days 825 \
    -extfile client2.cfg -extensions v3_req
```

### 2.9 Verify a client cert has the clientAuth EKU

Expected output: `TLS Web Client Authentication`. Repeat for `client2.pem`
to confirm both client certificates were issued correctly.

```bash
openssl x509 -in client1.pem -noout -ext extendedKeyUsage
```

---

## 3. Populating the Allowlist

The server keeps a dict of accepted SHA-256 fingerprints in `main.py`:

```python
ALLOWED_CLIENT_FINGERPRINTS: dict[str, str] = {
    "09306b97828e45eb47ec73a627ea360bcf9aa0006523e8906cee94cd3c0df912": "client1",
}
```

Because `client1.pem` is regenerated each time you run section 2, its
fingerprint will be different from the value above. Update the allowlist
to match your freshly-issued certificate.

### 3.1 Compute client1's fingerprint

Converts `client1.pem` to its raw DER bytes (the binary on-the-wire form)
and hashes them with SHA-256. The first 64 hex characters of the output
are the fingerprint.

```bash
openssl x509 -in client1.pem -outform DER | sha256sum
```

### 3.2 Update `main.py`

Replace the existing fingerprint in `ALLOWED_CLIENT_FINGERPRINTS` with the
value from the previous step, keeping `"client1"` (or whatever label you
prefer) as the value.

Deliberately do **not** add `client2`'s fingerprint — leaving it off is
how we demonstrate that mTLS authentication alone isn't enough to access
the API.

---

## 4. Running the Test

### 4.1 Terminal 1 — start the server

Run the server directly via the `__main__` block in `main.py`:

```bash
python main.py
```

Unlike a plain mTLS setup, this server cannot be started with a bare
`uvicorn` command line — it needs to pass the `http=MTLSProtocol` option
to register the protocol subclass that captures the peer certificate. The
`__main__` block in `main.py` is the supported entrypoint.

### 4.2 Terminal 2 — test with client1 (expected: 200)

Activate the venv in the new terminal (each shell needs its own activation):

```bash
source .venv/bin/activate
```

Run `client1`, whose fingerprint is on the allowlist:

```bash
python client1.py
```

Expected output:

```
Status: 200
Response: {'message': 'pong', 'client': 'client1'}
```

You can also test with curl, which is useful for ruling out
Python-specific issues:

```bash
curl --cacert ca.pem \
     --cert client1.pem --key client1.key \
     https://localhost:8443/ping
```

### 4.3 Terminal 2 — test with client2 (expected: 403)

Run `client2`, whose certificate is signed by the same CA but whose
fingerprint is **not** on the allowlist:

```bash
python client2.py
```

Expected output:

```
httpx.HTTPStatusError: Client error '403 Forbidden' for url 'https://localhost:8443/ping'
```

The TLS handshake succeeds (the cert chains to a trusted CA), but the
application-layer check rejects the request before the handler runs.

The equivalent curl invocation makes this more legible:

```bash
curl --cacert ca.pem \
     --cert client2.pem --key client2.key \
     https://localhost:8443/ping
```

Expected response: `{"detail":"Client certificate not authorized"}` with
HTTP status `403`.

---

## 5. Troubleshooting

### 5.1 Verify the certificate chain

Confirms each leaf certificate chains correctly back to the CA. All three
should print `OK`.

```bash
openssl verify -CAfile ca.pem server.pem
openssl verify -CAfile ca.pem client1.pem
openssl verify -CAfile ca.pem client2.pem
```

### 5.2 Inspect a certificate's full contents

Useful when something is rejected and the cause isn't obvious. Shows the
subject, issuer, validity period, SAN, EKU, and other extensions.

```bash
openssl x509 -in server.pem -noout -text
```

### 5.3 Test the TLS handshake directly

Bypasses the HTTP layer entirely. The output will show the negotiated
cipher, certificate chain, and any verification errors. Note that
`s_client` only sees the TLS handshake — it cannot exercise the
application-layer allowlist, so both `client1.pem` and `client2.pem` will
appear to succeed here.

```bash
openssl s_client -connect localhost:8443 \
    -CAfile ca.pem \
    -cert client1.pem -key client1.key \
    </dev/null
```

### 5.4 Run the raw TLS diagnostic

If higher-level clients (httpx, requests) give confusing errors,
`check_tls.py` exercises the handshake using only the stdlib `ssl`
module. Errors from `ssl` are more specific than the wrapped versions
HTTP clients produce, which makes it easier to tell whether a problem
lives in the TLS configuration or the HTTP layer. Like `s_client`, this
only tests the TLS handshake — it does not exercise the allowlist check.

```bash
python check_tls.py
```

On success it prints the trusted CA(s), the negotiated cipher and TLS
version, and the subject of the server's certificate.

### 5.5 401 instead of 200 or 403

If `client1.py` returns 401 ("No client certificate presented") instead
of the expected 200, the protocol subclass in `main.py` isn't capturing
the peer certificate. The most common cause is missing `httptools` —
without it, the `from uvicorn.protocols.http.httptools_impl import
HttpToolsProtocol` import in `main.py` will fail. Install it from
`requirements.txt` and restart the server.

### 5.6 Fingerprint mismatch

If `client1.py` returns 403 instead of the expected 200, the fingerprint
in `ALLOWED_CLIENT_FINGERPRINTS` doesn't match the actual `client1.pem`
on disk — most often because the certificate was regenerated without
updating the allowlist. Re-run section 3.1 and paste the new value into
`main.py`.

### 5.7 See what's listening on port 8443

Useful if you get an "address already in use" error when starting the
server.

```bash
sudo lsof -i :8443
```

---

## 6. Environment Cleanup

### 6.1 Remove certificate files for a fresh start

Deletes all keys, certs, CSRs, and the CA serial file. Run this when you
want to regenerate the entire chain from scratch. Remember to update the
allowlist in `main.py` after regenerating, since the new `client1.pem`
will have a different fingerprint.

```bash
rm -f *.key *.pem *.crt *.csr *.srl
```

### 6.2 Create .crt copies for GUI inspection

Some certificate viewers (Windows Explorer, Keychain Access) only
recognize the `.crt` extension even though the file format is identical
to `.pem`.

```bash
cp server.pem server.crt
cp client1.pem client1.crt
cp client2.pem client2.crt
```

### 6.3 Deactivate the virtual environment

Returns the shell to the system Python. The `.venv/` directory remains
intact and can be reactivated later.

```bash
deactivate
```
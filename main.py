"""FastAPI server with mTLS and per-client authorization by certificate fingerprint.

Two layers of access control are enforced before any handler runs:

1. **TLS layer (uvicorn).** ``ssl_cert_reqs=ssl.CERT_REQUIRED`` together with
   ``ssl_ca_certs="ca.pem"`` makes uvicorn require every connecting client
   to present a certificate that chains to the configured CA. Anything else
   fails the TLS handshake and never reaches the application.

2. **Application layer (this module).** The TLS layer trusts any cert signed
   by the CA, including ones we don't want to authorize — for example a
   second client also issued from the same private CA. So a FastAPI
   dependency hashes the presented client certificate and rejects anything
   not on an explicit allowlist of SHA-256 fingerprints.

Fingerprints are pinned (rather than the certificate's Common Name or serial
number) because the SHA-256 hash covers the entire signed certificate —
public key, subject, validity, and signature included — so a different
certificate cannot collide with it without also forging the CA signature.

Bridging TLS info to the ASGI scope:
    Uvicorn does not yet expose the peer certificate via the ASGI scope by
    default — the relevant ASGI TLS extension is still an open pull request
    against uvicorn (Kludex/uvicorn#1119). As a workaround, this file
    subclasses uvicorn's HTTP protocol class, captures the peer certificate
    at connection time, and injects it into the per-request scope so a
    standard FastAPI dependency can read it.
"""

import hashlib
import ssl
from typing import Any

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Request, status
from uvicorn.protocols.http.httptools_impl import HttpToolsProtocol

# Allowlist of accepted client certificates, keyed by SHA-256 fingerprint
# (lowercase hex, no colons). The value is a human-readable identifier used
# only for logging and the response payload — authorization is decided
# entirely by the hash on the left.
#
# Generate a fingerprint for a client certificate with:
#
#     openssl x509 -in client1.pem -outform DER | sha256sum
#
# The first 64 hex characters of that output are what go in this dict.
ALLOWED_CLIENT_FINGERPRINTS: dict[str, str] = {
    "09306b97828e45eb47ec73a627ea360bcf9aa0006523e8906cee94cd3c0df912": "client1",
}


class MTLSProtocol(HttpToolsProtocol):
    """HttpToolsProtocol subclass that injects the peer cert into the scope.

    The peer certificate is a *connection-level* property: it is negotiated
    once during the TLS handshake and is then valid for every HTTP request
    sent over that connection. The ASGI scope, by contrast, is a
    *request-level* structure that uvicorn rebuilds for each HTTP request
    inside the ``on_url`` httptools callback.

    To bridge the two, this class captures the DER bytes of the peer
    certificate once in ``connection_made`` (which fires after the TLS
    handshake completes) and injects them into ``self.scope`` each time a
    fresh scope has been built in ``on_url``.
    """

    # Declared at class level so the attribute always exists even before
    # ``connection_made`` runs. This avoids an ``AttributeError`` in the
    # unlikely case that ``on_url`` somehow fires first, and gives type
    # checkers a clear declaration of the attribute's type.
    client_cert_der: bytes | None = None

    def connection_made(self, transport: Any) -> None:  # type: ignore[override]
        """Capture the peer certificate once per TCP connection.

        Called by asyncio after the underlying socket is connected and the
        TLS handshake (if any) has completed. We delegate to the parent for
        all of uvicorn's normal setup, then read the peer certificate from
        the transport's TLS session.
        """
        # All of uvicorn's connection bookkeeping happens here — assigning
        # ``self.transport``, scheduling keep-alive timeouts, registering
        # with the server state, etc. Calling super() first ensures the
        # protocol is fully initialized before we add our own behaviour.
        super().connection_made(transport)

        # ``ssl_object`` is the ``ssl.SSLObject`` for this connection's TLS
        # session, or ``None`` if the connection isn't using TLS (which
        # shouldn't happen here, since the server is only configured for
        # HTTPS, but we guard for it anyway).
        ssl_object = transport.get_extra_info("ssl_object")
        if ssl_object is not None:
            # ``binary_form=True`` returns the certificate as DER bytes —
            # the binary on-the-wire format — which is exactly what we
            # need to hash. The default text form would be a parsed dict
            # that hashes differently across Python versions.
            self.client_cert_der = ssl_object.getpeercert(binary_form=True)

    def on_url(self, url: bytes) -> None:  # type: ignore[override]
        """Inject the cached peer certificate into the freshly-built scope.

        ``on_url`` is the httptools callback fired after the HTTP request
        line has been parsed. By this point uvicorn's parent implementation
        has already built ``self.scope`` for the new request, so this is
        the earliest safe place to add connection-level data to it.
        """
        # Let the parent finish constructing the scope and dispatching
        # whatever bookkeeping it normally does on URL parse.
        super().on_url(url)

        # Only inject if we actually captured a certificate. If we didn't
        # (e.g. non-TLS connection), leaving the key absent is the correct
        # behaviour — the application-layer check will then return 401.
        if self.client_cert_der is not None:
            self.scope["client_cert_der"] = self.client_cert_der


# FastAPI application instance. Defined at module scope so external ASGI
# servers (e.g. running ``uvicorn main:app`` from the command line) can
# also import it; the ``__main__`` block at the bottom is just for direct
# ``python main.py`` execution.
app = FastAPI()


def require_allowed_client(request: Request) -> str:
    """Verify the presenting client cert is on the fingerprint allowlist.

    Intended to be used as a FastAPI dependency. Applying it to a route
    via ``Depends(require_allowed_client)`` causes this check to run
    before the route handler. If the check raises, FastAPI returns the
    corresponding error response and the route handler never runs.

    Raises:
        HTTPException: 401 if no client certificate was found in the scope
            (which shouldn't happen given ``CERT_REQUIRED`` at the TLS
            layer, but defended against in case of misconfiguration);
            403 if a certificate was presented but is not on the allowlist.

    Returns:
        The human-readable client identifier from the allowlist, suitable
        for logging or inclusion in the response.
    """
    # The custom protocol class above stashes the peer cert's DER bytes
    # under this scope key. Missing means uvicorn either wasn't configured
    # to use ``MTLSProtocol`` or the connection wasn't over TLS.
    der = request.scope.get("client_cert_der")
    if not der:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="No client certificate presented",
        )

    # Hash the DER bytes and look the fingerprint up in the allowlist.
    # ``hexdigest()`` returns lowercase hex with no separators, matching
    # the format we use for the dict keys.
    fingerprint = hashlib.sha256(der).hexdigest()
    client_id = ALLOWED_CLIENT_FINGERPRINTS.get(fingerprint)
    if client_id is None:
        # Deliberately don't echo the rejected fingerprint back to the
        # caller — it would tell an attacker exactly what value to forge.
        # Log it server-side if you need it for debugging.
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Client certificate not authorized",
        )
    return client_id


@app.get("/ping")
async def ping(client_id: str = Depends(require_allowed_client)) -> dict[str, str]:
    """Return a pong response, scoped to the authenticated client.

    ``Depends(require_allowed_client)`` runs the allowlist check before
    this handler executes. If the check raises, FastAPI returns the error
    response and the body of this function never runs. The returned dict
    is automatically serialized to JSON.
    """
    return {"message": "pong", "client": client_id}


if __name__ == "__main__":
    # Start the uvicorn server with TLS enabled. This block only runs
    # when the file is executed directly (``python main.py``); it is
    # skipped when ``app`` is imported by another ASGI runner.
    uvicorn.run(
        app,
        # Bind to all interfaces so the server is reachable from outside
        # the host as well as via localhost. Use "127.0.0.1" instead to
        # restrict access to the local machine only.
        host="0.0.0.0",
        # Port 8443 is the conventional alternative HTTPS port (8000 + 443).
        port=8443,
        # Private key matching the server certificate below. Keep this
        # file readable only by the user running the server.
        ssl_keyfile="server.key",
        # Server certificate presented to clients during the TLS
        # handshake. Should contain the full chain (leaf + any
        # intermediates) if signed by a CA that uses intermediates.
        ssl_certfile="server.pem",
        # CA bundle used to verify CLIENT certificates. This is
        # independent of the trust store the client uses to verify the
        # server. Only certs chaining to a CA in this file will be
        # accepted for mTLS.
        ssl_ca_certs="ca.pem",
        # Require every client to present a valid certificate. Without
        # this, clients could connect without authenticating, which
        # would defeat the purpose of mTLS. ``CERT_REQUIRED`` both
        # requests a cert and fails the handshake if one is not provided
        # or fails verification against ``ssl_ca_certs``.
        ssl_cert_reqs=ssl.CERT_REQUIRED,
        # Route all connections through our subclass so the peer cert
        # is captured at connection time and injected into the ASGI
        # scope for the dependency to read.
        http=MTLSProtocol,
    )
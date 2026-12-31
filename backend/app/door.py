"""A lock for the console, for when it is opened to more than this machine.

Set CYCLOPS_PASSWORD and every page and API call asks for it (HTTP Basic, any user name).
Put TLS in front if the network in between is not yours: Basic sends the password as is.

The proof page stays open on purpose. Its whole point is that somebody who does not trust
us can check the ledger, and it only ever shows block headers: hashes, times, signatures.
"""
from __future__ import annotations

import base64
import binascii
import hmac

OPEN = frozenset(("/proof.html", "/proof.js", "/lib.js", "/sha256.js", "/styles.css", "/eye.svg",
                  "/api/ledger/headers", "/api/ledger/check"))


class Door:
    def __init__(self, app, password: str):
        self.app, self.password = app, password.encode()

    def _knows_it(self, scope) -> bool:
        sent = dict(scope["headers"]).get(b"authorization", b"")
        kind, _, value = sent.partition(b" ")
        if kind.lower() != b"basic":
            return False
        try:
            _, _, password = base64.b64decode(value, validate=True).partition(b":")
        except (binascii.Error, ValueError):
            return False
        return hmac.compare_digest(password, self.password)

    async def __call__(self, scope, receive, send):
        if (scope["type"] not in ("http", "websocket") or not self.password
                or scope["path"] in OPEN or self._knows_it(scope)):
            return await self.app(scope, receive, send)
        if scope["type"] == "websocket":
            await receive()
            return await send({"type": "websocket.close", "code": 1008})
        await send({"type": "http.response.start", "status": 401, "headers": [
            (b"www-authenticate", b'Basic realm="CYCLOPS", charset="UTF-8"'), (b"content-type", b"application/json"),
            (b"cache-control", b"no-store")]})
        await send({"type": "http.response.body", "body": b'{"detail":"password needed"}'})

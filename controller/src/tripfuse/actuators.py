"""Actuators carry out and undo containment. Both calls must be idempotent."""
from __future__ import annotations

import hashlib
import hmac
import json
import urllib.request
from typing import Protocol
from urllib.parse import urlsplit


class Actuator(Protocol):
    def apply(self, lease: dict) -> None: ...
    def revert(self, lease: dict) -> None: ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Webhook:
    """POSTs a signed request. Any answer other than 2xx counts as a failure.

    `expires_at` and `hard_expires_at` let the receiver expire the containment
    itself, so killing tripfuse cannot turn a temporary hold into a permanent one.
    """

    def __init__(self, url: str, secret: bytes, timeout: float = 5):
        parts = urlsplit(url)
        local = parts.hostname in ("localhost", "127.0.0.1", "::1")
        if parts.scheme != "https" and not (parts.scheme == "http" and local):
            raise ValueError("webhook_url must be https (http is allowed for localhost only)")
        if not secret:
            raise ValueError("a webhook secret is required")
        self.url, self.secret, self.timeout = url, secret, timeout
        self._opener = urllib.request.build_opener(_NoRedirect)

    def _send(self, operation: str, lease: dict) -> None:
        body = json.dumps({
            "operation": operation, "lease_id": lease["id"], "action": lease["action"],
            "subject": lease["subject"], "expires_at": lease["expires_at"],
            "hard_expires_at": lease["hard_expires_at"],
        }).encode()
        request = urllib.request.Request(self.url, data=body, method="POST", headers={
            "Content-Type": "application/json",
            "Idempotency-Key": f"{lease['id']}:{operation}:{lease['expires_at']}",
            "X-Tripfuse-Signature": "sha256=" + hmac.new(self.secret, body, hashlib.sha256).hexdigest(),
        })
        with self._opener.open(request, timeout=self.timeout):
            pass

    def apply(self, lease: dict) -> None:
        self._send("apply", lease)

    def revert(self, lease: dict) -> None:
        self._send("revert", lease)


class Unavailable:
    """Stands in when no actuator is configured. Never pretends to succeed."""

    def apply(self, lease: dict) -> None:
        raise RuntimeError("no actuator configured")

    revert = apply

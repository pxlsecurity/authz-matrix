"""Small HTTP client on the standard library: no redirects, optional proxy, rate limit."""

import ssl
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

MAX_BODY = 2 * 1024 * 1024


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # never follow: a redirect is an answer in itself
        return None


@dataclass
class Response:
    status: int = 0
    headers: dict = field(default_factory=dict)
    body: bytes = b""
    error: str = ""
    elapsed_ms: int = 0

    @property
    def content_type(self):
        return self.headers.get("content-type", "").split(";")[0].strip().lower()

    @property
    def text(self):
        return self.body.decode("utf-8", "replace")


class Client:
    def __init__(self, rate=2.0, timeout=20.0, proxy=None, insecure=False):
        self.interval = 1.0 / rate if rate and rate > 0 else 0.0
        self.timeout = timeout
        self._last = 0.0
        self._lock = threading.Lock()
        handlers = [_NoRedirect()]
        if proxy:
            handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
        else:
            handlers.append(urllib.request.ProxyHandler({}))
        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
        self.opener = urllib.request.build_opener(*handlers)
        self.sent = 0

    def _wait(self):
        """Reserve the next send slot under a lock, then sleep until it: concurrent callers cannot share a slot."""
        with self._lock:
            now = time.monotonic()
            scheduled = max(now, self._last + self.interval) if self._last else now
            self._last = scheduled
        gap = scheduled - time.monotonic()
        if gap > 0:
            time.sleep(gap)

    def send(self, method, url, headers=None, body=None):
        self._wait()
        data = body.encode("utf-8") if isinstance(body, str) else body
        req = urllib.request.Request(url, data=data, method=method.upper())
        for name, value in (headers or {}).items():
            req.add_unredirected_header(name, value)
        started = time.monotonic()
        self.sent += 1
        try:
            with self.opener.open(req, timeout=self.timeout) as raw:
                return self._wrap(raw, started)
        except urllib.error.HTTPError as exc:
            return self._wrap(exc, started)
        except Exception as exc:  # network errors are results, not crashes
            return Response(error=f"{type(exc).__name__}: {exc}", elapsed_ms=int((time.monotonic() - started) * 1000))

    @staticmethod
    def _wrap(raw, started):
        try:
            body = raw.read(MAX_BODY)
        except Exception:
            body = b""
        headers = {k.lower(): v for k, v in raw.headers.items()}
        return Response(status=raw.status if hasattr(raw, "status") else raw.code, headers=headers, body=body,
                        elapsed_ms=int((time.monotonic() - started) * 1000))

"""Fail-closed outbound host allow-list for the ops HTTP clients.

Every HTTP call made by the ops module goes through one of the two audited
clients (gateway or review queue). Those clients install the transport
wrappers defined here, so a non allow-listed host raises OutboundBlocked and
leaves a security audit record before any network I/O happens.
"""
from __future__ import annotations

import os
from urllib.parse import urlsplit

import httpx

try:  # requests is optional; httpx is the hard dependency
    import requests
except ImportError:  # pragma: no cover - exercised by the optional-lib test
    requests = None  # type: ignore[assignment]

from app.security import audit

ALLOWED_HOSTS_ENV = "OPS_OUTBOUND_ALLOWED_HOSTS"

# Built-in default: the two internal services ops is allowed to talk to. Any
# other host, including loopback and private ranges, is denied unless the
# operator lists it explicitly. There is no implicit allow for localhost.
DEFAULT_ALLOWED_HOSTS = frozenset({"gateway.internal.corp", "review-queue.internal.corp"})

# Native implementations captured before install_global_guard() patches them.
_ORIGINALS: dict[str, object] = {}
_INSTALLED = False
_REQUESTS_PATCHED = False

# The requests adapter has to inherit from the real base class when the
# package exists; when it does not, the class still has to be importable so
# that an httpx-only deployment can start.
if requests is not None:
    _RequestsBaseAdapter = requests.adapters.BaseAdapter
else:  # pragma: no cover - exercised by the optional-lib test
    _RequestsBaseAdapter = object


class OutboundBlocked(Exception):
    """Raised before a request to a host outside the allow-list is performed."""

    def __init__(self, host: str, *, url: str, client: str) -> None:
        self.host = host
        self.url = url
        self.client = client
        super().__init__(
            "outbound blocked: client=" + client + " host=" + host + " url=" + url
        )


def allowed_hosts() -> frozenset[str]:
    """Configured hosts, port-insensitive: the allow-list is host based.

    The environment variable overrides the built-in defaults. When it is
    absent or blank, DEFAULT_ALLOWED_HOSTS applies, so a check run needs no
    configuration at all.
    """
    raw = os.environ.get(ALLOWED_HOSTS_ENV, "").strip()
    if not raw:
        return DEFAULT_ALLOWED_HOSTS
    out: set[str] = set()
    for item in raw.split(","):
        entry = item.strip().lower()
        if not entry:
            continue
        if entry.startswith("["):  # bracketed IPv6 literal
            out.add(entry.split("]")[0].lstrip("["))
            continue
        out.add(entry.rsplit(":", 1)[0] if entry.count(":") == 1 else entry)
    return frozenset(out)


def safe_url(url: str) -> str:
    """Return scheme://host[:port]/path with credentials and query removed."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = ":" + str(parts.port) if parts.port else ""
    except ValueError:
        return "<unparsable-url>"
    path = parts.path or "/"
    scheme = parts.scheme or "http"
    return scheme + "://" + host + port + path


def _host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def check_host(host: str, *, url: str, client: str) -> None:
    normalized = (host or "").lower()
    if normalized and normalized in allowed_hosts():
        return
    safe = safe_url(url)
    audit.record_event(
        "outbound_blocked",
        client=client,
        host=normalized,
        path=safe,
        decision="deny",
        reason="host_not_allowlisted",
    )
    raise OutboundBlocked(normalized, url=safe, client=client)


class WhitelistTransport(httpx.BaseTransport):
    """httpx transport wrapper that blocks non allow-listed hosts."""

    def __init__(self, delegate: httpx.BaseTransport, *, client_name: str) -> None:
        self._delegate = delegate
        self._client_name = client_name

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        check_host(request.url.host or "", url=str(request.url), client=self._client_name)
        return self._delegate.handle_request(request)

    def close(self) -> None:
        self._delegate.close()


class AsyncWhitelistTransport(httpx.AsyncBaseTransport):
    """Async variant for callers that need an async httpx client."""

    def __init__(self, delegate: httpx.AsyncBaseTransport, *, client_name: str) -> None:
        self._delegate = delegate
        self._client_name = client_name

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        check_host(request.url.host or "", url=str(request.url), client=self._client_name)
        return await self._delegate.handle_async_request(request)

    async def aclose(self) -> None:
        await self._delegate.aclose()


class WhitelistAdapter(_RequestsBaseAdapter):
    """requests adapter wrapper that blocks non allow-listed hosts."""

    def __init__(
        self,
        inner: requests.adapters.BaseAdapter,
        *,
        client_name: str,
    ) -> None:
        super().__init__()
        self._inner = inner
        self._client_name = client_name

    def send(self, request, **kwargs):
        check_host(_host_of(request.url), url=request.url, client=self._client_name)
        return self._inner.send(request, **kwargs)

    def close(self) -> None:
        self._inner.close()


def guarded_httpx_client(
    *,
    client_name: str,
    base_url: str | None = None,
    timeout: float = 5.0,
    transport: httpx.BaseTransport | None = None,
) -> httpx.Client:
    delegate = transport if transport is not None else httpx.HTTPTransport()
    client = httpx.Client(
        base_url=base_url,
        transport=WhitelistTransport(delegate, client_name=client_name),
        timeout=timeout,
    )
    return tag_client(client, client_name)  # audit attribution for the global guard


def guarded_requests_session(
    *,
    client_name: str,
    inner_adapter: requests.adapters.BaseAdapter | None = None,
) -> requests.Session:
    if requests is None:  # pragma: no cover - optional dependency
        raise RuntimeError("requests is not installed; use guarded_httpx_client instead")
    session = requests.Session()
    adapter = WhitelistAdapter(
        inner_adapter if inner_adapter is not None else requests.adapters.HTTPAdapter(),
        client_name=client_name,
    )
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return tag_client(session, client_name)  # audit attribution for the global guard


CLIENT_ATTR = "_ops_client"


def tag_client(client: object, name: str) -> object:
    """Declare the business identity of any HTTP client. Returns the client.

    A client built straight from the library (httpx.Client(), aiohttp
    ClientSession) has no business name, so the global guard would otherwise
    have to record a library entry point. Tagging keeps the audit log honest:
    it names the caller that tried to send, not the plumbing.
    """
    if not name or not str(name).strip():
        raise ValueError("client name must be a non-empty business name")
    setattr(client, CLIENT_ATTR, str(name).strip())
    return client


def client_label(obj: object, fallback: str) -> str:
    """Business name from tag_client(), else a namespaced library fallback."""
    tagged = getattr(obj, CLIENT_ATTR, None)
    if tagged:
        return str(tagged)
    return "stdlib:" + fallback


def check_url(url: object, *, client: str) -> None:
    """Allow-list check for a URL given as str or httpx.URL."""
    text = str(url)
    check_host(_host_of(text), url=text, client=client)


def install_global_guard() -> bool:
    """Patch every common HTTP entry point so the allow-list cannot be skipped.

    The audited factories are the intended path, but a developer can always
    instantiate httpx.Client or requests.Session directly. Patching the
    library entry points closes that hole in process: every send passes the
    same check_host() gate before any socket is opened.

    Idempotent: the first call patches, later calls are a no-op and report
    False (nothing to do).
    """
    global _INSTALLED, _REQUESTS_PATCHED
    if _INSTALLED:
        return False

    native_client_send = httpx.Client.send
    native_async_send = httpx.AsyncClient.send
    native_httpx_request = httpx.request

    _ORIGINALS.update({
        "httpx.Client.send": native_client_send,
        "httpx.AsyncClient.send": native_async_send,
        "httpx.request": native_httpx_request,
    })

    def guarded_client_send(self, request, *args, **kwargs):
        # Tagged clients keep their business name; an untagged one is recorded
        # as stdlib:httpx.Client so the audit line never claims a business name
        # it was not given.
        label = client_label(self, "httpx.Client")
        check_url(request.url, client=label)
        return native_client_send(self, request, *args, **kwargs)

    async def guarded_async_send(self, request, *args, **kwargs):
        label = client_label(self, "httpx.AsyncClient")
        check_url(request.url, client=label)
        return await native_async_send(self, request, *args, **kwargs)

    def guarded_httpx_request(method, url, *args, **kwargs):
        check_url(url, client="stdlib:httpx.request")
        return native_httpx_request(method, url, *args, **kwargs)

    for fn, label in (
        (guarded_client_send, "httpx.Client.send"),
        (guarded_async_send, "httpx.AsyncClient.send"),
        (guarded_httpx_request, "httpx.request"),
    ):
        setattr(fn, "_ops_global_guard", label)

    httpx.Client.send = guarded_client_send
    httpx.AsyncClient.send = guarded_async_send
    httpx.request = guarded_httpx_request

    # requests is optional: httpx is a hard dependency of this service, but a
    # deployment that only uses httpx must not break at startup because the
    # requests package is absent. When it is present, patch it too.
    if requests is not None:
        _install_requests_guard(requests)
        _REQUESTS_PATCHED = True

    # aiohttp is optional too: an async service may use it instead of httpx.
    try:
        import aiohttp
    except ImportError:
        pass
    else:
        _install_aiohttp_guard(aiohttp)

    _INSTALLED = True
    return True


def _install_aiohttp_guard(aiohttp_module) -> None:
    """Patch aiohttp.ClientSession._request when aiohttp is installed."""
    native_request = aiohttp_module.ClientSession._request
    _ORIGINALS["aiohttp.ClientSession._request"] = native_request

    async def guarded_request(self, method, str_or_url, *args, **kwargs):
        label = client_label(self, "aiohttp.ClientSession")
        check_url(str_or_url, client=label)
        return await native_request(self, method, str_or_url, *args, **kwargs)

    setattr(guarded_request, "_ops_global_guard", "aiohttp.ClientSession._request")
    aiohttp_module.ClientSession._request = guarded_request


def _install_requests_guard(requests_module) -> None:
    """Patch requests entry points; called only when the package imported."""
    native_send = requests_module.Session.send
    native_request = requests_module.request
    _ORIGINALS.update({
        "requests.Session.send": native_send,
        "requests.request": native_request,
    })

    def guarded_send(self, request, *args, **kwargs):
        label = client_label(self, "requests.Session")
        check_url(request.url, client=label)
        return native_send(self, request, *args, **kwargs)

    def guarded_request(method, url, *args, **kwargs):
        check_url(url, client="stdlib:requests.request")
        return native_request(method, url, *args, **kwargs)

    setattr(guarded_send, "_ops_global_guard", "requests.Session.send")
    setattr(guarded_request, "_ops_global_guard", "requests.request")
    requests_module.Session.send = guarded_send
    requests_module.request = guarded_request


def guard_installed() -> bool:
    return _INSTALLED


def requests_patched() -> bool:
    """True only when the optional requests package was present and patched."""
    return _REQUESTS_PATCHED


def originals() -> dict[str, object]:
    return dict(_ORIGINALS)


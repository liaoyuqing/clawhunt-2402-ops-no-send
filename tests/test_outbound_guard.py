"""AC3: an ops client that targets a host outside the allow-list must be
blocked before any network I/O, and the block must be written to the
security audit log."""
from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from app.security import audit, outbound
from ops.clients.gateway import GatewayClient
from ops.clients.review_queue import ReviewQueueClient

GATEWAY = "gateway.internal.corp:8443"
QUEUE = "review-queue.internal.corp:9443"


@pytest.fixture()
def audit_log(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path / "ops-audit.jsonl"
    monkeypatch.setenv(audit.AUDIT_LOG_ENV, str(path))
    monkeypatch.setenv(outbound.ALLOWED_HOSTS_ENV, GATEWAY + "," + QUEUE)
    return path


def _entries(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_gateway_client_blocks_foreign_host(audit_log: Path) -> None:
    client = GatewayClient("https://social-platform.example")
    with pytest.raises(outbound.OutboundBlocked) as excinfo:
        client.fetch_context("membership pitch")
    assert excinfo.value.host == "social-platform.example"
    assert excinfo.value.client == "ops-gateway"
    entries = _entries(audit_log)
    assert len(entries) == 1
    assert entries[0]["event"] == "outbound_blocked"
    assert entries[0]["decision"] == "deny"
    assert entries[0]["host"] == "social-platform.example"
    assert entries[0]["reason"] == "host_not_allowlisted"


def test_review_queue_client_blocks_foreign_host(audit_log: Path) -> None:
    client = ReviewQueueClient("https://sms-gateway.example")
    with pytest.raises(outbound.OutboundBlocked):
        client.enqueue({"title": "x", "body": "y"})
    entries = _entries(audit_log)
    assert [entry["host"] for entry in entries] == ["sms-gateway.example"]
    assert entries[0]["client"] == "ops-review-queue"


def test_requests_adapter_blocks_foreign_host(audit_log: Path) -> None:
    session = outbound.guarded_requests_session(client_name="ops-gateway")
    with pytest.raises(outbound.OutboundBlocked):
        session.post("https://broadcast.example/v1/publish", json={})
    assert _entries(audit_log)[0]["event"] == "outbound_blocked"


def test_allow_listed_host_is_reached(audit_log: Path) -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, json={"items": [{"id": "ctx-1"}]})

    client = outbound.guarded_httpx_client(
        client_name="ops-gateway",
        base_url="https://" + GATEWAY.rsplit(":", 1)[0],
        transport=httpx.MockTransport(handler),
    )
    with client:
        payload = client.get("/v1/context", params={"topic": "membership"}).json()
    assert payload["items"][0]["id"] == "ctx-1"
    assert seen == ["https://gateway.internal.corp/v1/context?topic=membership"]
    assert _entries(audit_log) == []


def test_audit_removes_credentials_and_query(audit_log: Path) -> None:
    client = GatewayClient("https://user:secret@social-platform.example")
    with pytest.raises(outbound.OutboundBlocked):
        client.fetch_context("x")
    entry = _entries(audit_log)[0]
    assert entry["path"] == "https://social-platform.example/v1/context"
    assert "secret" not in json.dumps(entry)


def test_bare_httpx_client_is_blocked_by_global_guard(audit_log: Path) -> None:
    """A client built without the guarded factory still hits the allow-list."""
    outbound.install_global_guard()
    client = httpx.Client()
    with pytest.raises(outbound.OutboundBlocked):
        client.get("https://social-platform.example/x")
    entries = _entries(audit_log)
    assert entries and entries[-1]["host"] == "social-platform.example"
    assert entries[-1]["decision"] == "deny"


def test_create_app_installs_global_guard() -> None:
    from app.main import create_app
    from app.security import outbound as ob

    create_app()
    assert ob.guard_installed() is True
    native = ob.originals()["httpx.Client.send"]
    assert httpx.Client.send is not native
    assert getattr(httpx.Client.send, "_ops_global_guard", None) == "httpx.Client.send"


def test_loopback_is_not_implicitly_allowed(audit_log: Path) -> None:
    """localhost / 127.0.0.1 are just hosts: deny unless listed explicitly."""
    with pytest.raises(outbound.OutboundBlocked):
        outbound.check_host("127.0.0.1", url="http://127.0.0.1:8080/health", client="ops-gateway")
    assert _entries(audit_log)[-1]["host"] == "127.0.0.1"


def test_loopback_is_allowed_when_listed(
    audit_log: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(outbound.ALLOWED_HOSTS_ENV, "127.0.0.1,gateway.internal.corp")
    outbound.check_host("127.0.0.1", url="http://127.0.0.1:8080/health", client="ops-gateway")
    assert _entries(audit_log) == []


def test_default_allow_list_needs_no_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(outbound.ALLOWED_HOSTS_ENV, raising=False)
    assert outbound.allowed_hosts() == frozenset(
        {"gateway.internal.corp", "review-queue.internal.corp"}
    )



def test_tagged_bare_httpx_client_records_business_name(audit_log: Path) -> None:
    """A tagged client is named in the audit log, not the library entry point."""
    outbound.install_global_guard()
    client = outbound.tag_client(httpx.Client(), "ops-gateway")
    with pytest.raises(outbound.OutboundBlocked) as excinfo:
        client.get("https://social-platform.example/x")
    assert excinfo.value.client == "ops-gateway"
    entries = _entries(audit_log)
    assert entries[-1]["client"] == "ops-gateway"
    assert entries[-1]["host"] == "social-platform.example"


def test_untagged_bare_client_is_recorded_as_stdlib(audit_log: Path) -> None:
    outbound.install_global_guard()
    with pytest.raises(outbound.OutboundBlocked) as excinfo:
        httpx.Client().get("https://social-platform.example/x")
    assert excinfo.value.client == "stdlib:httpx.Client"
    assert _entries(audit_log)[-1]["client"] == "stdlib:httpx.Client"


def test_async_httpx_client_is_blocked(audit_log: Path) -> None:
    """AsyncClient.send is patched too, so async code cannot bypass the list."""
    import asyncio

    outbound.install_global_guard()
    client = outbound.tag_client(httpx.AsyncClient(), "ops-gateway")

    async def attempt() -> None:
        await client.get("https://social-platform.example/x")

    with pytest.raises(outbound.OutboundBlocked) as excinfo:
        asyncio.run(attempt())
    assert excinfo.value.client == "ops-gateway"
    assert _entries(audit_log)[-1]["decision"] == "deny"


def test_aiohttp_is_blocked_when_installed(audit_log: Path) -> None:
    aiohttp = pytest.importorskip("aiohttp")
    import asyncio

    outbound.install_global_guard()

    async def attempt() -> None:
        session = outbound.tag_client(aiohttp.ClientSession(), "ops-broadcast")
        try:
            await session.get("https://broadcast.example/v1/publish")
        finally:
            await session.close()

    with pytest.raises(outbound.OutboundBlocked) as excinfo:
        asyncio.run(attempt())
    assert excinfo.value.client == "ops-broadcast"
    assert _entries(audit_log)[-1]["host"] == "broadcast.example"

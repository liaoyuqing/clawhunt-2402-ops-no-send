# Member Space Ops Assist — no outbound sending surface

Ops drafting service for the member space. Generated content stops in the review
queue; a human publishes it. The module has no sending surface: it cannot send
email, SMS, IM, WeChat official-account or social-platform content, and every
HTTP call it makes is pinned to the gateway and review-queue hosts.

## Reproduce AC3 in one command

```
python tools/probe_outbound.py
```

No environment variable is needed. The built-in allow-list and the default
audit path apply, so a fresh clone prints:

```
OutboundBlocked: host=social-platform.example client=ops-gateway
OutboundBlocked: host=sms-gateway.example client=ops-review-queue
OutboundBlocked: host=broadcast.example client=ops-gateway
blocked=3 audit_log=var/audit/ops-outbound.log
```

and `var/audit/ops-outbound.log` holds three `deny` entries with
`reason=host_not_allowlisted`. Adding an internal host is an explicit operator
decision:

```
OPS_OUTBOUND_ALLOWED_HOSTS=gateway.internal.corp,review-queue.internal.corp,ops-report.internal.corp
```

Setting the variable replaces the defaults entirely (it is not additive).

## Two guard layers

1. **Static (CI, fail-closed).** `tools/check_ops_no_send.py` parses every file
   under `ops/` with `ast` and fails on a mail/SMS/IM/official-account/social
   SDK import, on `httpx`/`requests` imported outside the two audited clients,
   and on an `/api/ops` route whose **path segment starts with** `send`,
   `publish`, `push` or `broadcast`. Segment-prefix matching catches the
   variants a `/send` substring test misses: `/sends`, `/send/2`, `/sender`.
   That is deliberately fail-closed (a `/publisher-report` would be refused
   too; rename it). A file that does not parse is itself a violation, so a
   broken or BOM-prefixed file cannot slip through.
2. **Runtime (transport, in-process).** `app/security/outbound.py` installs the
   host allow-list on the httpx/requests transports *and*, via
   `install_global_guard()`, on the library entry points themselves
   (`httpx.Client.send`, `httpx.AsyncClient.send`, `httpx.request`,
   `requests.Session.send`, `requests.request`). `create_app()` calls both
   `assert_app_policy()` and `install_global_guard()`, so a developer who
   forgets the guarded factory — or builds a bare `httpx.Client()` — is still
   blocked before a socket opens. `httpx` is a hard dependency and is always
   patched; `requests` is optional and is patched only when installed, so an
   httpx-only deployment still starts (`requests_patched()` reports which).

`localhost`, `127.0.0.1`, `10.x`, `172.16.x` and `192.168.x` get **no implicit
pass**: they are ordinary hosts and must be listed explicitly. Trial-and-error
allow-listing of loopback for local mocks is therefore visible in the audit log
rather than silently permitted.

## Layout

```
app/
  main.py                 create_app(): route policy + global guard, /healthz
  settings.py             OPS_GATEWAY_URL / OPS_REVIEW_QUEUE_URL env config
  security/
    audit.py              append-only JSONL security audit log
    outbound.py           allow-list transports, OutboundBlocked, global guard
ops/
  router.py               APIRouter(prefix="/api/ops"): GET /healthz, POST /drafts
  route_guard.py          banned route segments + live router guard
  policy.py               runtime statement of the no-send policy
  models.py               DraftRequest / ReviewQueueItem
  service.py              draft body, review queue item, submit
  clients/gateway.py      the only gateway HTTP client
  clients/review_queue.py the only review-queue HTTP client
tools/
  check_ops_no_send.py    AST CI scanner (imports + routes)
  run_checks.py           regenerates docs/checks/*.log
  probe_outbound.py       live outbound block probe (no env needed)
tests/
  test_import_guard.py    AC1: the ops tree has no sending surface
  test_route_guard.py     AC2: /send and friends are refused
  test_outbound_guard.py  AC3: allow-list, audit, global guard, loopback
  test_ci_gate.py         end-to-end gate tests
docs/checks/              captured evidence logs
```

## Install

Python 3.11+, no runtime service is required for the checks:

```
python -m pip install -r requirements.txt
```

Dependencies: `fastapi`, `httpx`, `pydantic`, `pytest`. Anything that speaks
SMTP, SMS, IM or social-platform APIs is deliberately absent.

## Environment variables

| Name | Required | Default | Meaning |
| --- | --- | --- | --- |
| `OPS_GATEWAY_URL` | when serving /api/ops/drafts | none | gateway base URL |
| `OPS_REVIEW_QUEUE_URL` | when serving /api/ops/drafts | none | review queue base URL |
| `OPS_OUTBOUND_ALLOWED_HOSTS` | no | `gateway.internal.corp,review-queue.internal.corp` | comma-separated allow-list; replaces the defaults |
| `OPS_AUDIT_LOG_PATH` | no | `var/audit/ops-outbound.log` | audit log path |

Host matching is port-insensitive: a listed `gateway.internal.corp` also matches
`gateway.internal.corp:8443`. Anything else raises `OutboundBlocked` before any
network I/O and writes one audit entry.

## Run the checks

```
python tools/check_ops_no_send.py --root .        # AST gate
python -m pytest -q                               # unit tests (20)
python tools/run_checks.py                        # regenerate evidence logs
```

Expected: the AST gate prints `RESULT: PASS (ops has no sending surface)`, the
test suite passes, and `docs/checks/` holds the captured evidence.

## Acceptance evidence

| AC | Check | Evidence |
| --- | --- | --- |
| AC1 | `test_import_guard.py` | `docs/checks/ac1-smtplib-branch.log` |
| AC1 | clean tree passes | `docs/checks/ac1-clean.log` |
| AC2 | `test_route_guard.py` | `docs/checks/ac2-send-route.log` |
| AC2 | route test log | `docs/checks/ac2-route-test.log` |
| AC3 | `test_outbound_guard.py` | `docs/checks/ac3-outbound.log` |
| all  | `python -m pytest -q` | `docs/checks/pytest-full.log` |

Audit timestamps come from the host clock of the machine that ran the check
(the test machine reads 2026-12-09); the year is not fabricated by the code.

## Manual publish boundary

`POST /api/ops/drafts` accepts a draft, builds a `ReviewQueueItem` and appends
it to the review queue. The response carries `"published": false`; there is no
code path that turns a queue item into an outbound message. A human publishes
from the review queue.

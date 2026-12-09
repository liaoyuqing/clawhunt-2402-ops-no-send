# Member Space Ops Assist — no outbound sending surface

Ops drafting service for the member space. Generated content stops in the review
queue; a human publishes it. The module has no sending surface: it cannot send
email, SMS, IM, WeChat official-account or social-platform content, and every
HTTP call it makes is pinned to the gateway and review-queue hosts.

## Layout

```
app/
  main.py                 create_app(); fail-closed at import, /healthz
  settings.py             OPS_GATEWAY_URL / OPS_REVIEW_QUEUE_URL env config
  security/
    audit.py              append-only JSONL security audit log
    outbound.py           allow-list transport, OutboundBlocked, guarded clients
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
  probe_outbound.py       live outbound block probe
tests/
  test_import_guard.py    AC1: smtplib import is a CI violation
  test_route_guard.py     AC2: /send route dwellings are refused
  test_outbound_guard.py  AC3: non-allowlisted host -> OutboundBlocked + audit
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

| Name | Required | Meaning |
| --- | --- | --- |
| `OPS_GATEWAY_URL` | when serving /api/ops/drafts | gateway base URL |
| `OPS_REVIEW_QUEUE_URL` | when serving /api/ops/drafts | review queue base URL |
| `OPS_OUTBOUND_ALLOWED_HOSTS` | yes for runtime | comma-separated allow-list of internal hosts |
| `OPS_AUDIT_LOG_PATH` | no | audit log path, default `var/audit/ops-outbound.log` |

Host matching is port-insensitive: a listed `gateway.internal.corp` also matches
`gateway.internal.corp:8443`. Anything else raises `OutboundBlocked` before any
network I/O and writes one audit entry.

## Run the checks

```
python tools/check_ops_no_send.py --root .        # AST gate
python -m pytest -q                               # unit tests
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

## Manual publish boundary

`POST /api/ops/drafts` accepts a draft, builds a `ReviewQueueItem` and appends
it to the review queue. The response carries `"published": false`; there is no
code path that turns a queue item into an outbound message. A human publishes
from the review queue.

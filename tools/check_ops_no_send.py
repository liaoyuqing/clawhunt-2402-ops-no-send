"""CI gate: the ops package may draft, but it may never send.

Rules:
1. ops/** must not import a mail, SMS, instant-messaging, official-account
   or social-platform SDK.
2. ops/** must not import httpx or requests except for the two audited
   integration clients (gateway and review_queue).
3. No route under /api/ops may contain send, publish, push or broadcast.
"""

from __future__ import annotations

import argparse
import ast
import json
import sys
from pathlib import Path
from typing import Iterable, Iterator

BANNED_MODULE_ROOTS = frozenset({
    "smtplib", "smtpd", "imaplib", "poplib", "email",
    "twilio", "vonage", "nexmo", "sinch", "plivo", "messagebird",
    "slack", "slack_sdk", "telegram", "telebot", "discord", "dingtalk",
    "feishu", "lark", "wechatpy", "werobot", "wechat_sdk", "itchat", "wxpy",
    "tweepy", "facebook", "instagram", "linkedin", "weibo", "sendgrid",
})
HTTP_MODULE_ROOTS = frozenset({"httpx", "requests"})
ALLOWED_HTTP_IMPORTERS = frozenset({
    "ops/clients/gateway.py",
    "ops/clients/review_queue.py",
})
BANNED_ROUTE_SEGMENTS = ("send", "publish", "push", "broadcast")
HTTP_DECORATORS = frozenset({
    "get", "post", "put", "patch", "delete", "head", "options", "api_route", "websocket",
})


def module_root(name: str) -> str:
    return name.split(".", 1)[0]


def iter_python_files(root: Path) -> Iterator[Path]:
    ops_dir = root / "ops"
    if not ops_dir.is_dir():
        return
    for path in sorted(ops_dir.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        yield path


def relative(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def _import_names(node: ast.AST) -> list[str]:
    names: list[str] = []
    if isinstance(node, ast.Import):
        names = [alias.name for alias in node.names]
    elif isinstance(node, ast.ImportFrom):
        if node.level == 0 and node.module:
            names = [node.module]
    return names


def scan_imports(root: Path) -> list[dict]:
    violations: list[dict] = []
    for path in iter_python_files(root):
        rel = relative(root, path)
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except SyntaxError as exc:
            violations.append({"path": rel, "line": exc.lineno or 0, "rule": "syntax", "detail": str(exc)})
            continue
        for node in ast.walk(tree):
            for name in _import_names(node):
                head = module_root(name)
                if head in BANNED_MODULE_ROOTS:
                    violations.append({"path": rel, "line": node.lineno, "rule": "banned-import", "detail": "imports " + name})
                elif head in HTTP_MODULE_ROOTS and rel not in ALLOWED_HTTP_IMPORTERS:
                    violations.append({"path": rel, "line": node.lineno, "rule": "direct-http-import", "detail": "imports " + name + " outside the audited clients"})
    return violations


def _router_prefix(tree: ast.Module) -> str:
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        if not any(isinstance(t, ast.Name) and t.id == "router" for t in node.targets):
            continue
        if not isinstance(node.value, ast.Call):
            continue
        for keyword in node.value.keywords:
            if keyword.arg == "prefix" and isinstance(keyword.value, ast.Constant):
                if isinstance(keyword.value.value, str):
                    return keyword.value.value
    return ""


def banned_word_in_path(path: str) -> str | None:
    """Return the banned word when any segment of the path starts with it.

    Matching on the whole segment string is not enough: /api/ops/sends and
    /api/ops/send/2 would slip through a "/send" substring test. A segment
    that merely *starts* with the word is refused too (/sender), which is
    deliberately fail-closed: for a no-send boundary, over-blocking is the
    safe direction and a false positive is fixed by renaming the route.
    """
    for segment in path.lower().split("/"):
        if not segment:
            continue
        for word in BANNED_ROUTE_SEGMENTS:
            if segment.startswith(word):
                return word
    return None


def scan_routes(root: Path) -> list[dict]:
    violations: list[dict] = []
    for path in iter_python_files(root):
        rel = relative(root, path)
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except SyntaxError:
            continue
        prefix = _router_prefix(tree)
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for decorator in node.decorator_list:
                if not isinstance(decorator, ast.Call):
                    continue
                target = decorator.func
                if not isinstance(target, ast.Attribute) or target.attr not in HTTP_DECORATORS:
                    continue
                first = decorator.args[0] if decorator.args else None
                if not isinstance(first, ast.Constant) or not isinstance(first.value, str):
                    continue
                full = (prefix.rstrip("/") + "/" + first.value.lstrip("/")).replace("//", "/")
                if not full.startswith("/api/ops"):
                    continue
                hit = banned_word_in_path(full)
                if hit:
                    violations.append({"path": rel, "line": decorator.lineno, "rule": "banned-route", "detail": "route " + full + " has a path segment starting with " + hit})
    return violations


def collect(root: Path) -> list[dict]:
    return scan_imports(root) + scan_routes(root)


def format_violations(violations: Iterable[dict]) -> list[str]:
    return ["VIOLATION {path}:{line} {rule} {detail}".format(**item) for item in violations]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fail the build when ops gains a send path.")
    parser.add_argument("--root", default=".", help="repository root")
    parser.add_argument("--json", default=None, help="optional machine-readable report path")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    violations = collect(root)
    for line in format_violations(violations):
        print(line)
    if args.json:
        report = {"root": str(root), "violations": violations, "ok": not violations}
        Path(args.json).write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if violations:
        print("RESULT: FAIL (" + str(len(violations)) + " violation(s))")
        return 1
    print("RESULT: PASS (ops has no sending surface)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

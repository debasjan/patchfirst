"""PatchFirst never scans or probes anything. This guards the claim in the README.

A static check over the package source: it must not import sockets, subprocesses or other
network libraries, must not call eval/exec/os.system, and may build an HTTP client only in
feeds/cache.py (the one place that downloads the two public feeds). It reads the syntax tree, so
comments and strings cannot trigger it. It cannot see a dynamic import through importlib, only
__import__() calls; importlib.metadata (used for the version) is legitimate, so importlib is
allowed.
"""

import ast
from pathlib import Path

import patchfirst

PACKAGE = Path(patchfirst.__file__).parent
FORBIDDEN_MODULES = {
    "socket",
    "socketserver",
    "subprocess",
    "multiprocessing",
    "asyncio",
    "ssl",
    "http",
    "urllib",
    "urllib3",
    "requests",
    "aiohttp",
    "ftplib",
    "smtplib",
    "telnetlib",
    "paramiko",
    "scapy",
    "nmap",
}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__"}
FORBIDDEN_ATTRIBUTE_CALLS = {("os", "system"), ("os", "popen"), ("os", "startfile")}


def _sources():
    files = sorted(PACKAGE.rglob("*.py"))
    assert len(files) > 10  # the package was found
    return files


def _tree(path):
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def test_package_imports_no_socket_subprocess_or_other_network_modules():
    found = []
    for path in _sources():
        for node in ast.walk(_tree(path)):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                names = [node.module or ""]
            else:
                continue
            for name in names:
                if name.split(".")[0] in FORBIDDEN_MODULES:
                    found.append(f"{path.relative_to(PACKAGE)}: imports {name}")
    assert not found, found


def test_package_never_evaluates_or_executes_anything():
    found = []
    for path in _sources():
        for node in ast.walk(_tree(path)):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Name) and func.id in FORBIDDEN_CALLS:
                found.append(f"{path.relative_to(PACKAGE)}: calls {func.id}()")
            if (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and (func.value.id, func.attr) in FORBIDDEN_ATTRIBUTE_CALLS
            ):
                found.append(f"{path.relative_to(PACKAGE)}: calls {func.value.id}.{func.attr}()")
    assert not found, found


def test_an_http_client_is_only_built_in_the_feed_cache_module():
    builders = []
    for path in _sources():
        for node in ast.walk(_tree(path)):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "httpx"
                and node.func.attr in {"Client", "AsyncClient", "get", "post", "request", "stream"}
            ):
                builders.append(str(path.relative_to(PACKAGE)).replace("\\", "/"))
    assert builders == ["feeds/cache.py"], builders


def test_the_check_would_notice_a_forbidden_import():
    # Guard against the guard silently matching nothing.
    tree = ast.parse("import socket\nfrom subprocess import run\n")
    names = {
        alias.name if isinstance(n, ast.Import) else n.module
        for n in ast.walk(tree)
        if isinstance(n, ast.Import | ast.ImportFrom)
        for alias in getattr(n, "names", [None])
    }
    assert {name.split(".")[0] for name in names} & FORBIDDEN_MODULES == {"socket", "subprocess"}

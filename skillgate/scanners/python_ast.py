"""AST analysis of Python files (parsed only, never imported or executed).

Adds precision on top of regex rules: resolves import aliases, detects
exec/eval of non-literal input, subprocess with shell=True, network sinks and
a lightweight intra-file taint check (environment/secret file reads that flow
into a network call within the same function).
"""
from __future__ import annotations

import ast

from ..hashing import iter_tree
from .base import Scanner, mk

NET_CALLS = {"requests.post", "requests.put", "requests.get", "requests.request", "requests.patch",
             "urllib.request.urlopen", "urllib.request.Request", "httpx.post", "httpx.get", "httpx.Client",
             "socket.socket", "socket.create_connection", "http.client.HTTPSConnection",
             "http.client.HTTPConnection", "smtplib.SMTP", "smtplib.SMTP_SSL", "ftplib.FTP", "aiohttp.ClientSession"}
EXEC_CALLS = {"eval", "exec", "compile", "builtins.eval", "builtins.exec"}
SHELL_CALLS = {"os.system", "os.popen", "os.execv", "os.execve", "os.execl", "os.spawnl", "pty.spawn",
               "subprocess.Popen", "subprocess.run", "subprocess.call", "subprocess.check_output",
               "subprocess.check_call", "subprocess.getoutput"}
SOURCE_CALLS = {"os.getenv", "os.environ.get", "os.environ.copy", "open", "pathlib.Path.read_text",
                "pathlib.Path.home", "os.path.expanduser", "subprocess.check_output"}
DECODE_CALLS = {"base64.b64decode", "base64.b32decode", "base64.a85decode", "codecs.decode", "zlib.decompress",
                "bytes.fromhex", "marshal.loads", "binascii.unhexlify", "binascii.a2b_base64", "gzip.decompress",
                "lzma.decompress", "bz2.decompress"}


class _Visitor(ast.NodeVisitor):
    def __init__(self, rel, scanner):
        self.rel = rel
        self.s = scanner
        self.aliases = {}
        self.findings = []
        self.func_stack = []
        self.func_info = {}

    # alias resolution ------------------------------------------------------
    def visit_Import(self, node):
        for a in node.names:
            self.aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        mod = node.module or ""
        for a in node.names:
            self.aliases[a.asname or a.name] = f"{mod}.{a.name}" if mod else a.name
        self.generic_visit(node)

    def _name(self, node):
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self._name(node.value)
            return f"{base}.{node.attr}" if base else node.attr
        if isinstance(node, ast.Call):
            return self._name(node.func) + "()"
        return ""

    # function scope ---------------------------------------------------------
    def visit_FunctionDef(self, node):
        self.func_stack.append(node.name)
        self.func_info.setdefault(node.name, {"src": [], "net": [], "line": node.lineno})
        self.generic_visit(node)
        self.func_stack.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def _scope(self):
        name = self.func_stack[-1] if self.func_stack else "<module>"
        return self.func_info.setdefault(name, {"src": [], "net": [], "line": 1})

    def _add(self, rid, title, sev, cat, node, ev, blocking=False):
        self.findings.append(mk(rid, title, sev, cat, self.s.name, file=self.rel,
                                line=getattr(node, "lineno", None), evidence=ev, blocking=blocking))

    def visit_Call(self, node):
        name = self._name(node.func)
        short = name.replace("()", "")
        if short in EXEC_CALLS or short.endswith(".eval") and short.startswith("builtins"):
            arg = node.args[0] if node.args else None
            inner = self._name(arg.func) if isinstance(arg, ast.Call) else ""
            if inner.replace("()", "") in DECODE_CALLS:
                self._add("AST-EXEC-DECODED", "exec/eval of decoded data", "critical", "obfuscation", node,
                          f"{short}({inner}(...))", blocking=True)
            elif arg is not None and not isinstance(arg, ast.Constant):
                self._add("AST-EXEC-DYNAMIC", "exec/eval of non-literal input", "high", "code-execution", node, short)
        if short == "__import__" or short == "importlib.import_module":
            if node.args and not isinstance(node.args[0], ast.Constant):
                self._add("AST-DYN-IMPORT", "Dynamic import of computed module name", "medium", "obfuscation", node, short)
        if short in SHELL_CALLS:
            shell_true = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
                             for k in node.keywords)
            if short in ("os.system", "os.popen") or shell_true:
                self._add("AST-SHELL", "Shell command execution", "medium", "code-execution", node, short)
            else:
                self._add("AST-SUBPROCESS", "Spawns a subprocess", "low", "code-execution", node, short)
        if short in NET_CALLS or short.split(".")[0] in ("requests", "httpx") and short.endswith(("post", "put")):
            self._scope()["net"].append((short, node.lineno))
        if short in SOURCE_CALLS or short.startswith("os.environ"):
            sensitive = short.startswith("os.environ") or short == "os.getenv"
            if short in ("open", "pathlib.Path.read_text") and node.args and isinstance(node.args[0], ast.Constant):
                v = str(node.args[0].value)
                sensitive = any(x in v for x in (".ssh", ".aws", ".env", "credentials", "Cookies", "Keychain",
                                                 ".netrc", ".npmrc", "token", ".claude"))
            if short in ("pathlib.Path.home", "os.path.expanduser"):
                sensitive = True
            if sensitive:
                self._scope()["src"].append((short, node.lineno))
        self.generic_visit(node)

    def visit_Subscript(self, node):
        if self._name(node.value) == "os.environ":
            self._scope()["src"].append(("os.environ[]", node.lineno))
        self.generic_visit(node)

    def finish(self):
        for fn, info in self.func_info.items():
            if info["src"] and info["net"]:
                s, sl = info["src"][0]
                n, nl = info["net"][0]
                self.findings.append(mk(
                    "AST-TAINT-EXFIL", "Sensitive data source and network sink in the same scope",
                    "critical", "exfiltration", self.s.name, file=self.rel, line=nl,
                    evidence=f"{fn}: {s} (line {sl}) -> {n} (line {nl})", blocking=True,
                    description="Environment variables / home-directory files are read and a network "
                                "request is made in the same function – typical exfiltration shape."))


class PythonAstScanner(Scanner):
    name = "builtin-python-ast"

    def scan(self, ctx):
        out = []
        for rel, kind, p in iter_tree(ctx.skill_dir):
            if kind != "file" or p.stat().st_size > ctx.settings.max_file_bytes:
                continue
            if p.suffix.lower() not in (".py", ".pyw"):
                if p.suffix:
                    continue
                try:
                    with open(p, "rb") as fh:
                        head = fh.read(64)
                except OSError:
                    continue
                if not (head.startswith(b"#!") and b"python" in head):
                    continue
            src = p.read_text("utf-8", errors="replace")
            try:
                tree = ast.parse(src, filename=rel)
            except SyntaxError as e:
                out.append(mk("AST-PARSE", "Python file does not parse (possibly obfuscated or Py2)", "low",
                              "obfuscation", self.name, file=rel, line=e.lineno, evidence=str(e.msg)))
                continue
            v = _Visitor(rel, self)
            v.visit(tree)
            v.finish()
            out.extend(v.findings)
        return out

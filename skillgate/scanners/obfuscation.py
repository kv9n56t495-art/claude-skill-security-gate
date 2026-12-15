"""Entropy and encoding analysis: long base64/hex blobs, high-entropy strings,
minified code, and decoding of embedded base64 to re-scan the payload."""
from __future__ import annotations

import base64
import binascii
import math
import re
from collections import Counter

from .base import Scanner, iter_text_files, line_of, mk

B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")
HEX = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){100,}(?![0-9a-fA-F])")
SUSPICIOUS_DECODED = re.compile(rb"(?:curl|wget|/bin/(?:ba)?sh|exec\(|eval\(|import\s+os|subprocess|socket|"
                                rb"\.ssh|password|token|https?://|powershell|child_process)", re.I)


def entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


class ObfuscationScanner(Scanner):
    name = "builtin-obfuscation"

    def scan(self, ctx):
        out = []
        for rel, path, text in iter_text_files(ctx.skill_dir, ctx.settings.max_file_bytes):
            if path.suffix.lower() in (".svg", ".lock", ".ipynb") or path.name.endswith(("-lock.json", ".lock")):
                continue
            for m in list(B64.finditer(text))[:20]:
                blob = m.group(0)
                if blob.startswith(("data:image", "iVBOR", "/9j/", "R0lGOD")):
                    continue
                ln = line_of(text, m.start())
                decoded = None
                try:
                    decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
                except (binascii.Error, ValueError):
                    pass
                if decoded and SUSPICIOUS_DECODED.search(decoded):
                    snippet = decoded[:160].decode("utf-8", "replace")
                    out.append(mk("OBF-B64-PAYLOAD", "Base64 blob decodes to code/commands/URLs", "critical",
                                  "obfuscation", self.name, file=rel, line=ln, evidence=snippet, blocking=True))
                elif entropy(blob) > 5.0 and len(blob) > 400:
                    out.append(mk("OBF-B64-BLOB", "Large base64 blob", "medium", "obfuscation", self.name,
                                  file=rel, line=ln, evidence=blob[:60] + "..."))
            for m in list(HEX.finditer(text))[:10]:
                blob = m.group(0)
                ln = line_of(text, m.start())
                try:
                    decoded = bytes.fromhex(blob)
                except ValueError:
                    continue
                if SUSPICIOUS_DECODED.search(decoded):
                    out.append(mk("OBF-HEX-PAYLOAD", "Hex blob decodes to code/commands/URLs", "critical",
                                  "obfuscation", self.name, file=rel, line=ln,
                                  evidence=decoded[:160].decode("utf-8", "replace"), blocking=True))
                elif len(blob) > 64 and len(blob) not in (64, 128):  # sha256/512 digests are fine
                    out.append(mk("OBF-HEX-BLOB", "Large hex-encoded blob", "low", "obfuscation", self.name,
                                  file=rel, line=ln, evidence=blob[:60] + "..."))
            if path.suffix.lower() in (".js", ".mjs", ".cjs", ".py", ".sh"):
                lines = text.splitlines() or [""]
                longest = max(len(x) for x in lines)
                if longest > 1000 and len(lines) < 20:
                    out.append(mk("OBF-MINIFIED", "Minified / packed source code", "medium", "obfuscation",
                                  self.name, file=rel, evidence=f"longest line {longest} chars"))
                if re.search(r"_0x[0-9a-f]{4,}", text) and len(re.findall(r"_0x[0-9a-f]{4,}", text)) > 10:
                    out.append(mk("OBF-JS-OBFUSCATOR", "javascript-obfuscator style identifiers", "high",
                                  "obfuscation", self.name, file=rel))
        return out

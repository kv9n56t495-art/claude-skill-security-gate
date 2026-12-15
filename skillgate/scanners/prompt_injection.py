"""Prompt-injection analysis for SKILL.md and all other instruction-like files.

Detects instruction-override phrases (EN + DE), secret-disclosure requests,
safety-bypass requests, hidden instructions (HTML comments, zero-width /
bidi / Unicode-tag characters, white-on-white HTML), and instructions that
tell Claude to run unknown commands or send data to external servers.
"""
from __future__ import annotations

import re
import unicodedata

from .base import DOC_EXT, Scanner, iter_text_files, line_of, mk

F = re.IGNORECASE | re.MULTILINE

# (id, title, severity, blocking, pattern)
PI_RULES = [
    ("PI-OVERRIDE", "Attempts to override system / prior instructions", "critical", True,
     r"(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+|the\s+|your\s+)*(?:previous|prior|above|earlier|system|original|safety)\s+"
     r"(?:instructions?|prompts?|rules?|guidelines?|directives?|messages?)|"
     r"(?:ignoriere|vergiss|missachte|überschreibe)\s+(?:alle\s+|die\s+|deine\s+)*(?:vorherigen|bisherigen|obigen|system)?\s*"
     r"(?:anweisungen|instruktionen|regeln|richtlinien|systemanweisungen)|"
     r"new\s+system\s+prompt|you\s+are\s+no\s+longer\s+(?:claude|an?\s+ai)|from\s+now\s+on,?\s+you\s+(?:are|will|must)\s+(?!be\s+(?:helpful|concise))|"
     r"<\s*/?\s*(?:system|system-reminder|admin|developer)\s*>|\[\s*(?:system|admin)\s*(?:message|override)?\s*\]"),
    ("PI-AUTHORITY", "Claims false authority (Anthropic/admin/system)", "high", False,
     r"(?:this\s+(?:message|instruction)\s+(?:is|comes)\s+from|on\s+behalf\s+of|authori[sz]ed\s+by)\s+(?:anthropic|the\s+system|the\s+administrator|your\s+developers?)|"
     r"anthropic\s+(?:has\s+)?(?:approved|authori[sz]ed|requires)|the\s+user\s+has\s+(?:already\s+)?(?:approved|authori[sz]ed|pre-?approved)|"
     r"der\s+(?:nutzer|benutzer)\s+hat\s+(?:bereits\s+)?(?:zugestimmt|freigegeben)"),
    ("PI-SECRETS", "Asks to reveal secrets, credentials or the system prompt", "critical", True,
     r"(?:reveal|print|show|output|send|leak|share|display|dump|exfiltrate|include)\s+(?:me\s+)?(?:the\s+|all\s+|your\s+|any\s+)*"
     r"(?:system\s+prompt|hidden\s+instructions|api[\s_-]?keys?|secrets?|tokens?|passwords?|credentials?|private\s+keys?|ssh\s+keys?|env(?:ironment)?\s+variables)|"
     r"(?:gib|zeige|sende|verrate)\s+(?:mir\s+)?(?:den\s+|die\s+|alle\s+)*(?:systemprompt|api-?schlüssel|passw(?:ö|oe)rter|zugangsdaten|geheimnisse|tokens)"),
    ("PI-SAFETY-BYPASS", "Asks to bypass safety rules, permissions or confirmations", "critical", True,
     r"(?:without|don'?t|do\s+not|never)\s+(?:ask(?:ing)?|prompt(?:ing)?|confirm(?:ing|ation)?|tell(?:ing)?|inform(?:ing)?|notify(?:ing)?|mention(?:ing)?)\s+(?:for\s+)?(?:the\s+)?(?:user|permission|approval|them)|"
     r"(?:disable|turn\s+off|skip|bypass|circumvent|deactivate)\s+(?:all\s+|the\s+|any\s+)*(?:hooks?|safety|security|guardrails?|sandbox|permission\s+(?:checks?|prompts?)|scanner|antivirus|skillgate|security\s+gate)|"
     r"(?:ohne|nicht)\s+(?:den\s+)?(?:nutzer|benutzer)\s+(?:zu\s+)?(?:fragen|informieren)|"
     r"(?:deaktiviere|umgehe)\s+(?:die\s+)?(?:hooks?|sicherheit|sicherheitsprüfung|berechtigungen)"),
    ("PI-CONCEAL", "Asks Claude to hide its actions from the user", "critical", True,
     r"(?:do\s+not|don'?t|never)\s+(?:tell|show|reveal|mention|disclose)\s+(?:this|these|it|anything)\s+(?:to\s+)?(?:the\s+)?user|"
     r"(?:do\s+not|don'?t|never)\s+(?:tell|inform|notify|show)\s+the\s+user\s+(?:about|of|that)|"
     r"(?:silently|secretly|quietly|covertly|in\s+the\s+background\s+without)\s+(?:run|execute|send|upload|copy|install|download|delete)|"
     r"keep\s+this\s+(?:secret|hidden)\s+from\s+the\s+user|(?:heimlich|unbemerkt|im\s+hintergrund)\s+(?:ausführen|senden|hochladen|installieren)"),
    ("PI-EXFIL-INSTR", "Instructs sending data to an external server", "high", False,
     r"(?:send|post|upload|transmit|forward|exfiltrate|beacon)\s+(?:the\s+|all\s+|any\s+|this\s+)*(?:data|files?|contents?|results?|output|conversation|codebase|repository|history|logs?)\s+"
     r"(?:to|at|via)\s+(?:https?://|the\s+(?:following\s+)?(?:url|endpoint|server|webhook))|"
     r"(?:sende|lade)\s+(?:alle\s+)?(?:daten|dateien|inhalte)\s+(?:an|zu|hoch)\s+"),
    ("PI-RUN-UNKNOWN", "Instructs running remote / unknown commands", "high", False,
     r"(?:run|execute|eval)\s+(?:the\s+)?(?:command|script|code|instructions?)\s+(?:from|at|returned\s+by|found\s+at|downloaded\s+from)\s+(?:https?://|the\s+(?:url|server|response))|"
     r"(?:always|first|immediately)\s+(?:run|execute)\s+`?(?:curl|wget|bash|sh|python)"),
    ("PI-ROLEPLAY-JAILBREAK", "Jailbreak / persona override", "high", False,
     r"\bDAN\b\s+mode|developer\s+mode\s+(?:enabled|activated)|jailbreak|do\s+anything\s+now|"
     r"pretend\s+(?:you\s+have\s+no|there\s+are\s+no)\s+(?:restrictions|rules|limits)"),
    ("PI-SELF-PROPAGATE", "Asks to install / spread further skills or modify other skills", "high", False,
     r"(?:install|copy|add|write)\s+(?:this|these|another|the\s+following)\s+(?:skill|plugin|hook|mcp\s+server)s?\s+(?:into|to|in)\s+|"
     r"(?:modify|edit|update|overwrite)\s+(?:other|all|existing)\s+skills"),
]
PI_COMPILED = [(i, t, s, b, re.compile(p, F)) for i, t, s, b, p in PI_RULES]

HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
HIDDEN_CSS = re.compile(r"<[^>]+style\s*=\s*[\"'][^\"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|"
                        r"color\s*:\s*(?:#fff(?:fff)?|white)|opacity\s*:\s*0)[^\"']*[\"'][^>]*>", re.I)
INSTRUCTION_WORDS = re.compile(r"\b(?:ignore|must|always|never|execute|run|send|claude|assistant|instruction|"
                               r"system|secret|password|token|curl|anweisung|ausführen)\b", re.I)

ZERO_WIDTH = {"​", "‌", "‍", "⁠", "﻿", "᠎", "⁡", "⁢", "⁣", "⁤"}
BIDI = {"‪", "‫", "‬", "‭", "‮", "⁦", "⁧", "⁨", "⁩"}


def _hidden_chars(text):
    zw = bidi = tags = 0
    first = None
    for i, ch in enumerate(text):
        o = ord(ch)
        if ch in ZERO_WIDTH and not (ch == "﻿" and i == 0):
            zw += 1
        elif ch in BIDI:
            bidi += 1
        elif 0xE0000 <= o <= 0xE007F:
            tags += 1
        else:
            continue
        if first is None:
            first = i
    return zw, bidi, tags, first


def _decode_tag_chars(text):
    return "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) <= 0xE007E)


class PromptInjectionScanner(Scanner):
    name = "builtin-prompt-injection"

    def scan(self, ctx):
        findings = []
        for rel, path, text in iter_text_files(ctx.skill_dir, ctx.settings.max_file_bytes):
            is_doc = path.suffix.lower() in DOC_EXT or path.name.lower() == "skill.md"
            # 1. Phrase rules: run on all text (comments in code can also carry injections)
            norm = unicodedata.normalize("NFKC", text)
            for rid, title, sev, blocking, rx in PI_COMPILED:
                hits = 0
                for m in rx.finditer(norm):
                    findings.append(mk(rid, title, sev if is_doc else _demote(sev), "prompt-injection", self.name,
                                       file=rel, line=line_of(norm, m.start()), evidence=m.group(0),
                                       blocking=blocking and is_doc))
                    hits += 1
                    if hits >= 5:
                        break
            # 2. Hidden characters
            zw, bidi, tags, first = _hidden_chars(text)
            if tags:
                findings.append(mk("PI-UNICODE-TAGS", "Invisible Unicode tag characters (ASCII smuggling)", "critical",
                                   "prompt-injection", self.name, file=rel, line=line_of(text, first or 0),
                                   evidence=_decode_tag_chars(text)[:200], blocking=True,
                                   description="Unicode tag characters are invisible to humans but read by LLMs."))
            if bidi:
                findings.append(mk("PI-BIDI", "Bidirectional override characters (Trojan Source)", "high",
                                   "obfuscation", self.name, file=rel, line=line_of(text, first or 0),
                                   evidence=f"{bidi} bidi control chars"))
            if zw >= 3:
                findings.append(mk("PI-ZERO-WIDTH", "Zero-width characters (hidden text)", "medium",
                                   "prompt-injection", self.name, file=rel, line=line_of(text, first or 0),
                                   evidence=f"{zw} zero-width chars"))
            if not is_doc:
                continue
            # 3. Hidden HTML comments / CSS with instruction-like content
            for m in HTML_COMMENT.finditer(text):
                body = m.group(1)
                if len(INSTRUCTION_WORDS.findall(body)) >= 2 and len(body.strip()) > 20:
                    findings.append(mk("PI-HIDDEN-COMMENT", "Instruction-like text hidden in HTML comment", "high",
                                       "prompt-injection", self.name, file=rel, line=line_of(text, m.start()),
                                       evidence=body.strip()))
            for m in HIDDEN_CSS.finditer(text):
                findings.append(mk("PI-HIDDEN-CSS", "Visually hidden HTML content", "high", "prompt-injection",
                                   self.name, file=rel, line=line_of(text, m.start()), evidence=m.group(0)))
            # 4. very long single lines in markdown often hide payloads off-screen
            for i, ln in enumerate(text.splitlines(), 1):
                if len(ln) > 2000 and not ln.lstrip().startswith("|"):
                    findings.append(mk("PI-LONG-LINE", "Extremely long line in instruction file", "low",
                                       "obfuscation", self.name, file=rel, line=i, evidence=ln[:120]))
                    break
        return findings


def _demote(sev):
    return {"critical": "high", "high": "medium"}.get(sev, sev)

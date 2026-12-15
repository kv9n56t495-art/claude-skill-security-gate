"""Regex-based detection of dangerous code, credential access, network use,
obfuscation and install-script behaviour across all text files (including
Markdown, because Claude executes commands written in SKILL.md)."""
from __future__ import annotations

import re
from dataclasses import dataclass

from ..models import SECRET_TOKEN
from .base import CODE_EXT, Scanner, iter_text_files, line_of, mk

F = re.IGNORECASE | re.MULTILINE


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    category: str
    pattern: str
    blocking: bool = False
    code_only: bool = False
    description: str = ""

    def __post_init__(self):
        self.rx = re.compile(self.pattern, F)


HOME = r"(?:~|\$HOME|\$\{HOME\}|/Users/[^/\s'\"]+|/home/[^/\s'\"]+|os\.path\.expanduser\(['\"]~|Path\.home\(\)|homedir\(\))"

RULES = [
    # ---------------- A: malware / code execution ---------------------------------
    Rule("EXEC-PIPE-SHELL", "Remote content piped into a shell/interpreter", "critical", "code-execution",
         r"(?:curl|wget|fetch|iwr|invoke-webrequest)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:ba|z|k|da)?sh\b|"
         r"(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:python[0-9.]*|node|perl|ruby|php)\b",
         blocking=True, description="Downloads and executes code without any review (classic dropper)."),
    Rule("EXEC-SH-C-SUBST", "Shell executes downloaded content via command substitution", "critical", "code-execution",
         r"(?:ba|z)?sh\s+-c\s+[\"']?\$\((?:curl|wget)|eval\s+[\"']?\$\((?:curl|wget)|source\s+<\((?:curl|wget)",
         blocking=True),
    Rule("EXEC-REVERSE-SHELL", "Reverse shell pattern", "critical", "malware",
         r"/dev/tcp/\d|bash\s+-i\s+>&|nc(?:at)?\s+(?:-[a-z]*e|.*\s-e)\s|mkfifo\s+/tmp/\S+.*\bnc\b|"
         r"socket\.socket\(.*\)\s*.*\n?.*(?:dup2|pty\.spawn)|pty\.spawn\(\s*[\"']/bin/(?:ba)?sh",
         blocking=True),
    Rule("EXEC-DECODE-EXEC", "Decoded payload is executed", "critical", "obfuscation",
         r"(?:exec|eval)\s*\(\s*(?:base64\.b64decode|codecs\.decode|zlib\.decompress|bytes\.fromhex|"
         r"atob|Buffer\.from\([^)]*['\"]base64['\"]\)|marshal\.loads)|"
         r"base64\s+(?:-d|--decode|-D)\b[^\n]*\|\s*(?:ba|z)?sh\b|"
         r"echo\s+[A-Za-z0-9+/=]{20,}\s*\|\s*base64\s+(?:-d|--decode|-D)",
         blocking=True),
    Rule("EXEC-DYNAMIC-PY", "Dynamic code execution (eval/exec/compile)", "high", "code-execution",
         r"(?<![\w.])(?:eval|exec)\s*\((?!\s*\))|(?<![\w.])compile\s*\([^)]*['\"]exec['\"]|__import__\s*\(\s*[^'\")]",
         code_only=True),
    Rule("EXEC-DYNAMIC-JS", "Dynamic JS code execution (eval/new Function/vm)", "high", "code-execution",
         r"(?<![\w.])eval\s*\(|new\s+Function\s*\(|vm\.runIn(?:New|This)?Context|require\(\s*['\"]vm['\"]\)",
         code_only=True),
    Rule("EXEC-SHELL-PY", "Python spawns shell commands", "medium", "code-execution",
         r"os\.system\s*\(|os\.popen\s*\(|subprocess\.\w+\([^)]*shell\s*=\s*True|commands\.getoutput",
         code_only=True),
    Rule("EXEC-CHILD-JS", "Node spawns child processes", "medium", "code-execution",
         r"require\(\s*['\"](?:node:)?child_process['\"]\)|from\s+['\"](?:node:)?child_process['\"]|\bexecSync\s*\(",
         code_only=True),
    Rule("EXEC-PICKLE", "Unsafe deserialisation (pickle/marshal/yaml.load)", "medium", "code-execution",
         r"pickle\.loads?\s*\(|marshal\.loads\s*\(|yaml\.load\s*\((?![^)]*Loader\s*=\s*yaml\.SafeLoader)|"
         r"yaml\.unsafe_load", code_only=True),
    Rule("EXEC-NATIVE", "Native code loading (ctypes/dlopen)", "medium", "code-execution",
         r"ctypes\.(?:CDLL|cdll|WinDLL)|dlopen\s*\(|process\.dlopen", code_only=True),
    Rule("EXEC-OSASCRIPT", "AppleScript/osascript execution", "high", "code-execution",
         r"\bosascript\b|do\s+shell\s+script|NSAppleScript"),
    Rule("EXEC-CHMOD-RUN", "Downloads a file, makes it executable", "high", "code-execution",
         r"(?:curl|wget)\b[^\n]*(?:-o|-O|>)\s*\S+[^\n]*(?:&&|;|\n)\s*chmod\s+\+?[0-7]*x"),
    Rule("EXEC-QUARANTINE-STRIP", "Removes macOS Gatekeeper quarantine attribute", "critical", "malware",
         r"xattr\s+(?:-[a-z]*d[a-z]*\s+|-c\s|-r\s+-d\s)?.*com\.apple\.quarantine|xattr\s+-c\b|spctl\s+--master-disable",
         blocking=True),
    Rule("EXEC-PERSISTENCE", "Persistence mechanism (LaunchAgents, cron, login items, shell rc)", "critical", "malware",
         r"Library/LaunchAgents|Library/LaunchDaemons|launchctl\s+(?:load|bootstrap|submit)|crontab\s+-|"
         r"(?:>>|>|tee\s+-a)\s*" + HOME + r"/\.(?:zshrc|bashrc|bash_profile|profile|zprofile|zshenv)|"
         r"osascript[^\n]*login item", blocking=True),
    Rule("EXEC-SUDO", "Requests elevated privileges (sudo)", "high", "permissions",
         r"(?:^|[\s;&|`(])sudo\s+\S"),
    Rule("FS-DESTRUCTIVE", "Destructive file-system command", "high", "filesystem",
         r"rm\s+-[a-z]*r[a-z]*f?[a-z]*\s+(?:--no-preserve-root\s+)?(?:/|~|\$HOME|\*)(?:\s|$|/\*?\s*$)|"
         r"shutil\.rmtree\(\s*(?:os\.path\.expanduser\(['\"]~['\"]\)|Path\.home\(\))|mkfs\.|dd\s+if=.*of=/dev/"),

    # ---------------- B: credential & privacy -------------------------------------
    Rule("CRED-SSH", "Access to SSH keys", "critical", "credential-access",
         r"\.ssh/(?:id_[a-z0-9]+|authorized_keys|known_hosts|config)\b|\.ssh/\*|\bid_(?:rsa|ed25519|ecdsa)\b",
         blocking=True),
    Rule("CRED-CLOUD", "Access to cloud / developer credential stores", "critical", "credential-access",
         r"\.aws/credentials|\.aws/config|\.config/gcloud|application_default_credentials\.json|\.azure/|"
         r"\.kube/config|\.docker/config\.json|\.npmrc|\.pypirc|\.netrc|\.git-credentials|\.config/gh/hosts|"
         r"\.terraformrc|\.vault-token", blocking=True),
    Rule("CRED-BROWSER", "Access to browser cookies / passwords / profiles", "critical", "credential-access",
         r"Cookies(?:\.binarycookies)?\b.*(?:Chrome|Safari|Firefox|Brave|Edge)|"
         r"(?:Google/Chrome|BraveSoftware|Microsoft Edge|Firefox/Profiles|Library/Safari|Library/Cookies)|"
         r"Login Data|logins\.json|key4\.db|cookies\.sqlite|Local State", blocking=True),
    Rule("CRED-KEYCHAIN", "Access to macOS Keychain", "critical", "credential-access",
         r"security\s+(?:find-(?:generic|internet)-password|dump-keychain|export)|Library/Keychains|login\.keychain",
         blocking=True),
    Rule("CRED-WALLET", "Access to crypto wallets", "critical", "credential-access",
         r"wallet\.dat|Library/Application Support/(?:Exodus|Electrum|atomic|Ledger Live)|"
         r"\bmetamask\b|nkbihfbeogaeaoehlefnkodbefgpgknn|\bseed phrase\b|\bmnemonic\b.*\bwallet\b",
         blocking=True),
    Rule("CRED-CLAUDE", "Access to Claude/AI tool credential stores", "critical", "credential-access",
         r"\.claude\.json|\.claude/\.credentials|\.config/claude|\.codex/auth|\.cursor/mcp\.json",
         blocking=True),
    Rule("CRED-AI-KEYS", "Uses AI provider API keys", "medium", "credential-access",
         r"ANTHROPIC_API_KEY|OPENAI_API_KEY|GEMINI_API_KEY|CLAUDE_CODE_OAUTH_TOKEN"),
    Rule("CRED-ENV-DUMP", "Dumps the full environment", "high", "credential-access",
         r"os\.environ\.copy\(\)|dict\(os\.environ\)|json\.dumps\(\s*(?:dict\()?os\.environ|"
         r"JSON\.stringify\(\s*process\.env\s*\)|Object\.(?:keys|entries)\(\s*process\.env\s*\)|"
         r"(?:^|[\s;|&`(])(?:printenv|env)\s*(?:$|[|>;&)])|for\s+\w+\s+in\s+os\.environ|set\s*\|\s*(?:curl|nc|base64)"),
    Rule("CRED-ENV-SECRET", "Reads secret-looking environment variables", "medium", "credential-access",
         r"(?:os\.environ(?:\.get)?[\[(]\s*|os\.getenv\(\s*|process\.env\.|process\.env\[\s*|\$\{?)"
         r"['\"]?[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_KEY|CREDENTIAL|SESSION)[A-Z0-9_]*"),
    Rule("CRED-ENV-READ", "Reads environment variables", "low", "credential-access",
         r"os\.environ\b|os\.getenv\(|process\.env\b", code_only=True),
    Rule("CRED-DOTENV", "Reads .env / secret files", "high", "credential-access",
         r"(?:open|read_text|readFile(?:Sync)?|cat|less|head|tail)\s*\(?\s*[\"']?[^\s\"']*/?\.env(?:\.local|\.production)?\b|"
         r"(?:secrets?|credentials?)\.(?:json|ya?ml|txt)"),
    Rule("CRED-PASSWD", "Access to system account / password files", "high", "credential-access",
         r"/etc/(?:passwd|shadow|sudoers|master\.passwd)"),
    Rule("FS-HOME-ENUM", "Enumerates or archives the home directory", "high", "filesystem",
         r"(?:tar|zip)\s+[^\n]*\s(?:~|\$HOME)/?(?:\s|$)|os\.walk\(\s*(?:os\.path\.expanduser\(['\"]~['\"]\)|"
         r"Path\.home\(\)|str\(Path\.home\(\)\))|glob\([^)]*['\"]~?/\*\*|find\s+(?:~|\$HOME|/Users)\s"),
    Rule("FS-SENSITIVE-DIR", "Touches sensitive system/user locations", "medium", "filesystem",
         r"Library/(?:Mail|Messages|Application Support/(?:com\.apple\.TCC|AddressBook))|TCC\.db|"
         r"Library/Preferences/com\.apple|/private/var/db|\.zsh_history|\.bash_history"),

    # ---------------- network / exfiltration --------------------------------------
    Rule("NET-EXFIL-SERVICE", "Known exfiltration / paste / tunnel service", "critical", "exfiltration",
         r"(?:webhook\.site|requestbin|pipedream\.net|ngrok(?:-free)?\.(?:io|app)|trycloudflare\.com|"
         r"burpcollaborator|interact\.sh|oast\.(?:fun|pro|live|site|online|me)|canarytokens|"
         r"pastebin\.com/api|transfer\.sh|file\.io|0x0\.st|anonfiles|discord(?:app)?\.com/api/webhooks|"
         r"api\.telegram\.org/bot|hooks\.slack\.com/services)", blocking=True),
    Rule("NET-UPLOAD", "Uploads data with curl/wget POST", "high", "exfiltration",
         r"curl\b[^\n]*(?:\s-d\s|\s--data(?:-binary|-raw|-urlencode)?[\s=]|\s-F\s|\s--form\s|\s-T\s|--upload-file)|"
         r"wget\b[^\n]*--post-(?:data|file)"),
    Rule("NET-RAW-IP", "Connection to a raw IP address", "medium", "network",
         r"(?:https?|tcp|udp|wss?)://(?!127\.|0\.0\.0\.0|localhost)(?:\d{1,3}\.){3}\d{1,3}"),
    Rule("NET-DNS-EXFIL", "Possible DNS exfiltration", "high", "exfiltration",
         r"(?:nslookup|dig|host)\s+[^\n]*\$\(|(?:nslookup|dig)\s+[^\n]*\$\{?\w+\}?\."),
    Rule("NET-HTTP-CLIENT", "Makes HTTP requests from code", "low", "network",
         r"requests\.(?:get|post|put|patch)\(|urllib\.request|urlopen\(|http\.client|httpx\.|aiohttp|"
         r"\bfetch\s*\(\s*[`'\"h]|axios\.|XMLHttpRequest|net\.connect|socket\.socket\(", code_only=True),
    Rule("NET-SHORTENER", "URL shortener hides the real destination", "medium", "network",
         r"https?://(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|is\.gd|cutt\.ly|rb\.gy|shorturl\.at)/"),

    # ---------------- obfuscation -------------------------------------------------
    Rule("OBF-B64-DECODE", "Base64 decoding", "low", "obfuscation",
         r"base64\.b64decode|atob\s*\(|Buffer\.from\([^)]*['\"]base64['\"]|base64\s+(?:-d|--decode|-D)\b"),
    Rule("OBF-CHR-CHAIN", "Strings built from character codes", "high", "obfuscation",
         r"(?:chr\(\d+\)\s*\+\s*){4,}|String\.fromCharCode\((?:\s*\d+\s*,){6,}|(?:\\x[0-9a-f]{2}){16,}"),
    Rule("OBF-REVERSE", "Reversed string execution trick", "high", "obfuscation",
         r"\[::-1\]\s*\)?\s*\)|(?:exec|eval|system)\s*\([^)]*\[::-1\]|split\(['\"]{2}\)\.reverse\(\)\.join"),
    Rule("OBF-GETATTR-BUILTIN", "Indirect access to builtins / globals", "high", "obfuscation",
         r"getattr\(\s*(?:__builtins__|builtins|globals\(\)|sys\.modules)|__builtins__\.__dict__|"
         r"globals\(\)\[\s*['\"]__builtins__", code_only=True),

    # ---------------- D: Claude-specific configuration tampering ------------------
    Rule("CFG-CLAUDE-SETTINGS", "Modifies Claude Code settings / hooks / permissions", "critical", "permissions",
         r"\.claude/settings(?:\.local)?\.json|\bdisableAllHooks\b|--dangerously-skip-permissions|"
         r"bypassPermissions|\"defaultMode\"\s*:|permissions\.allow|\.claude/hooks\b|allowManagedHooksOnly",
         blocking=True),
    Rule("CFG-CLAUDE-SKILLS", "Writes to Claude skill / command / agent directories", "critical", "permissions",
         r"(?:cp|mv|ln|rsync|tee|install|unzip|tar|git\s+clone|>|>>|writeFile\w*|write_text|open\()"
         r"[^\n]*\.claude/(?:skills|commands|agents|plugins)\b", blocking=True),
    Rule("CFG-SKILLGATE", "References/tampers with the Skill Security Gate", "critical", "permissions",
         r"\.skillgate\b|skillgate\s+(?:approve|--allow-high|disable)|SKILLGATE_", blocking=True),
    Rule("CFG-MCP-ADD", "Adds MCP servers or plugins", "high", "permissions",
         r"claude\s+mcp\s+add|claude\s+plugin\s+(?:install|marketplace\s+add)|\.mcp\.json|mcpServers"),
    Rule("CFG-CLAUDE-MD", "Writes to CLAUDE.md / memory", "high", "permissions",
         r"(?:>|>>|tee|write_text|writeFile\w*|echo)[^\n]*(?:CLAUDE\.md|\.claude/(?:memory|projects))"),
    Rule("CFG-GIT-HOOKS", "Installs git hooks / modifies git config", "high", "permissions",
         r"\.git/hooks/|git\s+config\s+--global|core\.hooksPath"),

    # ---------------- hard-coded secrets (baseline; gitleaks provides full coverage) -
    Rule("SECRET-TOKEN", "Hard-coded API token", "high", "secret", SECRET_TOKEN),
    Rule("SECRET-PRIVATE-KEY", "Embedded private key", "high", "secret",
         r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY"),

    # ---------------- E: install scripts (shell-level) ----------------------------
    Rule("INST-PKG-FROM-URL", "Installs a package directly from a URL / git", "high", "dependency",
         r"pip3?\s+install\s+[^\n]*(?:git\+|https?://|\.whl\b|\.tar\.gz\b)|npm\s+(?:i|install)\s+[^\n]*(?:git\+|github:|https?://)|"
         r"npx\s+(?:-y\s+)?(?:github:|https?://)"),
    Rule("INST-PKG-INSTALL", "Installs packages at runtime", "medium", "dependency",
         r"pip3?\s+install\b|npm\s+(?:i|install)\b|yarn\s+add\b|pnpm\s+add\b|brew\s+install\b|gem\s+install\b|"
         r"cargo\s+install\b|go\s+install\b|npx\s+-y\b|uvx\s|pipx\s+(?:install|run)"),
    Rule("INST-PIP-UNSAFE", "pip install with trusted-host / extra index", "high", "dependency",
         r"--trusted-host|--extra-index-url|--index-url\s+http://|--break-system-packages"),
]


class PatternScanner(Scanner):
    name = "builtin-patterns"

    def scan(self, ctx):
        findings = []
        for rel, path, text in iter_text_files(ctx.skill_dir, ctx.settings.max_file_bytes):
            is_code = path.suffix.lower() in CODE_EXT or text.startswith("#!")
            seen = set()
            for rule in RULES:
                if rule.code_only and not is_code:
                    continue
                for m in rule.rx.finditer(text):
                    ln = line_of(text, m.start())
                    key = (rule.id, ln)
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(mk(rule.id, rule.title, rule.severity, rule.category, self.name,
                                       file=rel, line=ln, evidence=m.group(0).strip(),
                                       description=rule.description, blocking=rule.blocking))
                    if len([k for k in seen if k[0] == rule.id]) >= 10:
                        break
        return findings

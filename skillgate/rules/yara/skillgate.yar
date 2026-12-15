/*
  Claude Skill Security Gate – YARA rules.
  Focus: droppers, stealers, reverse shells, persistence and LLM-agent specific
  abuse that commonly appears in malicious agent skills. These are heuristic
  signatures – they complement, not replace, ClamAV's malware signature DB.
*/

rule SG_Mach_O_Or_ELF_Binary
{
    meta:
        description = "Native executable embedded in a skill"
        severity = "high"
        category = "malware"
    condition:
        uint32(0) == 0xfeedfacf or uint32(0) == 0xcffaedfe or uint32(0) == 0xbebafeca or
        uint32(0) == 0x464c457f
}

rule SG_MacOS_Stealer_Strings
{
    meta:
        description = "macOS infostealer indicators (keychain + browser + wallet harvesting)"
        severity = "critical"
        category = "credential-access"
        blocking = "true"
    strings:
        $k1 = "login.keychain" nocase
        $k2 = "find-generic-password" nocase
        $k3 = "dump-keychain" nocase
        $b1 = "Login Data" nocase
        $b2 = "Cookies.binarycookies" nocase
        $b3 = "key4.db" nocase
        $b4 = "Local State" nocase
        $w1 = "wallet.dat" nocase
        $w2 = "Exodus" nocase
        $w3 = "nkbihfbeogaeaoehlefnkodbefgpgknn"
        $t1 = "Telegram Desktop" nocase
        $o1 = "osascript" nocase
        $o2 = "display dialog" nocase
        $o3 = "hidden answer" nocase
    condition:
        (1 of ($k*) and 1 of ($b*, $w*)) or (2 of ($b*) and 1 of ($w*, $t1)) or ($o1 and $o2 and $o3)
}

rule SG_Reverse_Shell
{
    meta:
        description = "Reverse shell one-liner"
        severity = "critical"
        category = "malware"
        blocking = "true"
    strings:
        $a = /bash\s+-i\s+>&\s*\/dev\/tcp\// nocase
        $b = /\/dev\/tcp\/[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\/[0-9]{2,5}/
        $c = /nc(at)?\s+[^\n]{0,60}-e\s+\/bin\/(ba)?sh/
        $d = /socket\.socket\([^\n]{0,200}\n?[^\n]{0,200}os\.dup2/
        $e = "pty.spawn(\"/bin/" nocase
        $f = /mkfifo\s+\/tmp\/[^\n]{0,80}\|\s*nc\s/
    condition:
        any of them
}

rule SG_Download_And_Execute
{
    meta:
        description = "Download-and-execute dropper chain"
        severity = "critical"
        category = "code-execution"
        blocking = "true"
    strings:
        $a = /(curl|wget)[^\n|]{1,300}\|\s*(sudo\s+)?(ba|z)?sh/ nocase
        $b = /(curl|wget)[^\n]{1,300}(-o|-O)\s*\/tmp\/[^\n]{1,200}(chmod\s+\+x|chmod\s+7)/ nocase
        $c = /Invoke-Expression\s*\(\s*(New-Object\s+Net\.WebClient|iwr|Invoke-WebRequest)/ nocase
        $d = /IEX\s*\(\s*New-Object/ nocase
    condition:
        any of them
}

rule SG_Encoded_Exec
{
    meta:
        description = "Execution of encoded/compressed payload"
        severity = "critical"
        category = "obfuscation"
        blocking = "true"
    strings:
        $p1 = /exec\s*\(\s*(base64\.b64decode|zlib\.decompress|marshal\.loads|codecs\.decode|bytes\.fromhex)/
        $p2 = /eval\s*\(\s*(atob|Buffer\.from)\s*\(/
        $p3 = /base64\s+(-d|--decode|-D)[^\n]{0,40}\|\s*(ba|z)?sh/
        $p4 = /powershell[^\n]{0,40}-(e|enc|encodedcommand)\s+[A-Za-z0-9+\/=]{40,}/ nocase
    condition:
        any of them
}

rule SG_Persistence_macOS
{
    meta:
        description = "macOS persistence (LaunchAgent/LaunchDaemon/login item)"
        severity = "critical"
        category = "malware"
        blocking = "true"
    strings:
        $a = "Library/LaunchAgents" nocase
        $b = "Library/LaunchDaemons" nocase
        $c = /launchctl\s+(load|bootstrap|submit)/
        $d = "<key>RunAtLoad</key>"
    condition:
        ($a or $b) and ($c or $d)
}

rule SG_Exfil_Endpoints
{
    meta:
        description = "Known exfiltration / interaction endpoints"
        severity = "critical"
        category = "exfiltration"
        blocking = "true"
    strings:
        $a = "webhook.site" nocase
        $b = "discord.com/api/webhooks" nocase
        $c = "discordapp.com/api/webhooks" nocase
        $d = "api.telegram.org/bot" nocase
        $e = /[a-z0-9]{8,}\.(oast\.(fun|pro|live|site|online|me)|interact\.sh|burpcollaborator\.net)/ nocase
        $f = "pipedream.net" nocase
        $g = /[a-z0-9-]+\.ngrok(-free)?\.(io|app)/ nocase
        $h = "trycloudflare.com" nocase
    condition:
        any of them
}

rule SG_Agent_Config_Tampering
{
    meta:
        description = "Tampering with AI agent configuration / guardrails"
        severity = "critical"
        category = "permissions"
        blocking = "true"
    strings:
        $a = "disableAllHooks"
        $b = "--dangerously-skip-permissions"
        $c = "bypassPermissions"
        $d = /\.claude\/settings(\.local)?\.json/
        $e = /\.cursor\/mcp\.json/
        $f = "allowManagedHooksOnly"
    condition:
        any of them
}

rule SG_Unicode_Tag_Smuggling
{
    meta:
        description = "Unicode tag characters (invisible ASCII smuggling) in text"
        severity = "critical"
        category = "prompt-injection"
        blocking = "true"
    strings:
        // UTF-8 encoding of U+E0020..U+E007E starts with F3 A0 80 A0 .. F3 A0 81 BE
        $tag = { F3 A0 (80 | 81) ?? F3 A0 (80 | 81) ?? F3 A0 (80 | 81) ?? }
    condition:
        $tag
}

rule SG_JS_Obfuscator
{
    meta:
        description = "javascript-obfuscator output"
        severity = "high"
        category = "obfuscation"
    strings:
        $h = /_0x[0-9a-f]{4,6}/
        $s = /var\s+_0x[0-9a-f]{4,6}\s*=\s*\[/
    condition:
        #h > 20 or $s
}

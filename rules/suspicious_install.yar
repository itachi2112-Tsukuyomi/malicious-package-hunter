/*
 * Malicious Package Hunter — YARA rules for supply-chain indicators.
 *
 * These complement the regex-based static analyzer: YARA is good at catching
 * byte-level / obfuscated markers across any file in a package tarball.
 * Loaded by hunter.yara_scan.YaraScanner when `yara-python` is installed.
 *
 * Rules are detectors only; they describe patterns, they execute nothing.
 */

rule install_time_shellout
{
    meta:
        description = "Install hook shells out to a downloader/interpreter"
        severity = "high"
        attack = "T1195.002"
    strings:
        $a = /"(pre|post)?install"\s*:\s*".{0,80}(curl|wget|bash|sh|node|python)/ nocase
        $b = "cmdclass" nocase
        $c = /install_requires.{0,40}(os\.system|subprocess)/ nocase
    condition:
        any of them
}

rule decoded_payload_exec
{
    meta:
        description = "Decodes an encoded blob and executes it"
        severity = "critical"
        attack = "T1140 / T1059"
    strings:
        $py1 = /exec\s*\(\s*(base64|codecs|bytes\.fromhex)/ nocase
        $py2 = /eval\s*\(\s*__import__\(/ nocase
        $js1 = /eval\s*\(\s*Buffer\.from\([^)]*base64/ nocase
        $js2 = /Function\s*\(\s*atob\(/ nocase
    condition:
        any of them
}

rule credential_theft
{
    meta:
        description = "Reads SSH keys, cloud creds or browser credential stores"
        severity = "high"
        attack = "T1552 / T1555"
    strings:
        $a = ".ssh/id_rsa"
        $b = ".aws/credentials"
        $c = ".npmrc"
        $d = ".pypirc"
        $e = "Login Data"       // Chromium credential DB
        $f = "login.keychain"
    condition:
        any of them
}

rule exfil_to_webhook
{
    meta:
        description = "Posts collected data to a webhook / paste / tunnel"
        severity = "high"
        attack = "T1567"
    strings:
        $a = "discord.com/api/webhooks" nocase
        $b = "discordapp.com/api/webhooks" nocase
        $c = "pastebin.com" nocase
        $d = "transfer.sh" nocase
        $e = "ngrok.io" nocase
        $f = /interact(sh|\.sh)|burpcollaborator|requestbin/ nocase
    condition:
        any of them
}

rule env_harvest
{
    meta:
        description = "Bulk-collects environment variables"
        severity = "medium"
        attack = "T1552"
    strings:
        $py = /os\.environ(\.copy\(\)|\s*\))/ nocase
        $js = /JSON\.stringify\(\s*process\.env/ nocase
    condition:
        any of them
}

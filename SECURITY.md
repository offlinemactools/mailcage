# Security Policy and Threat Model

MailCage is designed to let local AI coding agents (Claude Code, Codex, Cursor, Antigravity, and others) read specific allowlisted emails from Apple `Mail.app` on macOS without granting those agents blanket access to your inbox, personal mail, or ability to send or delete messages.

## Two Install Modes (Honest Security Tradeoff)

MailCage ships two install modes so you can try it with zero `sudo` friction and upgrade to tamper-resistant locking when running autonomous agents:

1. **Quick Install (`./scripts/install.sh`, no `sudo`, default):**
   - Installs `~/Applications/MailCageHelper.app`, `~/.config/mailcage/policy.json`, `~/Library/LaunchAgents/com.offlinemactools.mailcage.helper.plist`, and `~/.local/bin/mailcage*`.
   - Still enforces macOS Automation isolation (`MailCageHelper.app` holds the only Mail.app Automation grant once you revoke Mail access from your terminal/IDE), read-only `mailcage` CLI, default-deny allowlists, hidden-HTML stripping, and `UNTRUSTED_EXTERNAL_DATA` framing.
   - **Tradeoff:** Because `~/.config/mailcage/policy.json` and `~/Applications/MailCageHelper.app` are user-owned, a fully autonomous agent with arbitrary shell access could overwrite them.

2. **Locked Install (`sudo ./scripts/install.sh --lock`, tamper-resistant):**
   - Locks `/Applications/MailCageHelper.app` (including its frozen Python copy), `/Library/Application Support/MailCage/policy.json`, `/Library/LaunchAgents/com.offlinemactools.mailcage.helper.plist`, and `/usr/local/bin/mailcage*` to `root:wheel` (non-writable by non-root users).
   - `MailCageHelper.app` verifies root ownership (`uid == 0`), non-symlink status, and no group/world write bits on `policy.json` and its parent directory on every request, failing closed with `POLICY_INSECURE` if tampered with.
   - **Why we lock all four components together:** Locking only `policy.json` to `root` while leaving `MailCageHelper.app` or its LaunchAgent plist user-writable would be security theater, because a shell agent could simply edit the helper code to skip policy checks. `--lock` locks the entire chain together, and `sudo ./scripts/uninstall.sh --purge-policy` cleanly reverses every root-owned file if you ever want to remove or downgrade back to Quick Install.

## Security Boundaries (What MailCage Enforces)

1. **Process-level Automation isolation (`MailCageHelper.app`)**
   - MailCage uses **macOS Automation (`AppleEvents`)** via local `osascript` JXA against Apple `Mail.app`. It does **not** request Full Disk Access (`FDA`) and does **not** read `~/Library/Mail` SQLite databases directly.
   - Only `MailCageHelper.app` holds macOS Automation (`AppleEvents`) permission to control Apple `Mail.app`.
   - Your terminal app or IDE does not need Mail.app Automation permission. Uncheck Mail under your terminal/IDE in **System Settings -> Privacy & Security -> Automation** (or pass `--revoke-bundle <bundle-id>` to `scripts/install.sh`).
   - `MailCageHelper.app` exposes a read-only local Unix socket (`~/.local/state/mailcage/bridge.sock`, mode `0600`) that only implements `health`, `mailboxes`, and `fetch`. Its JXA scripts contain no send, reply, archive, delete, move, or arbitrary AppleScript actions (verified automatically by `tests/test_security_audit.py`).

2. **Default-deny policy enforcement**
   - Fresh installs start with `"allow_to": []` (fail-closed default-deny).
   - The agent-facing `mailcage` CLI has no policy mutation commands, no `--policy` override, and no `--direct` bypass flag.
   - A locked system policy (`/Library/Application Support/MailCage/policy.json`) always takes precedence over any user-space config file; creating `~/.config/mailcage/policy.json` cannot shadow or downgrade a Locked Install.
   - Policy is checked twice: pre-query (rejects disallowed `--to` targets before touching Mail.app) and post-extraction per message (`deny_to` / `deny_from` always override `allow_to` / `allow_from`; BCC-only mail to a denied mailbox is blocked).

3. **Helper-side local PII redaction, untrusted-data framing, and custom wrapper prompts**
   - Raw RFC 2822 MIME parsing, HTML-to-text conversion, and local PII redaction (`mailcage/redactor.py`) all run inside `MailCageHelper.app` before any text crosses the Unix socket.
   - `<script>`, `<style>`, `<head>`, `<noscript>`, `<svg>`, `<template>`, hidden HTML elements (`display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, `mso-hide:all`, `hidden`), and invisible zero-width/bidi/tag Unicode characters are stripped.
   - Fresh installs enable `pii_redaction.mode = "standard"` (Luhn-verified payment cards, US SSNs, Mod-97-verified IBANs, high-confidence API keys/Bearer tokens/PEM keys, conservative formatted phone numbers, and body emails) while preserving 4 to 8 digit OTP codes unless `mode = "strict"` is configured. Passing `--unredacted` on `mailcage fetch` fails closed with `UNREDACTED_FORBIDDEN` unless `allow_unredacted_flag: true` is explicitly set in `policy.json` (root-locked in Locked Install).
   - Every response is wrapped with `trust_level: "UNTRUSTED_EXTERNAL_DATA"` and `prompt_injection_scanned: false`, with case-insensitive delimiter escaping in text mode (`<untrusted_email>` / `<email_content>`).
   - Policy wrapper prompts (`mailcage-admin set-wrapper ...`, root-locked in Locked Install) are injected by the helper on every fetch. Optional caller-side `--wrapper-prompt` / `--wrapper-file` flags append caller context without ever suppressing or replacing either the built-in `UNTRUSTED_EXTERNAL_DATA` notice or the policy wrapper prompt.

4. **Zero outbound network traffic and zero telemetry**
   - MailCage makes zero network requests: no OAuth tokens, no IMAP credentials, no cloud relays, no analytics, and no update checks. It only opens a local `AF_UNIX` socket and runs local `/usr/bin/osascript`. This is enforced by a static AST test in `tests/test_security_audit.py`.

## Honest Non-Goals and Out-of-Scope Threats

MailCage shrinks the blast radius of local AI agents; it is not a VM sandbox or an LLM prompt-injection detector:

- **Visible prompt injection inside allowlisted emails:** Stripping hidden HTML and adding `UNTRUSTED_EXTERNAL_DATA` + custom wrapper framing reduces risk, but visible text in an allowlisted email can still attempt social engineering or prompt injection against the consuming LLM. Never pair untrusted email reads with unchecked destructive tools.
- **Compromised root / `sudo` access:** If an agent already has passwordless `sudo` or root privileges, it can edit `policy.json`, modify `MailCageHelper.app`, or change macOS configuration. Do not grant agents passwordless `sudo`.
- **Direct Mail.app access left enabled on the terminal host:** If you leave Mail Automation enabled for Terminal, iTerm, VS Code, Cursor, or your agent host in System Settings, agents can bypass MailCage by invoking `osascript` directly. Revoke Mail Automation from your terminal host after installing MailCage.
- **Same-UID macOS execution boundary:** Even in Locked Install, although `/Applications/MailCageHelper.app` and `policy.json` are owned by `root:wheel` on disk (preventing file tampering by unprivileged agents), the helper process runs as your login UID inside your Aqua GUI session via `/Library/LaunchAgents` because macOS requires GUI-session ownership to send AppleEvents to your running `Mail.app`. Ad-hoc signed local binaries do not enable Hardened Runtime; if your threat model includes actively malicious same-UID code attempting debugger attachment or process injection, sign `MailCageHelper.app` with an Apple Developer ID + Hardened Runtime (`codesign --options runtime`) or run agents under a separate macOS user account.
- **Local denial of service on the Unix socket:** Because `~/.local/state/mailcage/bridge.sock` lives in the user's home directory, an unprivileged process running as your user can delete the socket or boot out the LaunchAgent to disrupt availability, though doing so cannot bypass a Locked Install's `policy.json` or gain direct Mail.app access.

## Reporting a Vulnerability

If you discover a policy bypass, privilege escalation, or parser bug in MailCage, please open a private security advisory on GitHub at `https://github.com/offlinemactools/mailcage/security/advisories/new` or contact `security@offlinemactools.com`.

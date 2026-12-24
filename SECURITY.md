# Security Policy and Threat Model

MailCage is designed to let local AI coding agents (Claude Code, Codex, Cursor, Antigravity, and others) read specific allowlisted emails from Apple `Mail.app` on macOS without granting those agents broad access to your inbox, personal mail, or ability to send or delete messages.

## Security Boundaries (What MailCage Enforces)

1. **Process-level Automation isolation (`/Applications/MailCageHelper.app`)**
   - Only `MailCageHelper.app` holds macOS Automation (`AppleEvents`) permission to control Apple `Mail.app`.
   - Your terminal app or IDE does not need Mail.app Automation permission. Uncheck Mail under your terminal/IDE in **System Settings -> Privacy & Security -> Automation** (or pass `--revoke-bundle <bundle-id>` to `scripts/install.sh`).
   - `MailCageHelper.app` exposes a read-only local Unix socket (`~/.local/state/mailcage/bridge.sock`, mode `0600`) that only implements `health`, `mailboxes`, and `fetch`. It has no send, delete, move, or arbitrary AppleScript actions.

2. **Root-locked default-deny policy (`/Library/Application Support/MailCage/policy.json`)**
   - The policy file, its parent directory, `/Applications/MailCageHelper.app` (including its frozen Python copy), `/Library/LaunchAgents/com.offlinemactools.mailcage.helper.plist`, and `/usr/local/bin/mailcage*` are owned by `root:wheel` and non-writable by non-root users.
   - `MailCageHelper.app` verifies root ownership (`uid == 0`), non-symlink status, and no group/world write bits on every request, failing closed with `POLICY_INSECURE` if tampered with.
   - The agent-facing `mailcage` CLI has no policy mutation commands, no `--policy` override, and no `--direct` bypass flag. Only `sudo mailcage-admin` (or `sudo` editing `policy.json`) can change rules.
   - Policy is checked twice: pre-query (rejects disallowed `--to` targets before touching Mail.app) and post-extraction per message (`deny_to` / `deny_from` always override `allow_to` / `allow_from`).

3. **Content extraction and untrusted-data framing**
   - Raw RFC 2822 MIME parsing and HTML-to-text conversion run inside `MailCageHelper.app` before any text crosses the socket.
   - `<script>`, `<style>`, `<head>`, `<noscript>`, `<svg>`, `<template>`, hidden HTML elements (`display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, `mso-hide:all`, `hidden`), and invisible zero-width/bidi/tag Unicode characters are stripped.
   - Every response is wrapped with `trust_level: "UNTRUSTED_EXTERNAL_DATA"` and `prompt_injection_scanned: false`, with delimiter escaping in text mode (`<untrusted_email>` / `<email_content>`).

## Honest Non-Goals and Out-of-Scope Threats

MailCage shrinks the blast radius of local AI agents; it is not a sandboxed VM or an LLM prompt-injection detector:

- **Visible prompt injection inside allowlisted emails:** Stripping hidden HTML and adding `UNTRUSTED_EXTERNAL_DATA` framing helps, but visible text in an allowlisted email can still attempt social engineering or prompt injection against the consuming LLM. Never give an agent unchecked destructive tools alongside untrusted email input.
- **Compromised root / `sudo` access:** If an agent already has passwordless `sudo` or root privileges, it can edit `policy.json`, modify `MailCageHelper.app`, or change macOS configuration. Do not grant agents passwordless `sudo`.
- **Direct Mail.app access left enabled on the terminal host:** If you leave Mail Automation enabled for Terminal, iTerm, VS Code, or your agent host in System Settings, agents can bypass MailCage by invoking `osascript` directly. Revoke Mail Automation from your terminal host after installing MailCage.
- **Local denial of service on the Unix socket:** Because `~/.local/state/mailcage/bridge.sock` lives in the user's home directory, an unprivileged process running as your user can delete the socket or boot out the LaunchAgent to break MailCage availability, though doing so cannot bypass `policy.json` or gain direct Mail.app access.
- **Helper process memory inspection:** Standard macOS `MailCageHelper.app` runs in your login GUI session so it can reach your Mail.app instance. Full OS-level user separation would require a separate macOS user account.

## Reporting a Vulnerability

If you discover a policy bypass, privilege escalation, or parser bug in MailCage, please open a private security advisory on GitHub at `https://github.com/offlinemactools/mailcage/security/advisories/new` or contact `security@offlinemactools.com`.

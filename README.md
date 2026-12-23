English | [简体中文](README.zh-CN.md)

# OTP Guard — Stop Chrome from Saving OTP Codes as Passwords

![Manifest V3](https://img.shields.io/badge/Manifest-V3-2563eb)
![Zero Network](https://img.shields.io/badge/Network%20Permissions-None-16a34a)
![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-0f766e)
![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b)

A zero-build, zero-dependency, offline-only Chrome Manifest V3 extension that detects SMS, email, 2FA/TOTP, CAPTCHA, and split-digit OTP inputs, enforces `autocomplete="one-time-code"`, and optionally converts misconfigured `type="password"` OTP fields to plain text so Chrome Password Manager never saves a one-time code over your real password.

---

## Why This Exists

Many websites render verification codes inside `type="password"` inputs or omit `autocomplete="one-time-code"`. Chrome then prompts you to save a 4–6 digit OTP — or worse, overwrites your actual account password. OTP Guard fixes those DOM hints locally on the fly without ever touching your network or reading input values.

---

## Key Features

- **Multi-signal OTP detection**: Combines bilingual (English/Chinese) keyword matching (including camelCase splitting such as `smsCode` and `verifyCode`), nearby "Get code / Resend / Countdown" buttons, CAPTCHA images and refresh controls, and 4–8 box `maxlength="1"` split-digit groups.
- **Zero false-positive guardrails**: Strictly excludes real login passwords, 6-digit numeric or split-box payment/transaction PINs, phone numbers, emails, usernames, bank cards, CVV codes, invite/promo codes, postal codes, and search boxes.
- **Dynamic SPA & Open Shadow DOM support**: Watches DOM mutations via `MutationObserver` to catch async modals and open Shadow DOM fields, and keeps `autocomplete="one-time-code"` intact against framework re-renders.
- **Auto-unmask misconfigured password OTP fields**: High-confidence OTP fields mistakenly marked `type="password"` (never payment or login passwords) are switched to `type="text"` by default. Toggleable from the popup at any time.
- **Per-site pause & manual picker**: Pause protection on specific origins or click-pick anonymous OTP inputs to persist a per-site CSS selector rule locally.

---

## Install in 3 Steps

1. Open `chrome://extensions` in Chrome.
2. Enable **Developer mode** in the top-right corner.
3. Click **Load unpacked** and select this repository root directory (or the unzipped folder from Releases).

> Reload any tabs that were already open so the content script activates immediately.

---

## Interactive Self-Test (`test-fixture.html`)

1. Open **Details** for **OTP Guard** in `chrome://extensions`.
2. Enable **Allow access to file URLs**.
3. Open `test-fixture.html` in Chrome.
4. The live status banner verifies 8 realistic scenarios (masked SMS OTP, image CAPTCHA, 6-box split OTP, 6-digit payment PIN negative test, async SPA modal, Open Shadow DOM 2FA, invite/promo code negative test, and anonymous input picker).

---

## Privacy & Permissions

- **Minimal permissions**: `manifest.json` requests only `storage` (for local preferences and per-site selectors) and `activeTab` (for the popup when clicked). **Zero `host_permissions` and zero network access.**
- **Strictly offline**: No `fetch`, `XMLHttpRequest`, `WebSocket`, or external `http(s)://` URLs anywhere in extension source files — enforced automatically by the test suite.
- **Never reads values**: Detection inspects field labels and attribute metadata only; user input values are never read or transmitted.

---

## Run Tests

Requires Node.js 20+ (zero npm packages required):

```bash
node --test tests/detector.test.mjs
```

---

## Package for Release

Uses Python 3 standard library only:

```bash
python scripts/package_release.py
```

Packages only the allowlisted runtime files (`manifest.json`, `icons/`, `popup/`, `src/`) into `dist/otp-guard-v<version>.zip` with POSIX paths and automated verification against stray files or local path leaks.

---

## Fallback for Stubborn Sites

If a site is overridden by Chrome's server-side crowdsourced password classifier or hides its OTP input inside a closed Shadow DOM:
1. Click **Copy Chrome password settings URL** in the popup and open `chrome://password-manager/settings`.
2. Add OTP-only sites to **Never saved**.
3. Remove any previously mis-saved 4–6 digit entries at `chrome://password-manager/passwords`.

---

## License

[MIT License](LICENSE)

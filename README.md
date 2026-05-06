# 🛡️ cert-warden

> **Real-time TLS certificate monitoring and multi-channel alerting** — a lightweight, production-grade CLI tool that watches your HTTPS endpoints, detects expiring certificates, and fires alerts via webhook, email, or Slack before your sites go dark.

[![Go Version](https://img.shields.io/badge/Go-1.21+-00ADD8.svg?logo=go)](https://golang.org/dl/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](https://opensource.org/licenses/MIT)
[![Build Status](https://img.shields.io/badge/build-passing-brightgreen?style=flat-square)](#)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS-brightgreen.svg)](#)

---

## ✨ Features

- **🔍 Real-time TLS inspection** — connects to any `host:port` via TLS and extracts certificate metadata (issuer, subject, expiry, fingerprint, serial)
- **⏰ Expiry alerting** — four severity levels: `expired`, `critical`, `warning`, `expiry` — configurable day thresholds
- **🔔 Multi-channel alerts** — webhook (generic), email/SMTP, and Slack with Block Kit formatting
- **⚡ Concurrent checking** — all hosts are checked in parallel on every cycle for speed
- **📊 Certificate fingerprinting** — SHA-256 fingerprint tracks when certificates actually rotate, preventing duplicate alerts
- **🔄 Cooldown logic** — built-in 30-minute cooldown per host+level to prevent alert storms
- **📝 Machine-readable output** — switch to JSON mode for piping into SIEM or log pipelines
- **🛡️ Secrets-safe** — SMTP passwords and webhook URLs read from environment variables, never hardcoded
- **🔧 Zero dependencies** — pure Go standard library for core TLS checking; only `yaml.v3` for config parsing

---

## 🏃 Quick Start

### Installation

```bash
# Clone and build
git clone https://github.com/chensu1234/cert-warden.git
cd cert-warden
make build

# Or install globally
sudo make install
```

### Configuration

Create a config file at `~/.config/cert-warden/config.yaml`:

```yaml
checkInterval: 24h
notifyOnExpiry:   7
notifyOnWarning: 14
notifyOnCritical: 3

hosts:
  - host: github.com:443
    name: GitHub
  - host: google.com:443
    name: Google

notifiers:
  - type: webhook
    url: https://your-webhook-endpoint.com/alert
  - type: slack
    url: https://hooks.slack.com/services/YOUR/WEBHOOK/URL
```

### Run

```bash
# Run with explicit config path
./bin/cert-warden -c ~/.config/cert-warden/config.yaml

# Or use the default search path (~/.config/cert-warden/config.yaml)
./bin/cert-warden
```

### Environment Variable Overrides

```bash
export CERT_WARDEN_NOTIFY_URL=https://hooks.slack.com/services/xxx
export CERT_WARDEN_SMTP_HOST=smtp.example.com
export CERT_WARDEN_SMTP_PORT=587
export CERT_WARDEN_SMTP_USER=alerts@example.com
export CERT_WARDEN_SMTP_PASS=secret
export CERT_WARDEN_EMAIL_TO=ops@example.com

./bin/cert-warden
```

---

## ⚙️ Configuration

### Config File (`~/.config/cert-warden/config.yaml`)

```yaml
# How often to re-check all hosts (golang duration string).
checkInterval: 24h

# Days-before-expiry threshold for each alert level.
notifyOnExpiry:   7   # "expiry" alert fires 7 days before expiry
notifyOnWarning: 14  # "warning" alert fires 14 days before expiry
notifyOnCritical: 3  # "critical" alert fires 3 days before expiry

# ── Hosts ────────────────────────────────────────────────────────────────
hosts:
  - host: your-api.example.com:443
    name: Internal API

  - host: github.com:443
    name: GitHub

# ── Alert channels ───────────────────────────────────────────────────────
notifiers:
  - type: webhook
    url: https://your-endpoint.com/alert

  - type: email
    to:      ops@example.com
    from:    certs@example.com
    smtpHost: smtp.example.com
    smtpPort: 587
    smtpUser: certs@example.com
    smtpPass: changeme

  - type: slack
    url: https://hooks.slack.com/services/YOUR/WEBHOOK/URL

# ── Output ───────────────────────────────────────────────────────────────
output:
  format: text   # "text" (human) or "json" (machine)
  color:  true   # ANSI colour in terminal
```

### Environment Variables

| Variable | Description |
|---|---|
| `CERT_WARDEN_CHECK_INTERVAL` | Override check interval (e.g. `12h`) |
| `CERT_WARDEN_NOTIFY_EXPIRY` | Override expiry threshold days |
| `CERT_WARDEN_NOTIFY_WARNING` | Override warning threshold days |
| `CERT_WARDEN_NOTIFY_CRITICAL` | Override critical threshold days |
| `CERT_WARDEN_NOTIFY_URL` | Webhook URL (appended to notifiers) |
| `CERT_WARDEN_EMAIL_TO` | Email recipient |
| `CERT_WARDEN_EMAIL_FROM` | Email sender address |
| `CERT_WARDEN_SMTP_HOST` | SMTP server hostname |
| `CERT_WARDEN_SMTP_PORT` | SMTP port (default 587) |
| `CERT_WARDEN_SMTP_USER` | SMTP username |
| `CERT_WARDEN_SMTP_PASS` | SMTP password |
| `CERT_WARDEN_CONFIG` | Path to config file |

---

## 📋 Command Line Options

| Flag | Short | Default | Description |
|---|---|---|---|
| `--config` | `-c` | auto-search | Path to YAML config file |
| `--version` | `-v` | | Print version and exit |
| `--quiet` | `-q` | `false` | Suppress startup banner |
| `--help` | `-h` | | Show help |

---

## 📁 Project Structure

```
cert-warden/
├── README.md                  # This file
├── LICENSE                    # MIT License
├── CHANGELOG.md               # Version history
├── Makefile                   # Build/install targets
├── .gitignore
│
├── cmd/
│   └── cert-warden/
│       └── main.go           # CLI entry point + signal handling
│
├── internal/
│   ├── config/
│   │   └── config.go         # Config loading, YAML parsing, env overrides
│   ├── checker/
│   │   └── checker.go        # Periodic TLS check engine
│   ├── store/
│   │   └── store.go          # In-memory cert store + SHA-256 fingerprinting
│   ├── notifier/
│   │   └── notifier.go       # Multi-channel alert dispatch (webhook/email/slack)
│   └── output/
│       └── output.go         # Console rendering (text/JSON, colour)
│
└── config/
    └── examples/
        └── config.yaml       # Full configuration example
```

---

## 🚨 Alert Levels

| Level | Emoji | Trigger | Example |
|---|---|---|---|
| `expired` | 💀 | Certificate has already expired (`days ≤ 0`) | Certificate expired 3 days ago |
| `critical` | 🚨 | Very close to expiry (`days ≤ 3`) | Expires in 2 days |
| `warning` | ⚠️ | Nearing expiry (`days ≤ 14`) | Expires in 10 days |
| `expiry` | ⏰ | Approaching expiry (`days ≤ 7`) | Expires in 5 days |

---

## 📝 CHANGELOG

See [CHANGELOG.md](./CHANGELOG.md) for detailed version history.

---

## 📄 License

MIT License — see [LICENSE](./LICENSE) for details.

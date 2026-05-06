# cert-warden

## v0.1.0 (2026-05-06)

### Added
- Initial release
- Real-time TLS certificate inspection via TLS handshake
- Four alert levels: expired, critical, warning, expiry
- Multi-channel alerting: webhook, email/SMTP, Slack Block Kit
- Concurrent host checking with parallel goroutines
- SHA-256 certificate fingerprinting to suppress duplicate alerts
- 30-minute cooldown per host+level to prevent alert storms
- YAML config with environment variable overrides
- Machine-readable JSON output mode
- Text/JSON console rendering with ANSI colour support
- Graceful shutdown on SIGINT / SIGTERM

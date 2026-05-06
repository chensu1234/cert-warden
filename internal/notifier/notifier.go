// Package notifier handles multi-channel alert dispatching (webhook, email, Slack).
package notifier

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/smtp"
	"strings"
	"sync"
	"time"

	"github.com/chensu1234/cert-warden/internal/store"
)

// Level represents the severity of an alert.
type Level int

const (
	LevelNone Level = iota
	LevelExpiry
	LevelWarning
	LevelCritical
	LevelExpired
)

func (l Level) String() string {
	switch l {
	case LevelExpired:
		return "expired"
	case LevelCritical:
		return "critical"
	case LevelWarning:
		return "warning"
	case LevelExpiry:
		return "expiry"
	default:
		return "none"
	}
}

func (l Level) Emoji() string {
	switch l {
	case LevelExpired:
		return "💀"
	case LevelCritical:
		return "🚨"
	case LevelWarning:
		return "⚠️"
	case LevelExpiry:
		return "⏰"
	default:
		return ""
	}
}

// AlertOptions holds threshold configuration.
type AlertOptions struct {
	ExpiryDays   int
	WarningDays  int
	CriticalDays int
}

// Notifier dispatches alerts to one or more channels.
type Notifier struct {
	channels []Channel
	cooldown time.Duration
	mu       sync.Mutex
	lastSent map[string]time.Time // host+level -> last alert time
}

// Channel is the interface for alert backends.
type Channel interface {
	Send(Alert) error
	Kind() string
}

// Alert describes a single certificate alert event.
type Alert struct {
	Host        string
	Name        string
	Issuer      string
	Subject     string
	NotAfter    time.Time
	DaysLeft    int
	Serial      string
	Fingerprint string
	Level       Level
	TriggeredAt time.Time
}

// New creates a new Notifier. Each cfg entry maps to a concrete Channel.
func New(cfgs []NotifierConfig) (*Notifier, error) {
	var channels []Channel
	for _, cfg := range cfgs {
		switch cfg.Type {
		case "webhook":
			channels = append(channels, &WebhookChannel{URL: cfg.URL})
		case "email":
			channels = append(channels, &EmailChannel{
				To: cfg.To, From: cfg.From,
				SMTPHost: cfg.SMTPHost, SMTPPort: cfg.SMTPPort,
				SMTPUser: cfg.SMTPUser, SMTPPass: cfg.SMTPPass,
			})
		case "slack":
			// Slack uses the same webhook URL field.
			channels = append(channels, &SlackChannel{WebhookURL: cfg.URL})
		}
	}
	return &Notifier{
		channels: channels,
		cooldown: 30 * time.Minute,
		lastSent: make(map[string]time.Time),
	}, nil
}

// Send routes an alert to all configured channels, subject to cooldown.
func (n *Notifier) Send(name, host string, ci store.CertInfo, level Level) error {
	if level == LevelNone {
		return nil
	}
	key := host + ":" + level.String()
	n.mu.Lock()
	if last, ok := n.lastSent[key]; ok && time.Since(last) < n.cooldown {
		n.mu.Unlock()
		return nil
	}
	n.lastSent[key] = time.Now()
	n.mu.Unlock()

	alert := Alert{
		Host:        host,
		Name:        name,
		Issuer:      ci.Issuer,
		Subject:     ci.Subject,
		NotAfter:    ci.NotAfter,
		DaysLeft:    ci.DaysRemaining,
		Serial:      ci.Serial,
		Fingerprint: ci.Fingerprint,
		Level:       level,
		TriggeredAt: time.Now(),
	}

	var wg sync.WaitGroup
	var firstErr error
	for _, ch := range n.channels {
		wg.Add(1)
		go func(ch Channel) {
			defer wg.Done()
			if err := ch.Send(alert); err != nil {
				log.Printf("Notifier[%s] error: %v", ch.Kind(), err)
				if firstErr == nil {
					firstErr = err
				}
			}
		}(ch)
	}
	wg.Wait()
	return firstErr
}

// NotifierConfig is the raw config entry for a single alert channel.
type NotifierConfig struct {
	Type     string
	URL      string
	To       string
	From     string
	SMTPHost string
	SMTPPort int
	SMTPUser string
	SMTPPass string
}

// ── Webhook ─────────────────────────────────────────────────────────────────

// WebhookChannel sends alerts as JSON to a generic HTTP endpoint.
type WebhookChannel struct {
	URL     string
	Headers map[string]string
}

func (c *WebhookChannel) Kind() string { return "webhook" }

func (c *WebhookChannel) Send(a Alert) error {
	payload, err := json.Marshal(map[string]any{
		"alert":     true,
		"host":      a.Host,
		"name":      a.Name,
		"issuer":    a.Issuer,
		"subject":   a.Subject,
		"notAfter":  a.NotAfter.Format(time.RFC3339),
		"daysLeft":  a.DaysLeft,
		"level":     a.Level.String(),
		"emoji":     a.Level.Emoji(),
		"serial":    a.Serial,
		"fingerprint": a.Fingerprint,
		"ts":        a.TriggeredAt.Format(time.RFC3339),
	})
	if err != nil {
		return fmt.Errorf("json marshal: %w", err)
	}

	req, err := http.NewRequest(http.MethodPost, c.URL, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("new request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range c.Headers {
		req.Header.Set(k, v)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// ── Email ────────────────────────────────────────────────────────────────────

// EmailChannel sends alerts via SMTP.
type EmailChannel struct {
	To, From string
	SMTPHost string
	SMTPPort int
	SMTPUser string
	SMTPPass string
}

func (c *EmailChannel) Kind() string { return "email" }

func (c *EmailChannel) Send(a Alert) error {
	levelStr := strings.ToUpper(a.Level.String())
	emoji := a.Level.Emoji()
	subject := fmt.Sprintf("%s [%s] TLS Cert %s — %s (%dd remaining)",
		emoji, levelStr, a.Level.String(), a.Host, a.DaysLeft)

	body := fmt.Sprintf(`TLS Certificate Alert
==============================
Host:        %s (%s)
Friendly:    %s
Issuer:      %s
Subject:     %s
Expires:     %s
Days Left:   %d
Severity:    %s %s
Serial:      %s
Fingerprint: %s

This is an automated alert from cert-warden.
`, a.Host, a.Subject, a.Name, a.Issuer, a.Subject,
		a.NotAfter.Format("2006-01-02"), a.DaysLeft,
		emoji, levelStr, a.Serial, a.Fingerprint)

	from := c.From
	if from == "" {
		from = c.SMTPUser
	}
	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\n\r\n%s",
		from, c.To, subject, body)

	addr := fmt.Sprintf("%s:%d", c.SMTPHost, c.SMTPPort)
	auth := smtp.PlainAuth("", c.SMTPUser, c.SMTPPass, c.SMTPHost)
	return smtp.SendMail(addr, auth, from, []string{c.To}, []byte(msg))
}

// ── Slack ─────────────────────────────────────────────────────────────────────

// SlackChannel formats and sends alerts to a Slack incoming-webhook URL.
type SlackChannel struct {
	WebhookURL string
}

func (c *SlackChannel) Kind() string { return "slack" }

func (c *SlackChannel) Send(a Alert) error {
	color := "#ff0000"
	if a.Level == LevelWarning {
		color = "#ffcc00"
	} else if a.Level == LevelExpiry {
		color = "#ff8800"
	}

	payload := map[string]any{
		"text": fmt.Sprintf("%s TLS Certificate %s — %s", a.Level.Emoji(), a.Level.String(), a.Host),
		"attachments": []map[string]any{{
			"color": color,
			"fields": []map[string]any{
				{"title": "Host", "value": a.Host, "short": true},
				{"title": "Days Left", "value": fmt.Sprintf("%d", a.DaysLeft), "short": true},
				{"title": "Issuer", "value": a.Issuer, "short": false},
				{"title": "Expires", "value": a.NotAfter.Format("2006-01-02"), "short": true},
			},
		}},
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("json marshal: %w", err)
	}

	req, err := http.NewRequest(http.MethodPost, c.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("new request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("slack returned HTTP %d", resp.StatusCode)
	}
	return nil
}

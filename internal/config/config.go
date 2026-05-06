// Package config loads and validates the cert-warden configuration.
// It searches for a config file in standard locations and merges
// environment variable overrides.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config holds all runtime settings.
type Config struct {
	CheckInterval  Duration  `yaml:"checkInterval"`
	NotifyExpiry   int       `yaml:"notifyOnExpiry"`   // days-before-expiry to trigger expiry alert
	NotifyWarning  int       `yaml:"notifyOnWarning"`  // days-before-expiry to trigger warning alert
	NotifyCritical int       `yaml:"notifyOnCritical"` // days-before-expiry to trigger critical alert
	Hosts          []Host    `yaml:"hosts"`
	Notifiers      []Notifier `yaml:"notifiers"`
	Output         Output    `yaml:"output"`
}

// Host describes a single endpoint to monitor.
type Host struct {
	Host string `yaml:"host"` // host:port or just :443
	Name string `yaml:"name,omitempty"`
}

// Notifier describes an alert destination.
type Notifier struct {
	Type     string `yaml:"type"` // webhook | email | slack
	URL      string `yaml:"url,omitempty"`
	To       string `yaml:"to,omitempty"`       // email recipient
	From     string `yaml:"from,omitempty"`    // email sender
	SMTPHost string `yaml:"smtpHost,omitempty"`
	SMTPPort int    `yaml:"smtpPort,omitempty"`
	SMTPUser string `yaml:"smtpUser,omitempty"`
	SMTPPass string `yaml:"smtpPass,omitempty"`
}

// Output controls console rendering.
type Output struct {
	Format string `yaml:"format"` // text | json
	Color  bool   `yaml:"color"`
}

// Duration wraps time.Duration for YAML unmarshaling.
type Duration time.Duration

func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	var s string
	if err := node.Decode(&s); err != nil {
		return err
	}
dur, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
*d = Duration(dur)
	return nil
}

func defaultConfigPaths() []string {
	home, _ := os.UserHomeDir()
	return []string{
		".config/cert-warden/config.yaml",
		filepath.Join(home, ".config/cert-warden/config.yaml"),
		"/etc/cert-warden/config.yaml",
	}
}

// Load reads the config file, applies defaults, and merges env-var overrides.
func Load(explicitPath string) (*Config, error) {
	var data []byte
	var err error

	if explicitPath != "" {
		data, err = os.ReadFile(explicitPath)
	} else {
		for _, p := range defaultConfigPaths() {
			data, err = os.ReadFile(p)
			if err == nil {
				break
			}
		}
	}

	// Apply defaults even if no config file exists.
	cfg := &Config{
		CheckInterval:  Duration(24 * time.Hour),
		NotifyExpiry:  7,
		NotifyWarning: 14,
		NotifyCritical: 3,
		Output: Output{
			Format: "text",
			Color:  true,
		},
	}

	// Unmarshal if we have data.
	if len(data) > 0 {
		if err := yaml.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("config parse error: %w", err)
		}
	}

	// Merge env overrides.
	applyEnvOverrides(cfg)

	if err := validate(cfg); err != nil {
		return nil, err
	}

	return cfg, nil
}

// validate checks that the config contains at least one host.
func validate(cfg *Config) error {
	if len(cfg.Hosts) == 0 {
		return fmt.Errorf("no hosts defined in config")
	}
	return nil
}

// applyEnvOverrides merges environment-variable overrides into the config.
// Supported vars:
//   CERT_WARDEN_CHECK_INTERVAL   (e.g. "12h")
//   CERT_WARDEN_NOTIFY_EXPIRY    (integer days)
//   CERT_WARDEN_NOTIFY_WARNING   (integer days)
//   CERT_WARDEN_NOTIFY_CRITICAL  (integer days)
//   CERT_WARDEN_NOTIFY_URL       (webhook URL)
//   CERT_WARDEN_SMTP_HOST/PORT/USER/PASS
func applyEnvOverrides(cfg *Config) {
	if v := os.Getenv("CERT_WARDEN_CHECK_INTERVAL"); v != "" {
		if dur, err := time.ParseDuration(v); err == nil {
			cfg.CheckInterval = Duration(dur)
		}
	}
	if v := os.Getenv("CERT_WARDEN_NOTIFY_EXPIRY"); v != "" {
		fmt.Sscanf(v, "%d", &cfg.NotifyExpiry)
	}
	if v := os.Getenv("CERT_WARDEN_NOTIFY_WARNING"); v != "" {
		fmt.Sscanf(v, "%d", &cfg.NotifyWarning)
	}
	if v := os.Getenv("CERT_WARDEN_NOTIFY_CRITICAL"); v != "" {
		fmt.Sscanf(v, "%d", &cfg.NotifyCritical)
	}
	if v := os.Getenv("CERT_WARDEN_NOTIFY_URL"); v != "" {
		cfg.Notifiers = append(cfg.Notifiers, Notifier{
			Type: "webhook",
			URL:  v,
		})
	}
	if v := os.Getenv("CERT_WARDEN_SMTP_HOST"); v != "" {
		var n Notifier
		n.Type = "email"
		n.SMTPHost = v
		if host := os.Getenv("CERT_WARDEN_SMTP_HOST"); host != "" {
			n.SMTPHost = host
		}
		fmt.Sscanf(os.Getenv("CERT_WARDEN_SMTP_PORT"), "%d", &n.SMTPPort)
		n.SMTPUser = os.Getenv("CERT_WARDEN_SMTP_USER")
		n.SMTPPass = os.Getenv("CERT_WARDEN_SMTP_PASS")
		n.To = os.Getenv("CERT_WARDEN_EMAIL_TO")
		n.From = os.Getenv("CERT_WARDEN_EMAIL_FROM")
		cfg.Notifiers = append(cfg.Notifiers, n)
	}
}

// NormalizeHosts fills in default ports and resolves names for hosts without them.
func NormalizeHosts(hosts []Host) []Host {
	for i := range hosts {
		h := &hosts[i]
		if !strings.Contains(h.Host, ":") {
			h.Host += ":443"
		}
		if h.Name == "" {
			h.Name = strings.Split(h.Host, ":")[0]
		}
	}
	return hosts
}

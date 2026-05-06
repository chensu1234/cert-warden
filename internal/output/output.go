// Package output provides console rendering for cert-warden.
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"
)

// Formatter is the interface for output renderers.
type Formatter interface {
	Printf(format string, args ...any)
	Println(args ...any)
	PrintCerts([]any)
}

// Renderer handles console output with optional color and JSON mode.
type Renderer struct {
	w      io.Writer
	format string
	color  bool
}

// New creates a new Renderer.
func New(w io.Writer, format string, color bool) *Renderer {
	if format == "" {
		format = "text"
	}
	return &Renderer{w: w, format: format, color: color}
}

func (r *Renderer) Printf(format string, args ...any) {
	fmt.Fprintf(r.w, format, args...)
}

func (r *Renderer) Println(args ...any) {
	fmt.Fprintln(r.w, args...)
}

// PrintCerts renders a list of certificates to the console.
func (r *Renderer) PrintCerts(certs []any) {
	if r.format == "json" {
		data, _ := json.MarshalIndent(certs, "", "  ")
		fmt.Fprintln(r.w, string(data))
		return
	}
	r.Println("\n📋 Certificate Status")
	r.Println("─────────────────────────────────────────────")
	for _, c := range certs {
		fmt.Fprintf(r.w, "  %v\n", c)
	}
}

// StatusBar prints a one-line summary banner.
func (r *Renderer) StatusBar(label, value string) {
	if r.format == "json" {
		return
	}
	prefix := "  "
	if r.color {
		prefix = "  \x1b[32m"
	}
	fmt.Fprintf(r.w, "%s%s\x1b[0m: %s\n", prefix, label, value)
}

// AlertLine prints an alert in a human-readable format.
func (r *Renderer) AlertLine(level, host, msg string) {
	emoji := map[string]string{
		"expired":  "💀",
		"critical": "🚨",
		"warning":  "⚠️",
		"expiry":   "⏰",
	}[level]
	ts := time.Now().Format("15:04:05")
	if r.format == "json" {
		data, _ := json.Marshal(map[string]string{
			"ts": ts, "level": level, "host": host, "msg": msg,
		})
		fmt.Fprintln(r.w, string(data))
		return
	}
	prefix := ""
	if r.color {
		switch level {
		case "critical", "expired":
			prefix = "\x1b[31m"
		case "warning":
			prefix = "\x1b[33m"
		default:
			prefix = "\x1b[34m"
		}
	}
	fmt.Fprintf(r.w, "%s[%s] %s ALERT [%s] %s\x1b[0m — %s\n",
		prefix, ts, emoji, level, host, msg)
}

// StdoutRenderer implements the Formatter interface for direct stdout use.
var Stdout = New(os.Stdout, "text", true)

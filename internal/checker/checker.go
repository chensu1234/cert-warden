// Package checker implements the periodic TLS certificate checking engine.
package checker

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"github.com/chensu1234/cert-warden/internal/notifier"
	"github.com/chensu1234/cert-warden/internal/store"
)

// Engine runs periodic TLS checks on all registered hosts.
type Engine struct {
	store      store.Store
	notifier   *notifier.Notifier
	interval   time.Duration
	notifyOpts notifier.AlertOptions

	mu      sync.Mutex
	stopFn  context.CancelFunc
	started bool
}

// New constructs a new checker engine.
func New(s store.Store, n *notifier.Notifier, interval time.Duration) *Engine {
	return &Engine{
		store:    s,
		notifier: n,
		interval: interval,
	}
}

// SetAlertThresholds configures alert thresholds from config values.
func (e *Engine) SetAlertThresholds(expiry, warning, critical int) {
	e.notifyOpts = notifier.AlertOptions{
		ExpiryDays:   expiry,
		WarningDays:  warning,
		CriticalDays: critical,
	}
}

// Start launches the periodic check loop in a background goroutine.
func (e *Engine) Start() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.started {
		return
	}
	ctx, stop := context.WithCancel(context.Background())
	e.stopFn = stop
	e.started = true
	go e.run(ctx)
}

// Stop halts the check loop.
func (e *Engine) Stop() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.started {
		return
	}
	e.stopFn()
	e.started = false
}

// run is the main polling loop — runs immediately then ticks on the interval.
func (e *Engine) run(ctx context.Context) {
	e.checkAll()
	ticker := time.NewTicker(e.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.checkAll()
		}
	}
}

// checkAll runs a check pass over every registered host concurrently.
func (e *Engine) checkAll() {
	hosts := e.store.AllHosts()
	var wg sync.WaitGroup
	for _, h := range hosts {
		wg.Add(1)
		go func(host store.Host) {
			defer wg.Done()
			e.checkHost(host)
		}(h)
	}
	wg.Wait()
}

// checkHost fetches and evaluates the certificate for a single host.
func (e *Engine) checkHost(host store.Host) {
	ci, err := fetchCert(host.Host)
	if err != nil {
		log.Printf("WARN [%s] fetch failed: %v", host.Host, err)
		return
	}

	prev, hadPrev := e.store.GetCert(host)
	e.store.SetCert(host, ci)

	level := e.classify(ci.DaysRemaining)
	if level == notifier.LevelNone {
		return
	}

	// Only alert if the cert actually changed — suppress duplicates.
	if hadPrev && prev.Fingerprint == ci.Fingerprint {
		return
	}

	if err := e.notifier.Send(host.Name, host.Host, ci, level); err != nil {
		log.Printf("WARN [%s] alert failed: %v", host.Host, err)
	}
}

// fetchCert performs a TLS handshake and extracts certificate info.
func fetchCert(addr string) (store.CertInfo, error) {
	const tlsTimeout = 10 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), tlsTimeout)
	defer cancel()

	conn, err := tls.DialContext(ctx, "tcp", addr, &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: extractSNI(addr),
	})
	if err != nil {
		return store.CertInfo{}, fmt.Errorf("tls dial: %w", err)
	}
	defer conn.Close()

	state := conn.ConnectionState()
	return store.ParseCert(addr, "", state)
}

// extractSNI pulls the hostname from a host:port string for SNI.
func extractSNI(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return h
}

// classify returns the appropriate alert level based on days remaining.
func (e *Engine) classify(days int) notifier.Level {
	switch {
	case days <= 0:
		return notifier.LevelExpired
	case days <= e.notifyOpts.CriticalDays:
		return notifier.LevelCritical
	case days <= e.notifyOpts.WarningDays:
		return notifier.LevelWarning
	case days <= e.notifyOpts.ExpiryDays:
		return notifier.LevelExpiry
	default:
		return notifier.LevelNone
	}
}

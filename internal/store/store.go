// Package store provides certificate state management.
// CertInfo records the parsed TLS metadata for a single host.
package store

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"strings"
	"sync"
	"time"
)

// CertInfo captures the certificate details we care about.
type CertInfo struct {
	Host           string    // original host:port string
	Name           string    // friendly display name
	Issuer         string    // certificate issuer
	Subject        string    // certificate subject CN
	NotBefore      time.Time // validity start
	NotAfter       time.Time // expiry date
	DaysRemaining  int       // days until expiry (negative = expired)
	IssuanceCountry string   // two-letter country code from issuer
	Serial         string    // certificate serial number
	Fingerprint    string    // SHA-256 fingerprint
}

// Store is the interface for certificate state storage.
type Store interface {
	AddHost(Host)
	AllHosts() []Host
	GetCert(Host) (CertInfo, bool)
	SetCert(Host, CertInfo)
	HasHost(Host) bool
}

// Host represents a target to monitor.
type Host struct {
	Host string
	Name string
}

// InMemory is a thread-safe in-memory store.
type InMemory struct {
	mu    sync.RWMutex
	certs map[string]CertInfo
	hosts map[string]Host
}

func NewInMemory() *InMemory {
	return &InMemory{
		certs: make(map[string]CertInfo),
		hosts: make(map[string]Host),
	}
}

func (s *InMemory) hostKey(h Host) string { return h.Host }

func (s *InMemory) AddHost(h Host) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := s.hostKey(h)
	if _, ok := s.hosts[key]; !ok {
		s.hosts[key] = h
	}
}

func (s *InMemory) AllHosts() []Host {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Host, 0, len(s.hosts))
	for _, h := range s.hosts {
		out = append(out, h)
	}
	return out
}

func (s *InMemory) HasHost(h Host) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.hosts[s.hostKey(h)]
	return ok
}

func (s *InMemory) GetCert(h Host) (CertInfo, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.certs[s.hostKey(h)]
	return c, ok
}

func (s *InMemory) SetCert(h Host, c CertInfo) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.certs[s.hostKey(h)] = c
}

// ParseCert converts a tls.ConnectionState into a CertInfo struct.
func ParseCert(host string, name string, connState tls.ConnectionState) (CertInfo, error) {
	if len(connState.VerifiedChains) == 0 || len(connState.VerifiedChains[0]) == 0 {
		return CertInfo{}, fmt.Errorf("no verified certificate chain for %s", host)
	}
	leaf := connState.VerifiedChains[0][0]

	cert := CertInfo{
		Host:          host,
		Name:          name,
		NotBefore:     leaf.NotBefore,
		NotAfter:      leaf.NotAfter,
		DaysRemaining: int(time.Until(leaf.NotAfter).Hours() / 24),
		Serial:        fmt.Sprintf("%x", leaf.SerialNumber),
		Fingerprint:   fmt.Sprintf("%x", sha256.Sum256(leaf.Raw)),
	}

	if leaf.Issuer.CommonName != "" {
		cert.Issuer = leaf.Issuer.CommonName
	} else {
		cert.Issuer = strings.Join(leaf.Issuer.Country, ", ")
	}

	if leaf.Subject.CommonName != "" {
		cert.Subject = leaf.Subject.CommonName
	} else {
		cert.Subject = strings.Join(leaf.Subject.Country, ", ")
	}

	for _, org := range leaf.Issuer.Organization {
		if len(org) == 2 {
			cert.IssuanceCountry = org
			break
		}
	}

	return cert, nil
}

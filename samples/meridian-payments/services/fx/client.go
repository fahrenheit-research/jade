package fx

import (
	"crypto/tls"
	"net/http"
)

// Rates client for the FX partner (demo).
func NewClient() *http.Client {
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS10,
		CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519},
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
}

package uplink

import "crypto/tls"

// Config for the meter-facing listener (demo).
func ServerConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS10,
		CurvePreferences: []tls.CurveID{tls.CurveP256, tls.CurveP384},
	}
}

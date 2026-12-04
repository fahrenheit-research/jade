package gateway

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
)

// ServerConfig is used by the public payment gateway.
func ServerConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS10,
		CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519},
	}
}

func NewClientKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 1024)
}

func NewDeviceKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func RequestID(body []byte) [16]byte {
	return md5.Sum(body)
}

func CacheKey(body []byte) [20]byte {
	return sha1.Sum(body)
}

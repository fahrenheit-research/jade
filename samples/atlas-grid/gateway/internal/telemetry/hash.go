package telemetry

import (
	"crypto/ecdh"
	"crypto/md5"
	"crypto/sha1"
)

// Batch identifiers and session keys (demo).
func BatchID(b []byte) [16]byte { return md5.Sum(b) }
func FrameTag(b []byte) [20]byte { return sha1.Sum(b) }
func SessionCurve() ecdh.Curve  { return ecdh.P256() }

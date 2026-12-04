# Meridian Payments (fictional demo repository)

TEST ONLY - fictional demo material for Jade Console. Not a real secret. Protects nothing.

A payments API for a fictional fintech: card tokenisation, merchant webhooks and settlement files.
It is deliberately full of quantum-vulnerable and weak cryptography so Jade Console has something to find:

- RSA-2048 JWT signing for merchant sessions (Python and Node)
- ECDH P-256 session key agreement for card tokens
- SHA-1 HMAC on merchant webhooks, MD5 file fingerprints
- 3DES PIN block encryption kept for a legacy acquirer link
- nginx and HAProxy still accepting TLS 1.0 and TLS 1.1 with 3DES suites
- old OpenSSL, cryptography and jsonwebtoken pins
- a throwaway RSA-1024 SHA-1 certificate and a test private key in `certs/`

Every name, host and key here is invented. Do not deploy any of it.

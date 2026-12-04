# Atlas Grid (fictional demo repository)

TEST ONLY - fictional demo material for Jade Console. Not a real secret. Protects nothing.

Edge software for a fictional energy network: smart-meter and substation firmware in C and C++,
a Go gateway that aggregates telemetry, and the VPN, SSH and Terraform that tie the sites together.
Devices stay in the field for fifteen years or more, so anything burned into firmware today must
survive the arrival of a quantum computer. Planted problems:

- mbedTLS and OpenSSL firmware using ECDSA P-256 for firmware signing and ECDH for sessions
- RSA-1024 bootstrap keys, SHA-1 firmware digests, 3DES in a legacy DNP3 bridge
- a Go gateway with TLS 1.0 minimum and classical-only curve preferences
- OpenVPN with DH-1024 and Blowfish, IPsec IKEv1 with modp1024, WireGuard without a post-quantum PSK
- SSH with SHA-1 key exchange, Terraform RSA-2048 keys and an old ELB TLS policy

Every name, host and key here is invented. Do not deploy any of it.

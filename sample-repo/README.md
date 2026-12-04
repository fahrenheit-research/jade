# Northwind Ledger (sample repository)

A small, deliberately weak payments platform used to demonstrate and test Jade.
Every service here contains cryptography that is quantum-vulnerable, outdated or both.
Nothing in this repository is meant to run in production. The keys and certificates
were generated for the demo and protect nothing.

Layout:

- `services/auth` Python (cryptography, PyCryptodome)
- `services/billing` Java (JCA/JCE, Bouncy Castle)
- `services/gateway` Go (crypto/tls, crypto/rsa)
- `services/web` TypeScript and JavaScript (Node crypto, jsonwebtoken)
- `services/reporting` C# (.NET)
- `native` C and C++ (OpenSSL, liboqs)
- `infra` nginx, Apache, HAProxy, OpenSSH, OpenVPN, WireGuard, IPsec, Kubernetes, Terraform, Ansible
- `certs` PEM, DER, PKCS12 and JKS material

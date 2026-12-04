"""Generate the three demo repositories (Meridian Payments, Kestrel Health, Atlas Grid).

    ../.venv/bin/python scripts/make_demo_samples.py

Writes samples/<name>/ (bundled into the Vercel function for one-click scans) and
frontend/public/samples/<name>.zip (download links for the upload flow). Everything
is fictional. Every certificate and key is generated fresh, is labelled TEST ONLY and
protects nothing.
"""
from __future__ import annotations

import datetime as dt
import shutil
import sys
import textwrap
import zipfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import make_sample_certs as msc  # noqa: E402  (reuses cert(), sha1_resign() and jks_bytes())

ROOT = HERE.parent
OUT = ROOT / "samples"
ZIPS = ROOT / "frontend" / "public" / "samples"
NOW = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)
BANNER = "TEST ONLY - fictional demo material for Jade Console. Not a real secret. Protects nothing."


def nm(org: str, cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, f"{org} (demo, TEST ONLY)"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def pem(c: x509.Certificate) -> bytes:
    return c.public_bytes(serialization.Encoding.PEM)


def key_pem(k) -> bytes:
    body = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return f"# {BANNER}\n".encode() + body


def d(s: str) -> str:
    return textwrap.dedent(s).lstrip("\n")


# ---------------------------------------------------------------------------------------------- Meridian Payments

def meridian() -> dict[str, str | bytes]:
    org = "Meridian Payments"
    f: dict[str, str | bytes] = {}
    f["README.md"] = d(f"""
    # Meridian Payments (fictional demo repository)

    {BANNER}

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
    """)
    f["services/api/requirements.txt"] = "fastapi==0.95.2\ncryptography==3.4.8\npyjwt==1.7.1\npycryptodome==3.10.1\nrequests==2.25.1\n"
    f["services/api/app/__init__.py"] = '"""Meridian Payments API (demo)."""\n'
    f["services/api/app/tokens.py"] = d('''
    """Merchant session tokens (demo)."""
    import time

    import jwt
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    _signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    PRIVATE_PEM = _signing_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


    def issue_merchant_token(merchant_id: str) -> str:
        claims = {"sub": merchant_id, "iat": int(time.time()), "exp": int(time.time()) + 86400 * 30}
        return jwt.encode(claims, PRIVATE_PEM, algorithm="RS256")
    ''')
    f["services/api/app/card_vault.py"] = d('''
    """Card tokenisation: per-session ECDH, then AES (demo)."""
    import hashlib

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF


    def session_key(peer_public_key):
        ours = ec.generate_private_key(ec.SECP256R1())
        shared = ours.exchange(ec.ECDH(), peer_public_key)
        return HKDF(algorithm=hashes.SHA1(), length=32, salt=None, info=b"card-vault").derive(shared)


    def card_fingerprint(pan: str) -> str:
        return hashlib.sha1(pan.encode()).hexdigest()
    ''')
    f["services/api/app/webhooks.py"] = d('''
    """Merchant webhook signing (demo)."""
    import hashlib
    import hmac


    def sign_webhook(secret: bytes, body: bytes) -> str:
        return hmac.new(secret, body, hashlib.sha1).hexdigest()


    def legacy_checksum(body: bytes) -> str:
        return hashlib.md5(body).hexdigest()
    ''')
    f["services/api/app/pin_block.py"] = d('''
    """PIN block encryption for the legacy acquirer link (demo)."""
    from Crypto.Cipher import DES3

    ZPK = bytes.fromhex("0123456789abcdeffedcba98765432100123456789abcdef")  # TEST ONLY zone key


    def encrypt_pin_block(block: bytes) -> bytes:
        return DES3.new(ZPK, DES3.MODE_ECB).encrypt(block)
    ''')
    f["services/api/app/ids.py"] = d('''
    """Identifiers (demo)."""
    import random


    def payment_reference() -> str:
        return "%032x" % random.getrandbits(128)
    ''')
    f["services/api/app/settlement.py"] = d('''
    """Settlement file signing (demo)."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    _key = rsa.generate_private_key(public_exponent=65537, key_size=2048)


    def sign_settlement(data: bytes) -> bytes:
        return _key.sign(data, padding.PKCS1v15(), hashes.SHA1())
    ''')
    f["services/api/app/main.py"] = d('''
    from fastapi import FastAPI

    from .tokens import issue_merchant_token

    app = FastAPI(title="Meridian Payments API (demo)")


    @app.post("/v1/sessions/{merchant_id}")
    def create_session(merchant_id: str):
        return {"token": issue_merchant_token(merchant_id)}
    ''')
    f["services/checkout/package.json"] = d('''
    {
      "name": "meridian-checkout",
      "version": "1.8.0",
      "private": true,
      "dependencies": {
        "express": "4.17.1",
        "jsonwebtoken": "8.5.1",
        "node-forge": "0.9.0"
      }
    }
    ''')
    f["services/checkout/src/session.js"] = d('''
    // Checkout session tokens (demo)
    const jwt = require("jsonwebtoken");
    const crypto = require("crypto");

    const { privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });

    function sign(claims) {
      return jwt.sign(claims, privateKey, { algorithm: "RS256", expiresIn: "30d" });
    }

    module.exports = { sign };
    ''')
    f["services/checkout/src/tokenise.js"] = d('''
    // Browser-to-server card tokenisation handshake (demo)
    const crypto = require("crypto");

    function serverHello() {
      const ecdh = crypto.createECDH("prime256v1");
      ecdh.generateKeys();
      return ecdh;
    }

    function fingerprint(pan) {
      return crypto.createHash("sha1").update(pan).digest("hex");
    }

    module.exports = { serverHello, fingerprint };
    ''')
    f["services/checkout/src/legacy.js"] = d('''
    // Legacy merchant portal compatibility (demo)
    const crypto = require("crypto");

    function encryptReceipt(key, iv, text) {
      const c = crypto.createCipheriv("des-ede3-cbc", key, iv);
      return Buffer.concat([c.update(text), c.final()]);
    }

    function signReceipt(privateKey, data) {
      return crypto.sign("sha1", Buffer.from(data), privateKey);
    }

    module.exports = { encryptReceipt, signReceipt };
    ''')
    f["services/checkout/src/forge-keys.js"] = d('''
    // Merchant onboarding key pair (demo)
    const forge = require("node-forge");

    function merchantKeys() {
      return forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 });
    }

    module.exports = { merchantKeys };
    ''')
    f["services/checkout/src/server.ts"] = d('''
    import express from "express";
    import { createHash } from "crypto";

    const app = express();
    app.get("/health", (_req, res) => res.json({ ok: true, build: createHash("md5").update("1.8.0").digest("hex") }));
    app.listen(8080);
    ''')
    f["services/fx/go.mod"] = "module meridian/fx\n\ngo 1.20\n\nrequire golang.org/x/crypto v0.14.0\n"
    f["services/fx/client.go"] = d('''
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
    ''')
    f["deploy/nginx/api.conf"] = d('''
    server {
        listen 443 ssl;
        server_name api.meridian-pay.example;

        ssl_certificate     /etc/nginx/certs/api.crt;
        ssl_certificate_key /etc/nginx/certs/api.key;
        ssl_protocols       TLSv1 TLSv1.1 TLSv1.2;
        ssl_ciphers         ECDHE-RSA-AES128-SHA:DES-CBC3-SHA:AES256-SHA;
        ssl_ecdh_curve      prime256v1;
        ssl_prefer_server_ciphers on;

        location / {
            proxy_pass http://api:8000;
        }
    }
    ''')
    f["deploy/haproxy/haproxy.cfg"] = d('''
    global
        ssl-default-bind-options ssl-min-ver TLSv1.0
        ssl-default-bind-ciphers ECDHE-RSA-AES256-SHA:DES-CBC3-SHA

    frontend checkout
        bind *:443 ssl crt /etc/haproxy/certs/checkout.pem
        default_backend checkout

    backend checkout
        server c1 10.20.0.11:8080
    ''')
    f["deploy/k8s/ingress.yaml"] = d('''
    apiVersion: networking.k8s.io/v1
    kind: Ingress
    metadata:
      name: checkout
      annotations:
        nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1.1 TLSv1.2"
        nginx.ingress.kubernetes.io/ssl-ciphers: "ECDHE-RSA-AES128-SHA:DES-CBC3-SHA"
    spec:
      tls:
        - hosts: [checkout.meridian-pay.example]
          secretName: checkout-tls
    ---
    apiVersion: cert-manager.io/v1
    kind: Certificate
    metadata:
      name: checkout-tls
    spec:
      secretName: checkout-tls
      privateKey:
        algorithm: RSA
        size: 2048
      dnsNames: [checkout.meridian-pay.example]
    ''')
    f["deploy/terraform/kms.tf"] = d('''
    resource "aws_kms_key" "jwt" {
      description              = "Merchant JWT signing"
      customer_master_key_spec = "RSA_2048"
      key_usage                = "SIGN_VERIFY"
    }

    resource "tls_private_key" "webhook_ca" {
      algorithm = "RSA"
      rsa_bits  = 2048
    }

    resource "aws_lb_listener" "api" {
      load_balancer_arn = aws_lb.public.arn
      port              = 443
      protocol          = "HTTPS"
      ssl_policy        = "ELBSecurityPolicy-TLS-1-0-2015-04"
      certificate_arn   = aws_acm_certificate.api.arn
    }
    ''')
    f["deploy/docker/Dockerfile"] = "FROM python:3.8-slim\nRUN apt-get update && apt-get install -y openssl=1.1.1n-0+deb11u5\nCOPY services/api /app\n"
    f["docs/security.md"] = "# Security notes (demo)\n\nWebhooks are signed with HMAC-SHA1. Merchant JWTs use RS256 with a 30 day lifetime.\n"
    f[".github/workflows/ci.yml"] = "name: ci\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: pip install -r services/api/requirements.txt\n"
    f["tests/test_tokens.py"] = "from services.api.app.tokens import issue_merchant_token\n\n\ndef test_token():\n    assert issue_merchant_token('m_1').count('.') == 2\n"

    # Certificates (generated, TEST ONLY)
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root = msc.cert(nm(org, "Meridian Demo Root CA"), nm(org, "Meridian Demo Root CA"), root_key.public_key(), root_key,
                    hashes.SHA256(), NOW - dt.timedelta(days=3000), 7300, ca=True)
    legacy_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    legacy = msc.cert(nm(org, "acquirer-link.meridian-pay.example"), nm(org, "Meridian Demo Root CA"), legacy_key.public_key(), root_key,
                      hashes.SHA1(), NOW - dt.timedelta(days=900), 1095)
    api_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    api = msc.cert(nm(org, "api.meridian-pay.example"), nm(org, "Meridian Demo Root CA"), api_key.public_key(), root_key,
                   hashes.SHA256(), NOW - dt.timedelta(days=400), 398)
    f["certs/root-ca.pem"] = pem(root)
    f["certs/acquirer-link.pem"] = pem(legacy)
    f["certs/api.crt"] = pem(api)
    f["certs/TEST-ONLY-api.key"] = key_pem(api_key)
    f["certs/README.md"] = f"{BANNER}\n\nGenerated by scripts/make_demo_samples.py for the Jade demo.\n"
    return f


# ---------------------------------------------------------------------------------------------- Kestrel Health

def kestrel() -> dict[str, str | bytes]:
    org = "Kestrel Health"
    f: dict[str, str | bytes] = {}
    f["README.md"] = d(f"""
    # Kestrel Health (fictional demo repository)

    {BANNER}

    Patient records for a fictional hospital group: a Java Spring records service, a C# billing and
    claims service, a document archive and Kubernetes deployment. Patient data must stay confidential for
    decades, so harvest-now-decrypt-later matters here more than anywhere. Planted problems:

    - RSA-OAEP key wrapping of record keys, RSA-2048 key generation
    - DSA signatures on discharge summaries, SHA1withRSA on lab results
    - 3DES (DESede) archive encryption, AES/ECB in an export job, MD5 de-duplication
    - a Java keystore and a PKCS#12 bundle with legacy encryption
    - a Kubernetes ingress on TLS 1.0 and 1.1, cert-manager RSA-2048 keys
    - an expired partner certificate and one close to expiry

    Every name, host and key here is invented. Do not deploy any of it.
    """)
    base = "services/records/src/main/java/org/kestrel/records"
    f["services/records/pom.xml"] = d('''
    <project>
      <modelVersion>4.0.0</modelVersion>
      <groupId>org.kestrel</groupId>
      <artifactId>records</artifactId>
      <version>3.2.0</version>
      <dependencies>
        <dependency>
          <groupId>org.bouncycastle</groupId>
          <artifactId>bcprov-jdk15on</artifactId>
          <version>1.64</version>
        </dependency>
        <dependency>
          <groupId>org.springframework.boot</groupId>
          <artifactId>spring-boot-starter-web</artifactId>
          <version>2.5.4</version>
        </dependency>
      </dependencies>
    </project>
    ''')
    f[f"{base}/crypto/RecordKeyWrapper.java"] = d('''
    package org.kestrel.records.crypto;

    import java.security.KeyPair;
    import java.security.KeyPairGenerator;
    import javax.crypto.Cipher;
    import javax.crypto.SecretKey;

    /** Wraps per-record AES keys with the records service RSA key (demo). */
    public class RecordKeyWrapper {
        private final KeyPair pair;

        public RecordKeyWrapper() throws Exception {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(2048);
            this.pair = kpg.generateKeyPair();
        }

        public byte[] wrap(SecretKey recordKey) throws Exception {
            Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-1AndMGF1Padding");
            c.init(Cipher.WRAP_MODE, pair.getPublic());
            return c.wrap(recordKey);
        }
    }
    ''')
    f[f"{base}/crypto/DischargeSigner.java"] = d('''
    package org.kestrel.records.crypto;

    import java.security.KeyPair;
    import java.security.KeyPairGenerator;
    import java.security.Signature;

    /** Signs discharge summaries (demo). */
    public class DischargeSigner {
        private final KeyPair pair;

        public DischargeSigner() throws Exception {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("DSA");
            kpg.initialize(1024);
            this.pair = kpg.generateKeyPair();
        }

        public byte[] sign(byte[] summary) throws Exception {
            Signature s = Signature.getInstance("SHA1withDSA");
            s.initSign(pair.getPrivate());
            s.update(summary);
            return s.sign();
        }
    }
    ''')
    f[f"{base}/crypto/LabResultVerifier.java"] = d('''
    package org.kestrel.records.crypto;

    import java.security.PublicKey;
    import java.security.Signature;

    /** Verifies lab results from the partner laboratory (demo). */
    public class LabResultVerifier {
        public boolean verify(PublicKey lab, byte[] body, byte[] sig) throws Exception {
            Signature s = Signature.getInstance("SHA1withRSA");
            s.initVerify(lab);
            s.update(body);
            return s.verify(sig);
        }
    }
    ''')
    f[f"{base}/archive/ArchiveCipher.java"] = d('''
    package org.kestrel.records.archive;

    import javax.crypto.Cipher;
    import javax.crypto.KeyGenerator;
    import javax.crypto.SecretKey;

    /** Encrypts records moved to the cold archive (demo). Kept for compatibility with the 2014 archive. */
    public class ArchiveCipher {
        public byte[] seal(byte[] record) throws Exception {
            SecretKey key = KeyGenerator.getInstance("DESede").generateKey();
            Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");
            c.init(Cipher.ENCRYPT_MODE, key);
            return c.doFinal(record);
        }
    }
    ''')
    f[f"{base}/export/ResearchExport.java"] = d('''
    package org.kestrel.records.export;

    import java.security.MessageDigest;
    import javax.crypto.Cipher;
    import javax.crypto.spec.SecretKeySpec;

    /** Pseudonymised export for the research partner (demo). */
    public class ResearchExport {
        public byte[] pseudonym(String nhsNumber) throws Exception {
            return MessageDigest.getInstance("MD5").digest(nhsNumber.getBytes());
        }

        public byte[] encrypt(byte[] key, byte[] rows) throws Exception {
            Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
            return c.doFinal(rows);
        }
    }
    ''')
    f[f"{base}/sync/PartnerKeyAgreement.java"] = d('''
    package org.kestrel.records.sync;

    import java.security.KeyPair;
    import java.security.KeyPairGenerator;
    import javax.crypto.KeyAgreement;

    /** Key agreement with regional hospitals for record sync (demo). */
    public class PartnerKeyAgreement {
        public byte[] agree(java.security.PublicKey peer) throws Exception {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(256);
            KeyPair ours = kpg.generateKeyPair();
            KeyAgreement ka = KeyAgreement.getInstance("ECDH");
            ka.init(ours.getPrivate());
            ka.doPhase(peer, true);
            return ka.generateSecret();
        }
    }
    ''')
    f["services/records/src/main/resources/application.yml"] = d('''
    server:
      port: 8443
      ssl:
        enabled: true
        key-store: classpath:keystore.jks
        key-store-password: changeit
        enabled-protocols: TLSv1.1,TLSv1.2
    ''')
    f["services/claims/Claims.csproj"] = d('''
    <Project Sdk="Microsoft.NET.Sdk.Web">
      <PropertyGroup><TargetFramework>net6.0</TargetFramework></PropertyGroup>
      <ItemGroup>
        <PackageReference Include="BouncyCastle.Cryptography" Version="2.2.1" />
        <PackageReference Include="System.Security.Cryptography.Pkcs" Version="6.0.1" />
      </ItemGroup>
    </Project>
    ''')
    f["services/claims/Crypto/ClaimSigner.cs"] = d('''
    using System.Security.Cryptography;

    namespace Kestrel.Claims.Crypto
    {
        // Signs insurer claim batches (demo).
        public class ClaimSigner
        {
            private readonly RSACryptoServiceProvider _rsa = new RSACryptoServiceProvider(2048);

            public byte[] Sign(byte[] batch)
            {
                using var sha = SHA1.Create();
                return _rsa.SignHash(sha.ComputeHash(batch), "SHA1");
            }
        }
    }
    ''')
    f["services/claims/Crypto/LegacyVault.cs"] = d('''
    using System.Security.Cryptography;

    namespace Kestrel.Claims.Crypto
    {
        // Encrypts claim attachments for the legacy insurer gateway (demo).
        public class LegacyVault
        {
            public byte[] Encrypt(byte[] key, byte[] iv, byte[] data)
            {
                using var des = TripleDES.Create();
                return des.CreateEncryptor(key, iv).TransformFinalBlock(data, 0, data.Length);
            }

            public byte[] Checksum(byte[] data)
            {
                using var md5 = MD5.Create();
                return md5.ComputeHash(data);
            }
        }
    }
    ''')
    f["services/claims/Net/InsurerClient.cs"] = d('''
    using System.Net;
    using System.Net.Security;
    using System.Security.Authentication;
    using System.Security.Cryptography;

    namespace Kestrel.Claims.Net
    {
        public static class InsurerClient
        {
            public static SslProtocols Protocols = SslProtocols.Tls | SslProtocols.Tls11 | SslProtocols.Tls12;

            public static ECDiffieHellman SessionKey() => ECDiffieHellman.Create();
            public static ECDsa BatchSigner() => ECDsa.Create();
        }
    }
    ''')
    f["deploy/k8s/ingress.yaml"] = d('''
    apiVersion: networking.k8s.io/v1
    kind: Ingress
    metadata:
      name: records
      annotations:
        nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1 TLSv1.1 TLSv1.2"
        nginx.ingress.kubernetes.io/ssl-ciphers: "ECDHE-RSA-AES128-SHA:DES-CBC3-SHA:AES128-SHA"
    spec:
      tls:
        - hosts: [records.kestrel-health.example]
          secretName: records-tls
    ---
    apiVersion: cert-manager.io/v1
    kind: Certificate
    metadata:
      name: records-tls
    spec:
      secretName: records-tls
      privateKey:
        algorithm: RSA
        size: 2048
      dnsNames: [records.kestrel-health.example]
    ''')
    f["deploy/apache/portal.conf"] = d('''
    <VirtualHost *:443>
        ServerName portal.kestrel-health.example
        SSLEngine on
        SSLProtocol all -SSLv3
        SSLCipherSuite HIGH:MEDIUM:3DES:!aNULL
        SSLCertificateFile /etc/ssl/certs/portal.pem
    </VirtualHost>
    ''')
    f["deploy/ansible/hl7-gateway.yml"] = d('''
    - hosts: hl7_gateways
      tasks:
        - name: Gateway private key
          community.crypto.openssl_privatekey:
            path: /etc/hl7/key.pem
            type: RSA
            size: 2048
        - name: Gateway CSR
          community.crypto.openssl_csr:
            path: /etc/hl7/req.csr
            privatekey_path: /etc/hl7/key.pem
            digest: sha1
    ''')
    f["deploy/ssh/sshd_config"] = d('''
    Port 22
    HostKey /etc/ssh/ssh_host_rsa_key
    HostKey /etc/ssh/ssh_host_dsa_key
    KexAlgorithms diffie-hellman-group1-sha1,diffie-hellman-group14-sha1
    Ciphers aes128-cbc,3des-cbc
    MACs hmac-sha1
    PasswordAuthentication no
    ''')
    f["tools/reindex.py"] = d('''
    """De-duplicate scanned letters before indexing (demo)."""
    import hashlib


    def letter_id(data: bytes) -> str:
        return hashlib.md5(data).hexdigest()
    ''')
    f["tools/requirements.txt"] = "cryptography==2.9.2\npycrypto==2.6.1\n"
    f["docs/architecture.md"] = "# Architecture (demo)\n\nRecords keys are wrapped with RSA-OAEP. The archive uses DESede for compatibility.\n"

    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root = msc.cert(nm(org, "Kestrel Demo Root CA"), nm(org, "Kestrel Demo Root CA"), root_key.public_key(), root_key,
                    hashes.SHA256(), NOW - dt.timedelta(days=4000), 9000, ca=True)
    lab_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    lab = msc.cert(nm(org, "lab-partner.kestrel-health.example"), nm(org, "Kestrel Demo Root CA"), lab_key.public_key(), root_key,
                   hashes.SHA1(), NOW - dt.timedelta(days=800), 730)  # expired
    portal_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    portal = msc.cert(nm(org, "portal.kestrel-health.example"), nm(org, "Kestrel Demo Root CA"), portal_key.public_key(), root_key,
                      hashes.SHA256(), NOW - dt.timedelta(days=380), 400)  # close to expiry
    dsa_key = dsa.generate_private_key(key_size=2048)
    dsa_cert = (x509.CertificateBuilder().subject_name(nm(org, "discharge-signing.kestrel-health.example"))
                .issuer_name(nm(org, "discharge-signing.kestrel-health.example")).public_key(dsa_key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(NOW - dt.timedelta(days=200))
                .not_valid_after(NOW + dt.timedelta(days=1600)).sign(dsa_key, hashes.SHA256()))
    f["certs/root-ca.der"] = root.public_bytes(serialization.Encoding.DER)
    f["certs/lab-partner.pem"] = pem(lab)
    f["certs/portal.pem"] = pem(portal)
    f["certs/discharge-signing.crt"] = pem(dsa_cert)
    enc = (serialization.PrivateFormat.PKCS12.encryption_builder().kdf_rounds(2048)
           .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC).hmac_hash(hashes.SHA1()).build(b"test-only"))
    f["certs/claims-gateway.p12"] = pkcs12.serialize_key_and_certificates(b"claims-gateway-TEST-ONLY", portal_key, portal, None, enc)
    f["services/records/src/main/resources/keystore.jks"] = msc.jks_bytes("changeit", [
        ("kestrel-root", root.public_bytes(serialization.Encoding.DER)), ("lab", lab.public_bytes(serialization.Encoding.DER))])
    f["certs/TEST-ONLY-portal.key"] = key_pem(portal_key)
    f["certs/README.md"] = f"{BANNER}\n\nGenerated by scripts/make_demo_samples.py for the Jade demo.\n"
    return f


# ---------------------------------------------------------------------------------------------- Atlas Grid

def atlas() -> dict[str, str | bytes]:
    org = "Atlas Grid"
    f: dict[str, str | bytes] = {}
    f["README.md"] = d(f"""
    # Atlas Grid (fictional demo repository)

    {BANNER}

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
    """)
    f["firmware/meter/CMakeLists.txt"] = "cmake_minimum_required(VERSION 3.16)\nproject(atlas_meter C)\nadd_executable(meter src/main.c src/secure_boot.c src/telemetry_tls.c)\n"
    f["firmware/meter/src/secure_boot.c"] = d('''
    /* Firmware image verification (demo). */
    #include <openssl/evp.h>
    #include <openssl/ec.h>
    #include <openssl/sha.h>
    #include "mbedtls/ecdsa.h"

    int verify_image(const unsigned char *img, size_t len, const unsigned char *sig, size_t sig_len) {
        EC_KEY *key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
        unsigned char digest[20];
        SHA_CTX ctx;
        SHA1_Init(&ctx);
        SHA1_Update(&ctx, img, len);
        SHA1_Final(digest, &ctx);
        /* mbedtls_ecdsa_read_signature with MBEDTLS_ECP_DP_SECP256R1 on the device build */
        return ECDSA_verify(0, digest, sizeof digest, sig, (int)sig_len, key);
    }
    ''')
    f["firmware/meter/src/telemetry_tls.c"] = d('''
    /* Telemetry uplink (demo). */
    #include <openssl/ssl.h>

    SSL_CTX *telemetry_ctx(void) {
        SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
        SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION);
        SSL_CTX_set1_groups_list(ctx, "P-256:X25519");
        return ctx;
    }
    ''')
    f["firmware/meter/src/bootstrap_keys.c"] = d('''
    /* Factory bootstrap key (demo). */
    #include <openssl/rsa.h>
    #include <openssl/bn.h>

    RSA *factory_key(void) {
        RSA *rsa = RSA_new();
        BIGNUM *e = BN_new();
        BN_set_word(e, RSA_F4);
        RSA_generate_key_ex(rsa, 1024, e, NULL);
        return rsa;
    }
    ''')
    f["firmware/meter/src/main.c"] = '#include <stdio.h>\n\nint main(void) {\n    puts("atlas meter (demo)");\n    return 0;\n}\n'
    f["firmware/meter/include/mbedtls_config.h"] = d('''
    /* mbedTLS profile for the meter (demo) */
    #define MBEDTLS_ECDSA_C
    #define MBEDTLS_ECDH_C
    #define MBEDTLS_ECP_DP_SECP256R1_ENABLED
    #define MBEDTLS_KEY_EXCHANGE_ECDHE_ECDSA_ENABLED
    #define MBEDTLS_DES_C
    #define MBEDTLS_SHA1_C
    ''')
    f["firmware/substation/src/dnp3_bridge.cpp"] = d('''
    // Legacy DNP3 secure-authentication bridge (demo).
    #include <openssl/evp.h>
    #include <openssl/dh.h>

    class Dnp3Bridge {
    public:
        bool wrapSessionKey(const unsigned char *key, unsigned char *out, int *outLen) {
            EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
            EVP_EncryptInit_ex(ctx, EVP_des_ede3_cbc(), nullptr, masterKey, iv);
            return EVP_EncryptUpdate(ctx, out, outLen, key, 16) == 1;
        }

        DH *legacyGroup() {
            DH *dh = DH_new();
            DH_generate_parameters_ex(dh, 1024, DH_GENERATOR_2, nullptr);
            return dh;
        }

        const EVP_MD *challengeDigest() { return EVP_sha1(); }

    private:
        unsigned char masterKey[24] = {0};
        unsigned char iv[8] = {0};
    };
    ''')
    f["firmware/substation/src/relay_auth.cpp"] = d('''
    // Protection relay command signing (demo).
    #include <openssl/evp.h>

    EVP_PKEY_CTX *relaySigner() {
        return EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
    }

    EVP_PKEY_CTX *relayKeyAgreement() {
        return EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
    }
    ''')
    f["firmware/substation/CMakeLists.txt"] = "cmake_minimum_required(VERSION 3.16)\nproject(atlas_substation CXX)\nfind_package(OpenSSL 1.1.1 REQUIRED)\n"
    f["gateway/go.mod"] = "module atlasgrid/gateway\n\ngo 1.21\n\nrequire golang.org/x/crypto v0.17.0\n"
    f["gateway/internal/uplink/tls.go"] = d('''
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
    ''')
    f["gateway/internal/pki/enrol.go"] = d('''
    package pki

    import (
    	"crypto/ecdsa"
    	"crypto/elliptic"
    	"crypto/rand"
    	"crypto/rsa"
    	"crypto/x509"
    )

    // Device enrolment keys (demo).
    func DeviceKey() (*ecdsa.PrivateKey, error) {
    	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
    }

    func HeadEndKey() (*rsa.PrivateKey, error) {
    	return rsa.GenerateKey(rand.Reader, 2048)
    }

    var LegacyMeterSig = x509.SHA1WithRSA
    ''')
    f["gateway/internal/telemetry/hash.go"] = d('''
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
    ''')
    f["gateway/cmd/gateway/main.go"] = 'package main\n\nimport "fmt"\n\nfunc main() { fmt.Println("atlas gateway (demo)") }\n'
    f["network/openvpn/site-to-site.conf"] = d('''
    port 1194
    proto udp
    dev tun
    ca ca.crt
    cert substation.crt
    dh dh1024.pem
    cipher BF-CBC
    auth SHA1
    tls-version-min 1.0
    ''')
    f["network/ipsec/ipsec.conf"] = d('''
    conn substation-north
        keyexchange=ikev1
        ike=3des-sha1-modp1024!
        esp=3des-sha1!
        authby=rsasig
        left=%defaultroute
        right=198.51.100.40
        auto=start
    ''')
    f["network/wireguard/wg-field.conf"] = d('''
    [Interface]
    Address = 10.60.0.1/24
    ListenPort = 51820
    PrivateKey = <TEST-ONLY-redacted>

    [Peer]
    PublicKey = Q2uYqW0tX1bq9hTq3m3lC3p0X6m2b1o0Yb2pDq7oV1M=
    AllowedIPs = 10.60.0.2/32
    ''')
    f["network/ssh/sshd_config"] = d('''
    Port 22
    HostKey /etc/ssh/ssh_host_rsa_key
    HostKey /etc/ssh/ssh_host_ecdsa_key
    KexAlgorithms diffie-hellman-group14-sha1,ecdh-sha2-nistp256
    Ciphers aes128-ctr,3des-cbc
    MACs hmac-sha1,hmac-md5
    PasswordAuthentication no
    ''')
    f["infra/terraform/main.tf"] = d('''
    resource "tls_private_key" "headend" {
      algorithm = "RSA"
      rsa_bits  = 2048
    }

    resource "tls_private_key" "device_ca" {
      algorithm   = "ECDSA"
      ecdsa_curve = "P256"
    }

    resource "aws_kms_key" "firmware_signing" {
      description              = "Firmware signing"
      customer_master_key_spec = "ECC_NIST_P256"
      key_usage                = "SIGN_VERIFY"
    }

    resource "aws_lb_listener" "telemetry" {
      load_balancer_arn = aws_lb.telemetry.arn
      port              = 443
      protocol          = "HTTPS"
      ssl_policy        = "ELBSecurityPolicy-2016-08"
      certificate_arn   = aws_acm_certificate.telemetry.arn
    }
    ''')
    f["tools/provision.py"] = d('''
    """Factory provisioning helper (demo)."""
    import hashlib
    import random

    from cryptography.hazmat.primitives.asymmetric import ec


    def device_serial() -> str:
        return "%032x" % random.getrandbits(128)


    def device_key():
        return ec.generate_private_key(ec.SECP256R1())


    def image_digest(data: bytes) -> str:
        return hashlib.sha1(data).hexdigest()
    ''')
    f["tools/requirements.txt"] = "cryptography==3.3.2\n"
    f["docs/threat-model.md"] = "# Threat model (demo)\n\nMeters are expected to stay in service for 15 years. Firmware is signed with ECDSA P-256.\n"

    root_key = ec.generate_private_key(ec.SECP256R1())
    root = msc.cert(nm(org, "Atlas Grid Device Root CA"), nm(org, "Atlas Grid Device Root CA"), root_key.public_key(), root_key,
                    hashes.SHA256(), NOW - dt.timedelta(days=1500), 10950, ca=True)
    meter_key = ec.generate_private_key(ec.SECP256R1())
    meter = msc.cert(nm(org, "meter-0001.atlas-grid.example"), nm(org, "Atlas Grid Device Root CA"), meter_key.public_key(), root_key,
                     hashes.SHA256(), NOW - dt.timedelta(days=100), 5475)
    head_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    head = msc.cert(nm(org, "headend-legacy.atlas-grid.example"), nm(org, "headend-legacy.atlas-grid.example"), head_key.public_key(),
                    head_key, hashes.SHA1(), NOW - dt.timedelta(days=2000), 1825)  # expired, SHA-1
    f["firmware/meter/certs/device-root-ca.pem"] = pem(root)
    f["firmware/meter/certs/meter-0001.crt"] = pem(meter)
    f["network/openvpn/headend-legacy.pem"] = pem(head)
    f["firmware/meter/certs/TEST-ONLY-meter-0001.key"] = key_pem(meter_key)
    f["firmware/meter/certs/README.md"] = f"{BANNER}\n\nGenerated by scripts/make_demo_samples.py for the Jade demo.\n"
    return f


def write(name: str, files: dict[str, str | bytes]) -> Path:
    root = OUT / name
    if root.exists():
        shutil.rmtree(root)
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content if isinstance(content, bytes) else content.encode())
    ZIPS.mkdir(parents=True, exist_ok=True)
    z = ZIPS / f"{name}.zip"
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(root.rglob("*")):
            if p.is_file():
                zf.write(p, f"{name}/{p.relative_to(root).as_posix()}")
    print(f"{name}: {len(files)} files, {z.stat().st_size} bytes zipped")
    return z


if __name__ == "__main__":
    write("meridian-payments", meridian())
    write("kestrel-health", kestrel())
    write("atlas-grid", atlas())

# Kestrel Health (fictional demo repository)

TEST ONLY - fictional demo material for Jade Console. Not a real secret. Protects nothing.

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

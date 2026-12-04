package com.northwind.billing;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

public class Signer {

    static {
        java.security.Security.addProvider(new BouncyCastleProvider());
    }

    public KeyPair invoiceKeys() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }

    public byte[] signInvoice(KeyPair keys, byte[] invoice) throws Exception {
        Signature sig = Signature.getInstance("SHA1withRSA");
        sig.initSign(keys.getPrivate());
        sig.update(invoice);
        return sig.sign();
    }

    public byte[] digest(byte[] data) throws Exception {
        return MessageDigest.getInstance("MD5").digest(data);
    }

    public byte[] encryptBatch(byte[] key, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("DESede/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "DESede"));
        return cipher.doFinal(data);
    }

    public KeyAgreement settlementAgreement() throws Exception {
        KeyPairGenerator ecKpg = KeyPairGenerator.getInstance("EC");
        ecKpg.initialize(256);
        return KeyAgreement.getInstance("ECDH");
    }
}

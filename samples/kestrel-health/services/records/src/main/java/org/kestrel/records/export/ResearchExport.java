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

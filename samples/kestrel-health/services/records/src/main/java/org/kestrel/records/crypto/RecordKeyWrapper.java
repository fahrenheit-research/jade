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

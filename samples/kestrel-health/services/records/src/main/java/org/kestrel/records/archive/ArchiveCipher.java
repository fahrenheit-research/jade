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

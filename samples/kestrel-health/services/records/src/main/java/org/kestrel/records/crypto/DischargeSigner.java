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

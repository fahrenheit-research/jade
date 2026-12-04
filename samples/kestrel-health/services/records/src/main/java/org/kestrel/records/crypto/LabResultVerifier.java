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

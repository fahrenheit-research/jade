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

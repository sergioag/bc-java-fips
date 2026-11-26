package org.bouncycastle.jsse.provider;

import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.spec.X509EncodedKeySpec;

import org.bouncycastle.asn1.x509.TBSCertificate;

class KeyUtil
{
    static PublicKey getPublicKey(X509Certificate cert)
    {
        PublicKey pubKey = cert.getPublicKey();

        // only happens for PQC certificates
        if (pubKey == null)
        {
            try
            {
                TBSCertificate tbsCertificate = TBSCertificate.getInstance(cert.getTBSCertificate());

                KeyFactory keyFact = KeyFactory.getInstance(tbsCertificate.getSubjectPublicKeyInfo().getAlgorithm().getAlgorithm().getId(), "BCPQC");

                return keyFact.generatePublic(new X509EncodedKeySpec(tbsCertificate.getSubjectPublicKeyInfo().getEncoded()));
            }
            catch (Exception e)
            {
                throw new IllegalStateException("unable to process PQC key: " + e.getMessage(), e);
            }
        }

        return pubKey;
    }
}

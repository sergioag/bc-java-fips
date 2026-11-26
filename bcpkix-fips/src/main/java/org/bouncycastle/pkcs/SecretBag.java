package org.bouncycastle.pkcs;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Object;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;

/**
 * RFC 7292 - SecretBag carrier for arbitrary secret values stored in a
 * PKCS#12 SafeBag of type {@code secretBag} ({@link PKCSObjectIdentifiers#secretBag}).
 * <pre>
 *   SecretBag ::= SEQUENCE {
 *       secretTypeId BAG-TYPE.&amp;id ({SecretTypes}),
 *       secretValue  [0] EXPLICIT BAG-TYPE.&amp;Type ({SecretTypes}{&#64;secretTypeId})
 *   }
 * </pre>
 * <p>
 * Ported locally into {@code org.bouncycastle.pkcs} - upstream lives in
 * {@code org.bouncycastle.asn1.pkcs} (core module), which this fork's frozen FIPS core jar
 * predates. {@code ASN1TaggedObject.getExplicitBaseObject()} is unavailable here, so the
 * explicit tag is unwrapped via {@code getObject()} instead; the 2-arg {@code DERSequence}
 * constructor is likewise unavailable, so the sequence is built via a vector.
 */
class SecretBag
    extends ASN1Object
{
    private ASN1ObjectIdentifier secretTypeId;
    private ASN1Encodable secretValue;

    private SecretBag(
        ASN1Sequence seq)
    {
        this.secretTypeId = ASN1ObjectIdentifier.getInstance(seq.getObjectAt(0));
        this.secretValue = ASN1TaggedObject.getInstance(seq.getObjectAt(1)).getObject();
    }

    public SecretBag(
        ASN1ObjectIdentifier secretTypeId,
        ASN1Encodable secretValue)
    {
        this.secretTypeId = secretTypeId;
        this.secretValue = secretValue;
    }

    public static SecretBag getInstance(Object o)
    {
        if (o instanceof SecretBag)
        {
            return (SecretBag)o;
        }
        else if (o != null)
        {
            return new SecretBag(ASN1Sequence.getInstance(o));
        }

        return null;
    }

    public ASN1ObjectIdentifier getSecretTypeId()
    {
        return secretTypeId;
    }

    public ASN1Encodable getSecretValue()
    {
        return secretValue;
    }

    public ASN1Primitive toASN1Primitive()
    {
        ASN1EncodableVector v = new ASN1EncodableVector();

        v.add(secretTypeId);
        v.add(new DERTaggedObject(0, secretValue));

        return new DERSequence(v);
    }
}

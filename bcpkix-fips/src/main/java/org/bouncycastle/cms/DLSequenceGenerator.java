package org.bouncycastle.cms;

import java.io.IOException;
import java.io.OutputStream;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.BERTags;

class DLSequenceGenerator
    extends DLGenerator
{
    private final ExactLengthOutputStream _body;

    public DLSequenceGenerator(OutputStream out, long bodyLength)
        throws IOException
    {
        super(out);
        writeDLHeader(BERTags.CONSTRUCTED | BERTags.SEQUENCE, bodyLength);
        _body = new ExactLengthOutputStream(out, bodyLength);
    }

    public DLSequenceGenerator(OutputStream out, int tagNo, boolean isExplicit, long bodyLength)
        throws IOException
    {
        super(out, tagNo, isExplicit);
        writeDLHeader(BERTags.CONSTRUCTED | BERTags.SEQUENCE, bodyLength);
        _body = new ExactLengthOutputStream(out, bodyLength);
    }

    public OutputStream getRawOutputStream()
    {
        return _body;
    }

    public void addObject(ASN1Encodable object) throws IOException
    {
        object.toASN1Primitive().encodeTo(_body, ASN1Encoding.DL);
    }

    public void close() throws IOException
    {
        _body.finish();
    }
}

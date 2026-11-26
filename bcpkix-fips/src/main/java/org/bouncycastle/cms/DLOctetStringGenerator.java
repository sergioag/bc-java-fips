package org.bouncycastle.cms;

import java.io.IOException;
import java.io.OutputStream;

import org.bouncycastle.asn1.BERTags;

class DLOctetStringGenerator
    extends DLGenerator
{
    private final ExactLengthOutputStream _octets;

    public DLOctetStringGenerator(OutputStream out, long octetCount)
        throws IOException
    {
        super(out);
        writeDLHeader(BERTags.OCTET_STRING, octetCount);
        _octets = new ExactLengthOutputStream(out, octetCount);
    }

    public DLOctetStringGenerator(OutputStream out, int tagNo, boolean isExplicit, long octetCount)
        throws IOException
    {
        super(out, tagNo, isExplicit);
        writeDLHeader(BERTags.OCTET_STRING, octetCount);
        _octets = new ExactLengthOutputStream(out, octetCount);
    }

    public OutputStream getOctetOutputStream()
    {
        return _octets;
    }

    public void close() throws IOException
    {
        _octets.finish();
    }
}

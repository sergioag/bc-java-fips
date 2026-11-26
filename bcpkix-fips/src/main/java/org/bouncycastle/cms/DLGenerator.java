package org.bouncycastle.cms;

import java.io.IOException;
import java.io.OutputStream;

import org.bouncycastle.asn1.BERTags;

/**
 * Definite-length ASN.1 streaming generator base class.
 * <p>
 * Ported locally into {@code org.bouncycastle.cms} from upstream bc-java's
 * {@code org.bouncycastle.asn1.DLGenerator} (core module) - this fork's frozen FIPS core jar
 * predates it, and predates the {@code ASN1Generator}/{@code BERGenerator} support this class
 * relies on (in particular the package-private {@code inheritConstructedFlag} helper and a
 * high-tag-number-capable {@code ASN1OutputStream.writeIdentifier}, neither of which exist in
 * this fork's core jar). Self-contained rather than extending
 * {@code org.bouncycastle.asn1.ASN1Generator} for that reason. {@code BERTags.TAGGED} is used
 * in place of upstream's {@code BERTags.CONTEXT_SPECIFIC} - the two are numerically identical
 * in this fork's ASN.1 layer, which never introduced the {@code CONTEXT_SPECIFIC} name.
 */
abstract class DLGenerator
{
    protected final OutputStream _out;
    private boolean _tagged = false;
    private boolean _isExplicit;
    private int _tagNo;

    protected DLGenerator(OutputStream out)
    {
        _out = out;
    }

    protected DLGenerator(OutputStream out, int tagNo, boolean isExplicit)
    {
        _out = out;
        _tagged = true;
        _isExplicit = isExplicit;
        _tagNo = tagNo;
    }

    public OutputStream getRawOutputStream()
    {
        return _out;
    }

    public static int getLengthOctetCount(long bodyLength)
    {
        if (bodyLength < 0)
        {
            throw new IllegalArgumentException("bodyLength cannot be negative");
        }
        if (bodyLength < 0x80)
        {
            return 1;
        }
        int count = 1;
        long l = bodyLength;
        while (l != 0)
        {
            count++;
            l >>>= 8;
        }
        return count;
    }

    public static long getDLEncodingLength(long bodyLength)
    {
        return 1 + getLengthOctetCount(bodyLength) + bodyLength;
    }

    static void writeLength(OutputStream out, long bodyLength)
        throws IOException
    {
        if (bodyLength < 0)
        {
            throw new IllegalArgumentException("bodyLength cannot be negative");
        }
        if (bodyLength < 0x80)
        {
            out.write((int)bodyLength);
            return;
        }
        int octets = 0;
        long l = bodyLength;
        while (l != 0)
        {
            octets++;
            l >>>= 8;
        }
        out.write(0x80 | octets);
        for (int i = (octets - 1) * 8; i >= 0; i -= 8)
        {
            out.write((int)(bodyLength >>> i));
        }
    }

    /**
     * Write an identifier octet sequence per X.690 8.1.2, including the high-tag-number form
     * (8.1.2.4) for tag numbers &gt;= 31. A local reimplementation since this fork's
     * {@code ASN1OutputStream} has no equivalent public/package entry point.
     */
    private static void writeIdentifier(OutputStream out, int flags, int tagNo)
        throws IOException
    {
        if (tagNo < 31)
        {
            out.write(flags | tagNo);
        }
        else
        {
            out.write(flags | 0x1f);
            if (tagNo < 128)
            {
                out.write(tagNo);
            }
            else
            {
                byte[] stack = new byte[5];
                int pos = stack.length;

                stack[--pos] = (byte)(tagNo & 0x7F);
                do
                {
                    tagNo >>>= 7;
                    stack[--pos] = (byte)((tagNo & 0x7F) | 0x80);
                }
                while (tagNo > 127);

                out.write(stack, pos, stack.length - pos);
            }
        }
    }

    private void writeHdr(int tag, long bodyLength)
        throws IOException
    {
        _out.write(tag);
        writeLength(_out, bodyLength);
    }

    private void writeHdr(int flags, int tagNo, long bodyLength)
        throws IOException
    {
        writeIdentifier(_out, flags, tagNo);
        writeLength(_out, bodyLength);
    }

    private static int inheritConstructedFlag(int intoTag, int fromTag)
    {
        if ((fromTag & BERTags.CONSTRUCTED) != 0)
        {
            return intoTag | BERTags.CONSTRUCTED;
        }
        else
        {
            return intoTag & ~BERTags.CONSTRUCTED;
        }
    }

    protected void writeDLHeader(int tag, long bodyLength)
        throws IOException
    {
        if (!_tagged)
        {
            writeHdr(tag, bodyLength);
        }
        else if (_isExplicit)
        {
            if (_tagNo > 30)
            {
                throw new IOException("explicit tag numbers > 30 not supported by DL generators");
            }
            writeHdr(BERTags.TAGGED | BERTags.CONSTRUCTED, _tagNo, getDLEncodingLength(bodyLength));
            writeHdr(tag, bodyLength);
        }
        else
        {
            writeHdr(inheritConstructedFlag(BERTags.TAGGED, tag), _tagNo, bodyLength);
        }
    }

    static class ExactLengthOutputStream
        extends OutputStream
    {
        private final OutputStream _target;
        private final long _limit;
        private long _written = 0;

        ExactLengthOutputStream(OutputStream target, long limit)
        {
            _target = target;
            _limit = limit;
        }

        public void write(int b) throws IOException
        {
            checkSpace(1);
            _target.write(b);
            _written++;
        }

        public void write(byte[] buf, int off, int len) throws IOException
        {
            checkSpace(len);
            _target.write(buf, off, len);
            _written += len;
        }

        public void flush() throws IOException
        {
            _target.flush();
        }

        private void checkSpace(int len) throws IOException
        {
            if (_written + len > _limit)
            {
                throw new IOException("attempt to write more than the declared " + _limit + " octets");
            }
        }

        long getWritten()
        {
            return _written;
        }

        void finish() throws IOException
        {
            if (_written != _limit)
            {
                throw new IOException("fewer octets written (" + _written + ") than the declared " + _limit);
            }
        }
    }
}

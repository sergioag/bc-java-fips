package org.bouncycastle.operator;

import java.io.IOException;

public class OperatorStreamException
    extends IOException
{
    private static final long serialVersionUID = 1L;

    public OperatorStreamException(String msg, Throwable cause)
    {
        super(msg);
        if (cause != null)
        {
            initCause(cause);
        }
    }
}

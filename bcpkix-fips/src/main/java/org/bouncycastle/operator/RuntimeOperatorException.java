package org.bouncycastle.operator;

public class RuntimeOperatorException
    extends RuntimeException
{
    private static final long serialVersionUID = 1L;

    public RuntimeOperatorException(String msg)
    {
        super(msg);
    }

    public RuntimeOperatorException(String msg, Throwable cause)
    {
        super(msg, cause);
    }
}

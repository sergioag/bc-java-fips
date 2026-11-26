package org.bouncycastle.operator;

public class OperatorException
    extends Exception
{
    private static final long serialVersionUID = 1L;

    public OperatorException(String msg, Throwable cause)
    {
        super(msg, cause);
    }

    public OperatorException(String msg)
    {
        super(msg);
    }
}

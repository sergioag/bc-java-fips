package org.bouncycastle.operator;

public class OperatorCreationException
    extends OperatorException
{
    private static final long serialVersionUID = 1L;

    public OperatorCreationException(String msg, Throwable cause)
    {
        super(msg, cause);
    }

    public OperatorCreationException(String msg)
    {
        super(msg);
    }
}

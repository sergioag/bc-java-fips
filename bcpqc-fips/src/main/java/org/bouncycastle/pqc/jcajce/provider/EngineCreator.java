package org.bouncycastle.pqc.jcajce.provider;

import java.security.NoSuchAlgorithmException;

public interface EngineCreator
{
    Object createInstance(Object constructorParameter)
        throws NoSuchAlgorithmException;
}

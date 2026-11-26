package org.bouncycastle.pqc.jcajce.interfaces;

import java.security.Key;

import org.bouncycastle.pqc.jcajce.spec.MLDSAParameterSpec;

public interface MLDSAKey
    extends Key
{
    /**
     * Return the parameters for this key.
     *
     * @return a MLDSAParameterSpec
     */
    MLDSAParameterSpec getParameterSpec();
}

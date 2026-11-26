package org.bouncycastle.pqc.jcajce.interfaces;

import java.security.Key;

import org.bouncycastle.pqc.jcajce.spec.SLHDSAParameterSpec;

public interface SLHDSAKey
    extends Key
{
    /**
     * Return the parameters for this key.
     *
     * @return a SLHDSAParameterSpec
     */
    SLHDSAParameterSpec getParameterSpec();
}

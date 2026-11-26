package org.bouncycastle.pqc.jcajce.provider.mlkem;

import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider;
import org.bouncycastle.pqc.jcajce.provider.mlkem.BCMLKEMPrivateKey;
import org.bouncycastle.pqc.jcajce.provider.mlkem.BCMLKEMPublicKey;
import org.bouncycastle.pqc.jcajce.spec.KTSParameterSpec;

import javax.crypto.KEMSpi;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;

public class MLKEMSpi
    implements KEMSpi
{
    BouncyCastlePQCProvider provider;

    public MLKEMSpi(BouncyCastlePQCProvider provider)
    {
        this.provider = provider;
    }
    
    @Override
    public EncapsulatorSpi engineNewEncapsulator(PublicKey publicKey, AlgorithmParameterSpec spec, SecureRandom secureRandom)
            throws InvalidAlgorithmParameterException, InvalidKeyException
    {
        if (!(publicKey instanceof BCMLKEMPublicKey))
        {
            throw new InvalidKeyException("unsupported key");
        }
        if (spec == null)
        {
            // Do not wrap key, no KDF
            spec = new KTSParameterSpec.Builder("Generic", 256).withNoKdf().build();
        }
        if (!(spec instanceof KTSParameterSpec))
        {
            throw new InvalidAlgorithmParameterException("MLKEM can only accept KTSParameterSpec");
        }
        if (secureRandom == null)
        {
            secureRandom = new SecureRandom();
        }
        return new MLKEMEncapsulatorSpi((BCMLKEMPublicKey) publicKey, (KTSParameterSpec) spec, secureRandom);
    }

    @Override
    public DecapsulatorSpi engineNewDecapsulator(PrivateKey privateKey, AlgorithmParameterSpec spec)
            throws InvalidAlgorithmParameterException, InvalidKeyException
    {
        if (!(privateKey instanceof BCMLKEMPrivateKey))
        {
            throw new InvalidKeyException("unsupported key");
        }
        if (spec == null)
        {
            // Do not unwrap key, no KDF
            spec = new KTSParameterSpec.Builder("Generic", 256).withNoKdf().build();
        }
        if (!(spec instanceof KTSParameterSpec))
        {
            throw new InvalidAlgorithmParameterException("MLKEM can only accept KTSParameterSpec");
        }
        return new MLKEMDecapsulatorSpi((BCMLKEMPrivateKey) privateKey, (KTSParameterSpec) spec);
    }

    public static class MLKEM512
        extends MLKEMSpi
    {
        public MLKEM512(BouncyCastlePQCProvider provider)
        {
            super(provider);
        }
    }

    public static class MLKEM768
        extends MLKEMSpi
    {
        public MLKEM768(BouncyCastlePQCProvider provider)
        {
            super(provider);
        }
    }

    public static class MLKEM1024
        extends MLKEMSpi
    {
        public MLKEM1024(BouncyCastlePQCProvider provider)
        {
            super(provider);
        }
    }
}

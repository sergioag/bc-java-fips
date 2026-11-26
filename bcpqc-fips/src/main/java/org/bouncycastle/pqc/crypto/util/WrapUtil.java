package org.bouncycastle.pqc.crypto.util;

import java.security.InvalidKeyException;

import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.pqc.crypto.KeyParameter;
import org.bouncycastle.pqc.crypto.Wrapper;
//import org.bouncycastle.pqc.crypto.engines.ARIAEngine;
//import org.bouncycastle.pqc.crypto.engines.CamelliaEngine;
//import org.bouncycastle.pqc.crypto.engines.SEEDEngine;
import org.bouncycastle.pqc.jcajce.spec.KTSParameterSpec;
import org.bouncycastle.util.Arrays;

public class WrapUtil
{
    public static Wrapper getKeyWrapper(KTSParameterSpec ktsParameterSpec, byte[] secret)
        throws InvalidKeyException
    {
        Wrapper kWrap = getWrapper(ktsParameterSpec.getKeyAlgorithmName());

        AlgorithmIdentifier kdfAlgorithm = ktsParameterSpec.getKdfAlgorithm();
        if (kdfAlgorithm == null)
        {
            kWrap.init(true, new KeyParameter(Arrays.copyOfRange(secret, 0, kekLength(ktsParameterSpec, secret))));
        }
        else
        {
            kWrap.init(true, new KeyParameter(makeKeyBytes(ktsParameterSpec, secret)));
        }

        return kWrap;
    }

    public static Wrapper getKeyUnwrapper(KTSParameterSpec ktsParameterSpec, byte[] secret)
        throws InvalidKeyException
    {
        Wrapper kWrap = getWrapper(ktsParameterSpec.getKeyAlgorithmName());

        AlgorithmIdentifier kdfAlgorithm = ktsParameterSpec.getKdfAlgorithm();
        if (kdfAlgorithm == null)
        {
            kWrap.init(false, new KeyParameter(secret, 0, kekLength(ktsParameterSpec, secret)));
        }
        else
        {
            kWrap.init(false, new KeyParameter(makeKeyBytes(ktsParameterSpec, secret)));
        }

        return kWrap;
    }

    public static Wrapper getWrapper(String keyAlgorithmName)
    {
        Wrapper kWrap;
           
        if (keyAlgorithmName.equalsIgnoreCase("AESWRAP") || keyAlgorithmName.equalsIgnoreCase("AES"))
        {
            kWrap = new RFC3394WrapEngine(AESEngine.newInstance());
        }
//        else if (keyAlgorithmName.equalsIgnoreCase("ARIA"))
//        {
//            kWrap = new RFC3394WrapEngine(new ARIAEngine());
//        }
//        else if (keyAlgorithmName.equalsIgnoreCase("Camellia"))
//        {
//            kWrap = new RFC3394WrapEngine(new CamelliaEngine());
//        }
//        else if (keyAlgorithmName.equalsIgnoreCase("SEED"))
//        {
//            kWrap = new RFC3394WrapEngine(new SEEDEngine());
//        }
        else if (keyAlgorithmName.equalsIgnoreCase("AES-KWP"))
        {
            kWrap = new RFC5649WrapEngine(new AESEngine());
        }
//        else if (keyAlgorithmName.equalsIgnoreCase("Camellia-KWP"))
//        {
//            kWrap = new RFC5649WrapEngine(new CamelliaEngine());
//        }
//        else if (keyAlgorithmName.equalsIgnoreCase("ARIA-KWP"))
//        {
//            kWrap = new RFC5649WrapEngine(new ARIAEngine());
//        }
        else
        {
            throw new UnsupportedOperationException("unknown key algorithm: " + keyAlgorithmName);
        }
        return kWrap;
    }

    public static byte[] trimSecret(String algName, byte[] secret)
    {
        if (algName.equals("SEED"))
        {
            return Arrays.copyOfRange(secret, 0, 16);
        }
        
        return secret;
    }

    private static int kekLength(KTSParameterSpec ktsSpec, byte[] secret)
    {
        return Math.min((ktsSpec.getKeySize() + 7) / 8, secret.length);
    }

    private static byte[] makeKeyBytes(KTSParameterSpec ktsSpec, byte[] secret)
        throws InvalidKeyException
    {
        try
        {
            return KdfUtil.makeKeyBytes(ktsSpec.getKdfAlgorithm(), secret, ktsSpec.getOtherInfo(), ktsSpec.getKeySize());
        }
        catch (IllegalArgumentException e)
        {
            throw new InvalidKeyException(e.getMessage());
        }
    }
}

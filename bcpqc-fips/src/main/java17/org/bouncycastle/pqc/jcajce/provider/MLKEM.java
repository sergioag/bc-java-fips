package org.bouncycastle.pqc.jcajce.provider;

import java.security.NoSuchAlgorithmException;

import org.bouncycastle.pqc.jcajce.provider.mlkem.MLKEMCipherSpi;
import org.bouncycastle.pqc.jcajce.provider.mlkem.MLKEMKeyGeneratorSpi;
import org.bouncycastle.pqc.jcajce.provider.mlkem.MLKEMKeyPairGeneratorSpi;
import org.bouncycastle.pqc.jcajce.provider.mlkem.MLKEMKeyFactorySpi;
import org.bouncycastle.pqc.jcajce.provider.mlkem.MLKEMSpi;
import org.bouncycastle.pqc.jcajce.provider.util.AsymmetricAlgorithmProvider;
import org.bouncycastle.pqc.jcajce.provider.util.AsymmetricKeyInfoConverter;

public class MLKEM
{
    private static final String PREFIX = "org.bouncycastle.pqc.jcajce.provider" + ".mlkem.";

    public static class Mappings
        extends AsymmetricAlgorithmProvider
    {
        public Mappings()
        {
        }

        public void configure(BouncyCastlePQCProvider provider)
        {
            provider.addAlgorithmImplementation("KeyFactory.ML-KEM", PREFIX + "MLKEMKeyFactorySpi", new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new MLKEMKeyFactorySpi();
                }
            });
            provider.addAlgorithm("Alg.Alias.KeyFactory.MLKEM", "ML-KEM");

            addKeyFactoryAlgorithm(provider, "ML-KEM-512", PREFIX + "MLKEMKeyFactorySpi$MLKEM512", NISTObjectIdentifiers.id_alg_ml_kem_512, new MLKEMKeyFactorySpi.MLKEM512());
            addKeyFactoryAlgorithm(provider, "ML-KEM-768", PREFIX + "MLKEMKeyFactorySpi$MLKEM768", NISTObjectIdentifiers.id_alg_ml_kem_768, new MLKEMKeyFactorySpi.MLKEM768());
            addKeyFactoryAlgorithm(provider, "ML-KEM-1024", PREFIX + "MLKEMKeyFactorySpi$MLKEM1024", NISTObjectIdentifiers.id_alg_ml_kem_1024, new MLKEMKeyFactorySpi.MLKEM1024());

            provider.addAlgorithmImplementation("KeyPairGenerator.ML-KEM", PREFIX + "MLKEMKeyPairGeneratorSpi", new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new MLKEMKeyPairGeneratorSpi();
                }
            });
            provider.addAlgorithm("Alg.Alias.KeyPairGenerator.MLKEM", "ML-KEM");

            addKeyPairGeneratorAlgorithm(provider, "ML-KEM-512", PREFIX + "MLKEMKeyPairGeneratorSpi$MLKEM512", NISTObjectIdentifiers.id_alg_ml_kem_512, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new MLKEMKeyPairGeneratorSpi.MLKEM512(provider.getDefaultSecureRandom());
                }
            });

            addKeyPairGeneratorAlgorithm(provider, "ML-KEM-768", PREFIX + "MLKEMKeyPairGeneratorSpi$MLKEM768", NISTObjectIdentifiers.id_alg_ml_kem_768, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new MLKEMKeyPairGeneratorSpi.MLKEM768(provider.getDefaultSecureRandom());
                }
            });

            addKeyPairGeneratorAlgorithm(provider, "ML-KEM-1024", PREFIX + "MLKEMKeyPairGeneratorSpi$MLKEM1024", NISTObjectIdentifiers.id_alg_ml_kem_1024, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new MLKEMKeyPairGeneratorSpi.MLKEM1024(provider.getDefaultSecureRandom());
                }
            });

            provider.addAlgorithmImplementation("KeyGenerator.ML-KEM", PREFIX + "MLKEMKeyGeneratorSpi", new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new MLKEMKeyGeneratorSpi();
                }
            });

            addKeyGeneratorAlgorithm(provider, "ML-KEM-512", PREFIX + "MLKEMKeyGeneratorSpi$MLKEM512", NISTObjectIdentifiers.id_alg_ml_kem_512, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new MLKEMKeyGeneratorSpi.MLKEM512();
                }
            });
            addKeyGeneratorAlgorithm(provider, "ML-KEM-768", PREFIX + "MLKEMKeyGeneratorSpi$MLKEM768", NISTObjectIdentifiers.id_alg_ml_kem_768, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new MLKEMKeyGeneratorSpi.MLKEM768();
                }
            });
            addKeyGeneratorAlgorithm(provider, "ML-KEM-1024", PREFIX + "MLKEMKeyGeneratorSpi$MLKEM1024", NISTObjectIdentifiers.id_alg_ml_kem_1024, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new MLKEMKeyGeneratorSpi.MLKEM1024();
                }
            });

            AsymmetricKeyInfoConverter keyFact = new MLKEMKeyFactorySpi();

            provider.addAlgorithmImplementation("Cipher.ML-KEM", PREFIX + "MLKEMCipherSpi$Base", new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new MLKEMCipherSpi.Base();
                }
            });
            provider.addAlgorithm("Alg.Alias.Cipher.MLKEM", "ML-KEM");

            addCipherAlgorithm(provider, "ML-KEM-512", PREFIX + "MLKEMCipherSpi$MLKEM512", NISTObjectIdentifiers.id_alg_ml_kem_512, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new MLKEMCipherSpi.MLKEM512();
                }
            });
            addCipherAlgorithm(provider, "ML-KEM-768", PREFIX + "MLKEMCipherSpi$MLKEM768", NISTObjectIdentifiers.id_alg_ml_kem_768, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new MLKEMCipherSpi.MLKEM768();
                }
            });
            addCipherAlgorithm(provider, "ML-KEM-1024", PREFIX + "MLKEMCipherSpi$MLKEM1024", NISTObjectIdentifiers.id_alg_ml_kem_1024, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new MLKEMCipherSpi.MLKEM1024();
                }
            });

            provider.addKeyInfoConverter(NISTObjectIdentifiers.id_alg_ml_kem_512, keyFact);
            provider.addKeyInfoConverter(NISTObjectIdentifiers.id_alg_ml_kem_768, keyFact);
            provider.addKeyInfoConverter(NISTObjectIdentifiers.id_alg_ml_kem_1024, keyFact);

            provider.addAlgorithmImplementation("KEM.ML-KEM", PREFIX + "MLKEMSpi", new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new MLKEMSpi(provider);
                }
            });

            provider.addAlgorithmImplementation("KEM.ML-KEM-512", PREFIX + "MLKEMSpi$MLKEM512", new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new MLKEMSpi.MLKEM512(provider);
                }
            });
            provider.addAlias("KEM", "ML-KEM-512", NISTObjectIdentifiers.id_alg_ml_kem_512.getId(), "MLKEM512");

            provider.addAlgorithmImplementation("KEM.ML-KEM-768", PREFIX + "MLKEMSpi$MLKEM768", new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new MLKEMSpi.MLKEM768(provider);
                }
            });
            provider.addAlias("KEM", "ML-KEM-768", NISTObjectIdentifiers.id_alg_ml_kem_768.getId(), "MLKEM768");

            provider.addAlgorithmImplementation("KEM.ML-KEM-1024", PREFIX + "MLKEMSpi$MLKEM1024", new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new MLKEMSpi.MLKEM1024(provider);
                }
            });
            provider.addAlias("KEM", "ML-KEM-1024", NISTObjectIdentifiers.id_alg_ml_kem_1024.getId(), "MLKEM1024");
        }
    }
}

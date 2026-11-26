package org.bouncycastle.pqc.jcajce.provider;

import java.security.NoSuchAlgorithmException;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.pqc.jcajce.provider.mldsa.HashSignatureSpi;
import org.bouncycastle.pqc.jcajce.provider.mldsa.MLDSAKeyFactorySpi;
import org.bouncycastle.pqc.jcajce.provider.mldsa.MLDSAKeyPairGeneratorSpi;
import org.bouncycastle.pqc.jcajce.provider.mldsa.SignatureSpi;
import org.bouncycastle.pqc.jcajce.provider.util.AsymmetricAlgorithmProvider;
import org.bouncycastle.pqc.jcajce.provider.util.AsymmetricKeyInfoConverter;

public class MLDSA
{
    private static final String PREFIX = "org.bouncycastle.pqc.jcajce.provider" + ".mldsa.";

    public static class Mappings
        extends AsymmetricAlgorithmProvider
    {
        public Mappings()
        {
        }

        public void configure(BouncyCastlePQCProvider provider)
        {
            provider.addAlgorithmImplementation("KeyFactory.ML-DSA", PREFIX + "MLDSAKeyFactorySpi$Pure", new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new MLDSAKeyFactorySpi.Pure();
                }
            });
            provider.addAlgorithmImplementation("KeyPairGenerator.ML-DSA", PREFIX + "MLDSAKeyPairGeneratorSpi$Pure", new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new MLDSAKeyPairGeneratorSpi.Pure(provider.getDefaultSecureRandom());
                }
            });
            provider.addAlgorithm("Alg.Alias.KeyFactory.MLDSA", "ML-DSA");
            provider.addAlgorithm("Alg.Alias.KeyPairGenerator.MLDSA", "ML-DSA");
            provider.addAlgorithmImplementation("KeyFactory.HASH-ML-DSA", PREFIX + "MLDSAKeyFactorySpi$Hash", new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new MLDSAKeyFactorySpi.Hash();
                }
            });
            provider.addAlgorithmImplementation("KeyPairGenerator.HASH-ML-DSA", PREFIX + "MLDSAKeyPairGeneratorSpi$Hash", new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new MLDSAKeyPairGeneratorSpi.Hash(provider.getDefaultSecureRandom());
                }
            });
            provider.addAlgorithm("Alg.Alias.KeyFactory.SHA512WITHMLDSA", "HASH-ML-DSA");
            provider.addAlgorithm("Alg.Alias.KeyPairGenerator.SHA512WITHMLDSA", "HASH-ML-DSA");

            addKeyFactoryAlgorithm(provider, "ML-DSA-44", PREFIX + "MLDSAKeyFactorySpi$MLDSA44", NISTObjectIdentifiers.id_ml_dsa_44, new MLDSAKeyFactorySpi.MLDSA44());
            addKeyFactoryAlgorithm(provider, "ML-DSA-65", PREFIX + "MLDSAKeyFactorySpi$MLDSA65", NISTObjectIdentifiers.id_ml_dsa_65, new MLDSAKeyFactorySpi.MLDSA65());
            addKeyFactoryAlgorithm(provider, "ML-DSA-87", PREFIX + "MLDSAKeyFactorySpi$MLDSA87", NISTObjectIdentifiers.id_ml_dsa_87, new MLDSAKeyFactorySpi.MLDSA87());
            addKeyFactoryAlgorithm(provider, "ML-DSA-44-WITH-SHA512", PREFIX + "MLDSAKeyFactorySpi$HashMLDSA44", NISTObjectIdentifiers.id_hash_ml_dsa_44_with_sha512, new MLDSAKeyFactorySpi.HashMLDSA44());
            addKeyFactoryAlgorithm(provider, "ML-DSA-65-WITH-SHA512", PREFIX + "MLDSAKeyFactorySpi$HashMLDSA65", NISTObjectIdentifiers.id_hash_ml_dsa_65_with_sha512, new MLDSAKeyFactorySpi.HashMLDSA65());
            addKeyFactoryAlgorithm(provider, "ML-DSA-87-WITH-SHA512", PREFIX + "MLDSAKeyFactorySpi$HashMLDSA87", NISTObjectIdentifiers.id_hash_ml_dsa_87_with_sha512, new MLDSAKeyFactorySpi.HashMLDSA87());

            addKeyPairGeneratorAlgorithm(provider, "ML-DSA-44", PREFIX + "MLDSAKeyPairGeneratorSpi$MLDSA44", NISTObjectIdentifiers.id_ml_dsa_44, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new MLDSAKeyPairGeneratorSpi.MLDSA44(provider.getDefaultSecureRandom());
                }
            });
            addKeyPairGeneratorAlgorithm(provider, "ML-DSA-65", PREFIX + "MLDSAKeyPairGeneratorSpi$MLDSA65", NISTObjectIdentifiers.id_ml_dsa_65, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new MLDSAKeyPairGeneratorSpi.MLDSA65(provider.getDefaultSecureRandom());
                }
            });
            addKeyPairGeneratorAlgorithm(provider, "ML-DSA-87", PREFIX + "MLDSAKeyPairGeneratorSpi$MLDSA87", NISTObjectIdentifiers.id_ml_dsa_87, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new MLDSAKeyPairGeneratorSpi.MLDSA87(provider.getDefaultSecureRandom());
                }
            });
            addKeyPairGeneratorAlgorithm(provider, "ML-DSA-44-WITH-SHA512", PREFIX + "MLDSAKeyPairGeneratorSpi$MLDSA44withSHA512", NISTObjectIdentifiers.id_hash_ml_dsa_44_with_sha512, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new MLDSAKeyPairGeneratorSpi.MLDSA44withSHA512(provider.getDefaultSecureRandom());
                }
            });
            addKeyPairGeneratorAlgorithm(provider, "ML-DSA-65-WITH-SHA512", PREFIX + "MLDSAKeyPairGeneratorSpi$MLDSA65withSHA512", NISTObjectIdentifiers.id_hash_ml_dsa_65_with_sha512, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new MLDSAKeyPairGeneratorSpi.MLDSA65withSHA512(provider.getDefaultSecureRandom());
                }
            });
            addKeyPairGeneratorAlgorithm(provider, "ML-DSA-87-WITH-SHA512", PREFIX + "MLDSAKeyPairGeneratorSpi$MLDSA87withSHA512", NISTObjectIdentifiers.id_hash_ml_dsa_87_with_sha512, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new MLDSAKeyPairGeneratorSpi.MLDSA87withSHA512(provider.getDefaultSecureRandom());
                }
            });

            addSignatureAlgorithm(provider, "ML-DSA", PREFIX + "SignatureSpi$MLDSA", (ASN1ObjectIdentifier)null, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new SignatureSpi.MLDSA();
                }
            });
            addSignatureAlgorithm(provider, "ML-DSA-44", PREFIX + "SignatureSpi$MLDSA44", NISTObjectIdentifiers.id_ml_dsa_44, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new SignatureSpi.MLDSA44();
                }
            });
            addSignatureAlgorithm(provider, "ML-DSA-65", PREFIX + "SignatureSpi$MLDSA65", NISTObjectIdentifiers.id_ml_dsa_65, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new SignatureSpi.MLDSA65();
                }
            });
            addSignatureAlgorithm(provider, "ML-DSA-87", PREFIX + "SignatureSpi$MLDSA87", NISTObjectIdentifiers.id_ml_dsa_87, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new SignatureSpi.MLDSA87();
                }
            });
            provider.addAlgorithm("Alg.Alias.Signature.MLDSA", "ML-DSA");

            addSignatureAlgorithm(provider, "ML-DSA-CALCULATE-MU", PREFIX + "SignatureSpi$MLDSACalcMu", (ASN1ObjectIdentifier)null, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new SignatureSpi.MLDSACalcMu();
                }
            });
            provider.addAlgorithm("Alg.Alias.Signature.MLDSA-CALCULATE-MU", "ML-DSA-CALCULATE-MU");

            addSignatureAlgorithm(provider, "ML-DSA-EXTERNAL-MU", PREFIX + "SignatureSpi$MLDSAExtMu", (ASN1ObjectIdentifier)null, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new SignatureSpi.MLDSAExtMu();
                }
            });
            provider.addAlgorithm("Alg.Alias.Signature.MLDSA-EXTERNAL-MU", "ML-DSA-EXTERNAL-MU");

            addSignatureAlgorithm(provider, "HASH-ML-DSA", PREFIX + "HashSignatureSpi$MLDSA", (ASN1ObjectIdentifier)null, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new HashSignatureSpi.MLDSA();
                }
            });
            addSignatureAlgorithm(provider, "ML-DSA-44-WITH-SHA512", PREFIX + "HashSignatureSpi$MLDSA44", NISTObjectIdentifiers.id_hash_ml_dsa_44_with_sha512, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new HashSignatureSpi.MLDSA44();
                }
            });
            addSignatureAlgorithm(provider, "ML-DSA-65-WITH-SHA512", PREFIX + "HashSignatureSpi$MLDSA65", NISTObjectIdentifiers.id_hash_ml_dsa_65_with_sha512, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new HashSignatureSpi.MLDSA65();
                }
            });
            addSignatureAlgorithm(provider, "ML-DSA-87-WITH-SHA512", PREFIX + "HashSignatureSpi$MLDSA87", NISTObjectIdentifiers.id_hash_ml_dsa_87_with_sha512, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new HashSignatureSpi.MLDSA87();
                }
            });

            provider.addAlgorithm("Alg.Alias.Signature.SHA512WITHMLDSA", "HASH-ML-DSA");
            provider.addAlgorithm("Alg.Alias.Signature.SHA512WITHMLDSA44", "ML-DSA-44-WITH-SHA512");
            provider.addAlgorithm("Alg.Alias.Signature.SHA512WITHMLDSA65", "ML-DSA-65-WITH-SHA512");
            provider.addAlgorithm("Alg.Alias.Signature.SHA512WITHMLDSA87", "ML-DSA-87-WITH-SHA512");

            AsymmetricKeyInfoConverter keyFact = new MLDSAKeyFactorySpi.Hash();

            provider.addKeyInfoConverter(NISTObjectIdentifiers.id_ml_dsa_44, keyFact);
            provider.addKeyInfoConverter(NISTObjectIdentifiers.id_ml_dsa_65, keyFact);
            provider.addKeyInfoConverter(NISTObjectIdentifiers.id_ml_dsa_87, keyFact);
            provider.addKeyInfoConverter(NISTObjectIdentifiers.id_hash_ml_dsa_44_with_sha512, keyFact);
            provider.addKeyInfoConverter(NISTObjectIdentifiers.id_hash_ml_dsa_65_with_sha512, keyFact);
            provider.addKeyInfoConverter(NISTObjectIdentifiers.id_hash_ml_dsa_87_with_sha512, keyFact);
        }
    }
}

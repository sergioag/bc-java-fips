package org.bouncycastle.pqc.jcajce.provider;

import org.bouncycastle.asn1.bc.BCObjectIdentifiers;
import org.bouncycastle.pqc.asn1.PQCObjectIdentifiers;
import org.bouncycastle.pqc.jcajce.provider.util.AsymmetricAlgorithmProvider;
import org.bouncycastle.pqc.jcajce.provider.util.AsymmetricKeyInfoConverter;
import org.bouncycastle.pqc.jcajce.provider.xmss.XMSSKeyFactorySpi;
import org.bouncycastle.pqc.jcajce.provider.xmss.XMSSKeyPairGeneratorSpi;
import org.bouncycastle.pqc.jcajce.provider.xmss.XMSSMTKeyFactorySpi;
import org.bouncycastle.pqc.jcajce.provider.xmss.XMSSMTKeyPairGeneratorSpi;
import org.bouncycastle.pqc.jcajce.provider.xmss.XMSSMTSignatureSpi;
import org.bouncycastle.pqc.jcajce.provider.xmss.XMSSSignatureSpi;

import java.security.NoSuchAlgorithmException;

public class XMSS
{
    private static final String PREFIX = "org.bouncycastle.pqc.jcajce.provider" + ".xmss.";

    public static class Mappings
        extends AsymmetricAlgorithmProvider
    {
        public Mappings()
        {
        }

        public void configure(BouncyCastlePQCProvider provider)
        {
            provider.addAlgorithmImplementation("KeyFactory.XMSS", PREFIX + "XMSSKeyFactorySpi", new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter) throws NoSuchAlgorithmException
                {
                    return new XMSSKeyFactorySpi();
                }
            });

            provider.addAlgorithmImplementation("KeyPairGenerator.XMSS", PREFIX + "XMSSKeyPairGeneratorSpi", new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter) throws NoSuchAlgorithmException
                {
                    return new XMSSKeyPairGeneratorSpi();
                }
            });

            provider.addAlgorithm("Alg.Alias.KeyFactory.XMSS", "XMSS");
            provider.addAlgorithm("Alg.Alias.KeyPairGenerator.XMSS", "XMSS");



//            provider.addAlgorithm("Signature.XMSS", PREFIX + "XMSSSignatureSpi$generic");
            provider.addAlgorithm("Alg.Alias.Signature." + IsaraObjectIdentifiers.id_alg_xmss, "XMSS");
            provider.addAlgorithm("Alg.Alias.Signature.OID." + IsaraObjectIdentifiers.id_alg_xmss, "XMSS");

            addSignatureAlgorithm(provider, "XMSS", PREFIX + "XMSSSignatureSpi$genetic", BCObjectIdentifiers.xmss, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                        throws NoSuchAlgorithmException
                {
                    return new XMSSSignatureSpi.generic();
                }
            });
            addSignatureAlgorithm(provider, "XMSS-SHA256", PREFIX + "XMSSSignatureSpi$withSha256", BCObjectIdentifiers.xmss_SHA256, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new XMSSSignatureSpi.withSha256();
                }
            });
            addSignatureAlgorithm(provider, "XMSS-SHAKE128", PREFIX + "XMSSSignatureSpi$withShake128", BCObjectIdentifiers.xmss_SHAKE128, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new XMSSSignatureSpi.withShake128();
                }
            });
            addSignatureAlgorithm(provider, "XMSS-SHA512", PREFIX + "XMSSSignatureSpi$withSha512", BCObjectIdentifiers.xmss_SHA512, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new XMSSSignatureSpi.withSha512();
                }
            });
            addSignatureAlgorithm(provider, "XMSS-SHAKE256", PREFIX + "XMSSSignatureSpi$withShake256", BCObjectIdentifiers.xmss_SHAKE256, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new XMSSSignatureSpi.withShake256();
                }
            });




            addSignatureAlgorithm(provider, "SHA256", "XMSS-SHA256", PREFIX + "XMSSSignatureSpi$withSha256andPrehash", BCObjectIdentifiers.xmss_SHA256ph, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter) throws NoSuchAlgorithmException
                {
                    return new XMSSSignatureSpi.withSha256andPrehash();
                }
            });
            
            addSignatureAlgorithm(provider, "SHAKE128", "XMSS-SHAKE128", PREFIX + "XMSSSignatureSpi$withShake128andPrehash", BCObjectIdentifiers.xmss_SHAKE128ph, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter) throws NoSuchAlgorithmException
                {
                    return new XMSSSignatureSpi.withShake128andPrehash();
                }
            });

//            addSignatureAlgorithm(provider, "SHAKE128(512)", "XMSS-SHAKE128", PREFIX + "XMSSSignatureSpi$withShake128_512andPrehash", BCObjectIdentifiers.xmss_SHAKE128_512ph);
            addSignatureAlgorithm(provider, "SHA512", "XMSS-SHA512", PREFIX + "XMSSSignatureSpi$withSha512andPrehash", BCObjectIdentifiers.xmss_SHA512ph, new EngineCreator()
            {
                                @Override
                public Object createInstance(Object constructorParameter) throws NoSuchAlgorithmException
                {
                    return new XMSSSignatureSpi.withSha512andPrehash();
                }
            });
            addSignatureAlgorithm(provider, "SHAKE256", "XMSS-SHAKE256", PREFIX + "XMSSSignatureSpi$withShake256andPrehash", BCObjectIdentifiers.xmss_SHAKE256ph, new EngineCreator()
            {
                                @Override
                public Object createInstance(Object constructorParameter) throws NoSuchAlgorithmException
                {
                    return new XMSSSignatureSpi.withShake256andPrehash();
                }
            });
//            addSignatureAlgorithm(provider, "SHAKE256(1024)", "XMSS-SHAKE256", PREFIX + "XMSSSignatureSpi$withShake256_1024andPrehash", BCObjectIdentifiers.xmss_SHAKE256_1024ph);

            AsymmetricKeyInfoConverter keyFact = new XMSSKeyFactorySpi();

            provider.addKeyInfoConverter(BCObjectIdentifiers.xmss_with_SHA256, keyFact);
            provider.addKeyInfoConverter(BCObjectIdentifiers.xmss_with_SHA512, keyFact);
            provider.addKeyInfoConverter(BCObjectIdentifiers.xmss_with_SHAKE128, keyFact);
            provider.addKeyInfoConverter(BCObjectIdentifiers.xmss_with_SHAKE256, keyFact);

            provider.addKeyInfoConverter(BCObjectIdentifiers.xmss_SHA256ph, keyFact);
            provider.addKeyInfoConverter(BCObjectIdentifiers.xmss_SHA512ph, keyFact);
            provider.addKeyInfoConverter(BCObjectIdentifiers.xmss_SHAKE128ph, keyFact);
            provider.addKeyInfoConverter(BCObjectIdentifiers.xmss_SHAKE256ph, keyFact);
            provider.addKeyInfoConverter(BCObjectIdentifiers.xmss_SHA256, keyFact);
            provider.addKeyInfoConverter(BCObjectIdentifiers.xmss_SHA512, keyFact);
            provider.addKeyInfoConverter(BCObjectIdentifiers.xmss_SHAKE128, keyFact);
            provider.addKeyInfoConverter(BCObjectIdentifiers.xmss_SHAKE256, keyFact);

            provider.addAlgorithm("Alg.Alias.Signature.SHA256WITHXMSS", "SHA256WITHXMSS-SHA256");
            provider.addAlgorithm("Alg.Alias.Signature.SHAKE128WITHXMSS", "SHAKE128WITHXMSS-SHAKE128");
            provider.addAlgorithm("Alg.Alias.Signature.SHAKE128(512)WITHXMSS", "SHAKE128(512)WITHXMSS-SHAKE128");
            provider.addAlgorithm("Alg.Alias.Signature.SHA512WITHXMSS", "SHA512WITHXMSS-SHA512");
            provider.addAlgorithm("Alg.Alias.Signature.SHAKE256WITHXMSS", "SHAKE256WITHXMSS-SHAKE256");
            provider.addAlgorithm("Alg.Alias.Signature.SHAKE256(1024)WITHXMSS", "SHAKE256(1024)WITHXMSS-SHAKE256");

            provider.addAlgorithmImplementation("KeyFactory.XMSSMT", PREFIX + "XMSSMTKeyFactorySpi", new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter) throws NoSuchAlgorithmException
                {
                    return new XMSSMTKeyFactorySpi();
                }
            });
            provider.addAlgorithmImplementation("KeyPairGenerator.XMSSMT", PREFIX + "XMSSMTKeyPairGeneratorSpi", new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter) throws NoSuchAlgorithmException
                {
                    return new XMSSMTKeyPairGeneratorSpi();
                }
            });

            provider.addAlgorithm("Signature.XMSSMT", PREFIX + "XMSSMTSignatureSpi$generic");
            provider.addAlgorithm("Alg.Alias.Signature." + IsaraObjectIdentifiers.id_alg_xmssmt, "XMSSMT");
            provider.addAlgorithm("Alg.Alias.Signature.OID." + IsaraObjectIdentifiers.id_alg_xmssmt, "XMSSMT");

            addSignatureAlgorithm(provider, "XMSSMT-SHA256", PREFIX + "XMSSMTSignatureSpi$withSha256", BCObjectIdentifiers.xmss_mt_SHA256, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new XMSSMTSignatureSpi.withSha256();
                }
            });
            addSignatureAlgorithm(provider, "XMSSMT-SHAKE128", PREFIX + "XMSSMTSignatureSpi$withShake128", BCObjectIdentifiers.xmss_mt_SHAKE128, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new XMSSMTSignatureSpi.withShake128();
                }
            });
            addSignatureAlgorithm(provider, "XMSSMT-SHA512", PREFIX + "XMSSMTSignatureSpi$withSha512", BCObjectIdentifiers.xmss_mt_SHA512, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new XMSSMTSignatureSpi.withSha512();
                }
            });
            addSignatureAlgorithm(provider, "XMSSMT-SHAKE256", PREFIX + "XMSSMTSignatureSpi$withShake256", BCObjectIdentifiers.xmss_mt_SHAKE256, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter)
                    throws NoSuchAlgorithmException
                {
                    return new XMSSMTSignatureSpi.withShake256();
                }
            });

            provider.addAlgorithm("Alg.Alias.Signature.SHA256WITHXMSSMT", "SHA256WITHXMSSMT-SHA256");
            provider.addAlgorithm("Alg.Alias.Signature.SHAKE128WITHXMSSMT", "SHAKE128WITHXMSSMT-SHAKE128");
            provider.addAlgorithm("Alg.Alias.Signature.SHAKE128(512)WITHXMSSMT", "SHAKE128(512)WITHXMSSMT-SHAKE128");
            provider.addAlgorithm("Alg.Alias.Signature.SHA512WITHXMSSMT", "SHA512WITHXMSSMT-SHA512");
            provider.addAlgorithm("Alg.Alias.Signature.SHAKE256WITHXMSSMT", "SHAKE256WITHXMSSMT-SHAKE256");
            provider.addAlgorithm("Alg.Alias.Signature.SHAKE256(1024)WITHXMSSMT", "SHAKE256(1024)WITHXMSSMT-SHAKE256");

            keyFact = new XMSSMTKeyFactorySpi();

            provider.addKeyInfoConverter(BCObjectIdentifiers.xmss_mt_with_SHA256, keyFact);
            provider.addKeyInfoConverter(BCObjectIdentifiers.xmss_mt_with_SHA512, keyFact);
            provider.addKeyInfoConverter(BCObjectIdentifiers.xmss_mt_with_SHAKE128, keyFact);
            provider.addKeyInfoConverter(BCObjectIdentifiers.xmss_mt_with_SHAKE256, keyFact);

            provider.addKeyInfoConverter(BCObjectIdentifiers.xmss_mt_SHA256ph, keyFact);
            provider.addKeyInfoConverter(BCObjectIdentifiers.xmss_mt_SHA512ph, keyFact);
            provider.addKeyInfoConverter(BCObjectIdentifiers.xmss_mt_SHAKE128ph, keyFact);
            provider.addKeyInfoConverter(BCObjectIdentifiers.xmss_mt_SHAKE256ph, keyFact);
            provider.addKeyInfoConverter(BCObjectIdentifiers.xmss_mt_SHA256, keyFact);
            provider.addKeyInfoConverter(BCObjectIdentifiers.xmss_mt_SHA512, keyFact);
            provider.addKeyInfoConverter(BCObjectIdentifiers.xmss_mt_SHAKE128, keyFact);
            provider.addKeyInfoConverter(BCObjectIdentifiers.xmss_mt_SHAKE256, keyFact);

            addSignatureAlgorithm(provider, "SHA256", "XMSSMT-SHA256", PREFIX + "XMSSMTSignatureSpi$withSha256andPrehash", BCObjectIdentifiers.xmss_mt_SHA256ph, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter) throws NoSuchAlgorithmException
                {
                    return new XMSSMTSignatureSpi.withSha256andPrehash();
                }
            });
            addSignatureAlgorithm(provider, "SHAKE128", "XMSSMT-SHAKE128", PREFIX + "XMSSMTSignatureSpi$withShake128andPrehash", BCObjectIdentifiers.xmss_mt_SHAKE128ph, new EngineCreator()
            {
                                @Override
                public Object createInstance(Object constructorParameter) throws NoSuchAlgorithmException
                {
                    return new XMSSMTSignatureSpi.withShake128andPrehash();
                }
            });
//            addSignatureAlgorithm(provider, "SHAKE128(512)", "XMSSMT-SHAKE128", PREFIX + "XMSSMTSignatureSpi$withShake128_512andPrehash", BCObjectIdentifiers.xmss_mt_SHAKE128_512ph);
            addSignatureAlgorithm(provider, "SHA512", "XMSSMT-SHA512", PREFIX + "XMSSMTSignatureSpi$withSha512andPrehash", BCObjectIdentifiers.xmss_mt_SHA512ph, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter) throws NoSuchAlgorithmException
                {
                    return new XMSSMTSignatureSpi.withSha512andPrehash();
                }
            });
            addSignatureAlgorithm(provider, "SHAKE256", "XMSSMT-SHAKE256", PREFIX + "XMSSMTSignatureSpi$withShake256andPrehash", BCObjectIdentifiers.xmss_mt_SHAKE256ph, new EngineCreator()
            {
                @Override
                public Object createInstance(Object constructorParameter) throws NoSuchAlgorithmException
                {
                    return new XMSSMTSignatureSpi.withShake256andPrehash();
                }
            });
//            addSignatureAlgorithm(provider, "SHAKE256(1024)", "XMSSMT-SHAKE256", PREFIX + "XMSSMTSignatureSpi$withShake256_1024andPrehash", BCObjectIdentifiers.xmss_mt_SHAKE256_1024ph);


            registerOid(provider, PQCObjectIdentifiers.xmss, "XMSS", new XMSSKeyFactorySpi());
            registerOid(provider, IsaraObjectIdentifiers.id_alg_xmss, "XMSS", new XMSSKeyFactorySpi());
            registerOid(provider, PQCObjectIdentifiers.xmss_mt, "XMSSMT", new XMSSMTKeyFactorySpi());
            registerOid(provider, IsaraObjectIdentifiers.id_alg_xmssmt, "XMSSMT", new XMSSMTKeyFactorySpi());
        }
    }
}

module org.bouncycastle.fips.bcpqc
{
    requires org.bouncycastle.fips.core;

    exports org.bouncycastle.pqc.asn1;
    exports org.bouncycastle.pqc.crypto;
    exports org.bouncycastle.pqc.crypto.mldsa;
    exports org.bouncycastle.pqc.crypto.slhdsa;
    exports org.bouncycastle.pqc.crypto.mlkem;
    exports org.bouncycastle.pqc.crypto.util;
    exports org.bouncycastle.pqc.crypto.xmss;
    exports org.bouncycastle.pqc.jcajce;
    exports org.bouncycastle.pqc.jcajce.provider;
    exports org.bouncycastle.pqc.jcajce.provider.mldsa;
    exports org.bouncycastle.pqc.jcajce.provider.slhdsa;
    exports org.bouncycastle.pqc.jcajce.provider.mlkem;
    exports org.bouncycastle.pqc.jcajce.provider.util;
    exports org.bouncycastle.pqc.jcajce.provider.config;
    exports org.bouncycastle.pqc.jcajce.provider.xmss;
    exports org.bouncycastle.pqc.jcajce.interfaces;
    exports org.bouncycastle.pqc.jcajce.spec;
}

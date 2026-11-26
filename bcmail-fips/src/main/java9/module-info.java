module org.bouncycastle.fips.mail
{
    requires org.bouncycastle.fips.core;
    requires transitive org.bouncycastle.fips.pkix;
    // Commented out due to build failure.
    //requires mail;
    //requires activation;

    exports org.bouncycastle.mail.smime;
    exports org.bouncycastle.mail.smime.handlers;
    exports org.bouncycastle.mail.smime.util;
    exports org.bouncycastle.mail.smime.validator;
}

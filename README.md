BouncyCastle Java FIPS
======================

This repository contains the source code for the BouncyCastle Java FIPS library in
a buildable form. That is, you can use this repository to build the sources they
provide in source JARs to generate usable JARs.

Why?
====
Unlike the non-FIPS library, the FIPS doesn't have its source code available, except
as source JARs. While this is useful for debugging, it's not useful if you want to build
a custom version to aid in debugging an issue. With this repo, you can build jars suitable
for internal debugging use.

Limitations
===========
First, and foremost, the FIPS certification applies to the binaries provided by BouncyCastle. Thus,
if you use your own version, even if not making any changes, you may not be using a certified
cryptographic module. You may want to assess the compliance implications of this.

Second, while a lot of care has been invested in making sure this is as close as the
real JARs as possible, there's no guarantee that there may be mistakes that may or may
not affect the functionality of the library. Thus, you're using this at your own risk.

Third, this repository contains the code from the source JARs without any modifications, other
than organizing it for build purposes.

Finally, this repository doesn't contain any test suite for the FIPS libraries, since
none is provided. Maybe the test suite for bc-java would be applicable for FIPS to some
extent but, for now, it's out of scope.

Known issues
============
The following is the list of known issues:
- The module-info.class files generated during the build contain the module version in it,
  while the original files don't. Unfortunately, this is the result of a behavior of
  maven-compiler-plugin when it detects that module-info.java exists, and it cannot be disabled.
  However, it doesn't seem to cause any harm so far. Any ideas to fix this would be appreciated.
- The Private-Package header in the manifest for bc-fips project is missing. I've put the
  supposedly correct value for it in the corresponding pom.xml, but it breaks the build.
  Thus, I have left it commented and it shouldn't affect anything because all packages are
  private by default and the Export-Package and Import-Package are generated fine. Any help
  fixing this would be appreciated.
- There is a native component for bc-fips when ran in Linux x86_64. The sources are included
  in this repo, but they are not compiled as part of this build. Instead, the ones present in
  the certified binary are used.

How to build
============

You need to have the following JDK versions installed:
- 1.8
- 9
- 11
- 15

All of these JDKs need to be registered in your `toolchains.xml` file. You can create this
file initially by running: ``mvn toolchains:generate-jdk-toolchains-xml -Dtoolchain.file=/your/home/.m2/toolchains.xml``

If you don't have the required JDK versions, the build will fail very quickly.

For an unsigned build, just running ``mvn package`` will do.

For a signed build, you must have a keystore with the signing cert available. Then you must use the
"sign" profile specifying some additional properties. This is a sample of such command:

```mvn -Psign -Dsign.keystore=your/keystore/file -Dsign.alias=youralias -Dsign.storepass=keystorePassword -Dsign.keypass=certPassword package```

License
=======
The library code falls under the BouncyCastle license, or whatever other license
BouncyCastle decides to use in the future, since it's their code and I don't have
any control over that.

The build files (i.e. pom.xml files) and other misc files are copyrighted by
me (Sergio Aguayo) and fall under the same MIT license as BouncyCastle.

Versions
========

Currently, the following versions are used here:
- Provider: [bc-fips-2.1.2.jar](https://repo1.maven.org/maven2/org/bouncycastle/bc-fips/2.1.2/bc-fips-2.1.2.jar) ``SHA256SUM=044fcd8a29d236edea8a5b414406cdae63b475f9ad9f05fe2dc904a277941115``
- Provider source: [bc-fips-2.1.2-sources.jar](https://repo1.maven.org/maven2/org/bouncycastle/bc-fips/2.1.2/bc-fips-2.1.2-sources.jar) ``SHA256SUM=028285b70122072508cb7d1b916a192c61f1fa1786b23c68dc51bb4f71919067``
- ASN.1 Utility Classes: [bcutil-fips-2.1.5.jar](https://repo1.maven.org/maven2/org/bouncycastle/bcutil-fips/2.1.5/bcutil-fips-2.1.5.jar) ``SHA256SUM=503aaf5c2c5b7c729547462efe13699b5f6dacf9be150b7c48bba974b793dc92``
- ASN.1 Utility Classes source: [bcutil-fips-2.1.5-sources.jar](https://repo1.maven.org/maven2/org/bouncycastle/bcutil-fips/2.1.5/bcutil-fips-2.1.5-sources.jar) ``SHA256SUM=a125d3dfb0e74d7b1ac57dec8fa2ee9204dfb0ff2702e3700ca414f22e710320``
- PKIX/CMS/EAC/PKCS/OCSP/TSP/OPENSSL: [bcpkix-fips-2.1.10.jar](https://repo1.maven.org/maven2/org/bouncycastle/bcpkix-fips/2.1.10/bcpkix-fips-2.1.10.jar) ``SHA256SUM=c4370064664d474d8681f55f302cfdade4cae0f3d798b10fd18b0ab8fbd6fed1``
- PKIX/CMS/EAC/PKCS/OCSP/TSP/OPENSSL source: [bcpkix-fips-2.1.10-sources.jar](https://repo1.maven.org/maven2/org/bouncycastle/bcpkix-fips/2.1.10/bcpkix-fips-2.1.10-sources.jar) ``SHA256SUM=47145026243e35e1a68224cb92fa6d642485ad195edb4e66942d722ca5ac347a``
- SMIME: [bcmail-fips-2.1.6.jar](https://repo1.maven.org/maven2/org/bouncycastle/bcmail-fips/2.1.6/bcmail-fips-2.1.6.jar) ``SHA256SUM=9568345307a8f4bddff50dda1fcbecabe2a011323d2998baa388548a8871e7d8``
- SMIME source: [bcmail-fips-2.1.6-sources.jar](https://repo1.maven.org/maven2/org/bouncycastle/bcmail-fips/2.1.6/bcmail-fips-2.1.6-sources.jar) ``SHA256SUM=7f837bd9749f6c059ee794a99ec51b313d47d4bdf964555389e5b6323fa975c0``
- Jakarta SMIME: [bcjmail-fips-2.1.6.jar](https://repo1.maven.org/maven2/org/bouncycastle/bcjmail-fips/2.1.6/bcjmail-fips-2.1.6.jar) ``SHA256SUM=134bd06e17e66f13319b5e90781695d9c2bd586f4ed1dc3fc6f833279a750bc9``
- Jakarta SMIME source: [bcjmail-fips-2.1.6-sources.jar](https://repo1.maven.org/maven2/org/bouncycastle/bcjmail-fips/2.1.6/bcjmail-fips-2.1.6-sources.jar) ``SHA256SUM=7350bc10ecdb43982abe842266c4c0501672c76e6944d8a877032dc4ef84fa6f``
- OpenPGP/BCPG: [bcpg-fips-2.1.11.jar](https://repo1.maven.org/maven2/org/bouncycastle/bcpg-fips/2.1.11/bcpg-fips-2.1.11.jar) ``SHA256SUM=ea51efee825bd0d61c3d22cff5a127898edc7ca62ba454fbcf4789801031d850``
- OpenPGP/BCPG source: [bcpg-fips-2.1.11-sources.jar](https://repo1.maven.org/maven2/org/bouncycastle/bcpg-fips/2.1.11/bcpg-fips-2.1.11-sources.jar) ``SHA256SUM=24915cdcefbb3b004c5f89143702c0bb02e5298069fda2e87b916ecc40235cbc``
- DTLS/TLS API/JSSE Provider: [bctls-fips-2.1.22.jar](https://repo1.maven.org/maven2/org/bouncycastle/bctls-fips/2.1.22/bctls-fips-2.1.22.jar) ``SHA256SUM=688410563445e1a65ff33cb67842499f0788994d752c3df8f7ea4a0d40ddbf50``
- DTLS/TLS API/JSSE Provider source: [bctls-fips-2.1.22-sources.jar](https://repo1.maven.org/maven2/org/bouncycastle/bctls-fips/2.1.22/bctls-fips-2.1.22-sources.jar) ``SHA256SUM=015d508ffaf05c53ec07193b83b7e857c59ce2472f1a87a2033bfd05e79fe50b``

I try to update to new versions as soon as they get published, but there's no
guarantee of the timing or if it will happen at all. 
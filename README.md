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
- A slight change in ``bcmail-fips/src/main/java9/module-info.java`` was introduced because
  compilation was broken. Two lines were commented out. Please see the file for details.

How to build
============

You need to have the following JDK versions installed:
- 1.8
- 9
- 11
- 15
- 17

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
- Provider: [bc-fips-2.1.3.jar](https://repo1.maven.org/maven2/org/bouncycastle/bc-fips/2.1.3/bc-fips-2.1.3.jar) ``SHA256SUM=f55fc476ede820d5c03fe87e6ced5bb0095e1dc30b387445846a3ff0274f8c0e``
- Provider source: [bc-fips-2.1.3-sources.jar](https://repo1.maven.org/maven2/org/bouncycastle/bc-fips/2.1.3/bc-fips-2.1.3-sources.jar) ``SHA256SUM=9da8a0fa619d5e46ea321e2abf6b9e2c88d9aaa04cf8dbf80c4fec6943a40aad``
- ASN.1 Utility Classes: [bcutil-fips-2.1.7.jar](https://repo1.maven.org/maven2/org/bouncycastle/bcutil-fips/2.1.7/bcutil-fips-2.1.7.jar) ``SHA256SUM=a30e550f06dcfa0fd7da1e9a501f111421406fa237467522b3ca05187429832d``
- ASN.1 Utility Classes source: [bcutil-fips-2.1.7-sources.jar](https://repo1.maven.org/maven2/org/bouncycastle/bcutil-fips/2.1.7/bcutil-fips-2.1.7-sources.jar) ``SHA256SUM=779ceac4ad0464469bf49f09984d38986f11d9212d4a93d8df109c9728a8d08d``
- PKIX/CMS/EAC/PKCS/OCSP/TSP/OPENSSL: [bcpkix-fips-2.1.12.jar](https://repo1.maven.org/maven2/org/bouncycastle/bcpkix-fips/2.1.12/bcpkix-fips-2.1.12.jar) ``SHA256SUM=48f418d70c9551ac9225f333e5e9dfe872b4501cc566728b6d2bc7364a2223d4``
- PKIX/CMS/EAC/PKCS/OCSP/TSP/OPENSSL source: [bcpkix-fips-2.1.12-sources.jar](https://repo1.maven.org/maven2/org/bouncycastle/bcpkix-fips/2.1.12/bcpkix-fips-2.1.12-sources.jar) ``SHA256SUM=fa104ecfe5a6e1f386980c0455433239dc41eb9ecc2bea1639efff1b89786e4a``
- SMIME: [bcmail-fips-2.1.7.jar](https://repo1.maven.org/maven2/org/bouncycastle/bcmail-fips/2.1.7/bcmail-fips-2.1.7.jar) ``SHA256SUM=850abcbc6094b7452147945f3fff5c2c2fd7fe4e78227f4f7200be7c63619c1d``
- SMIME source: [bcmail-fips-2.1.7-sources.jar](https://repo1.maven.org/maven2/org/bouncycastle/bcmail-fips/2.1.7/bcmail-fips-2.1.7-sources.jar) ``SHA256SUM=0159ac13b075a778903b32c39df7acb85ff91292633ca5fa3c98ed43110366d4``
- Jakarta SMIME: [bcjmail-fips-2.1.7.jar](https://repo1.maven.org/maven2/org/bouncycastle/bcjmail-fips/2.1.7/bcjmail-fips-2.1.7.jar) ``SHA256SUM=2309e141a841c91db7dded3e6bc5d0666fbe5aee8443c8fece17b56f3d7b7dca``
- Jakarta SMIME source: [bcjmail-fips-2.1.7-sources.jar](https://repo1.maven.org/maven2/org/bouncycastle/bcjmail-fips/2.1.7/bcjmail-fips-2.1.7-sources.jar) ``SHA256SUM=bcdeba8e22ab183bfea7e0dd0dfb3227bafe00d877287d327c1fd0388c2b7142``
- OpenPGP/BCPG: [bcpg-fips-2.1.13.jar](https://repo1.maven.org/maven2/org/bouncycastle/bcpg-fips/2.1.13/bcpg-fips-2.1.13.jar) ``SHA256SUM=281ac18ecb0989b669847944da4cd0d89b40f83c294eb8b77dce1bcd2c707f3e``
- OpenPGP/BCPG source: [bcpg-fips-2.1.13-sources.jar](https://repo1.maven.org/maven2/org/bouncycastle/bcpg-fips/2.1.13/bcpg-fips-2.1.13-sources.jar) ``SHA256SUM=af44dde64109667821c589f6d42dd828d7124a0e0f4a9a755016222a4c8989a6``
- DTLS/TLS API/JSSE Provider: [bctls-fips-2.1.24.jar](https://repo1.maven.org/maven2/org/bouncycastle/bctls-fips/2.1.24/bctls-fips-2.1.24.jar) ``SHA256SUM=d2233207daecc2dfccdc317a53bd874b12c21a6dc5be78e390d8826eb726194c``
- DTLS/TLS API/JSSE Provider source: [bctls-fips-2.1.24-sources.jar](https://repo1.maven.org/maven2/org/bouncycastle/bctls-fips/2.1.24/bctls-fips-2.1.24-sources.jar) ``SHA256SUM=c758cbe2a9f4ca0a8c77f8e20748ceec9c43480bcc32217f323568d35bdc8644``
- PQC APIs: [bcpqc-fips-2.1.1.jar](https://repo1.maven.org/maven2/org/bouncycastle/bcpqc-fips/2.1.1/bcpqc-fips-2.1.1.jar) ``SHA256SUM=7f202779000fcab334d309b95d4c8c1576a6782a64a13c1cc53741cd884fde68``
- PQC APIs source: [bcpqc-fips-2.1.1-sources.jar](https://repo1.maven.org/maven2/org/bouncycastle/bcpqc-fips/2.1.1/bcpqc-fips-2.1.1-sources.jar) ``SHA256SUM=3348345bd4c1f5c53d946963cf5681846aba3eeb378f90823c48f3309b946fc7``

I try to update to new versions as soon as they get published, but there's no
guarantee of the timing or if it will happen at all. 
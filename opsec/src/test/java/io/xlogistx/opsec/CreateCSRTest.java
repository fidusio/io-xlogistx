package io.xlogistx.opsec;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;

import static org.junit.jupiter.api.Assertions.*;

/**
 * createCSR must request exactly the key usages it is given, and sign with a hash that
 * matches the key strength, for RSA and for EC keys alike.
 */
public class CreateCSRTest {

    private static final String DN = "CN=xlogistx.io";
    private static final String ALT = "DNS:xlogistx.io,DNS:*.xlogistx.io";

    private static void check(String keyType, ASN1ObjectIdentifier expectedSignature, int expectedUsage, String... usages)
            throws Exception {
        KeyPair keyPair = OPSecUtil.SINGLETON.generateKeyPair(keyType, "BC");
        PKCS10CertificationRequest csr = OPSecUtil.SINGLETON.createCSR(keyPair, DN, ALT, usages);

        // the request is self-consistent: its signature verifies under its own public key
        assertTrue(csr.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider("BC")
                .build(csr.getSubjectPublicKeyInfo())), keyType + " signature");

        // exactly the requested usages, nothing else
        assertEquals(new KeyUsage(expectedUsage), OPSecUtil.SINGLETON.extractKeyUsage(csr), keyType + " key usage");

        assertEquals(expectedSignature, csr.getSignatureAlgorithm().getAlgorithm(), keyType + " signature algorithm");
        assertEquals(expectedSignature.equals(X9ObjectIdentifiers.ecdsa_with_SHA256) ? "SHA256withECDSA"
                        : expectedSignature.equals(X9ObjectIdentifiers.ecdsa_with_SHA384) ? "SHA384withECDSA"
                        : expectedSignature.equals(X9ObjectIdentifiers.ecdsa_with_SHA512) ? "SHA512withECDSA"
                        : expectedSignature.equals(PKCSObjectIdentifiers.sha384WithRSAEncryption) ? "SHA384withRSA"
                        : "SHA256withRSA",
                OPSecUtil.SINGLETON.signatureAlgorithmFor(keyPair.getPrivate()), keyType + " private key algorithm");

        GeneralNames san = OPSecUtil.SINGLETON.extractSubjectAlternativeNames(csr);
        assertNotNull(san, keyType + " SAN");
        GeneralName[] names = san.getNames();
        assertEquals(2, names.length);
        assertEquals("xlogistx.io", names[0].getName().toString());
        assertEquals("*.xlogistx.io", names[1].getName().toString());
    }

    @Test
    public void ecKeys() throws Exception {
        check("ec:secp256r1", X9ObjectIdentifiers.ecdsa_with_SHA256, KeyUsage.digitalSignature, "DigitalSignature");
        check("ec:secp384r1", X9ObjectIdentifiers.ecdsa_with_SHA384, KeyUsage.digitalSignature, "DigitalSignature");
        check("ec:secp521r1", X9ObjectIdentifiers.ecdsa_with_SHA512, KeyUsage.digitalSignature, "DigitalSignature");
    }

    @Test
    public void rsaKeys() throws Exception {
        int usage = KeyUsage.digitalSignature | KeyUsage.keyEncipherment;
        check("RSA:2048", PKCSObjectIdentifiers.sha256WithRSAEncryption, usage, "DigitalSignature", "KeyEncipherment");
        check("RSA:3072", PKCSObjectIdentifiers.sha384WithRSAEncryption, usage, "DigitalSignature", "KeyEncipherment");
        check("RSA:4096", PKCSObjectIdentifiers.sha384WithRSAEncryption, usage, "DigitalSignature", "KeyEncipherment");
    }

    @Test
    public void usagesCombine() throws Exception {
        check("ec:secp384r1", X9ObjectIdentifiers.ecdsa_with_SHA384,
                KeyUsage.digitalSignature | KeyUsage.keyAgreement, "DigitalSignature", "KeyAgreement");
        check("ec:secp384r1", X9ObjectIdentifiers.ecdsa_with_SHA384,
                KeyUsage.keyCertSign | KeyUsage.cRLSign, "KeyCertSign", "CRLSign");
    }
}

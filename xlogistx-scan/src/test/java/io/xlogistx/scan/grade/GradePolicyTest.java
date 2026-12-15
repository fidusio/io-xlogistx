package io.xlogistx.scan.grade;

import io.xlogistx.scan.model.ProbeDefinitionLoader;
import io.xlogistx.scan.model.ProbePolicy;
import io.xlogistx.scan.result.ProbeResult;
import org.junit.jupiter.api.Test;
import org.zoxweb.server.util.GSONUtil;
import org.zoxweb.shared.util.NVGenericMap;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pure tests for the grade's policy block: a result without a policy grades exactly as before,
 * a policy never moves the letter, the PQC readiness or the trust verdict, and the NSA advisory
 * probe's own policy flags what it says. Also pins the chain certificates' key facts the policy
 * reads. No network.
 */
public class GradePolicyTest {

    private static final ProbePolicy NSA =
            ProbeDefinitionLoader.load("/probes/nsa-advisory-scan.json").getPolicy();

    private static ProbeResult.CertInfo cert(int i, String subject, String role, String keyType, int bits) {
        return new ProbeResult.CertInfo(i, subject, "CN=issuer", "nb", "na", true, "VALID",
                "root".equals(role), i > 0, role, keyType, bits);
    }

    /** A healthy TLS result; {@code policy} may be null. */
    private static ProbeResult.Builder healthy(ProbePolicy policy) {
        return ProbeResult.builder("example.com", 443, "tcp")
                .policy(policy)
                .service("tls")
                .tlsState(ProbeResult.TlsState.DIRECT_TLS)
                .pqcStatus(ProbeResult.PqcStatus.PQC)
                .tlsVersion("TLSv1.3")
                .certValidity("VALID")
                .certChainTrust("TRUSTED", "ok")
                .certChainTimeValid(true)
                .addProtocolVersion("TLSv1.3")
                .addCipherSuite("TLS_AES_256_GCM_SHA384")
                .complete(true);
    }

    /** TLS 1.3 only, the clean hybrid plus secp384r1, a P-384 chain. */
    private static ProbeResult.Builder strict(ProbePolicy policy) {
        return healthy(policy)
                .addSupportedGroup("SecP384r1MLKEM1024").addSupportedGroup("secp384r1")
                .certKeyAnalysis("ECDSA", "SHA384withECDSA", "ECDSA", 384, false)
                .addCert(cert(0, "CN=example.com", "leaf", "ECDSA", 384))
                .addCert(cert(1, "CN=YE1", "intermediate", "ECDSA", 384))
                .addCert(cert(2, "CN=Root", "root", "RSA", 4096));
    }

    // ==================== No policy: nothing changes ====================

    @Test
    public void aResultWithoutAPolicyGradesAndRendersAsBefore() {
        ProbeResult r = strict(null).build();
        assertNull(r.getPolicy());
        Grade g = Grade.of(r);
        assertNull(g.policy());
        assertNull(g.toNVGenericMap().get("policy"), "no policy block for a probe that declares none");
        assertTrue(g.toString().startsWith("grade=A pqc=PQC_READY trust=TRUSTED"), g.toString());
        assertFalse(g.toString().contains("policy="), g.toString());
        assertNull(r.toNVGenericMap().get("policy"), "the policy is never part of the recorded facts");
    }

    @Test
    public void aPolicyNeverMovesTheLetterThePqcReadinessOrTheTrustVerdict() {
        // the same flagged facts, graded without and with the NSA policy
        for (ProbePolicy p : new ProbePolicy[]{null, NSA}) {
            Grade g = Grade.of(healthy(p)
                    .addProtocolVersion("TLSv1.2")
                    .addSupportedGroup("X25519MLKEM768").addSupportedGroup("x25519")
                    .certKeyAnalysis("ECDSA", "SHA256withECDSA", "ECDSA", 256, false)
                    .addCert(cert(0, "CN=example.com", "leaf", "ECDSA", 256))
                    .build());
            assertEquals("A", g.letter());
            assertEquals(Grade.Pqc.PQC_READY, g.pqc());
            assertEquals(Grade.TrustVerdict.TRUSTED, g.verdict());
            assertEquals(p == null, g.policy() == null);
        }
    }

    // ==================== The NSA advisory policy ====================

    @Test
    public void aStrictServerPassesTheNsaPolicy() {
        Grade g = Grade.of(strict(NSA).build());
        assertNotNull(g.policy());
        assertEquals(ProbePolicy.PASS, g.policy().verdict(), g.policy().toString());
        assertTrue(g.policy().findings().isEmpty());
        assertTrue(g.policy().notEvaluated().isEmpty(), g.policy().notEvaluated().toString());
    }

    @Test
    public void aBackwardCompatibleServerFailsOnEachFlaggedPart() {
        Grade g = Grade.of(healthy(NSA)
                .addProtocolVersion("TLSv1.2")
                .addSupportedGroup("X25519MLKEM768").addSupportedGroup("SecP384r1MLKEM1024")
                .addSupportedGroup("SecP256r1MLKEM768").addSupportedGroup("secp384r1")
                .addSupportedGroup("x25519").addSupportedGroup("secp256r1")
                .certKeyAnalysis("ECDSA", "SHA256withECDSA", "ECDSA", 256, false)
                .addCert(cert(0, "CN=example.com", "leaf", "ECDSA", 256))
                .addCert(cert(1, "CN=E7", "intermediate", "ECDSA", 256))
                .addCert(cert(2, "CN=ISRG Root X2", "root", "ECDSA", 384))
                .build());
        ProbePolicy.Outcome o = g.policy();
        assertEquals(ProbePolicy.FAIL, o.verdict());
        assertEquals(Arrays.asList("x25519", "secp256r1"), o.finding("KEX-CLASSICAL-FLAGGED").evidence);
        assertEquals(Collections.singletonList("TLSv1.2"), o.finding("PROTOCOL-NO-PQC").evidence);
        assertEquals(Arrays.asList("leaf CN=example.com: 256", "intermediate CN=E7: 256"),
                o.finding("CERT-EC-KEY-FLAGGED").evidence, "the P-256 CA key is flagged, the P-384 root is not");
        assertEquals(ProbePolicy.INFO, o.finding("KEX-HYBRID-FLAGGED-HALF").severity);
        assertEquals(Arrays.asList("X25519MLKEM768", "SecP256r1MLKEM768"),
                o.finding("KEX-HYBRID-FLAGGED-HALF").evidence);
        assertNull(o.finding("CERT-RSA-KEY-LEGACY"));
    }

    @Test
    public void hybridsAndLegacySizesAreNotesNotFailures() {
        Grade g = Grade.of(healthy(NSA)
                .addSupportedGroup("X25519MLKEM768").addSupportedGroup("secp384r1").addSupportedGroup("ffdhe2048")
                .addCert(cert(0, "CN=example.com", "leaf", "RSA", 3072))
                .addCert(cert(1, "CN=R11", "intermediate", "RSA", 2048))
                .build());
        ProbePolicy.Outcome o = g.policy();
        assertEquals(ProbePolicy.PASS_WITH_NOTES, o.verdict(), o.toString());
        assertEquals(Collections.singletonList("X25519MLKEM768"), o.finding("KEX-HYBRID-FLAGGED-HALF").evidence);
        assertEquals(Collections.singletonList("ffdhe2048"), o.finding("KEX-DH-LEGACY").evidence);
        assertEquals(Collections.singletonList("intermediate CN=R11: 2048"),
                o.finding("CERT-RSA-KEY-LEGACY").evidence);
        assertNull(o.finding("CERT-RSA-KEY-SMALL"));
    }

    @Test
    public void edDsaAndSmallRsaKeysFail() {
        ProbePolicy.Outcome ed = Grade.of(strict(NSA).clearCertChain()
                .addCert(cert(0, "CN=example.com", "leaf", "EDDSA", 256)).build()).policy();
        assertEquals(ProbePolicy.FAIL, ed.verdict());
        assertNotNull(ed.finding("CERT-EDDSA-KEY-FLAGGED"));

        ProbePolicy.Outcome rsa = Grade.of(strict(NSA).clearCertChain()
                .addCert(cert(0, "CN=example.com", "leaf", "RSA", 1024)).build()).policy();
        assertEquals(ProbePolicy.FAIL, rsa.verdict());
        assertNotNull(rsa.finding("CERT-RSA-KEY-SMALL"));
    }

    @Test
    public void whatWasNotRecordedIsListedNotGuessed() {
        // a shallow result: no enumeration, no chain breakdown
        ProbePolicy.Outcome o = Grade.of(ProbeResult.builder("h", 443, "tcp").policy(NSA)
                .tlsState(ProbeResult.TlsState.DIRECT_TLS).tlsVersion("TLSv1.3").complete(true).build()).policy();
        assertEquals(ProbePolicy.PASS, o.verdict());
        assertEquals(8, o.notEvaluated().size(), "every rule reads a fact this result does not carry");
    }

    @Test
    public void thePolicyBlockRendersAsFieldsInTheGrade() {
        Grade g = Grade.of(strict(NSA).addSupportedGroup("x25519").build());
        NVGenericMap m = g.toNVGenericMap();
        assertEquals("A", m.getValue("letter"));
        assertNotNull(m.get("policy"));
        NVGenericMap p = g.policy().toNVGenericMap();
        assertEquals("NSA-PP-26-4956", p.getValue("id"));
        assertEquals("NSA-flagged", p.getValue("label"));
        assertEquals("FAIL", p.getValue("verdict"));
        assertNotNull(p.get("findings"));
        assertTrue(g.toString().startsWith("grade=A pqc=PQC_READY trust=TRUSTED"));
        assertTrue(g.toString().contains("policy=FAIL [NSA-PP-26-4956]"), g.toString());
    }

    // ==================== Chain certificate key facts ====================

    @Test
    public void aChainCertificateRendersItsKeyWhenRecordedAndNothingWhenNot() {
        String rendered = json(ProbeResult.builder("h", 443, "tcp")
                .addCert(cert(0, "CN=leaf", "leaf", "ECDSA", 384)).build().toNVGenericMap());
        assertTrue(rendered.contains("\"public-key-type\": \"ECDSA\"")
                || rendered.contains("\"public-key-type\":\"ECDSA\""), rendered);
        assertTrue(rendered.contains("\"public-key-size\": 384") || rendered.contains("\"public-key-size\":384"),
                rendered);

        // the constructor every earlier caller uses records no key, and renders none
        ProbeResult.CertInfo old = new ProbeResult.CertInfo(0, "CN=leaf", "CN=ca", "nb", "na",
                true, "VALID", false, false, "leaf");
        assertNull(old.publicKeyType);
        assertEquals(0, old.publicKeySize);
        String without = json(ProbeResult.builder("h", 443, "tcp").addCert(old).build().toNVGenericMap());
        assertFalse(without.contains("public-key"), without);
    }

    /** Render the way the CLI does (include-defaults). */
    private static String json(NVGenericMap m) {
        try {
            return GSONUtil.toJSONGenericMap(m, true, true, false);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}

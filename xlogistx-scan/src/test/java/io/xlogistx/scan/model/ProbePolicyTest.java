package io.xlogistx.scan.model;

import io.xlogistx.scan.result.ProbeResult;
import org.junit.jupiter.api.Test;
import org.zoxweb.shared.util.NVGenericMap;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pure tests for a probe definition's optional {@code policy}: that a definition without one is
 * untouched, that a malformed one is rejected at load, and that each comparison flags what it
 * says. No network, no I/O beyond the classpath.
 */
public class ProbePolicyTest {

    private static final String STATES = "\"start\":\"c\",\"states\":{"
            + "\"c\":{\"action\":\"connect\",\"on\":{\"connected\":\"d\",\"error\":\"f\",\"timeout\":\"f\"}},"
            + "\"d\":{\"action\":\"done\"},\"f\":{\"action\":\"fail\"}}";

    /** A minimal definition carrying the given policy JSON. */
    private static ProbeDefinition withPolicy(String policyJson) {
        return ProbeDefinitionLoader.parse("{\"name\":\"t\",\"service\":\"t\",\"ports\":[1]," + STATES
                + ",\"policy\":" + policyJson + "}", "test");
    }

    private static ProbePolicy policy(String... rules) {
        return withPolicy("{\"id\":\"P\",\"label\":\"flagged\",\"rules\":[" + String.join(",", rules) + "]}")
                .getPolicy();
    }

    private static String rule(String id, String severity, String rest) {
        return "{\"id\":\"" + id + "\",\"severity\":\"" + severity + "\",\"title\":\"" + id + " title\"," + rest + "}";
    }

    // ==================== A definition without a policy is untouched ====================

    @Test
    public void onlyTheNsaAdvisoryProbeDeclaresAPolicyAmongTheBundledOnes() {
        for (ProbeDefinition def : ProbeDefinitionLoader.loadBundled()) {
            if ("nsa-advisory-scan".equals(def.getName())) {
                assertNotNull(def.getPolicy());
            } else {
                assertNull(def.getPolicy(), def.getName() + " declares no policy and must load as before");
            }
        }
    }

    @Test
    public void aDefinitionWithoutThePolicyKeyLoadsWithNone() {
        ProbeDefinition def = ProbeDefinitionLoader.parse(
                "{\"name\":\"t\",\"service\":\"t\",\"ports\":[1]," + STATES + "}", "test");
        assertNull(def.getPolicy());
    }

    // ==================== Validation at load ====================

    @Test
    public void aWellFormedPolicyLoads() {
        ProbePolicy p = policy(rule("R1", "HIGH", "\"fact\":\"supported-groups\",\"anyOf\":[\"x25519\"]"));
        assertEquals("P", p.getId());
        assertEquals("flagged", p.getLabel());
        assertEquals(1, p.getRules().size());
        assertEquals("R1", p.getRules().get(0).getId());
    }

    @Test
    public void aMalformedPolicyIsRejectedAtLoad() {
        String ok = "\"fact\":\"supported-groups\",\"anyOf\":[\"x25519\"]";
        assertThrows(IllegalArgumentException.class, () -> withPolicy("{\"rules\":[" + rule("R", "HIGH", ok) + "]}"),
                "no id");
        assertThrows(IllegalArgumentException.class, () -> withPolicy("{\"id\":\"P\"}"), "no rules");
        assertThrows(IllegalArgumentException.class, () -> withPolicy("{\"id\":\"P\",\"rules\":[]}"), "empty rules");
        assertThrows(IllegalArgumentException.class, () -> policy(rule("R", "SEVERE", ok)), "unknown severity");
        assertThrows(IllegalArgumentException.class, () -> policy(rule("R", "HIGH", ok), rule("R", "INFO", ok)),
                "a rule id declared twice");
        assertThrows(IllegalArgumentException.class, () -> policy(rule("R", "HIGH", "\"fact\":\"x\"")),
                "no comparison");
        assertThrows(IllegalArgumentException.class,
                () -> policy(rule("R", "HIGH", "\"fact\":\"x\",\"anyOf\":[\"a\"],\"lessThan\":3")), "two comparisons");
        assertThrows(IllegalArgumentException.class, () -> policy(rule("R", "HIGH", "\"fact\":\"x\",\"anyOf\":[]")),
                "an empty value list");
        assertThrows(IllegalArgumentException.class, () -> policy(rule("R", "HIGH", "\"anyOf\":[\"a\"]")), "no fact");
        assertThrows(IllegalArgumentException.class,
                () -> policy(rule("R", "HIGH", ok + ",\"when\":{\"fact\":\"tls-version\"}")), "an incomplete when");
        assertThrows(IllegalArgumentException.class, () -> withPolicy(
                "{\"id\":\"P\",\"rules\":[{\"id\":\"R\",\"severity\":\"HIGH\"," + ok + "}]}"), "no title");
    }

    // ==================== Comparisons ====================

    private static NVGenericMap facts() {
        return ProbeResult.builder("h", 443, "tcp")
                .tlsState(ProbeResult.TlsState.DIRECT_TLS)
                .tlsVersion("TLSv1.3")
                .addProtocolVersion("TLSv1.3").addProtocolVersion("TLSv1.2")
                .addSupportedGroup("X25519MLKEM768").addSupportedGroup("secp384r1").addSupportedGroup("x25519")
                .certKeyAnalysis("RSA", "SHA256withRSA", "RSA", 2048, false)
                .complete(true).build().toNVGenericMap();
    }

    @Test
    public void anyOfFlagsEachListedValueThatIsPresent() {
        ProbePolicy.Outcome o = policy(rule("R", "HIGH",
                "\"fact\":\"supported-groups\",\"anyOf\":[\"X25519\",\"secp256r1\"]")).evaluate(facts());
        assertEquals(ProbePolicy.FAIL, o.verdict());
        assertEquals(Collections.singletonList("x25519"), o.finding("R").evidence, "text is compared without case");
        assertEquals("R title", o.finding("R").title);
    }

    @Test
    public void notInFlagsEachValueOutsideTheList() {
        ProbePolicy.Outcome o = policy(rule("R", "MEDIUM",
                "\"fact\":\"supported-protocol-versions\",\"notIn\":[\"TLSv1.3\"]")).evaluate(facts());
        assertEquals(ProbePolicy.PASS_WITH_NOTES, o.verdict(), "a MEDIUM finding is a note, not a failure");
        assertEquals(Collections.singletonList("TLSv1.2"), o.finding("R").evidence);
    }

    @Test
    public void lessThanJudgesNumbersAndWhenLimitsTheRule() {
        String size = "\"fact\":\"cert-public-key-size\",\"lessThan\":3072";
        ProbePolicy.Outcome rsa = policy(rule("R", "HIGH",
                size + ",\"when\":{\"fact\":\"cert-public-key-type\",\"is\":\"RSA\"}")).evaluate(facts());
        assertEquals(Collections.singletonList("2048"), rsa.finding("R").evidence);

        ProbePolicy.Outcome notEc = policy(rule("R", "HIGH",
                size + ",\"when\":{\"fact\":\"cert-public-key-type\",\"is\":\"ECDSA\"}")).evaluate(facts());
        assertEquals(ProbePolicy.PASS, notEc.verdict(), "the key is RSA, so a rule for ECDSA keys does not apply");
        assertTrue(notEc.notEvaluated().isEmpty(), "a rule that does not apply was still judged");

        ProbePolicy.Outcome big = policy(rule("R", "HIGH", "\"fact\":\"cert-public-key-size\",\"lessThan\":2048"))
                .evaluate(facts());
        assertEquals(ProbePolicy.PASS, big.verdict(), "2048 is not under 2048");
    }

    @Test
    public void aFactThatWasNotRecordedIsNotEvaluatedAndSaidSo() {
        ProbePolicy.Outcome o = policy(
                rule("R1", "HIGH", "\"fact\":\"no-such-fact\",\"anyOf\":[\"a\"]"),
                rule("R2", "HIGH", "\"fact\":\"cert-chain.public-key-size\",\"lessThan\":3072"),
                rule("R3", "HIGH", "\"fact\":\"supported-groups\",\"anyOf\":[\"a\"],"
                        + "\"when\":{\"fact\":\"no-such-fact\",\"is\":\"x\"}"))
                .evaluate(facts());
        assertEquals(ProbePolicy.PASS, o.verdict());
        assertEquals(3, o.notEvaluated().size(), o.notEvaluated().toString());
        assertTrue(o.notEvaluated().get(0).startsWith("R1: no-such-fact"));
        assertTrue(o.notEvaluated().get(1).startsWith("R2: cert-chain.public-key-size"));
    }

    // ==================== Chain rules ====================

    private static ProbeResult.CertInfo cert(int i, String subject, String role, String keyType, int bits) {
        return new ProbeResult.CertInfo(i, subject, "CN=issuer", "nb", "na", true, "VALID",
                "root".equals(role), i > 0, role, keyType, bits);
    }

    @Test
    public void aChainRuleJudgesEveryCertificateAndNamesTheOneItFlags() {
        NVGenericMap chain = ProbeResult.builder("h", 443, "tcp")
                .tlsState(ProbeResult.TlsState.DIRECT_TLS)
                .addCert(cert(0, "CN=leaf", "leaf", "ECDSA", 384))
                .addCert(cert(1, "CN=E7", "intermediate", "ECDSA", 256))
                .addCert(cert(2, "CN=Root", "root", "RSA", 2048))
                .complete(true).build().toNVGenericMap();
        ProbePolicy p = policy(
                rule("EC", "HIGH", "\"fact\":\"cert-chain.public-key-size\",\"notIn\":[384,521],"
                        + "\"when\":{\"fact\":\"cert-chain.public-key-type\",\"is\":\"ECDSA\"}"),
                rule("RSA", "MEDIUM", "\"fact\":\"cert-chain.public-key-size\",\"lessThan\":3072,"
                        + "\"when\":{\"fact\":\"cert-chain.public-key-type\",\"is\":\"RSA\"}"),
                rule("ED", "HIGH", "\"fact\":\"cert-chain.public-key-type\",\"anyOf\":[\"EDDSA\"]"));
        ProbePolicy.Outcome o = p.evaluate(chain);
        assertEquals(ProbePolicy.FAIL, o.verdict());
        assertEquals(Collections.singletonList("intermediate CN=E7: 256"), o.finding("EC").evidence,
                "the P-384 leaf and the RSA root are not flagged by the EC rule");
        assertEquals(Collections.singletonList("root CN=Root: 2048"), o.finding("RSA").evidence);
        assertNull(o.finding("ED"));
        assertTrue(o.notEvaluated().isEmpty());
    }

    // ==================== The NSA advisory probe ====================

    @Test
    public void theNsaAdvisoryProbeIsBundledAndLoadsWithItsPolicy() {
        ProbeDefinition def = ProbeDefinitionLoader.load("/probes/nsa-advisory-scan.json");
        assertEquals("nsa-advisory-scan", def.getName());
        assertNotNull(def.getDescription());
        ProbePolicy p = def.getPolicy();
        assertNotNull(p);
        assertEquals("NSA-PP-26-4956", p.getId());
        assertEquals("NSA-flagged", p.getLabel());
        assertEquals(8, p.getRules().size());
        for (ProbePolicy.Rule r : p.getRules()) {
            assertFalse(r.getTitle().toLowerCase().contains("broken"),
                    "the advisory flags algorithms, it does not call them broken: " + r.getId());
        }
        assertTrue(Arrays.asList(ProbeDefinitionLoader.BUNDLED).contains("/probes/nsa-advisory-scan.json"),
                "bundled, so the app copies it into each subject's probes");
        assertNotNull(ProbeDefinitionLoader.bundledSource("nsa-advisory-scan"));
        assertEquals(Arrays.asList("connect", "tls-handshake", "pqc-check", "cert-chain-validate",
                        "enumerate-versions", "enumerate-groups", "record", "done", "fail"),
                Arrays.asList(def.state("connect").getAction(), def.state("tls").getAction(),
                        def.state("pqc").getAction(), def.state("certchain").getAction(),
                        def.state("versions").getAction(), def.state("groups").getAction(),
                        def.state("record").getAction(), def.state("done").getAction(),
                        def.state("fail").getAction()),
                "the probe uses existing actions only");
    }
}

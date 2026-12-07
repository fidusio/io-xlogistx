package io.xlogistx.scan.model;

import org.bouncycastle.asn1.ASN1Enumerated;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.BERTags;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The bundled {@code ldaps} probe (2026-12-07): the deep TLS assessment of {@code tls-scan} on
 * the LDAPS ports, then one RootDSE search to confirm the service. Pure: the request is decoded
 * as the ASN.1 it must be, and the reply pattern is matched against hand-built LDAP messages.
 */
public class LdapsProbeTest {

    private static final ProbeDefinition LDAPS = ProbeDefinitionLoader.load("/probes/ldaps.json");

    private static String bytes(int... values) {
        byte[] b = new byte[values.length];
        for (int i = 0; i < values.length; i++) b[i] = (byte) values[i];
        return new String(b, StandardCharsets.ISO_8859_1);
    }

    private static String outcome(String reply) {
        for (PatternRule rule : LDAPS.state("reply").getPatterns()) {
            if (rule.pattern().matcher(reply).find()) return rule.getOutcome();
        }
        return null;
    }

    @Test
    public void theOnlyRequestIsAnAnonymousRootDseSearch() throws Exception {
        String hex = LDAPS.state("rootDse").getData().substring("hex:".length());
        byte[] request = new byte[hex.length() / 2];
        for (int i = 0; i < request.length; i++) request[i] = (byte) Integer.parseInt(hex.substring(2 * i, 2 * i + 2), 16);

        ASN1Sequence message = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(request));
        assertEquals(2, message.size(), "messageID and one operation, no control");
        assertEquals(1, ASN1Integer.getInstance(message.getObjectAt(0)).intValueExact());
        ASN1TaggedObject operation = ASN1TaggedObject.getInstance(message.getObjectAt(1));
        assertEquals(BERTags.APPLICATION, operation.getTagClass());
        assertEquals(3, operation.getTagNo(), "a SearchRequest: not a bind (0), not a modify");
        ASN1Sequence search = ASN1Sequence.getInstance(operation.getBaseUniversal(false, BERTags.SEQUENCE));
        assertEquals(0, ASN1OctetString.getInstance(search.getObjectAt(0)).getOctets().length, "base object: the RootDSE");
        assertEquals(0, ASN1Enumerated.getInstance(search.getObjectAt(1)).getValue().intValue(), "scope: the base object only");
        assertEquals(0, ASN1Integer.getInstance(search.getObjectAt(3)).intValueExact(), "no size limit asked");
        ASN1TaggedObject filter = ASN1TaggedObject.getInstance(search.getObjectAt(6));
        assertEquals(7, filter.getTagNo(), "a presence filter");
        assertEquals("objectClass", new String(ASN1OctetString.getInstance(filter, false).getOctets(), StandardCharsets.US_ASCII));
        assertEquals(0, ASN1Sequence.getInstance(search.getObjectAt(7)).size(), "no attribute named");

        // nothing else is ever sent
        int sends = 0;
        for (ProbeState state : LDAPS.getStates().values()) if ("send".equals(state.getAction())) sends++;
        assertEquals(1, sends);
    }

    @Test
    public void anLdapReplyConfirmsTheService() {
        // searchResEntry, short length
        assertEquals("ldap", outcome(bytes(0x30, 0x0c, 0x02, 0x01, 0x01, 0x64, 0x07, 0x04, 0x00, 0x30, 0x03, 0x30, 0x01, 0x00)));
        // Active Directory writes four-byte lengths
        assertEquals("ldap", outcome(bytes(0x30, 0x84, 0x00, 0x00, 0x0a, 0x2e, 0x02, 0x01, 0x01, 0x64, 0x84, 0x00, 0x00, 0x0a, 0x25)));
        // searchResDone, also when the server refuses anonymous reads (operationsError)
        assertEquals("ldap", outcome(bytes(0x30, 0x0c, 0x02, 0x01, 0x01, 0x65, 0x07, 0x0a, 0x01, 0x01, 0x04, 0x00, 0x04, 0x00)));
        // a length byte that is a line feed
        assertEquals("ldap", outcome(bytes(0x30, 0x0a, 0x02, 0x01, 0x01, 0x65, 0x05, 0x0a, 0x01, 0x00)));
        assertEquals("record", LDAPS.state("reply").next("ldap"));
    }

    @Test
    public void anythingElseIsRecordedAsTlsWithoutAnLdapReply() {
        assertNull(outcome("HTTP/1.1 400 Bad Request\r\n\r\n"));
        assertNull(outcome("* OK IMAP4rev1 ready\r\n"));
        assertNull(outcome(bytes(0x30, 0x0c, 0x02, 0x01, 0x02, 0x64, 0x07)), "another message id");
        assertNull(outcome(bytes(0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07)), "a bind response was never asked for");
        assertEquals("recordNoLdap", LDAPS.state("reply").next("nomatch"));
        assertEquals("recordNoLdap", LDAPS.state("session").next("error"), "the TLS facts are kept when the second connection fails");
    }

    @Test
    public void itIsTheDeepAssessmentOnTheLdapsPortsOnly() {
        assertTrue(LDAPS.isPortScoped(), "a TLS handshake alone cannot tell LDAP from another service");
        assertTrue(LDAPS.matches(636, "tcp") && LDAPS.matches(3269, "tcp"));
        assertEquals("ldaps", LDAPS.getService());
        assertEquals(Integer.valueOf(90), LDAPS.getOverallTimeoutSec());
        assertEquals("enumerate-versions", LDAPS.state("versions").getAction());
        assertEquals("cert-chain-validate", LDAPS.state("certchain").getAction());
    }
}

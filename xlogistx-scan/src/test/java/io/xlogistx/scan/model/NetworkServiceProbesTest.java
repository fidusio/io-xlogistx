package io.xlogistx.scan.model;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The bundled {@code ldap}, {@code vnc}, {@code x11}, {@code msrpc}, {@code rpcbind} and
 * {@code rpcbind-udp} probes (2026-12-24). Pure: the replies are hand-built from each
 * protocol's wire format and matched the way {@code expect} matches (the first rule that finds,
 * over an ISO-8859-1 decode). Each probe stops after the first exchange: none binds, logs in,
 * lists or reads.
 */
public class NetworkServiceProbesTest {

    private static ProbeDefinition probe(String name) {
        return ProbeDefinitionLoader.load("/probes/" + name + ".json");
    }

    private static String hex(String hex) {
        byte[] b = new byte[hex.length() / 2];
        for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(hex.substring(2 * i, 2 * i + 2), 16);
        return new String(b, StandardCharsets.ISO_8859_1);
    }

    private static String outcome(ProbeDefinition probe, String state, String reply) {
        for (PatternRule rule : probe.state(state).getPatterns()) {
            if (rule.pattern().matcher(reply).find()) return rule.getOutcome();
        }
        return null;
    }

    /** The one capture group of the first rule that matches, as the engine would record it. */
    private static String captured(ProbeDefinition probe, String state, String reply) {
        for (PatternRule rule : probe.state(state).getPatterns()) {
            java.util.regex.Matcher m = rule.pattern().matcher(reply);
            if (m.find()) return m.groupCount() > 0 ? m.group(1) : null;
        }
        return null;
    }

    @Test
    public void theSixAreBundledOnTheirPorts() {
        Set<String> bundled = new java.util.HashSet<>();
        for (ProbeDefinition d : ProbeDefinitionLoader.loadBundled()) bundled.add(d.getName());
        assertTrue(bundled.containsAll(Set.of("ldap", "vnc", "x11", "msrpc", "rpcbind", "rpcbind-udp")), bundled.toString());
        assertTrue(probe("ldap").matches(389, "tcp") && probe("ldap").matches(3268, "tcp"));
        assertTrue(probe("vnc").matches(5900, "tcp") && probe("vnc").matches(5903, "tcp"));
        assertTrue(probe("x11").matches(6000, "tcp") && probe("x11").isPortScoped(), "x11 only on its ports: its reply has no strong signature");
        assertTrue(probe("msrpc").matches(135, "tcp"));
        assertTrue(probe("rpcbind").matches(111, "tcp"));
        assertTrue(probe("rpcbind-udp").matches(111, "udp"));
        assertEquals("rpcbind", probe("rpcbind-udp").getService());
    }

    @Test
    public void ldapIsKnownByItsAnswerToStartTls() {
        ProbeDefinition ldap = probe("ldap");
        // the StartTLS extended request, message 1, OID 1.3.6.1.4.1.1466.20037
        assertEquals("hex:301d02010177188016312e332e362e312e342e312e313436362e3230303337", ldap.state("askStartTls").getData());
        assertEquals("accepted", outcome(ldap, "answer", hex("300c02010178070a010004000400")), "OpenLDAP: success");
        assertEquals("accepted", outcome(ldap, "answer",
                hex("30840000002802010178840000001f0a0100040004008a16312e332e362e312e342e312e313436362e3230303337")), "Active Directory: long lengths");
        assertEquals("refused", outcome(ldap, "answer", hex("300c02010178070a010204000400")), "protocolError: LDAP without StartTLS");
        assertEquals("upgrade", ldap.state("answer").next("accepted"));
        assertEquals("tls-upgrade", ldap.state("upgrade").getAction());
        assertEquals("recordCleartext", ldap.state("answer").next("refused"));
        assertNull(outcome(ldap, "answer", "HTTP/1.1 400 Bad Request\r\n\r\n"));
        assertNull(outcome(ldap, "answer", "SSH-2.0-OpenSSH_9.8\r\n"));
    }

    @Test
    public void vncIsKnownByItsGreetingAndSaysWhetherItAsksForAuthentication() {
        ProbeDefinition vnc = probe("vnc");
        assertEquals("current", outcome(vnc, "greeting", "RFB 003.008\n"));
        assertEquals("RFB 003.008", captured(vnc, "greeting", "RFB 003.008\n"));
        assertEquals("current", outcome(vnc, "greeting", "RFB 003.889\n"), "Apple Remote Desktop");
        assertEquals("old", outcome(vnc, "greeting", "RFB 003.003\n"));
        assertNull(outcome(vnc, "greeting", "SSH-2.0-OpenSSH_9.8\r\n"));
        // 3.7 and later: a count, then that many security types; 1 is None
        assertEquals("auth", outcome(vnc, "types", hex("0102")), "VNC authentication only");
        assertEquals("none", outcome(vnc, "types", hex("020201")), "None among two");
        assertEquals("none", outcome(vnc, "types", hex("0101")), "None alone");
        assertEquals("refused", outcome(vnc, "types", hex("0000000a")), "zero types: the server refuses, a reason follows");
        // 3.3: the server picks, four bytes
        assertEquals("auth", outcome(vnc, "typeOld", hex("00000002")));
        assertEquals("none", outcome(vnc, "typeOld", hex("00000001")));
        assertEquals("refused", outcome(vnc, "typeOld", hex("00000000")));
        assertEquals("recordOpen", vnc.state("types").next("none"));
        assertEquals("recordAuth", vnc.state("types").next("auth"));
    }

    @Test
    public void x11SaysWhetherTheDisplayIsOpen() {
        ProbeDefinition x11 = probe("x11");
        // little-endian, protocol 11.0, no authorization name, no authorization data
        assertEquals("hex:6c000b000000000000000000", x11.state("setup").getData());
        String success = hex("01000b000000") + hex("00".repeat(34)) + "The X.Org Foundation\0\0";
        assertEquals("open", outcome(x11, "reply", success));
        assertEquals("The X.Org Foundation", captured(x11, "reply", success));
        String failed = hex("00160b0000000600") + "No protocol specified\n";
        assertEquals("denied", outcome(x11, "reply", failed));
        assertEquals("No protocol specified", captured(x11, "reply", failed));
        assertEquals("recordOpen", x11.state("reply").next("open"));
        assertEquals("recordDenied", x11.state("reply").next("denied"));
        assertNull(outcome(x11, "reply", "HTTP/1.1 400 Bad Request\r\n\r\n"));
    }

    @Test
    public void msrpcIsKnownByItsBindAcknowledgement() {
        ProbeDefinition msrpc = probe("msrpc");
        String bind = msrpc.state("bind").getData();
        assertEquals(4 + 72 * 2, bind.length(), "a 72-byte bind");
        assertTrue(bind.contains("0883afe11f5dc91191a408002b14a0fa"), "the endpoint mapper interface");
        assertEquals("ack", outcome(msrpc, "reply", hex("05000c03100000004400000001000000b810b810")));
        assertEquals("nak", outcome(msrpc, "reply", hex("05000d03100000001800000001000000")));
        assertNull(outcome(msrpc, "reply", hex("05000c03100000004400000002000000")), "an acknowledgement of another call");
        assertNull(outcome(msrpc, "reply", "HTTP/1.1 400 Bad Request\r\n\r\n"));
    }

    @Test
    public void rpcbindIsKnownByItsReplyToTheNullCall() {
        ProbeDefinition tcp = probe("rpcbind"), udp = probe("rpcbind-udp");
        // xid "nsnk", call, RPC 2, program 100000, version 2, procedure 0, no credential, no verifier
        String call = "6e736e6b0000000000000002000186a0000000020000000000000000000000000000000000000000";
        assertEquals("hex:" + call, udp.state("call").getData());
        assertEquals("hex:80000028" + call, tcp.state("call").getData(), "TCP: a record mark, last fragment of 40 bytes");
        String accepted = "nsnk" + hex("0000000100000000000000000000000000000000");
        assertEquals("accepted", outcome(udp, "reply", accepted));
        assertEquals("accepted", outcome(tcp, "reply", hex("80000018") + accepted));
        assertEquals("denied", outcome(udp, "reply", "nsnk" + hex("0000000100000001")));
        assertNull(outcome(udp, "reply", "abcd" + hex("0000000100000000")), "a reply to another call");
        assertNull(outcome(tcp, "reply", "HTTP/1.1 400 Bad Request\r\n\r\n"));
    }

    @Test
    public void noneOfThemGoesPastTheFirstExchange() {
        for (String name : new String[]{"vnc", "x11", "msrpc", "rpcbind", "rpcbind-udp", "ldap"}) {
            int sends = 0;
            for (ProbeState state : probe(name).getStates().values()) {
                if ("send".equals(state.getAction())) sends++;
            }
            // vnc has two send states, one per protocol generation, on separate branches
            assertTrue(sends <= ("vnc".equals(name) ? 2 : 1), name + " sends " + sends + " messages");
        }
    }
}

package io.xlogistx.scan.model;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The bundled {@code rdp} probe (2026-12-07): its request is a well-formed X.224 connection
 * request, and its patterns sort the replies a Remote Desktop server sends. Pure: the replies
 * are hand-built from the protocol's layout, matched the way {@code expect} matches (the first
 * rule that finds, over an ISO-8859-1 decode). Nothing here touches a wire.
 */
public class RdpProbeTest {

    private static final ProbeDefinition RDP = ProbeDefinitionLoader.load("/probes/rdp.json");

    private static String bytes(int... values) {
        byte[] b = new byte[values.length];
        for (int i = 0; i < values.length; i++) b[i] = (byte) values[i];
        return new String(b, StandardCharsets.ISO_8859_1);
    }

    /** A connection confirm carrying a negotiation block: type, flags, the four value bytes. */
    private static String confirm(int type, int flags, int value, int sourceReference) {
        return bytes(3, 0, 0, 0x13, 0x0e, 0xd0, 0, 0, sourceReference, 0x34, 0, type, flags, 8, 0, value, 0, 0, 0);
    }

    /** The outcome of the first rule that matches, as {@code expect} decides; null for none. */
    private static String outcome(String reply) {
        for (PatternRule rule : RDP.state("negotiate").getPatterns()) {
            if (rule.pattern().matcher(reply).find()) return rule.getOutcome();
        }
        return null;
    }

    @Test
    public void theRequestIsOneConnectionRequestOfferingTlsAndCredSsp() {
        String data = RDP.state("sendRequest").getData();
        assertTrue(data.startsWith("hex:"), data);
        String hex = data.substring(4);
        byte[] request = new byte[hex.length() / 2];
        for (int i = 0; i < request.length; i++) request[i] = (byte) Integer.parseInt(hex.substring(2 * i, 2 * i + 2), 16);
        assertEquals(19, request.length);
        assertEquals(request.length, ((request[2] & 0xff) << 8) | (request[3] & 0xff), "the TPKT length is the whole packet");
        assertEquals(request.length - 5, request[4] & 0xff, "the X.224 length indicator");
        assertEquals(0xe0, request[5] & 0xff, "a connection request");
        // the negotiation request: type 1, flags 0, length 8, protocols TLS | CredSSP
        assertArrayEquals(new byte[]{1, 0, 8, 0, 3, 0, 0, 0}, java.util.Arrays.copyOfRange(request, 11, 19));
        assertEquals(Boolean.TRUE, RDP.state("connect").getUpgradable(), "tls-upgrade needs an upgradable connect");
    }

    @Test
    public void theSelectedProtocolDecidesTheOutcome() {
        assertEquals("tls", outcome(confirm(2, 0, 1, 0x12)));
        assertEquals("credssp", outcome(confirm(2, 0, 2, 0x12)));
        assertEquals("standard", outcome(confirm(2, 0, 0, 0x12)));
        assertEquals("other", outcome(confirm(2, 0, 8, 0x12)), "a protocol that was not offered");
        assertEquals("failure", outcome(confirm(3, 0, 2, 0x12)), "a negotiation failure, whatever its code");
        // both TLS outcomes upgrade; the others are recorded without a handshake
        assertEquals("upgrade", RDP.state("negotiate").next("tls"));
        assertEquals("upgrade", RDP.state("negotiate").next("credssp"));
        assertEquals("recordStandard", RDP.state("negotiate").next("standard"));
        assertEquals("tls-upgrade", RDP.state("upgrade").getAction());
    }

    @Test
    public void theFlagsByteAWindowsServerSetsDoesNotHideTheServer() {
        // Windows answers with flags such as 0x0f or 0x1f; matched as \x00 no modern server was recognised
        assertEquals("credssp", outcome(confirm(2, 0x1f, 2, 0x12)));
        assertEquals("tls", outcome(confirm(2, 0x0f, 1, 0x12)));
        assertEquals("standard", outcome(confirm(2, 0x01, 0, 0x12)));
        assertEquals("failure", outcome(confirm(3, 0x01, 5, 0x12)));
    }

    @Test
    public void aLineFeedByteInTheReferenceStillMatches() {
        // the five reference bytes are arbitrary: "." would refuse 0x0a
        assertEquals("credssp", outcome(confirm(2, 0x1f, 2, 0x0a)));
        assertEquals("tls", outcome(confirm(2, 0, 1, 0x0d)));
    }

    @Test
    public void anOldServersBareConfirmIsStandardSecurityAndOtherServicesAreNotRdp() {
        assertEquals("standard", outcome(bytes(3, 0, 0, 0x0b, 0x06, 0xd0, 0, 0, 0x12, 0x34, 0)));
        assertNull(outcome("SSH-2.0-OpenSSH_9.8\r\n"));
        assertNull(outcome("HTTP/1.1 400 Bad Request\r\n\r\n"));
        assertNull(outcome(bytes(3, 0, 0, 0x0b, 0x06, 0xe0, 0, 0, 0, 0, 0)), "a request echoed back is not a confirm");
        assertFalse(RDP.isPortScoped());
        assertEquals("rdp", RDP.getService());
    }
}

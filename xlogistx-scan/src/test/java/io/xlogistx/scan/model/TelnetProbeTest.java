package io.xlogistx.scan.model;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * The bundled {@code telnet} probe (2026-12-07): it sends nothing and recognises a Telnet
 * server by what the server says first, the option negotiation or a bare login prompt. Pure:
 * the greetings are hand-built and matched the way {@code expect} matches (the first rule that
 * finds, over an ISO-8859-1 decode).
 */
public class TelnetProbeTest {

    private static final ProbeDefinition TELNET = ProbeDefinitionLoader.load("/probes/telnet.json");

    private static String bytes(int... values) {
        byte[] b = new byte[values.length];
        for (int i = 0; i < values.length; i++) b[i] = (byte) values[i];
        return new String(b, StandardCharsets.ISO_8859_1);
    }

    private static String outcome(String greeting) {
        for (PatternRule rule : TELNET.state("greeting").getPatterns()) {
            if (rule.pattern().matcher(greeting).find()) return rule.getOutcome();
        }
        return null;
    }

    @Test
    public void theProbeOnlyListens() {
        for (ProbeState state : TELNET.getStates().values()) {
            String action = state.getAction();
            assertEquals(true, "connect".equals(action) || "expect".equals(action) || "record".equals(action)
                    || "done".equals(action) || "fail".equals(action), "no send, no TLS: " + action);
        }
        assertEquals("telnet", TELNET.getService());
        assertEquals(true, TELNET.matches(23, "tcp") && TELNET.matches(2323, "tcp"));
    }

    @Test
    public void anOptionNegotiationIsTelnet() {
        // IAC DO TERMINAL-TYPE, IAC WILL ECHO: what a Linux telnetd and most devices open with
        assertEquals("negotiation", outcome(bytes(0xff, 0xfd, 0x18, 0xff, 0xfb, 0x01)));
        assertEquals("negotiation", outcome(bytes(0xff, 0xfb, 0x03)), "IAC WILL");
        assertEquals("negotiation", outcome(bytes(0xff, 0xfc, 0x0a)), "IAC WONT, with a line-feed valued option");
        assertEquals("negotiation", outcome(bytes(0xff, 0xfe, 0x00)), "IAC DONT");
        assertEquals("record", TELNET.state("greeting").next("negotiation"));
    }

    @Test
    public void aBareLoginPromptIsTelnet() {
        assertEquals("prompt", outcome("\r\nUbuntu 22.04 LTS\r\nrouter login: "));
        assertEquals("prompt", outcome("User Access Verification\r\n\r\nUsername: "));
        assertEquals("prompt", outcome("Password:"));
        assertEquals("recordPrompt", TELNET.state("greeting").next("prompt"));
    }

    @Test
    public void otherServicesAreNotTelnet() {
        assertNull(outcome("SSH-2.0-OpenSSH_9.8\r\n"));
        assertNull(outcome("220 ProFTPD Server ready.\r\n"));
        assertNull(outcome("220 mail.example.com ESMTP Postfix\r\n"));
        assertNull(outcome("+OK POP3 server ready\r\n"));
        assertNull(outcome("HTTP/1.1 400 Bad Request\r\n\r\n"));
        assertNull(outcome(bytes(3, 0, 0, 0x13, 0x0e, 0xd0, 0, 0, 0x12, 0x34, 0)), "an RDP confirm");
        assertNull(outcome(bytes(0xff, 0xf0, 0x01)), "IAC followed by a command that is not WILL/WONT/DO/DONT");
        assertNull(outcome("Last login: Mon Dec  7 from 10.0.0.1\r\n$ "), "a prompt word in the middle of a line");
    }
}

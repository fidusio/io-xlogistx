package io.xlogistx.scan.runtime;

import io.xlogistx.scan.model.ProbeDefinition;
import io.xlogistx.scan.model.ProbeDefinitionLoader;
import io.xlogistx.scan.result.ProbeResult;
import io.xlogistx.scan.runtime.ScriptedTransport.Conn;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.zoxweb.shared.net.IPAddress;

import static io.xlogistx.scan.runtime.ScriptedTransport.connected;
import static io.xlogistx.scan.runtime.ScriptedTransport.inbound;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The engine hands a definition's policy to the result it builds, and hands nothing for a
 * definition that declares none: a non-TLS probe runs and reports exactly as before. Driven on
 * the scripted transport, no socket.
 */
public class PolicyPassThroughTest {

    private static final int TIMEOUT = 3;

    private ScriptedTransport tx;
    private ManualScheduler clock;

    @BeforeEach
    public void fresh() {
        tx = new ScriptedTransport();
        clock = new ManualScheduler();
    }

    private void start(ProbeDefinition def, int port) {
        ProbeContext ctx = tx.newContext(clock, new IPAddress("127.0.0.1", port), def, TIMEOUT);
        ctx.start();
    }

    @Test
    public void aDefinitionsPolicyReachesItsResult() {
        ProbeDefinition def = ProbeDefinitionLoader.parse("{\"name\":\"with-policy\",\"service\":\"x\",\"ports\":[1],"
                + "\"start\":\"connect\",\"states\":{\"connect\":{\"action\":\"connect\",\"on\":{\"connected\":\"done\","
                + "\"error\":\"fail\",\"timeout\":\"fail\"}},\"done\":{\"action\":\"done\"},\"fail\":{\"action\":\"fail\"}},"
                + "\"policy\":{\"id\":\"P\",\"rules\":[{\"id\":\"R\",\"severity\":\"INFO\",\"title\":\"t\","
                + "\"fact\":\"tls-state\",\"anyOf\":[\"NONE\"]}]}}", "with-policy");
        start(def, 1);
        connected(tx.last());
        ProbeResult r = tx.delivered.get(0);
        assertTrue(r.isSuccess());
        assertNotNull(r.getPolicy());
        assertEquals("P", r.getPolicy().getId());
        assertNull(r.toNVGenericMap().get("policy"), "the policy is carried, not recorded as a fact");
    }

    @Test
    public void aNonTlsProbeWithoutAPolicyRunsAndReportsAsBefore() {
        ProbeDefinition ssh = null;
        for (ProbeDefinition d : ProbeDefinitionLoader.loadBundled()) {
            if ("ssh".equals(d.getName())) ssh = d;
        }
        assertNotNull(ssh);
        start(ssh, 22);
        Conn c = tx.last();
        connected(c);
        inbound(c, "SSH-2.0-OpenSSH_9.6\r\n");
        ProbeResult r = tx.delivered.get(0);
        assertTrue(r.isSuccess());
        assertEquals("ssh", r.getService());
        assertEquals("OpenSSH_9.6", r.getServiceVersion());
        assertNull(r.getPolicy());
        assertNull(r.toNVGenericMap().get("policy"));
    }
}

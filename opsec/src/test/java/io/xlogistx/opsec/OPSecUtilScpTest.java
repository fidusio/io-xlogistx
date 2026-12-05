package io.xlogistx.opsec;

import org.apache.sshd.common.file.virtualfs.VirtualFileSystemFactory;
import org.apache.sshd.scp.server.ScpCommandFactory;
import org.apache.sshd.server.SshServer;
import org.apache.sshd.server.keyprovider.SimpleGeneratorHostKeyProvider;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.zoxweb.shared.security.SShURI;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

/**
 * SCP upload round trips against an in-process SSH server.
 */
@Timeout(60)
public class OPSecUtilScpTest {

    private static final String USER = "deployer";
    private static final String PASSWORD = "s3cret-pw";
    private static final byte[] CERT = ("-----BEGIN CERTIFICATE-----\n"
            + "MIIBtest0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUV\n"
            + "-----END CERTIFICATE-----\n").getBytes(StandardCharsets.US_ASCII);

    @TempDir
    Path remoteRoot;
    @TempDir
    Path localDir;

    private SshServer server;

    @BeforeEach
    void startServer() throws IOException {
        server = SshServer.setUpDefaultServer();
        server.setHost("127.0.0.1");
        server.setPort(0);
        server.setKeyPairProvider(new SimpleGeneratorHostKeyProvider(localDir.resolve("host.key")));
        server.setPasswordAuthenticator((user, password, session) -> USER.equals(user) && PASSWORD.equals(password));
        server.setCommandFactory(new ScpCommandFactory());
        server.setFileSystemFactory(new VirtualFileSystemFactory(remoteRoot));
        server.start();
    }

    @AfterEach
    void stopServer() throws IOException {
        if (server != null)
            server.stop(true);
    }

    private SShURI uri(String password) {
        return SShURI.parse(USER + ":" + password + "@127.0.0.1:" + server.getPort());
    }

    @Test
    void uploadStreamWithSize() throws IOException {
        OPSecUtil.scpUpload(uri(PASSWORD), new ByteArrayInputStream(CERT), CERT.length, "/server.crt");
        assertArrayEquals(CERT, Files.readAllBytes(remoteRoot.resolve("server.crt")));
    }

    @Test
    void uploadBytes() throws IOException {
        OPSecUtil.scpUpload(uri(PASSWORD), CERT, "/key.pub");
        assertArrayEquals(CERT, Files.readAllBytes(remoteRoot.resolve("key.pub")));
    }

    @Test
    void uploadFile() throws IOException {
        File local = localDir.resolve("local.crt").toFile();
        Files.write(local.toPath(), CERT);
        OPSecUtil.scpUpload(uri(PASSWORD), local, "/from-file.crt");
        assertArrayEquals(CERT, Files.readAllBytes(remoteRoot.resolve("from-file.crt")));
    }

    @Test
    void uploadReplacesExistingFile() throws IOException {
        Files.write(remoteRoot.resolve("server.crt"), "old content that is longer than the new one, much longer".getBytes(StandardCharsets.US_ASCII));
        byte[] fresh = "new".getBytes(StandardCharsets.US_ASCII);
        OPSecUtil.scpUpload(uri(PASSWORD), fresh, "/server.crt");
        assertArrayEquals(fresh, Files.readAllBytes(remoteRoot.resolve("server.crt")));
    }

    @Test
    void cliUploadsFile() throws IOException {
        Path local = localDir.resolve("cli.crt");
        Files.write(local, CERT);
        SSHRemote.main("ssh-uris=" + USER + ":" + PASSWORD + "@127.0.0.1:" + server.getPort(),
                "file=" + local, "remote=/cli.crt");
        assertArrayEquals(CERT, Files.readAllBytes(remoteRoot.resolve("cli.crt")));
    }

    @Test
    void cliUploadsStandardInput() throws IOException {
        InputStream in = System.in;
        try {
            System.setIn(new ByteArrayInputStream(CERT));
            SSHRemote.main("ssh-uris=" + USER + ":" + PASSWORD + "@127.0.0.1:" + server.getPort(),
                    "remote=/stdin.crt");
        } finally {
            System.setIn(in);
        }
        assertArrayEquals(CERT, Files.readAllBytes(remoteRoot.resolve("stdin.crt")));
    }

    @Test
    void wrongPasswordFails() {
        assertThrows(IOException.class, () -> OPSecUtil.scpUpload(uri("wrong-pw"), CERT, "/server.crt"));
        assertFalse(Files.exists(remoteRoot.resolve("server.crt")));
    }

    @Test
    void shortStreamFails() {
        IOException e = assertThrows(IOException.class,
                () -> OPSecUtil.scpUpload(uri(PASSWORD), new ByteArrayInputStream(CERT), CERT.length + 10, "/short.crt"));
        assertTrue(e.getMessage().contains("data ended at " + CERT.length + " of " + (CERT.length + 10)), e.getMessage());
    }
}

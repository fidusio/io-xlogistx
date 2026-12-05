package io.xlogistx.opsec;


import org.zoxweb.shared.security.SShURI;
import org.zoxweb.shared.util.ParamUtil;
import org.zoxweb.shared.util.SUS;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.util.Arrays;

/**
 * Runs a command on remote hosts over ssh, and/or uploads a file to them over scp.
 * With remote= the content of file= (or standard input when file= is absent) is uploaded
 * to that remote path first, then command= is run when present.
 */
public class SSHRemote {

    public static void main(String... args) {
        try {
            ParamUtil.ParamMap params = ParamUtil.parse("=", args);

            String[] sshURIsParams = ParamUtil.parseWithSep(",", params.stringValue("ssh-uris"));
            //String password = params.stringValue("password", true);
            String command = params.stringValue("command", true);
            String file = params.stringValue("file", true);
            String remote = params.stringValue("remote", true);
            String pemKey = params.stringValue("pem", true);
            KeyPair[] keys = null;

            if (remote == null && file != null)
                throw new IllegalArgumentException("file= needs remote=");
            if (remote == null && command == null)
                throw new IllegalArgumentException("command= or remote= is required");

            URI pemURI = null;
            if (pemKey != null) {
                try {
                    pemURI = new URI(pemKey);

                } catch (Exception e) {
                    pemURI = Paths.get(pemKey).toFile().toURI();
                }
                keys = OPSecUtil.loadKeyPairFromPath(pemURI);
            }

            // loaded once, the same content goes to every host
            byte[] data = null;
            if (remote != null)
                data = file != null ? Files.readAllBytes(Paths.get(file)) : readAll(System.in);


            System.out.println("sshURIs: " + Arrays.toString(sshURIsParams));
            SShURI[] sshURIs = new SShURI[sshURIsParams.length];
            for (int i = 0; i < sshURIsParams.length; i++)
                sshURIs[i] = SShURI.parse(sshURIsParams[i]);


            for (SShURI h : sshURIs) {
                try {
                    boolean withKeys = SUS.isEmpty(h.credential) && keys != null;
                    if (!withKeys && SUS.isEmpty(h.credential)) {
                        System.out.println(h + " has no credentials");
                        continue;
                    }

                    if (remote != null) {
                        if (withKeys)
                            OPSecUtil.scpUpload(h, keys, new ByteArrayInputStream(data), data.length, remote);
                        else
                            OPSecUtil.scpUpload(h, data, remote);
                        System.out.println(h + "\nuploaded " + data.length + " bytes to " + remote);
                    }

                    if (command != null) {
                        if (withKeys)
                            System.out.println(h + "\n" + OPSecUtil.sshCommand(h, keys, command));
                        else
                            System.out.println(h + "\n" + OPSecUtil.sshCommand(h, command));
                    }
                } catch (Exception e) {
                    e.printStackTrace();
                    System.err.println("error for " + h);
                }
            }


        } catch (Exception e) {
            e.printStackTrace();

            System.err.println("Usage: ssh-uris=root:[password or credential]@192.168.1.1,root@google.com:2022  [pem=google.privateKey.pem] [command=\"ls -ls\"] [remote=/remote/path/server.crt [file=server.crt]]");
            System.err.println("       remote= uploads file= over scp, or standard input when file= is absent; command= then runs if present");
        }
    }

    private static byte[] readAll(InputStream is) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        int read;
        while ((read = is.read(buffer)) != -1)
            baos.write(buffer, 0, read);
        return baos.toByteArray();
    }
}

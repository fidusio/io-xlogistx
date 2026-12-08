package io.xlogistx.opsec;


import org.apache.sshd.client.SshClient;
import org.apache.sshd.client.channel.ClientChannel;
import org.apache.sshd.client.channel.ClientChannelEvent;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.common.keyprovider.FileKeyPairProvider;
import org.apache.sshd.common.keyprovider.KeyPairProvider;
import org.apache.sshd.scp.client.ScpClientCreator;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cert.ocsp.*;
import org.bouncycastle.jcajce.SecretKeyWithEncapsulation;
import org.bouncycastle.jcajce.spec.KEMExtractSpec;
import org.bouncycastle.jcajce.spec.KEMGenerateSpec;
import org.bouncycastle.openssl.PEMDecryptorProvider;
import org.bouncycastle.openssl.PEMEncryptedKeyPair;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8DecryptorProviderBuilder;
import org.bouncycastle.openssl.jcajce.JcePEMDecryptorProviderBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.InputDecryptorProvider;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.PKCS10CertificationRequestBuilder;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.bouncycastle.tls.CipherSuite;
import org.zoxweb.server.io.UByteArrayOutputStream;
import org.zoxweb.server.logging.LogWrapper;
import org.zoxweb.server.security.CryptoUtil;
import org.zoxweb.server.security.SecUtil;
import org.zoxweb.shared.crypto.CryptoConst;
import org.zoxweb.shared.io.SharedIOUtil;
import org.zoxweb.shared.security.SShURI;
import org.zoxweb.shared.util.*;

import javax.crypto.*;
import java.io.*;
import java.math.BigInteger;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.file.attribute.PosixFilePermission;
import java.security.*;
import java.security.cert.*;
import java.security.cert.Certificate;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.InvalidKeySpecException;
import java.util.*;


public class OPSecUtil {


    public static final LogWrapper log = new LogWrapper(OPSecUtil.class).setEnabled(false);


    // OID Constants for certificate extensions
    public static final String OID_CRL_DISTRIBUTION_POINTS = "2.5.29.31";
    public static final String OID_AUTHORITY_INFO_ACCESS = "1.3.6.1.5.5.7.1.1";
    public static final String OID_OCSP = "1.3.6.1.5.5.7.48.1";
    public static final String OID_CA_ISSUERS = "1.3.6.1.5.5.7.48.2";
    // TLS 1.3 cipher suites (always AEAD)
    public static final int[] ALL_TLS13_CIPHERS = {
            CipherSuite.TLS_AES_256_GCM_SHA384,
            CipherSuite.TLS_AES_128_GCM_SHA256,
            CipherSuite.TLS_CHACHA20_POLY1305_SHA256,
            CipherSuite.TLS_AES_128_CCM_SHA256,
            CipherSuite.TLS_AES_128_CCM_8_SHA256
    };

    // TLS 1.2 strong cipher suites (GCM, ChaCha20)
    public static final int[] ALL_TLS12_STRONG = {
            // ECDHE with ECDSA
            CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            CipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            // ECDHE with RSA
            CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            CipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            // DHE with RSA
            CipherSuite.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384,
            CipherSuite.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
            CipherSuite.TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    };

    // TLS 1.2 weak cipher suites (CBC modes, older ciphers)
    public static final int[] ALL_TLS12_WEAK = {
            // ECDHE with CBC (acceptable but not ideal)
            CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
            CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
            CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
            CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
            CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384,
            CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
            CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
            CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
            // DHE with CBC
            CipherSuite.TLS_DHE_RSA_WITH_AES_256_CBC_SHA256,
            CipherSuite.TLS_DHE_RSA_WITH_AES_128_CBC_SHA256,
            CipherSuite.TLS_DHE_RSA_WITH_AES_256_CBC_SHA,
            CipherSuite.TLS_DHE_RSA_WITH_AES_128_CBC_SHA,
            // RSA key exchange (no forward secrecy)
            CipherSuite.TLS_RSA_WITH_AES_256_GCM_SHA384,
            CipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256,
            CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA256,
            CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA256,
            CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA,
            CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA,
            // 3DES (weak)
            CipherSuite.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
            CipherSuite.TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA,
            CipherSuite.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
    };

    // Insecure cipher suites (should not be used)
    public static final int[] ALL_TLS12_INSECURE = {
            // NULL encryption
            CipherSuite.TLS_RSA_WITH_NULL_SHA256,
            CipherSuite.TLS_RSA_WITH_NULL_SHA,
            CipherSuite.TLS_RSA_WITH_NULL_MD5,
            // RC4
            CipherSuite.TLS_RSA_WITH_RC4_128_SHA,
            CipherSuite.TLS_RSA_WITH_RC4_128_MD5,
            // Anonymous (no authentication)
            CipherSuite.TLS_DH_anon_WITH_AES_256_GCM_SHA384,
            CipherSuite.TLS_DH_anon_WITH_AES_128_GCM_SHA256,
            CipherSuite.TLS_DH_anon_WITH_AES_256_CBC_SHA256,
            CipherSuite.TLS_DH_anon_WITH_AES_128_CBC_SHA256,
    };

    /**
     * Certificate revocation status
     */
    public enum RevocationStatus {
        /** Certificate is not revoked */
        GOOD,
        /** Certificate is revoked */
        REVOKED,
        /** Revocation status could not be determined (issuer missing, timeout,
         *  responder said "unknown"): it <i>should</i> be checkable but wasn't. */
        UNKNOWN,
        /** Revocation checking is not applicable by CA design - the certificate
         *  provides no OCSP responder and is not stapled (e.g. Let's Encrypt's
         *  short-lived-cert / CRL model). This is a normal, expected state, NOT
         *  a failure, and must not be penalized like {@link #UNKNOWN}/{@link #ERROR}. */
        NOT_SUPPORTED,
        /** Error occurred during revocation check */
        ERROR
    }

    /**
     * Result of a certificate revocation check
     */
    public static class RevocationResult {
        private final RevocationStatus status;
        private final String method;          // "OCSP", "CRL", or "NONE"
        private final String errorMessage;
        private final Long revocationDate;    // null if not revoked
        private final String revocationReason; // CRL reason code if revoked

        public RevocationResult(RevocationStatus status, String method, String errorMessage,
                               Long revocationDate, String revocationReason) {
            this.status = status;
            this.method = method;
            this.errorMessage = errorMessage;
            this.revocationDate = revocationDate;
            this.revocationReason = revocationReason;
        }

        public static RevocationResult good(String method) {
            return new RevocationResult(RevocationStatus.GOOD, method, null, null, null);
        }

        public static RevocationResult revoked(String method, Long revocationDate, String reason) {
            return new RevocationResult(RevocationStatus.REVOKED, method, null, revocationDate, reason);
        }

        public static RevocationResult unknown(String method, String message) {
            return new RevocationResult(RevocationStatus.UNKNOWN, method, message, null, null);
        }

        /** Revocation not applicable by CA design (no OCSP, not stapled). */
        public static RevocationResult notSupported(String method, String message) {
            return new RevocationResult(RevocationStatus.NOT_SUPPORTED, method, message, null, null);
        }

        public static RevocationResult error(String method, String message) {
            return new RevocationResult(RevocationStatus.ERROR, method, message, null, null);
        }

        public RevocationStatus getStatus() { return status; }
        public String getMethod() { return method; }
        public String getErrorMessage() { return errorMessage; }
        public Long getRevocationDate() { return revocationDate; }
        public String getRevocationReason() { return revocationReason; }

        @Override
        public String toString() {
            StringBuilder sb = new StringBuilder("RevocationResult{status=").append(status);
            sb.append(", method=").append(method);
            if (errorMessage != null) sb.append(", error=").append(errorMessage);
            if (revocationDate != null) sb.append(", date=").append(new java.util.Date(revocationDate));
            if (revocationReason != null) sb.append(", reason=").append(revocationReason);
            return sb.append("}").toString();
        }
    }

    // ==================== Certificate chain trust (PKIX) ====================

    /**
     * Outcome of validating a server-presented chain against the system trust
     * anchors. Only {@link #TRUSTED} means the chain anchors to a trusted Root
     * CA; everything else is a trust failure (except {@link #UNKNOWN}, which is
     * a soft-fail when the trust store itself is unavailable).
     */
    public enum ChainTrust {
        TRUSTED,
        UNTRUSTED_ROOT,
        INCOMPLETE_CHAIN,
        SELF_SIGNED,
        EXPIRED_IN_CHAIN,
        INVALID_SIGNATURE,
        UNKNOWN
    }

    public static class ChainTrustResult {
        private final ChainTrust trust;
        private final String message;
        // The trusted Root CA the chain validated against (from the local
        // trust store, NOT sent by the server). null unless TRUSTED.
        private X509Certificate trustAnchor;

        public ChainTrustResult(ChainTrust trust, String message) {
            this.trust = trust;
            this.message = message;
        }

        public ChainTrust getTrust() { return trust; }
        public String getMessage() { return message; }
        /** The matched trusted Root CA (resolved from the trust store), or null. */
        public X509Certificate getTrustAnchor() { return trustAnchor; }
        public ChainTrustResult trustAnchor(X509Certificate a) { this.trustAnchor = a; return this; }
        public boolean isTrusted() { return trust == ChainTrust.TRUSTED; }
        /** A definitive trust failure (not TRUSTED and not the soft UNKNOWN). */
        public boolean isHardFailure() {
            return trust != ChainTrust.TRUSTED && trust != ChainTrust.UNKNOWN;
        }

        @Override
        public String toString() {
            return "ChainTrustResult{" + trust + (message != null ? ": " + message : "") + "}";
        }
    }

    // Lazily-loaded, cached system trust anchors (JDK cacerts, overridable via
    // javax.net.ssl.trustStore). Loaded once; failure is non-fatal (UNKNOWN).
    private static volatile Set<TrustAnchor> trustAnchors;
    private static volatile String trustAnchorError;
    private static final Object TRUST_LOCK = new Object();

    private static Set<TrustAnchor> systemTrustAnchors() {
        Set<TrustAnchor> ta = trustAnchors;
        if (ta != null || trustAnchorError != null) {
            return ta;
        }
        synchronized (TRUST_LOCK) {
            if (trustAnchors != null || trustAnchorError != null) {
                return trustAnchors;
            }
            try {
                String path = System.getProperty("javax.net.ssl.trustStore");
                String pwd = System.getProperty("javax.net.ssl.trustStorePassword", "changeit");
                String type = System.getProperty("javax.net.ssl.trustStoreType", KeyStore.getDefaultType());
                File f;
                if (path != null && !path.isEmpty()) {
                    f = new File(path);
                } else {
                    f = new File(System.getProperty("java.home"), "lib/security/cacerts");
                }
                KeyStore ks = loadKeyStore(f, type, pwd);
                Set<TrustAnchor> set = new HashSet<>();
                for (Enumeration<String> aliases = ks.aliases(); aliases.hasMoreElements(); ) {
                    String alias = aliases.nextElement();
                    Certificate c = ks.getCertificate(alias);
                    if (c instanceof X509Certificate) {
                        set.add(new TrustAnchor((X509Certificate) c, null));
                    }
                }
                if (set.isEmpty()) {
                    trustAnchorError = "trust store contained no certificates: " + f;
                } else {
                    trustAnchors = set;
                }
            } catch (Exception e) {
                trustAnchorError = "trust store unavailable: " + e.getMessage();
                if (log.isEnabled()) {
                    log.getLogger().info(trustAnchorError);
                }
            }
            return trustAnchors;
        }
    }

    private static KeyStore loadKeyStore(File f, String type, String pwd) throws Exception {
        Exception last = null;
        for (String t : new String[]{type, "JKS", "PKCS12"}) {
            if (t == null) continue;
            try (InputStream in = new FileInputStream(f)) {
                KeyStore ks = KeyStore.getInstance(t);
                ks.load(in, pwd != null ? pwd.toCharArray() : null);
                return ks;
            } catch (Exception e) {
                last = e;
            }
        }
        throw last != null ? last : new IOException("cannot load trust store " + f);
    }

    private static boolean isSelfSigned(X509Certificate c) {
        return c.getSubjectX500Principal().equals(c.getIssuerX500Principal());
    }

    /**
     * Validate a server-presented certificate chain (leaf first) all the way to
     * a trusted Root CA using JCA PKIX path validation against the system trust
     * anchors. Revocation is intentionally disabled here (handled separately,
     * soft-fail). Never throws; an unloadable trust store yields
     * {@link ChainTrust#UNKNOWN}.
     *
     * @param chain server certificate chain, leaf at index 0
     * @return structured trust outcome
     */
    public ChainTrustResult validateChain(X509Certificate[] chain) {
        if (chain == null || chain.length == 0) {
            return new ChainTrustResult(ChainTrust.INCOMPLETE_CHAIN, "empty certificate chain");
        }

        // A self-signed end-entity (no separate CA) is, by definition, not
        // anchored to a trusted root unless explicitly pinned.
        if (chain.length == 1 && isSelfSigned(chain[0])) {
            return new ChainTrustResult(ChainTrust.SELF_SIGNED,
                    "leaf certificate is self-signed (" + chain[0].getSubjectX500Principal().getName() + ")");
        }

        Set<TrustAnchor> anchors = systemTrustAnchors();
        if (anchors == null || anchors.isEmpty()) {
            return new ChainTrustResult(ChainTrust.UNKNOWN,
                    trustAnchorError != null ? trustAnchorError : "trust store unavailable");
        }

        try {
            // PKIX wants the path to stop at a cert issued by an anchor and not
            // include the anchor itself; drop a server-sent self-signed root.
            List<X509Certificate> path = new ArrayList<>(Arrays.asList(chain));
            if (path.size() > 1 && isSelfSigned(path.get(path.size() - 1))) {
                path.remove(path.size() - 1);
            }

            CertPath certPath = CertificateFactory.getInstance("X.509").generateCertPath(path);
            PKIXParameters params = new PKIXParameters(anchors);
            params.setRevocationEnabled(false); // revocation handled elsewhere (soft-fail)

            PKIXCertPathValidatorResult pkixResult =
                    (PKIXCertPathValidatorResult) CertPathValidator.getInstance("PKIX").validate(certPath, params);
            X509Certificate anchorCert = pkixResult.getTrustAnchor() != null
                    ? pkixResult.getTrustAnchor().getTrustedCert() : null;
            return new ChainTrustResult(ChainTrust.TRUSTED, null).trustAnchor(anchorCert);
        } catch (CertPathValidatorException e) {
            return new ChainTrustResult(classifyPkixFailure(e), pkixMessage(e));
        } catch (Exception e) {
            // Malformed path / cannot build CertPath etc. - treat as a chain
            // structure problem rather than a hard "untrusted" verdict.
            return new ChainTrustResult(ChainTrust.INCOMPLETE_CHAIN,
                    "chain could not be assembled: " + e.getMessage());
        }
    }

    private static ChainTrust classifyPkixFailure(CertPathValidatorException e) {
        Throwable cause = e.getCause();
        if (cause instanceof CertificateExpiredException || cause instanceof CertificateNotYetValidException) {
            return ChainTrust.EXPIRED_IN_CHAIN;
        }
        String m = e.getMessage() != null ? e.getMessage().toLowerCase(Locale.ROOT) : "";
        if (m.contains("unable to find valid certification path") || m.contains("trustanchor")
                || m.contains("trust anchor")) {
            return ChainTrust.UNTRUSTED_ROOT;
        }
        if (m.contains("signature")) {
            return ChainTrust.INVALID_SIGNATURE;
        }
        if (m.contains("not chain") || m.contains("issuer") || m.contains("does not chain")) {
            return ChainTrust.INCOMPLETE_CHAIN;
        }
        if (m.contains("expired") || m.contains("not yet valid")) {
            return ChainTrust.EXPIRED_IN_CHAIN;
        }
        return ChainTrust.UNTRUSTED_ROOT;
    }

    private static String pkixMessage(CertPathValidatorException e) {
        StringBuilder sb = new StringBuilder(e.getMessage() != null ? e.getMessage() : "PKIX validation failed");
        if (e.getCause() != null && e.getCause().getMessage() != null) {
            sb.append(" (").append(e.getCause().getMessage()).append(')');
        }
        if (e.getIndex() >= 0) {
            sb.append(" [at chain index ").append(e.getIndex()).append(']');
        }
        return sb.toString();
    }

    // ==================== Hostname verification (RFC 6125) ====================

    public static class HostnameResult {
        private final boolean matched;
        private final List<String> presentedNames;
        private final String message;

        public HostnameResult(boolean matched, List<String> presentedNames, String message) {
            this.matched = matched;
            this.presentedNames = presentedNames;
            this.message = message;
        }

        public boolean isMatched() { return matched; }
        public List<String> getPresentedNames() { return presentedNames; }
        public String getMessage() { return message; }

        @Override
        public String toString() {
            return "HostnameResult{matched=" + matched + ", names=" + presentedNames
                    + (message != null ? ", " + message : "") + "}";
        }
    }

    /**
     * RFC 6125 hostname check of the leaf certificate against the scanned host.
     * SAN dNSName (with single leftmost-label wildcard) / iPAddress, CN
     * fallback only when no dNSName SAN is present. Report-only: callers decide
     * severity. Never throws.
     *
     * @param leaf the leaf certificate
     * @param host the host that was scanned (DNS name or IP literal)
     */
    public HostnameResult matchesHostname(X509Certificate leaf, String host) {
        List<String> presented = new ArrayList<>();
        if (leaf == null || host == null || host.isEmpty()) {
            return new HostnameResult(false, presented, "no certificate or host");
        }
        String h = host.trim().toLowerCase(Locale.ROOT);
        // strip a trailing dot and any :port
        if (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        int colon = h.indexOf(':');
        boolean looksIPv6 = h.indexOf(':') != h.lastIndexOf(':');
        if (colon > 0 && !looksIPv6) h = h.substring(0, colon);

        List<String> dnsNames = new ArrayList<>();
        List<String> ipNames = new ArrayList<>();
        try {
            java.util.Collection<List<?>> sans = leaf.getSubjectAlternativeNames();
            if (sans != null) {
                for (List<?> san : sans) {
                    if (san.size() < 2) continue;
                    Integer type = (Integer) san.get(0);
                    Object val = san.get(1);
                    if (!(val instanceof String)) continue;
                    String s = ((String) val).toLowerCase(Locale.ROOT);
                    if (type == 2) { dnsNames.add(s); presented.add("DNS:" + s); }
                    else if (type == 7) { ipNames.add(s); presented.add("IP:" + s); }
                }
            }
        } catch (Exception e) {
            if (log.isEnabled()) log.getLogger().info("SAN parse failed: " + e.getMessage());
        }

        boolean hostIsIp = looksIPv6 || h.matches("^\\d{1,3}(\\.\\d{1,3}){3}$");
        if (hostIsIp) {
            boolean m = ipNames.contains(h);
            return new HostnameResult(m, presented,
                    m ? null : "IP " + h + " not in certificate SAN iPAddress entries");
        }

        List<String> candidates = !dnsNames.isEmpty() ? dnsNames : cnNames(leaf, presented);
        for (String pattern : candidates) {
            if (hostMatchesPattern(h, pattern)) {
                return new HostnameResult(true, presented, null);
            }
        }
        return new HostnameResult(false, presented,
                "host " + h + " does not match certificate names " + presented);
    }

    private static List<String> cnNames(X509Certificate leaf, List<String> presented) {
        List<String> cns = new ArrayList<>();
        try {
            String dn = leaf.getSubjectX500Principal().getName();
            for (org.bouncycastle.asn1.x500.RDN rdn :
                    new X500Name(dn).getRDNs(BCStyle.CN)) {
                String cn = org.bouncycastle.asn1.x500.style.IETFUtils
                        .valueToString(rdn.getFirst().getValue()).toLowerCase(Locale.ROOT);
                cns.add(cn);
                presented.add("CN:" + cn);
            }
        } catch (Exception e) {
            if (log.isEnabled()) log.getLogger().info("CN parse failed: " + e.getMessage());
        }
        return cns;
    }

    private static boolean hostMatchesPattern(String host, String pattern) {
        if (pattern == null || pattern.isEmpty()) return false;
        if (pattern.equals(host)) return true;
        // Single wildcard, leftmost label only: "*.example.com" matches exactly
        // one label ("a.example.com") - NOT "example.com" and NOT "a.b.example.com".
        if (pattern.startsWith("*.")) {
            String pSuffix = pattern.substring(1); // ".example.com"
            int dot = host.indexOf('.');
            if (dot <= 0) return false;            // need a non-empty leftmost label
            String hSuffix = host.substring(dot);  // ".rest..."
            return hSuffix.equals(pSuffix);        // exactly one label consumed by '*'
        }
        return false;
    }

    public enum KeyUsageType
            implements GetNameValue<KeyUsage> {
        DIGITAL_SIGNATURE("digitalSignature", KeyUsage.digitalSignature),
        NON_REPUDIATION("nonRepudiation", KeyUsage.nonRepudiation),
        KEY_ENCIPHERMENT("keyEncipherment", KeyUsage.keyEncipherment),
        DATA_ENCIPHERMENT("dataEncipherment", KeyUsage.dataEncipherment),
        KEY_AGREEMENT("keyAgreement", KeyUsage.keyAgreement),
        KEY_CERT_SIGN("keyCertSign", KeyUsage.keyCertSign),
        CRL_SIGN("cRLSign", KeyUsage.cRLSign),
        ENCIPHER_ONLY("encipherOnly", KeyUsage.encipherOnly),
        DECIPHER_ONLY("decipherOnly", KeyUsage.decipherOnly),
        ;

        private final String name;
        private final int bits;
        private final KeyUsage keyUsage;

        KeyUsageType(String name, int bits) {
            this.name = name;
            this.bits = bits;
            this.keyUsage = new KeyUsage(bits);
        }

        /**
         * @return the Bouncy Castle KeyUsage flag (e.g. KeyUsage.digitalSignature), safe to OR together
         */
        public int getBits() {
            return bits;
        }

        /**
         * @return the name of the object
         */
        @Override
        public String getName() {
            return name;
        }

        /**
         * Returns the value.
         *
         * @return typed value
         */
        @Override
        public KeyUsage getValue() {
            return keyUsage;
        }

//        public int bitsPadUsage() {
//            return keyUsage.getPadBits();
//        }

        public static KeyUsageType lookup(String name) {
            return SUS.lookupTypedEnum(KeyUsageType.values(), name);
        }
    }


//    private final static Provider BC_PROVIDER = new BouncyCastleProvider();
//    private static Provider BC_CHRYSTAL_PROVIDER = new BouncyCastlePQCProvider();

    public final static OPSecUtil SINGLETON = new OPSecUtil();


    //private final static AtomicBoolean init = new AtomicBoolean(false);

    private OPSecUtil() {
        SecUtil.init();

//        java.util.logging.Logger bcLogger = java.util.logging.Logger.getLogger("org.bouncycastle");
//        bcLogger.setLevel(java.util.logging.Level.SEVERE);
//        bcLogger.setUseParentHandlers(false);  // Prevents parent loggers from handling
//
//        loadProviders();
//        SecUtil.addCredentialHasher(new ArgonPasswordHasher());


    }


    public static OPSecUtil singleton() {
        return SINGLETON;
    }

//    public synchronized void reloadProviders() {
//        boolean stat = SecUtil.removeProvider(BC_CKD_PROVIDER);
//        log.getLogger().info("Provider " + BC_CKD_PROVIDER + " removed: " + stat);
//        stat = SecUtil.removeProvider(BC_PROVIDER);
//        log.getLogger().info("Provider " + BC_PROVIDER + " removed: " + stat);
//        stat = SecUtil.removeProvider(BC_BCJSSE);
//        log.getLogger().info("Provider " + BC_BCJSSE + " removed: " + stat);
//
//        loadProviders();
//    }
//
//    public synchronized void loadProviders() {
//
//        if (SecUtil.getProvider(BC_PROVIDER) == null) {
//            Provider prov = new BouncyCastleProvider();
//            SecUtil.addProviderAt(prov, 1);
////            SecUtil.addProvider(prov);
//            checkProviderExists(BC_PROVIDER);
//        }
//
//        if (SecUtil.getProvider(BC_BCJSSE) == null) {
//            Provider prov = new BouncyCastleJsseProvider();
//            SecUtil.addProviderAt(prov, 2);
////            SecUtil.addProvider(prov);
//            checkProviderExists(BC_BCJSSE);
//            SecTag.REGISTRAR.registerValue(new SecTag(BC_BCJSSE, SecTag.TagID.X509));
//            SecTag.REGISTRAR.registerValue(new SecTag(BC_BCJSSE, SecTag.TagID.TLS));
//        }
//        if (SecUtil.getProvider(BC_CKD_PROVIDER) == null) {
//            Provider prov = new BouncyCastlePQCProvider();
//            SecUtil.addProvider(prov);
//            checkProviderExists(BC_CKD_PROVIDER);
//        }
//    }
//
//    private static void checkProviderExists(String providerName) {
//        Provider provider = SecUtil.getProvider(providerName);
//        if (provider != null)
//            log.getLogger().info("Provider Loaded: " + SUS.toCanonicalID('-', provider.getName(), provider.getVersion(), provider.getInfo()));
//        else
//            log.getLogger().info("**Warning**: Provider " + providerName + " NOT Loaded ");
//    }

    public X500Name createSubject(String attributes) {
        X500NameBuilder nameBuilder = new X500NameBuilder(BCStyle.INSTANCE);


        String[] attrs = attributes.split(",");
        for (String attr : attrs) {
            String[] parts = attr.split("=");
            String type = parts[0].trim();
            String value = parts[1].trim();

            switch (type.toUpperCase()) {
                case "CN":
                    nameBuilder.addRDN(BCStyle.CN, value);
                    break;
                case "O":
                    nameBuilder.addRDN(BCStyle.O, value);
                    break;
                case "OU":
                    nameBuilder.addRDN(BCStyle.OU, value);
                    break;
                case "L":
                    nameBuilder.addRDN(BCStyle.L, value);
                    break;
                case "ST":
                    nameBuilder.addRDN(BCStyle.ST, value);
                    break;
                case "C":
                    nameBuilder.addRDN(BCStyle.C, value);
                    break;
                case "E":
                    nameBuilder.addRDN(BCStyle.E, value);
                    break;
                case "UID":
                    nameBuilder.addRDN(BCStyle.UID, value);
                    break;
                default:
                    throw new IllegalArgumentException("Unsupported attribute type: " + type);
            }
        }

        return nameBuilder.build();
    }


    public KeyPair generateKeyPair(String keyType, String provider)
            throws InvalidAlgorithmParameterException, NoSuchAlgorithmException, NoSuchProviderException {
        return CryptoUtil.generateKeyPair(keyType, provider, SecUtil.defaultSecureRandom());
    }

    public X509CertificateHolder generateIntermediateCA(
            PrivateKey caPrivateKey, X509CertificateHolder caCert,
            String subjectDN, KeyPair intermediateKeyPair, int days) throws Exception {

        long now = System.currentTimeMillis();
        Date notBefore = new Date(now);
        Date notAfter = new Date(now + days * 24L * 60 * 60 * 1000);
        X500Name issuer = caCert.getSubject();
        BigInteger serial = BigInteger.valueOf(now);

        X500Name subject = new X500Name("CN=" + subjectDN);
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                issuer,
                serial,
                notBefore, notAfter,
                subject,
                intermediateKeyPair.getPublic()
        );

        // Add CA:TRUE extension
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));

        ContentSigner signer = new JcaContentSignerBuilder(signatureAlgorithmFor(caPrivateKey))
                .setProvider("BC").build(caPrivateKey);

        return builder.build(signer);
    }

    public X509CertificateHolder generateSignedCertificate(
            PrivateKey issuerKey, X509CertificateHolder issuerCert,
            String subjectDN, KeyPair subjectKeyPair, int days, boolean isCA) throws Exception {

        long now = System.currentTimeMillis();
        Date notBefore = new Date(now);
        Date notAfter = new Date(now + Const.TimeInMillis.DAY.mult(days));
        BigInteger serial = BigInteger.valueOf(now);

        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                issuerCert.getSubject(),
                serial,
                notBefore, notAfter,
                new X500Name(subjectDN),
                subjectKeyPair.getPublic()
        );

        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(isCA));

        ContentSigner signer = new JcaContentSignerBuilder(signatureAlgorithmFor(issuerKey))
                .setProvider("BC").build(issuerKey);

        return builder.build(signer);
    }

    /**
     * Sign a CSR to produce a certificate.
     *
     * @param csr            the certificate signing request
     * @param caPrivateKey   the CA's private key for signing
     * @param caCert         the CA's certificate (issuer)
     * @param duration       validity duration (e.g., "365d", "1y")
     * @param copyExtensions if true, copy extensions from the CSR to the certificate
     * @return the signed X509Certificate
     */
    public X509Certificate signCSR(PKCS10CertificationRequest csr,
                                   PrivateKey caPrivateKey,
                                   X509Certificate caCert,
                                   String duration,
                                   boolean copyExtensions) throws Exception {
        // Extract public key from CSR
        JcaPEMKeyConverter converter = new JcaPEMKeyConverter().setProvider(SecUtil.BC_PROVIDER);
        PublicKey subjectPublicKey = converter.getPublicKey(csr.getSubjectPublicKeyInfo());

        // Set validity period
        Date notBefore = new Date();
        Date notAfter = new Date(notBefore.getTime() + Const.TimeInMillis.toMillis(duration));

        // Generate serial number
        BigInteger serial = new BigInteger(64, SecUtil.defaultSecureRandom());

        // Create certificate builder
        X509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                caCert,
                serial,
                notBefore,
                notAfter,
                csr.getSubject(),
                subjectPublicKey
        );

        // Copy extensions from CSR if requested
        if (copyExtensions) {
            Extensions csrExtensions = extractExtensions(csr);
            if (csrExtensions != null) {
                for (ASN1ObjectIdentifier oid : csrExtensions.getExtensionOIDs()) {
                    Extension ext = csrExtensions.getExtension(oid);
                    certBuilder.addExtension(ext);
                }
            }
        }

        // Determine signature algorithm based on CA key type
        String signatureAlgorithm = getSignatureAlgorithm(caPrivateKey);
        ContentSigner signer = new JcaContentSignerBuilder(signatureAlgorithm)
                .setProvider(SecUtil.BC_PROVIDER).build(caPrivateKey);

        // Build and convert to X509Certificate
        return new JcaX509CertificateConverter()
                .setProvider(SecUtil.BC_PROVIDER)
                .getCertificate(certBuilder.build(signer));
    }

    /**
     * Sign a CSR to produce a certificate holder.
     *
     * @param csr            the certificate signing request
     * @param caPrivateKey   the CA's private key for signing
     * @param caCertHolder   the CA's certificate holder (issuer)
     * @param days           validity in days
     * @param copyExtensions if true, copy extensions from the CSR to the certificate
     * @return the signed X509CertificateHolder
     */
    public X509CertificateHolder signCSR(PKCS10CertificationRequest csr,
                                         PrivateKey caPrivateKey,
                                         X509CertificateHolder caCertHolder,
                                         int days,
                                         boolean copyExtensions) throws Exception {
        // Extract public key from CSR
        JcaPEMKeyConverter converter = new JcaPEMKeyConverter().setProvider(SecUtil.BC_PROVIDER);
        PublicKey subjectPublicKey = converter.getPublicKey(csr.getSubjectPublicKeyInfo());

        // Set validity period
        long now = System.currentTimeMillis();
        Date notBefore = new Date(now);
        Date notAfter = new Date(now + Const.TimeInMillis.DAY.mult(days));

        // Generate serial number
        BigInteger serial = new BigInteger(64, SecUtil.defaultSecureRandom());

        // Create certificate builder
        JcaX509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                caCertHolder.getSubject(),
                serial,
                notBefore,
                notAfter,
                csr.getSubject(),
                subjectPublicKey
        );

        // Copy extensions from CSR if requested
        if (copyExtensions) {
            Extensions csrExtensions = extractExtensions(csr);
            if (csrExtensions != null) {
                for (ASN1ObjectIdentifier oid : csrExtensions.getExtensionOIDs()) {
                    Extension ext = csrExtensions.getExtension(oid);
                    certBuilder.addExtension(ext);
                }
            }
        }

        // Determine signature algorithm based on CA key type
        String signatureAlgorithm = getSignatureAlgorithm(caPrivateKey);
        ContentSigner signer = new JcaContentSignerBuilder(signatureAlgorithm)
                .setProvider(SecUtil.BC_PROVIDER).build(caPrivateKey);

        return certBuilder.build(signer);
    }

    /**
     * Sign a CSR with additional extensions beyond those in the CSR.
     *
     * @param csr               the certificate signing request
     * @param caPrivateKey      the CA's private key for signing
     * @param caCert            the CA's certificate (issuer)
     * @param duration          validity duration (e.g., "365d", "1y")
     * @param additionalExtensions extra extensions to add
     * @param copyCSRExtensions if true, copy extensions from the CSR
     * @return the signed X509Certificate
     */
    public X509Certificate signCSR(PKCS10CertificationRequest csr,
                                   PrivateKey caPrivateKey,
                                   X509Certificate caCert,
                                   String duration,
                                   Extensions additionalExtensions,
                                   boolean copyCSRExtensions) throws Exception {
        // Extract public key from CSR
        JcaPEMKeyConverter converter = new JcaPEMKeyConverter().setProvider(SecUtil.BC_PROVIDER);
        PublicKey subjectPublicKey = converter.getPublicKey(csr.getSubjectPublicKeyInfo());

        // Set validity period
        Date notBefore = new Date();
        Date notAfter = new Date(notBefore.getTime() + Const.TimeInMillis.toMillis(duration));

        // Generate serial number
        BigInteger serial = new BigInteger(64, SecUtil.defaultSecureRandom());

        // Create certificate builder
        X509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                caCert,
                serial,
                notBefore,
                notAfter,
                csr.getSubject(),
                subjectPublicKey
        );

        // Copy extensions from CSR if requested
        if (copyCSRExtensions) {
            Extensions csrExtensions = extractExtensions(csr);
            if (csrExtensions != null) {
                for (ASN1ObjectIdentifier oid : csrExtensions.getExtensionOIDs()) {
                    Extension ext = csrExtensions.getExtension(oid);
                    certBuilder.addExtension(ext);
                }
            }
        }

        // Add additional extensions
        if (additionalExtensions != null) {
            for (ASN1ObjectIdentifier oid : additionalExtensions.getExtensionOIDs()) {
                Extension ext = additionalExtensions.getExtension(oid);
                certBuilder.addExtension(ext);
            }
        }

        // Determine signature algorithm based on CA key type
        String signatureAlgorithm = getSignatureAlgorithm(caPrivateKey);
        ContentSigner signer = new JcaContentSignerBuilder(signatureAlgorithm)
                .setProvider(SecUtil.BC_PROVIDER).build(caPrivateKey);

        // Build and convert to X509Certificate
        return new JcaX509CertificateConverter()
                .setProvider(SecUtil.BC_PROVIDER)
                .getCertificate(certBuilder.build(signer));
    }

    /**
     * The signature algorithm for an EC or RSA key, public or private, with the hash strength
     * following the key strength: P-256 -> SHA-256, P-384 -> SHA-384, P-521 -> SHA-512;
     * RSA below 3072 bits -> SHA-256, RSA 3072 bits and larger -> SHA-384.
     * A key that does not expose its parameters (for example one held in a hardware token)
     * gets the SHA-256 form for its algorithm name.
     *
     * @throws IllegalArgumentException for a key that is neither EC nor RSA
     */
    public String signatureAlgorithmFor(java.security.Key key) {
        if (key == null) throw new IllegalArgumentException("Key must not be null");
        if (key instanceof java.security.interfaces.ECKey) {
            int fieldSize = ((java.security.interfaces.ECKey) key).getParams().getCurve().getField().getFieldSize();
            return fieldSize > 384 ? "SHA512withECDSA" : fieldSize > 256 ? "SHA384withECDSA" : "SHA256withECDSA";
        }
        if (key instanceof java.security.interfaces.RSAKey) {
            return ((java.security.interfaces.RSAKey) key).getModulus().bitLength() >= 3072 ?
                    "SHA384withRSA" : "SHA256withRSA";
        }
        String algorithm = key.getAlgorithm();
        if ("EC".equalsIgnoreCase(algorithm) || "ECDSA".equalsIgnoreCase(algorithm)) return "SHA256withECDSA";
        if ("RSA".equalsIgnoreCase(algorithm)) return "SHA256withRSA";
        throw new IllegalArgumentException("Unsupported key type: " + algorithm);
    }

    private String getSignatureAlgorithm(PrivateKey privateKey) {
        String algorithm = privateKey.getAlgorithm();
        if ("EC".equalsIgnoreCase(algorithm) || "ECDSA".equalsIgnoreCase(algorithm) || "RSA".equalsIgnoreCase(algorithm)) {
            return signatureAlgorithmFor(privateKey);
        } else if ("Ed25519".equalsIgnoreCase(algorithm)) {
            return "Ed25519";
        } else if ("Ed448".equalsIgnoreCase(algorithm)) {
            return "Ed448";
        } else if (algorithm.toUpperCase().contains("ML-DSA") || algorithm.toUpperCase().contains("DILITHIUM")) {
            return CryptoConst.ML_DSA;
        }
        // Default to RSA
        return CryptoConst.SignatureAlgo.SHA256_RSA.getName();
    }

    public KeyPair generateKeyPair(CanonicalID keyType, String provider)
            throws InvalidAlgorithmParameterException, NoSuchAlgorithmException, NoSuchProviderException {
        return CryptoUtil.generateKeyPair(keyType, provider, SecUtil.defaultSecureRandom());
    }

    public X509Certificate generateSelfSignedCertificate(KeyPair keyPair, X500Name issuer, X500Name subject, String duration) throws Exception {
        // Set the certificate's subject and issuer details

        // Validity period for the certificate
        Date notBefore = new Date();
        Date notAfter = new Date(notBefore.getTime() + Const.TimeInMillis.toMillis(duration)); // 1 year

        // Create the certificate builder
        BigInteger serial = new BigInteger(64, SecUtil.defaultSecureRandom());
        X509v3CertificateBuilder certBuilder = new JcaX509v3CertificateBuilder(
                issuer,
                serial,
                notBefore,
                notAfter,
                subject,
                keyPair.getPublic()
        );

        // ContentSigner for signing the certificate
        ContentSigner signer = new JcaContentSignerBuilder(signatureAlgorithmFor(keyPair.getPrivate()))
                .setProvider("BC").build(keyPair.getPrivate());

        // Build the certificate and convert to X509Certificate
        return new JcaX509CertificateConverter().setProvider("BC")
                .getCertificate(certBuilder.build(signer));
    }


    public KeyPair toKeyPair(String type, String provider, String pubKeyBase64, String privKeyBase64)
            throws NoSuchAlgorithmException, InvalidKeySpecException, NoSuchProviderException {
        return CryptoUtil.toKeyPair(type, provider, pubKeyBase64, privKeyBase64);
    }

    public KeyStore createKeyStore(String alias, String keystorePassword,
                                   PrivateKey privateKey, X509Certificate certificate) throws Exception {
        // Create a KeyStore object of type JKS
        KeyStore keyStore = KeyStore.getInstance(CryptoConst.KSType.PKCS12.getName());
        keyStore.load(null, null); // Initialize a new KeyStore

        // Set the entry for the key and certificate
        KeyStore.PrivateKeyEntry entry = new KeyStore.PrivateKeyEntry(privateKey,
                new X509Certificate[]{certificate});
        KeyStore.PasswordProtection passwordProtection = new KeyStore.PasswordProtection(keystorePassword.toCharArray());

        // Set the entry into the KeyStore
        keyStore.setEntry(alias, entry, passwordProtection);

        // Return the KeyStore instance
        return keyStore;
    }


    public PKCS10CertificationRequest createCSR(KeyPair keyPair, String dn, String alternativeName,
                                                String... props) throws IOException, OperatorCreationException {
        // Validate inputs
        if (keyPair == null || keyPair.getPublic() == null || keyPair.getPrivate() == null) {
            throw new IllegalArgumentException("KeyPair must not be null and must include public and private keys");
        }
        if (dn == null || dn.trim().isEmpty()) {
            throw new IllegalArgumentException("Distinguished Name (dn) must not be null or empty");
        }

        // Create subject
        X500Name subject;
        try {
            subject = new X500Name(dn);
        } catch (Exception e) {
            throw new IllegalArgumentException("Invalid Distinguished Name format: " + dn, e);
        }

        // Initialize extensions
        ASN1EncodableVector extensions = new ASN1EncodableVector();

        // Step 1: Process Key Usage extension
        int keyUsageBits = 0;
        for (String prop : props) {
            KeyUsageType keyUsage = KeyUsageType.lookup(prop);
            if (keyUsage != null)
                keyUsageBits |= keyUsage.getBits();

//            switch (prop.toLowerCase()) {
//                case "digitalsignature":
//                    keyUsageBits |= KeyUsage.digitalSignature;
//                    log.getLogger().info(prop);
//                    break;
//                case "keyencipherment":
//                    keyUsageBits |= KeyUsage.keyEncipherment;
//                    log.getLogger().info(prop);
//                    break;
//                case "nonrepudiation":
//                    keyUsageBits |= KeyUsage.nonRepudiation;
//                    break;
//                case "dataencipherment":
//                    keyUsageBits |= KeyUsage.dataEncipherment;
//                    break;
//                case "keyagreement":
//                    keyUsageBits |= KeyUsage.keyAgreement;
//                    log.getLogger().info(prop);
//                    break;
//
//                case "keycertsign":
//                    keyUsageBits |= KeyUsage.keyCertSign;
//                    break;
//
//                case "crlsign":
//                    keyUsageBits |= KeyUsage.cRLSign;
//                    break;
//
//                case "encipheronly":
//                    keyUsageBits |= KeyUsage.encipherOnly;
//                    break;
//
//                case "decipheronly":
//                    keyUsageBits |= KeyUsage.decipherOnly;
//                    break;
//            }

        }
        if (keyUsageBits != 0) {
            log.getLogger().info("keyUsageBits: " + keyUsageBits);
            KeyUsage keyUsage = new KeyUsage(keyUsageBits);
            extensions.add(new Extension(
                    new ASN1ObjectIdentifier("2.5.29.15"), // Key Usage OID
                    true, // Critical
                    keyUsage.toASN1Primitive().getEncoded()
            ));
        }

        // Step 2: Process Subject Alternative Name extension
        if (alternativeName != null && !alternativeName.trim().isEmpty()) {
            String[] names = alternativeName.split(",");
            ASN1EncodableVector generalNames = new ASN1EncodableVector();
            for (String name : names) {
                name = name.trim();
                if (name.startsWith("DNS:")) {
                    generalNames.add(new GeneralName(GeneralName.dNSName, name.substring(4)));
                } else if (name.startsWith("IP:")) {
                    generalNames.add(new GeneralName(GeneralName.iPAddress, name.substring(3)));
                } else {
                    throw new IllegalArgumentException("Invalid alternative name format: " + name +
                            ". Use 'DNS:name' or 'IP:address'");
                }
            }
            // Corrected: Use GeneralNames.getInstance with DERSequence
            GeneralNames san = GeneralNames.getInstance(new DERSequence(generalNames));
            extensions.add(new Extension(
                    new ASN1ObjectIdentifier("2.5.29.17"), // Subject Alternative Name OID
                    false, // Non-critical
                    san.toASN1Primitive().getEncoded()
            ));
        }

        // Step 3: Create CSR
        PKCS10CertificationRequestBuilder csrBuilder =
                new JcaPKCS10CertificationRequestBuilder(subject, keyPair.getPublic());
        if (extensions.size() > 0) {
            csrBuilder.addAttribute(
                    new ASN1ObjectIdentifier("1.2.840.113549.1.9.14"), // ExtensionRequest
                    Extensions.getInstance(new DERSequence(extensions)) // Corrected: Use DERSequence directly
            );
        }

        // Step 4: Sign the CSR
        JcaContentSignerBuilder signerBuilder = new JcaContentSignerBuilder(signatureAlgorithmFor(keyPair.getPublic()));
        return csrBuilder.build(signerBuilder.build(keyPair.getPrivate()));
    }

    public PKCS10CertificationRequest generateCSR(KeyPair keyPair, String attr, String altNames) throws Exception {
        X500Name subject = createSubject(attr);
        PKCS10CertificationRequestBuilder csrBuilder = new JcaPKCS10CertificationRequestBuilder(subject, keyPair.getPublic());

        Extensions extensions = null;
        // Add Subject Alternative Names (SAN) extension if provided
        if (altNames != null && !altNames.isEmpty()) {
            List<GeneralName> sanList = new ArrayList<>();
            String[] altNamesArray = altNames.split(",");
            for (String altName : altNamesArray) {
                String[] parts = altName.split(":");
                String type = parts[0];
                String value = parts[1];

                GeneralName san;
                switch (type.toUpperCase()) {
                    case "DNS":
                        san = new GeneralName(GeneralName.dNSName, value);
                        break;
                    case "IP":
                        san = new GeneralName(GeneralName.iPAddress, value);
                        break;
                    default:
                        throw new IllegalArgumentException("Unsupported SAN type: " + type);
                }
                sanList.add(san);
            }

            GeneralNames subjectAltName = new GeneralNames(sanList.toArray(new GeneralName[0]));
            ExtensionsGenerator extensionsGenerator = new ExtensionsGenerator();
            extensionsGenerator.addExtension(Extension.subjectAlternativeName, false, subjectAltName);
            extensions = extensionsGenerator.generate();
            csrBuilder.addAttribute(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest, extensions);
        }


//        if("EC".equalsIgnoreCase(keyPair.getPublic().getAlgorithm())) {
//            KeyUsage keyUsage = new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyAgreement);
//            ASN1EncodableVector extensions = new ASN1EncodableVector();
//            extensions.add(new Extension(
//                    new ASN1ObjectIdentifier("2.5.29.15"), // Key Usage OID
//                    true, // Critical
//                    keyUsage.toASN1Primitive().getEncoded()
//            ));
//
//            csrBuilder.addAttribute(
//                    new ASN1ObjectIdentifier("1.2.840.113549.1.9.14"), // ExtensionRequest
//                    new Extensions(Extension.getInstance(new DERSequence(extensions)))
//            );
//        }


        JcaContentSignerBuilder csBuilder = new JcaContentSignerBuilder(signatureAlgorithmFor(keyPair.getPublic()));


        ContentSigner signer = csBuilder.build(keyPair.getPrivate());
        return csrBuilder.build(signer);
    }

    public PKCS10CertificationRequest readCSR(String pem) throws IOException {
        try (PEMParser pemParser = new PEMParser(new StringReader(pem))) {
            Object obj = pemParser.readObject();
            if (obj instanceof PKCS10CertificationRequest) {
                return (PKCS10CertificationRequest) obj;
            }
            throw new IllegalArgumentException("Invalid CSR PEM format: " + obj.getClass().getName());
        }
    }

    public PKCS10CertificationRequest readCSR(File file) throws IOException {
        try (PEMParser pemParser = new PEMParser(new FileReader(file))) {
            Object obj = pemParser.readObject();
            if (obj instanceof PKCS10CertificationRequest) {
                return (PKCS10CertificationRequest) obj;
            }
            throw new IllegalArgumentException("Invalid CSR PEM format: " + obj.getClass().getName());
        }
    }

    public PublicKey extractPublicKey(PKCS10CertificationRequest csr) throws IOException {
        JcaPEMKeyConverter converter = new JcaPEMKeyConverter().setProvider(SecUtil.BC_PROVIDER);
        return converter.getPublicKey(csr.getSubjectPublicKeyInfo());
    }

    public Extensions extractExtensions(PKCS10CertificationRequest csr) {
        org.bouncycastle.asn1.pkcs.Attribute[] attributes = csr.getAttributes(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest);
        if (attributes != null && attributes.length > 0) {
            org.bouncycastle.asn1.ASN1Set attrValues = attributes[0].getAttrValues();
            if (attrValues.size() > 0) {
                return Extensions.getInstance(attrValues.getObjectAt(0));
            }
        }
        return null;
    }

    public KeyUsage extractKeyUsage(PKCS10CertificationRequest csr) {
        Extensions extensions = extractExtensions(csr);
        if (extensions != null) {
            Extension keyUsageExt = extensions.getExtension(Extension.keyUsage);
            if (keyUsageExt != null) {
                return KeyUsage.getInstance(keyUsageExt.getParsedValue());
            }
        }
        return null;
    }

    public GeneralNames extractSubjectAlternativeNames(PKCS10CertificationRequest csr) {
        Extensions extensions = extractExtensions(csr);
        if (extensions != null) {
            Extension sanExt = extensions.getExtension(Extension.subjectAlternativeName);
            if (sanExt != null) {
                return GeneralNames.getInstance(sanExt.getParsedValue());
            }
        }
        return null;
    }

    public String csrToString(PKCS10CertificationRequest csr) throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("Subject: ").append(csr.getSubject()).append("\n");
        sb.append("Public Key Algorithm: ").append(csr.getSubjectPublicKeyInfo().getAlgorithm().getAlgorithm()).append("\n");
        sb.append("Signature Algorithm: ").append(csr.getSignatureAlgorithm().getAlgorithm()).append("\n");

        Extensions extensions = extractExtensions(csr);
        if (extensions != null) {
            sb.append("Extensions:\n");
            for (ASN1ObjectIdentifier oid : extensions.getExtensionOIDs()) {
                Extension ext = extensions.getExtension(oid);
                sb.append("  - OID: ").append(oid).append(" (critical: ").append(ext.isCritical()).append(")\n");
                if (oid.equals(Extension.keyUsage)) {
                    KeyUsage ku = KeyUsage.getInstance(ext.getParsedValue());
                    sb.append("    Key Usage: ").append(keyUsageToString(ku)).append("\n");
                } else if (oid.equals(Extension.subjectAlternativeName)) {
                    GeneralNames san = GeneralNames.getInstance(ext.getParsedValue());
                    sb.append("    Subject Alt Names: ");
                    for (GeneralName name : san.getNames()) {
                        sb.append(generalNameToString(name)).append(", ");
                    }
                    sb.append("\n");
                }
            }
        }
        return sb.toString();
    }

    private String keyUsageToString(KeyUsage ku) {
        StringBuilder sb = new StringBuilder();
        if (ku.hasUsages(KeyUsage.digitalSignature)) sb.append("digitalSignature ");
        if (ku.hasUsages(KeyUsage.nonRepudiation)) sb.append("nonRepudiation ");
        if (ku.hasUsages(KeyUsage.keyEncipherment)) sb.append("keyEncipherment ");
        if (ku.hasUsages(KeyUsage.dataEncipherment)) sb.append("dataEncipherment ");
        if (ku.hasUsages(KeyUsage.keyAgreement)) sb.append("keyAgreement ");
        if (ku.hasUsages(KeyUsage.keyCertSign)) sb.append("keyCertSign ");
        if (ku.hasUsages(KeyUsage.cRLSign)) sb.append("cRLSign ");
        if (ku.hasUsages(KeyUsage.encipherOnly)) sb.append("encipherOnly ");
        if (ku.hasUsages(KeyUsage.decipherOnly)) sb.append("decipherOnly ");
        return sb.toString().trim();
    }

    private String generalNameToString(GeneralName name) {
        switch (name.getTagNo()) {
            case GeneralName.dNSName:
                return "DNS:" + name.getName();
            case GeneralName.iPAddress:
                return "IP:" + name.getName();
            case GeneralName.rfc822Name:
                return "Email:" + name.getName();
            case GeneralName.uniformResourceIdentifier:
                return "URI:" + name.getName();
            default:
                return name.toString();
        }
    }

    public String convertPrivateKeyToPEM(PrivateKey privateKey) throws IOException {
        StringWriter stringWriter = new StringWriter();
        try (JcaPEMWriter pemWriter = new JcaPEMWriter(stringWriter)) {
            pemWriter.writeObject(privateKey);
        }
        return stringWriter.toString();
    }

    public String convertCertificateToPEM(X509Certificate certificate) throws IOException {
        StringWriter stringWriter = new StringWriter();
        try (JcaPEMWriter pemWriter = new JcaPEMWriter(stringWriter)) {
            pemWriter.writeObject(certificate);
        }
        return stringWriter.toString();
    }

    public String convertCertificateToPEM(X509CertificateHolder certificateHolder) throws IOException {
        StringWriter stringWriter = new StringWriter();
        try (JcaPEMWriter pemWriter = new JcaPEMWriter(stringWriter)) {
            pemWriter.writeObject(certificateHolder);
        }
        return stringWriter.toString();
    }

    public String convertCSRToPEM(PKCS10CertificationRequest csr) throws IOException {
        StringWriter stringWriter = new StringWriter();
        try (JcaPEMWriter pemWriter = new JcaPEMWriter(stringWriter)) {
            pemWriter.writeObject(csr);
        }
        return stringWriter.toString();
    }

    public static String sshCommand(String user, int port, String host, KeyPair[] keys, String command) throws IOException {
        SshClient client = SshClient.setUpDefaultClient();
        client.start();

//        KeyPairProvider keyPairProvider = new FileKeyPairProvider(Collections.singletonList(Paths.get(privateKeyPath)));
//        Iterable<KeyPair> keys = keyPairProvider.loadKeys(null);

        UByteArrayOutputStream ubaos = new UByteArrayOutputStream();
        try (ClientSession session = client.connect(user, host, port).verify(10000).getSession()) {
            for (KeyPair key : keys)
                session.addPublicKeyIdentity(key);
            session.auth().verify(5000);

            try (ClientChannel channel = session.createExecChannel(command)) {
                channel.setOut(ubaos);
                channel.setErr(ubaos);
                channel.open().verify(5_000);
                channel.waitFor(Collections.singleton(ClientChannelEvent.CLOSED), 0);
                return ubaos.toString();
            }
        } finally {
            client.stop();
        }
    }


    public static KeyPair[] loadKeyPairFromPath(URI path) throws GeneralSecurityException, IOException {
        KeyPairProvider keyPairProvider = new FileKeyPairProvider(Collections.singletonList(Paths.get(path)));
        List<KeyPair> ret = new ArrayList<>();

        for (KeyPair kp : keyPairProvider.loadKeys(null))
            ret.add(kp);
        return ret.toArray(new KeyPair[0]);
    }


    public static String sshCommand(SShURI sshURI, String command) throws IOException {
        return sshCommand(sshURI.subject, sshURI.port, sshURI.host, sshURI.credential, command);
    }


    public static String sshCommand(SShURI sshURI, KeyPair[] keyPairs, String command) throws IOException {
        return sshCommand(sshURI.subject, sshURI.port, sshURI.host, keyPairs, command);
    }

    public static String sshCommand(String subject, int port, String host, String password, String command) throws IOException {
        SshClient client = SshClient.setUpDefaultClient();
        client.start();

        try (ClientSession session = client.connect(subject, host, port).verify(10000).getSession()) {
            session.addPasswordIdentity(password);
            session.auth().verify(5000);
            UByteArrayOutputStream ubaos = new UByteArrayOutputStream();
            try (ClientChannel channel = session.createExecChannel(command)) {
                channel.setOut(ubaos);
                channel.setErr(ubaos);
                channel.open().verify(5_000);
                channel.waitFor(Collections.singleton(ClientChannelEvent.CLOSED), 0);
                return ubaos.toString();
            }
        } finally {
            client.stop();
        }
    }

    /**
     * Uploads data to a remote host over SCP, logging in with a password.
     * The remote file is created or replaced.
     *
     * @param subject    the remote user
     * @param port       the ssh port
     * @param host       the remote host
     * @param password   the remote user's password
     * @param data       the content to upload, it is not closed
     * @param size       the exact number of bytes to read from data
     * @param remotePath the remote file path
     * @throws IOException if the login or the upload fails, or data ends before size bytes
     */
    public static void scpUpload(String subject, int port, String host, String password, InputStream data, long size, String remotePath) throws IOException {
        SshClient client = SshClient.setUpDefaultClient();
        client.start();

        try (ClientSession session = client.connect(subject, host, port).verify(10000).getSession()) {
            session.addPasswordIdentity(password);
            session.auth().verify(5000);
            scpUpload(session, data, size, remotePath);
        } finally {
            client.stop();
        }
    }

    /**
     * Uploads data to a remote host over SCP, logging in with key pairs.
     * The remote file is created or replaced.
     *
     * @param user       the remote user
     * @param port       the ssh port
     * @param host       the remote host
     * @param keys       the login key pairs
     * @param data       the content to upload, it is not closed
     * @param size       the exact number of bytes to read from data
     * @param remotePath the remote file path
     * @throws IOException if the login or the upload fails, or data ends before size bytes
     */
    public static void scpUpload(String user, int port, String host, KeyPair[] keys, InputStream data, long size, String remotePath) throws IOException {
        SshClient client = SshClient.setUpDefaultClient();
        client.start();

        try (ClientSession session = client.connect(user, host, port).verify(10000).getSession()) {
            for (KeyPair key : keys)
                session.addPublicKeyIdentity(key);
            session.auth().verify(5000);
            scpUpload(session, data, size, remotePath);
        } finally {
            client.stop();
        }
    }

    private static void scpUpload(ClientSession session, InputStream data, long size, String remotePath) throws IOException {
        SUS.checkIfNulls("null data or remote path", data, remotePath);
        if (size < 0)
            throw new IllegalArgumentException("invalid size " + size);

        // SCP announces the size before the content: if data ends early the remote side
        // waits for the rest forever, so the end of data before size bytes must be an error
        final long[] read = {0};
        InputStream counted = new FilterInputStream(data) {
            @Override
            public int read() throws IOException {
                int b = super.read();
                if (b == -1)
                    checkEnd();
                else
                    read[0]++;
                return b;
            }

            @Override
            public int read(byte[] buf, int off, int len) throws IOException {
                int r = super.read(buf, off, len);
                if (r == -1)
                    checkEnd();
                else
                    read[0] += r;
                return r;
            }

            private void checkEnd() throws IOException {
                if (read[0] < size)
                    throw new EOFException("scp upload to " + remotePath + ": data ended at " + read[0] + " of " + size + " bytes");
            }
        };

        // rw-r--r--, no timestamp
        ScpClientCreator.instance().createScpClient(session).upload(counted, remotePath, size,
                EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE,
                        PosixFilePermission.GROUP_READ, PosixFilePermission.OTHERS_READ),
                null);
    }


    public static void scpUpload(SShURI sshURI, InputStream data, long size, String remotePath) throws IOException {
        scpUpload(sshURI.subject, sshURI.port, sshURI.host, sshURI.credential, data, size, remotePath);
    }


    public static void scpUpload(SShURI sshURI, KeyPair[] keyPairs, InputStream data, long size, String remotePath) throws IOException {
        scpUpload(sshURI.subject, sshURI.port, sshURI.host, keyPairs, data, size, remotePath);
    }


    public static void scpUpload(SShURI sshURI, byte[] data, String remotePath) throws IOException {
        scpUpload(sshURI, new ByteArrayInputStream(data), data.length, remotePath);
    }


    public static void scpUpload(SShURI sshURI, File file, String remotePath) throws IOException {
        try (InputStream is = new FileInputStream(file)) {
            scpUpload(sshURI, is, file.length(), remotePath);
        }
    }

    public PrivateKey convertPemToPrivateKey(String pem) throws IOException {
        StringReader stringReader = new StringReader(pem);
        try (PEMParser pemParser = new PEMParser(stringReader)) {
            Object object = pemParser.readObject();
            JcaPEMKeyConverter converter = new JcaPEMKeyConverter().setProvider("BC");

            if (object instanceof PrivateKey) {
                return (PrivateKey) object;
            } else if (object instanceof org.bouncycastle.openssl.PEMKeyPair) {
                return converter.getPrivateKey(((org.bouncycastle.openssl.PEMKeyPair) object).getPrivateKeyInfo());
            } else if (object instanceof org.bouncycastle.asn1.pkcs.PrivateKeyInfo) {
                return converter.getPrivateKey((org.bouncycastle.asn1.pkcs.PrivateKeyInfo) object);
            } else {
                throw new IllegalArgumentException("Unknown PEM object type: " + object.getClass().getName());
            }
        }
    }

    public String convertPublicKeyToPEM(PublicKey publicKey) throws IOException {
        StringWriter stringWriter = new StringWriter();
        try (JcaPEMWriter pemWriter = new JcaPEMWriter(stringWriter)) {
            pemWriter.writeObject(publicKey);
        }
        return stringWriter.toString();
    }

    public PublicKey convertPemToPublicKey(String pem) throws IOException {
        StringReader stringReader = new StringReader(pem);
        try (PEMParser pemParser = new PEMParser(stringReader)) {
            Object object = pemParser.readObject();
            JcaPEMKeyConverter converter = new JcaPEMKeyConverter().setProvider("BC");

            if (object instanceof org.bouncycastle.asn1.x509.SubjectPublicKeyInfo) {
                return converter.getPublicKey((org.bouncycastle.asn1.x509.SubjectPublicKeyInfo) object);
            } else {
                throw new IllegalArgumentException("Unknown PEM object type: " + object.getClass().getName());
            }
        }
    }


    public X509Certificate convertPemToX509Certificate(String pemCert) throws IOException, CertificateException {
        // Read the PEM file content

        // Strip the headers and footers
        pemCert = pemCert.replace("-----BEGIN CERTIFICATE-----", "")
                .replace("-----END CERTIFICATE-----", "")
                .replaceAll("\\s", "");  // Remove any whitespace

        // Decode the base64 content
        byte[] decoded = SharedBase64.decode(SharedBase64.Base64Type.DEFAULT, pemCert);

        // Convert the decoded bytes to an X509Certificate
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        try (InputStream in = new ByteArrayInputStream(decoded)) {
            return (X509Certificate) factory.generateCertificate(in);
        }
    }

    public Certificate convertBCCertificateToJcaCertificate(X509CertificateHolder bcCertificate)
            throws IOException, CertificateException {
        // Get encoded form of the BouncyCastle Certificate
        byte[] encodedCertificate = bcCertificate.getEncoded();

        // Create a CertificateFactory
        CertificateFactory certificateFactory = CertificateFactory.getInstance("X.509");

        // Generate Certificate
        return certificateFactory.generateCertificate(new ByteArrayInputStream(encodedCertificate));
    }

    private List<Object> readPermObject(PEMParser pemParser) throws IOException {
        Object obj;
        List<Object> ret = new ArrayList<>();
        while ((obj = pemParser.readObject()) != null) {
            ret.add(obj);
        }
        pemParser.close();
        return ret;
    }

    // ==================== MGW SSL Identity helpers ====================
    // Certificate name extraction and PEM file readers backing the SNI-routed
    // identity layer in io.xlogistx.opsec.ssl. BouncyCastle is used for the
    // PKCS#1/SEC1/encrypted-key and PQC cases the stock JDK 8 readers cannot
    // parse. Per the architectural rule, these utilities live in OPSecUtil.

    /**
     * All SAN dNSName entries of a certificate, lower-cased and trimmed, in
     * certificate order. Never throws; a malformed SAN extension yields an empty
     * list so callers can fall back to {@link #extractCN}.
     *
     * @param cert the certificate (typically the leaf); null yields an empty list
     */
    public List<String> extractDNSNames(X509Certificate cert) {
        List<String> out = new ArrayList<>();
        if (cert == null) {
            return out;
        }
        try {
            java.util.Collection<List<?>> sans = cert.getSubjectAlternativeNames();
            if (sans != null) {
                for (List<?> san : sans) {
                    // GeneralName.dNSName == 2
                    if (san.size() >= 2 && Integer.valueOf(2).equals(san.get(0))) {
                        Object val = san.get(1);
                        if (val instanceof String) {
                            out.add(((String) val).toLowerCase(Locale.ROOT).trim());
                        }
                    }
                }
            }
        } catch (CertificateParsingException e) {
            if (log.isEnabled()) log.getLogger().info("SAN parse failed: " + e.getMessage());
        }
        return out;
    }

    /**
     * Every Subject CN of a certificate, lower-cased and trimmed, in subject order.
     * A subject may legitimately carry more than one CN (and a CN may sit in a
     * multi-valued RDN); all are returned so no certificate hostname is dropped.
     * Used as a hostname source/fallback alongside SAN dNSName entries.
     *
     * @param cert the certificate; null yields an empty list
     */
    public List<String> extractCNs(X509Certificate cert) {
        List<String> out = new ArrayList<>();
        if (cert == null) {
            return out;
        }
        try {
            X500Name x500 = new X500Name(cert.getSubjectX500Principal().getName());
            org.bouncycastle.asn1.x500.RDN[] rdns = x500.getRDNs(BCStyle.CN);
            if (rdns != null) {
                for (org.bouncycastle.asn1.x500.RDN rdn : rdns) {
                    // an RDN may be multi-valued; pick out every CN attribute
                    for (org.bouncycastle.asn1.x500.AttributeTypeAndValue atv : rdn.getTypesAndValues()) {
                        if (BCStyle.CN.equals(atv.getType())) {
                            out.add(org.bouncycastle.asn1.x500.style.IETFUtils
                                    .valueToString(atv.getValue()).toLowerCase(Locale.ROOT).trim());
                        }
                    }
                }
            }
        } catch (Exception e) {
            if (log.isEnabled()) log.getLogger().info("CN parse failed: " + e.getMessage());
        }
        return out;
    }

    /**
     * First Subject CN of a certificate, lower-cased and trimmed, or null if absent.
     * Convenience over {@link #extractCNs(X509Certificate)} for the common
     * single-CN case.
     *
     * @param cert the certificate; null yields null
     */
    public String extractCN(X509Certificate cert) {
        List<String> cns = extractCNs(cert);
        return cns.isEmpty() ? null : cns.get(0);
    }

    /**
     * Read all X.509 certificates from a PEM file (leaf first, followed by any
     * chain certificates) in file order, via BouncyCastle. Handles multi-cert
     * files so a single cert+chain bundle parses in one call.
     *
     * @param pem the PEM file
     * @return the certificates in file order (possibly empty)
     */
    public List<X509Certificate> readCertificates(File pem) throws CertificateException, IOException {
        List<X509Certificate> out = new ArrayList<>();
        JcaX509CertificateConverter conv = new JcaX509CertificateConverter().setProvider(SecUtil.BC_PROVIDER);
        try (PEMParser parser = new PEMParser(new FileReader(pem))) {
            Object obj;
            while ((obj = parser.readObject()) != null) {
                if (obj instanceof X509CertificateHolder) {
                    try {
                        out.add(conv.getCertificate((X509CertificateHolder) obj));
                    } catch (Exception e) {
                        throw new CertificateException("failed to convert certificate in " + pem, e);
                    }
                }
            }
        }
        return out;
    }


    /**
     * Read all X.509 certificates from a PEM file (leaf first, followed by any
     * chain certificates) in file order, via BouncyCastle. Handles multi-cert
     * files so a single cert+chain bundle parses in one call.
     *
     * @param pem the PEM file
     * @return the certificates in file order (possibly empty)
     */
    public List<X509Certificate> readCertificates(InputStream pem) throws CertificateException, IOException {
        List<X509Certificate> out = new ArrayList<>();
        JcaX509CertificateConverter conv = new JcaX509CertificateConverter().setProvider(SecUtil.BC_PROVIDER);
        try (PEMParser parser = new PEMParser(new InputStreamReader(pem))) {
            Object obj;
            while ((obj = parser.readObject()) != null) {
                if (obj instanceof X509CertificateHolder) {
                    try {
                        out.add(conv.getCertificate((X509CertificateHolder) obj));
                    } catch (Exception e) {
                        throw new CertificateException("failed to convert certificate in " + pem, e);
                    }
                }
            }
        }
        return out;
    }

    /**
     * Read a single private key from a PEM file via BouncyCastle, supporting
     * PKCS#8 (BEGIN PRIVATE KEY), PKCS#1/SEC1 (BEGIN RSA/EC PRIVATE KEY),
     * encrypted PKCS#8 (BEGIN ENCRYPTED PRIVATE KEY) and legacy "Proc-Type:
     * ENCRYPTED" PEM. PQC keys (ML-DSA/SLH-DSA/Falcon) parse through the BC
     * providers when present. These are exactly the formats the stock JDK 8
     * readers cannot handle, which is why BC is used here.
     *
     * @param pem      the PEM file
     * @param password key password; may be null for an unencrypted key
     * @return the private key
     * @throws GeneralSecurityException if no key is found or decryption fails
     */
    public PrivateKey readPrivateKey(File pem, char[] password) throws GeneralSecurityException, IOException {
        JcaPEMKeyConverter conv = new JcaPEMKeyConverter().setProvider(SecUtil.BC_PROVIDER);
        try (PEMParser parser = new PEMParser(new FileReader(pem))) {
            Object obj;
            while ((obj = parser.readObject()) != null) {
                PrivateKey key = pemObjectToPrivateKey(obj, conv, password);
                if (key != null) {
                    return key;
                }
            }
        }
        throw new GeneralSecurityException("no private key found in " + pem);
    }


    /**
     * Read a single private key from a PEM file via BouncyCastle, supporting
     * PKCS#8 (BEGIN PRIVATE KEY), PKCS#1/SEC1 (BEGIN RSA/EC PRIVATE KEY),
     * encrypted PKCS#8 (BEGIN ENCRYPTED PRIVATE KEY) and legacy "Proc-Type:
     * ENCRYPTED" PEM. PQC keys (ML-DSA/SLH-DSA/Falcon) parse through the BC
     * providers when present. These are exactly the formats the stock JDK 8
     * readers cannot handle, which is why BC is used here.
     *
     * @param pem      the PEM file
     * @param password key password; may be null for an unencrypted key
     * @return the private key
     * @throws GeneralSecurityException if no key is found or decryption fails
     */
    public PrivateKey readPrivateKey(InputStream pem, char[] password) throws GeneralSecurityException, IOException {
        JcaPEMKeyConverter conv = new JcaPEMKeyConverter().setProvider(SecUtil.BC_PROVIDER);
        try (PEMParser parser = new PEMParser(new InputStreamReader(pem))) {
            Object obj;
            while ((obj = parser.readObject()) != null) {
                PrivateKey key = pemObjectToPrivateKey(obj, conv, password);
                if (key != null) {
                    return key;
                }
            }
        }
        throw new GeneralSecurityException("no private key found in " + pem);
    }

    /**
     * Convert a single object read from a PEM stream into a {@link PrivateKey},
     * or return null if the object is a certificate / parameter / unrelated block
     * so the caller can keep scanning. Shared by the File and InputStream
     * {@link #readPrivateKey} overloads (the source is identified by the caller's
     * "no private key found" message, so no source argument is needed here).
     */
    private PrivateKey pemObjectToPrivateKey(Object obj, JcaPEMKeyConverter conv, char[] password)
            throws GeneralSecurityException, IOException {
        // PKCS#8 unencrypted: BEGIN PRIVATE KEY
        if (obj instanceof PrivateKeyInfo) {
            return conv.getPrivateKey((PrivateKeyInfo) obj);
        }
        // PKCS#1 / SEC1 unencrypted: BEGIN RSA/EC PRIVATE KEY -> PEMKeyPair
        if (obj instanceof PEMKeyPair) {
            return conv.getKeyPair((PEMKeyPair) obj).getPrivate();
        }
        // Legacy encrypted PEM (Proc-Type: 4,ENCRYPTED) wrapping PKCS#1/SEC1
        if (obj instanceof PEMEncryptedKeyPair) {
            requireKeyPassword(password);
            PEMDecryptorProvider dec = new JcePEMDecryptorProviderBuilder()
                    .setProvider(SecUtil.BC_PROVIDER).build(password);
            return conv.getKeyPair(((PEMEncryptedKeyPair) obj).decryptKeyPair(dec)).getPrivate();
        }
        // Encrypted PKCS#8: BEGIN ENCRYPTED PRIVATE KEY
        if (obj instanceof PKCS8EncryptedPrivateKeyInfo) {
            requireKeyPassword(password);
            try {
                InputDecryptorProvider dp = new JceOpenSSLPKCS8DecryptorProviderBuilder()
                        .setProvider(SecUtil.BC_PROVIDER).build(password);
                PrivateKeyInfo info = ((PKCS8EncryptedPrivateKeyInfo) obj).decryptPrivateKeyInfo(dp);
                return conv.getPrivateKey(info);
            } catch (Exception e) {
                throw new GeneralSecurityException("failed to decrypt PKCS#8 key", e);
            }
        }
        return null; // certificate, params, or unrelated block -> keep scanning
    }

    private static void requireKeyPassword(char[] password) throws GeneralSecurityException {
        if (password == null || password.length == 0) {
            throw new GeneralSecurityException("encrypted key requires a password");
        }
    }

    public KeyStore createKeyStore(String privateKeyFilePath, String certificateFilePath, String chainFilePath, String keyStoreType, String keyStorePassword, String certAlias) throws GeneralSecurityException, IOException {
        // Delegates to createKeyStoreFromPEM, the single robust implementation
        // (all key formats incl. legacy-encrypted and PQC, optional chain,
        // leaf-first ordering, clean errors). The CLI/caller uses one password
        // for both the (possibly encrypted) key and the keystore.
        char[] pass = keyStorePassword != null ? keyStorePassword.toCharArray() : null;
        return createKeyStoreFromPEM(
                new File(certificateFilePath),
                new File(privateKeyFilePath),
                SUS.isEmpty(chainFilePath) ? null : new File(chainFilePath),
                pass, pass, keyStoreType, certAlias);
    }

    /**
     * Build an in-memory PKCS12 {@link KeyStore} from PEM files (leaf cert,
     * private key, optional chain), reusing the same robust BouncyCastle readers
     * ({@link #readCertificates} / {@link #readPrivateKey}) the SSL identity
     * layer uses. Supports PKCS#1/SEC1/PKCS#8, encrypted keys, and PQC keys.
     * Convenience overload with a {@code PKCS12} type and {@code "keyalias"}.
     *
     * @param certPem          leaf certificate PEM (required)
     * @param keyPem           private key PEM (required)
     * @param chainPem         intermediate chain PEM, or null
     * @param keyPassword      password to decrypt the key, or null if unencrypted
     * @param keyStorePassword password protecting the key entry / keystore (required)
     * @return an initialized in-memory PKCS12 KeyStore holding one key entry
     */
    public KeyStore createKeyStoreFromPEM(File certPem, File keyPem, File chainPem,
                                        char[] keyPassword, char[] keyStorePassword)
            throws GeneralSecurityException, IOException {
        return createKeyStoreFromPEM(certPem, keyPem, chainPem, keyPassword,
                keyStorePassword, CryptoConst.KSType.PKCS12.getName(), null);
    }

    /**
     * Build an in-memory {@link KeyStore} from PEM files (leaf cert, private key,
     * optional chain), reusing {@link #readCertificates} / {@link #readPrivateKey}
     * so every key format BouncyCastle supports (PKCS#1/SEC1/PKCS#8, encrypted,
     * PQC) is handled. The leaf cert is placed first in the stored chain, as TLS
     * requires.
     *
     * @param certPem          leaf certificate PEM (required)
     * @param keyPem           private key PEM (required)
     * @param chainPem         intermediate chain PEM, or null
     * @param keyPassword      password to decrypt the key, or null if unencrypted
     * @param keyStorePassword password protecting the key entry (required)
     * @param keyStoreType     keystore type, e.g. {@code PKCS12} (null -> PKCS12)
     * @param alias            key entry alias (null/empty -> "keyalias")
     * @return an initialized in-memory KeyStore holding one key entry
     */
    public KeyStore createKeyStoreFromPEM(File certPem, File keyPem, File chainPem,
                                          char[] keyPassword, char[] keyStorePassword,
                                          String keyStoreType, String alias)
            throws GeneralSecurityException, IOException {
        if (certPem == null) {
            throw new IllegalArgumentException("certPem is required");
        }
        if (keyPem == null) {
            throw new IllegalArgumentException("keyPem is required");
        }

        // Open the file streams and hand them to the InputStream overload, which
        // closes them (autoClose=true) on both success and failure.
        InputStream certIn = null, keyIn = null, chainIn = null;
        boolean delegated = false;
        try {
            certIn = Files.newInputStream(certPem.toPath());// new FileInputStream(certPem);
            keyIn = Files.newInputStream(keyPem.toPath());
            chainIn = chainPem != null ? Files.newInputStream(chainPem.toPath()) : null;
            delegated = true;
            return createKeyStoreFromPEM(certIn, keyIn, chainIn,
                    keyPassword, keyStorePassword, keyStoreType, alias, true);
        } finally {
            // Only close here if an open failed before delegation; otherwise the
            // delegate's autoClose owns the streams.
            if (!delegated) {
                SharedIOUtil.close(certIn, keyIn, chainIn);
            }
        }
    }


    /**
     * Build an in-memory {@link KeyStore} from PEM files (leaf cert, private key,
     * optional chain), reusing {@link #readCertificates} / {@link #readPrivateKey}
     * so every key format BouncyCastle supports (PKCS#1/SEC1/PKCS#8, encrypted,
     * PQC) is handled. The leaf cert is placed first in the stored chain, as TLS
     * requires.
     *
     * @param certPem          leaf certificate PEM (required)
     * @param keyPem           private key PEM (required)
     * @param chainPem         intermediate chain PEM, or null
     * @param keyPassword      password to decrypt the key, or null if unencrypted
     * @param keyStorePassword password protecting the key entry (required)
     * @param keyStoreType     keystore type, e.g. {@code PKCS12} (null -> PKCS12)
     * @param alias            key entry alias (null/empty -> "keyalias")
     * @return an initialized in-memory KeyStore holding one key entry
     */
    public KeyStore createKeyStoreFromPEM(InputStream certPem, InputStream keyPem, InputStream chainPem,
                                          char[] keyPassword, char[] keyStorePassword,
                                          String keyStoreType, String alias, boolean autoClose)
            throws GeneralSecurityException, IOException {
        try {
            if (certPem == null) {
                throw new IllegalArgumentException("certPem is required");
            }
            if (keyPem == null) {
                throw new IllegalArgumentException("keyPem is required");
            }
            if (keyStorePassword == null) {
                throw new IllegalArgumentException("keyStorePassword is required");
            }

            // Leaf first, then any intermediates, as the TLS chain order requires.
            List<X509Certificate> chain = new ArrayList<>(readCertificates(certPem));
            if (chain.isEmpty()) {
                throw new CertificateException("no certificates in " + certPem);
            }
            if (chainPem != null) {
                chain.addAll(readCertificates(chainPem));
            }

            PrivateKey privateKey = readPrivateKey(keyPem, keyPassword);

            KeyStore keyStore = KeyStore.getInstance(SUS.isEmpty(keyStoreType) ? CryptoConst.KSType.PKCS12.getName() : keyStoreType);
            keyStore.load(null, null);
            keyStore.setKeyEntry(SUS.isEmpty(alias) ? "keyalias" : alias,
                    privateKey, keyStorePassword,
                    chain.toArray(new Certificate[0]));
            return keyStore;
        }
        finally {
            if(autoClose) {
                SharedIOUtil.close(certPem, keyPem, chainPem);
            }
        }
    }


    public String extractFilename(String attrs) {
        ParamUtil.ParamMap params = ParamUtil.parse("=", attrs.split(","));
        if (params.stringValue("CN", true) != null) {
            return params.stringValue("CN");
        }

        if (params.stringValue("E", true) != null) {
            return params.stringValue("E").replace("@", "_");
        }
        throw new IllegalArgumentException(attrs + " no CN or E attribute found");
    }

    public String outputFilename(String outDir, String filename) {

        if (outDir != null)
            filename = SUS.concat(outDir, filename, "/");

        return filename;
    }

    public SecretKeyWithEncapsulation generateCKEncryptionKey(PublicKey publicKey)
            throws NoSuchAlgorithmException, NoSuchProviderException, InvalidAlgorithmParameterException {
        KeyGenerator keyGen = KeyGenerator.getInstance(CryptoConst.ML_KEM, SecUtil.BC_PROVIDER);
        keyGen.init(new KEMGenerateSpec(publicKey, "AES"), SecUtil.defaultSecureRandom());
        return (SecretKeyWithEncapsulation) keyGen.generateKey();
    }

    public SecretKeyWithEncapsulation extractCKDecryptionKey(PrivateKey privateKey, byte[] encapsulatedKey)
            throws NoSuchAlgorithmException, NoSuchProviderException, InvalidAlgorithmParameterException {
        KeyGenerator keyGen = KeyGenerator.getInstance(CryptoConst.ML_KEM, SecUtil.BC_PROVIDER);
        keyGen.init(new KEMExtractSpec(privateKey, encapsulatedKey, "AES"), SecUtil.defaultSecureRandom());
        return (SecretKeyWithEncapsulation) keyGen.generateKey();
    }

    public byte[] encryptCKAESKey(PublicKey publicKey, byte[] aesKey)
            throws NoSuchPaddingException, NoSuchAlgorithmException, NoSuchProviderException, InvalidKeyException, IllegalBlockSizeException {
        return encryptCKAESKey(publicKey, CryptoUtil.toSecretKey(aesKey, "AES"));
    }


    public byte[] encryptCKAESKey(PublicKey publicKey, SecretKey aesKey)
            throws NoSuchPaddingException, NoSuchAlgorithmException, NoSuchProviderException, InvalidKeyException, IllegalBlockSizeException {
        Cipher kemWrapCipher = Cipher.getInstance(CryptoConst.ML_KEM, SecUtil.BC_PROVIDER);
        kemWrapCipher.init(Cipher.WRAP_MODE, publicKey, SecUtil.defaultSecureRandom());
        return kemWrapCipher.wrap(aesKey);
    }

    public Key decryptCKAESKey(PrivateKey privateKey, byte[] wrappedAesKeyBytes)
            throws NoSuchPaddingException, NoSuchAlgorithmException, NoSuchProviderException, InvalidKeyException, IllegalBlockSizeException {
        Cipher kemUnwrapCipher = Cipher.getInstance(CryptoConst.ML_KEM, SecUtil.BC_PROVIDER);
        kemUnwrapCipher.init(Cipher.UNWRAP_MODE, privateKey);
        return kemUnwrapCipher.unwrap(wrappedAesKeyBytes, "AES", Cipher.SECRET_KEY);
    }



    public KeyPair generateKeyPair(String type, String provider, AlgorithmParameterSpec keySpec, SecureRandom random)
            throws NoSuchAlgorithmException, NoSuchProviderException, InvalidAlgorithmParameterException {
        return CryptoUtil.generateKeyPair(type, provider, keySpec, random);
    }

    public X509CRL readCRL(InputStream is) throws CertificateException, CRLException {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        return (X509CRL) cf.generateCRL(is);
    }

    public X509CRLEntry[] getRevokedCerts(InputStream is) throws CertificateException, CRLException {
        return getRevokedCerts(readCRL(is));
    }

    public X509CRLEntry[] getRevokedCerts(X509CRL crl) {
        return crl.getRevokedCertificates().toArray(new X509CRLEntry[0]);
    }

    // ==================== PQC Analysis Utilities ====================

    /**
     * Known PQC hybrid key exchange algorithms (TLS NamedGroup values)
     */
    public static final String[] PQC_HYBRID_KEY_EXCHANGES = {
        "X25519MLKEM768",       // X25519 + ML-KEM-768
        "SecP256r1MLKEM768",    // ECDH P-256 + ML-KEM-768
        "X25519Kyber768",       // X25519 + Kyber-768 (older name)
        "SecP256r1Kyber768",    // ECDH P-256 + Kyber-768 (older name)
        "X448MLKEM1024",        // X448 + ML-KEM-1024
        "SecP384r1MLKEM1024",   // ECDH P-384 + ML-KEM-1024
    };

    /**
     * Classical ECDHE key exchange algorithms
     */
    public static final String[] CLASSICAL_ECDHE = {
        "x25519", "X25519",
        "x448", "X448",
        "secp256r1", "SecP256r1", "P-256",
        "secp384r1", "SecP384r1", "P-384",
        "secp521r1", "SecP521r1", "P-521",
    };

    /**
     * PQC signature algorithms (ML-DSA / Dilithium)
     */
    public static final String[] PQC_SIGNATURE_ALGORITHMS = {
        "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
        "DILITHIUM2", "DILITHIUM3", "DILITHIUM5",
        "Dilithium2", "Dilithium3", "Dilithium5",
        "FALCON-512", "FALCON-1024",
        "Falcon-512", "Falcon-1024",
        "SPHINCS+", "SLH-DSA",
    };

    /**
     * Check if a key exchange algorithm is PQC hybrid
     * @param algorithm the key exchange algorithm name
     * @return true if PQC hybrid
     */
    public boolean isPQCHybridKeyExchange(String algorithm) {
        if (algorithm == null) return false;
        String upper = algorithm.toUpperCase();
        for (String pqc : PQC_HYBRID_KEY_EXCHANGES) {
            if (upper.contains(pqc.toUpperCase())) {
                return true;
            }
        }
        // Also check for generic ML-KEM or Kyber in name
        return upper.contains("MLKEM") || upper.contains("ML-KEM") || upper.contains("KYBER");
    }

    /**
     * Check if a key exchange algorithm is classical ECDHE
     * @param algorithm the key exchange algorithm name
     * @return true if classical ECDHE
     */
    public boolean isClassicalECDHE(String algorithm) {
        if (algorithm == null) return false;
        String upper = algorithm.toUpperCase();
        // First check it's not PQC hybrid
        if (isPQCHybridKeyExchange(algorithm)) {
            return false;
        }
        for (String ecdhe : CLASSICAL_ECDHE) {
            if (upper.contains(ecdhe.toUpperCase())) {
                return true;
            }
        }
        return upper.contains("ECDHE") || upper.contains("ECDH");
    }

    /**
     * Check if a signature algorithm is PQC
     * @param algorithm the signature algorithm name (e.g., from certificate)
     * @return true if PQC signature
     */
    public boolean isPQCSignatureAlgorithm(String algorithm) {
        if (algorithm == null) return false;
        String upper = algorithm.toUpperCase();
        for (String pqc : PQC_SIGNATURE_ALGORITHMS) {
            if (upper.contains(pqc.toUpperCase())) {
                return true;
            }
        }
        return upper.contains("ML-DSA") || upper.contains("MLDSA") ||
               upper.contains("DILITHIUM") || upper.contains("FALCON") ||
               upper.contains("SPHINCS") || upper.contains("SLH-DSA");
    }

    /**
     * Classify a key exchange algorithm
     * @param algorithm the algorithm name
     * @return classification string: "PQC_HYBRID", "ECDHE", "DHE", "RSA", or "UNKNOWN"
     */
    public String classifyKeyExchange(String algorithm) {
        if (algorithm == null) return "UNKNOWN";
        String upper = algorithm.toUpperCase();

        if (isPQCHybridKeyExchange(algorithm)) {
            return "PQC_HYBRID";
        }
        if (isClassicalECDHE(algorithm)) {
            return "ECDHE";
        }
        if (upper.contains("DHE") || upper.contains("DH_") || upper.contains("FFDHE")) {
            return "DHE";
        }
        if (upper.contains("RSA") && !upper.contains("ECDSA")) {
            return "RSA";
        }
        return "UNKNOWN";
    }

    /**
     * Classify a signature algorithm
     * @param algorithm the algorithm name (e.g., "SHA256withECDSA")
     * @return classification string: "PQC_SIGNATURE", "ECDSA", "RSA", "EDDSA", or "UNKNOWN"
     */
    public String classifySignatureAlgorithm(String algorithm) {
        if (algorithm == null) return "UNKNOWN";
        String upper = algorithm.toUpperCase();

        if (isPQCSignatureAlgorithm(algorithm)) {
            return "PQC_SIGNATURE";
        }
        if (upper.contains("ECDSA") || upper.contains("EC")) {
            return "ECDSA";
        }
        if (upper.contains("ED25519") || upper.contains("ED448") || upper.contains("EDDSA")) {
            return "EDDSA";
        }
        if (upper.contains("RSA")) {
            return "RSA";
        }
        return "UNKNOWN";
    }

    /**
     * Check if TLS version supports PQC (requires TLS 1.3)
     * @param tlsVersion the TLS version string
     * @return true if TLS 1.3 or higher
     */
    public boolean isTlsVersionPqcCapable(String tlsVersion) {
        if (tlsVersion == null) return false;
        return tlsVersion.contains("1.3") || tlsVersion.contains("1.4");
    }

    /**
     * Analyze a certificate's signature algorithm for PQC readiness
     * @param cert the X509 certificate
     * @return array: [signatureType, signatureAlgorithm, publicKeyType, publicKeySize]
     */
    public String[] analyzeCertificatePQC(X509Certificate cert) {
        if (cert == null) return new String[]{"UNKNOWN", "UNKNOWN", "UNKNOWN", "0"};

        String sigAlg = cert.getSigAlgName();
        String sigType = classifySignatureAlgorithm(sigAlg);

        String pubKeyAlg = cert.getPublicKey().getAlgorithm();
        String pubKeyType = classifySignatureAlgorithm(pubKeyAlg);

        int keySize = 0;
        try {
            if (cert.getPublicKey() instanceof java.security.interfaces.RSAPublicKey) {
                keySize = ((java.security.interfaces.RSAPublicKey) cert.getPublicKey()).getModulus().bitLength();
            } else if (cert.getPublicKey() instanceof java.security.interfaces.ECPublicKey) {
                java.security.interfaces.ECPublicKey ecKey = (java.security.interfaces.ECPublicKey) cert.getPublicKey();
                keySize = ecKey.getParams().getOrder().bitLength();
            } else {
                // For PQC or other keys, estimate from encoded length
                keySize = cert.getPublicKey().getEncoded().length * 8;
            }
        } catch (Exception e) {
            // Ignore, keySize stays 0
        }

        return new String[]{sigType, sigAlg, pubKeyType, String.valueOf(keySize)};
    }

    // ==================== CRL/OCSP Revocation Checking ====================

    /**
     * Extract CRL Distribution Point URLs from a certificate.
     *
     * @param cert the X509 certificate
     * @return list of CRL distribution point URLs (may be empty)
     */
    public List<String> extractCRLDistributionPoints(X509Certificate cert) {
        List<String> urls = new ArrayList<>();
        if (cert == null) return urls;

        try {
            byte[] extValue = cert.getExtensionValue(OID_CRL_DISTRIBUTION_POINTS);
            if (extValue == null) return urls;

            ASN1InputStream asn1In = new ASN1InputStream(extValue);
            ASN1OctetString octetString = (ASN1OctetString) asn1In.readObject();
            asn1In.close();

            ASN1InputStream asn1In2 = new ASN1InputStream(octetString.getOctets());
            ASN1Sequence seq = (ASN1Sequence) asn1In2.readObject();
            asn1In2.close();

            CRLDistPoint distPoint = CRLDistPoint.getInstance(seq);
            for (DistributionPoint dp : distPoint.getDistributionPoints()) {
                DistributionPointName dpName = dp.getDistributionPoint();
                if (dpName != null && dpName.getType() == DistributionPointName.FULL_NAME) {
                    GeneralNames generalNames = (GeneralNames) dpName.getName();
                    for (GeneralName gn : generalNames.getNames()) {
                        if (gn.getTagNo() == GeneralName.uniformResourceIdentifier) {
                            String url = gn.getName().toString();
                            urls.add(url);
                        }
                    }
                }
            }
        } catch (Exception e) {
            if (log.isEnabled()) {
                log.getLogger().info("Error extracting CRL Distribution Points: " + e.getMessage());
            }
        }
        return urls;
    }

    /**
     * Extract OCSP Responder URLs from a certificate's Authority Information Access extension.
     *
     * @param cert the X509 certificate
     * @return list of OCSP responder URLs (may be empty)
     */
    public List<String> extractOCSPResponderURLs(X509Certificate cert) {
        List<String> urls = new ArrayList<>();
        if (cert == null) return urls;

        try {
            byte[] extValue = cert.getExtensionValue(OID_AUTHORITY_INFO_ACCESS);
            if (extValue == null) return urls;

            ASN1InputStream asn1In = new ASN1InputStream(extValue);
            ASN1OctetString octetString = (ASN1OctetString) asn1In.readObject();
            asn1In.close();

            ASN1InputStream asn1In2 = new ASN1InputStream(octetString.getOctets());
            ASN1Sequence seq = (ASN1Sequence) asn1In2.readObject();
            asn1In2.close();

            AuthorityInformationAccess aia = AuthorityInformationAccess.getInstance(seq);
            for (AccessDescription ad : aia.getAccessDescriptions()) {
                if (ad.getAccessMethod().equals(AccessDescription.id_ad_ocsp)) {
                    GeneralName gn = ad.getAccessLocation();
                    if (gn.getTagNo() == GeneralName.uniformResourceIdentifier) {
                        urls.add(gn.getName().toString());
                    }
                }
            }
        } catch (Exception e) {
            if (log.isEnabled()) {
                log.getLogger().info("Error extracting OCSP URLs: " + e.getMessage());
            }
        }
        return urls;
    }

    /**
     * Extract CA Issuer URLs from a certificate's Authority Information Access extension.
     *
     * @param cert the X509 certificate
     * @return list of CA issuer URLs (may be empty)
     */
    public List<String> extractCAIssuerURLs(X509Certificate cert) {
        List<String> urls = new ArrayList<>();
        if (cert == null) return urls;

        try {
            byte[] extValue = cert.getExtensionValue(OID_AUTHORITY_INFO_ACCESS);
            if (extValue == null) return urls;

            ASN1InputStream asn1In = new ASN1InputStream(extValue);
            ASN1OctetString octetString = (ASN1OctetString) asn1In.readObject();
            asn1In.close();

            ASN1InputStream asn1In2 = new ASN1InputStream(octetString.getOctets());
            ASN1Sequence seq = (ASN1Sequence) asn1In2.readObject();
            asn1In2.close();

            AuthorityInformationAccess aia = AuthorityInformationAccess.getInstance(seq);
            for (AccessDescription ad : aia.getAccessDescriptions()) {
                if (ad.getAccessMethod().equals(AccessDescription.id_ad_caIssuers)) {
                    GeneralName gn = ad.getAccessLocation();
                    if (gn.getTagNo() == GeneralName.uniformResourceIdentifier) {
                        urls.add(gn.getName().toString());
                    }
                }
            }
        } catch (Exception e) {
            if (log.isEnabled()) {
                log.getLogger().info("Error extracting CA Issuer URLs: " + e.getMessage());
            }
        }
        return urls;
    }

    /**
     * Check certificate revocation status via CRL.
     *
     * @param cert the certificate to check
     * @param crlUrl the CRL distribution point URL
     * @param timeoutMs connection timeout in milliseconds
     * @return RevocationResult indicating the status
     * @deprecated <b>Blocking, and not used by the live scan path.</b> This opens a
     *             synchronous {@link java.net.URLConnection} to fetch a full CRL, which
     *             violates the pure-NIO, non-blocking, no-CRL revocation policy (CRLs are
     *             huge/unreachable for short-lived-cert CAs and were a hang source).
     *             The scanner uses {@code NIORevocationChecker} (stapled OCSP, then a
     *             single soft-fail active OCSP) instead. Retained only for the standalone
     *             {@link CRLReader} CLI. Do not call from scan/NIO code.
     */
    @Deprecated
    public RevocationResult checkCRL(X509Certificate cert, String crlUrl, int timeoutMs) {
        if (cert == null) {
            return RevocationResult.error("CRL", "Certificate is null");
        }
        if (crlUrl == null || crlUrl.isEmpty()) {
            return RevocationResult.error("CRL", "CRL URL is null or empty");
        }

        try {
            java.net.URL url = new java.net.URL(crlUrl);
            java.net.URLConnection conn = url.openConnection();
            conn.setConnectTimeout(timeoutMs);
            conn.setReadTimeout(timeoutMs);

            try (InputStream is = conn.getInputStream()) {
                X509CRL crl = readCRL(is);

                X509CRLEntry entry = crl.getRevokedCertificate(cert.getSerialNumber());
                if (entry != null) {
                    Long revDate = entry.getRevocationDate() != null ? entry.getRevocationDate().getTime() : null;
                    String reason = entry.getRevocationReason() != null ? entry.getRevocationReason().name() : "UNSPECIFIED";
                    return RevocationResult.revoked("CRL", revDate, reason);
                }
                return RevocationResult.good("CRL");
            }
        } catch (java.net.SocketTimeoutException e) {
            return RevocationResult.error("CRL", "Timeout connecting to CRL: " + crlUrl);
        } catch (Exception e) {
            return RevocationResult.error("CRL", "Error checking CRL: " + e.getMessage());
        }
    }

    /**
     * Check certificate revocation status via OCSP.
     *
     * @param cert the certificate to check
     * @param issuerCert the issuer certificate (needed to verify OCSP response)
     * @param ocspUrl the OCSP responder URL
     * @param timeoutMs connection timeout in milliseconds
     * @return RevocationResult indicating the status
     */
    public RevocationResult checkOCSP(X509Certificate cert, X509Certificate issuerCert,
                                      String ocspUrl, int timeoutMs) {
        if (cert == null) {
            return RevocationResult.error("OCSP", "Certificate is null");
        }
        if (issuerCert == null) {
            return RevocationResult.error("OCSP", "Issuer certificate is null");
        }
        if (ocspUrl == null || ocspUrl.isEmpty()) {
            return RevocationResult.error("OCSP", "OCSP URL is null or empty");
        }

        try {
            // Build OCSP request
            DigestCalculatorProvider digCalcProv = new org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder()
                    .setProvider(SecUtil.BC_PROVIDER).build();
            CertificateID certId = new CertificateID(
                    digCalcProv.get(CertificateID.HASH_SHA1),
                    new JcaX509CertificateHolder(issuerCert),
                    cert.getSerialNumber()
            );

            OCSPReqBuilder reqBuilder = new OCSPReqBuilder();
            reqBuilder.addRequest(certId);
            OCSPReq ocspReq = reqBuilder.build();

            // Send OCSP request
            byte[] ocspReqData = ocspReq.getEncoded();

            java.net.URL url = new java.net.URL(ocspUrl);
            java.net.HttpURLConnection conn = (java.net.HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(timeoutMs);
            conn.setReadTimeout(timeoutMs);
            conn.setDoOutput(true);
            conn.setDoInput(true);
            conn.setRequestMethod("POST");
            conn.setRequestProperty("Content-Type", "application/ocsp-request");
            conn.setRequestProperty("Accept", "application/ocsp-response");

            try (OutputStream os = conn.getOutputStream()) {
                os.write(ocspReqData);
            }

            // Read OCSP response
            byte[] respData;
            try (InputStream is = conn.getInputStream();
                 ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
                byte[] buffer = new byte[4096];
                int bytesRead;
                while ((bytesRead = is.read(buffer)) != -1) {
                    baos.write(buffer, 0, bytesRead);
                }
                respData = baos.toByteArray();
            }

            OCSPResp ocspResp = new OCSPResp(respData);
            if (ocspResp.getStatus() != OCSPResp.SUCCESSFUL) {
                return RevocationResult.error("OCSP", "OCSP response status: " + ocspResp.getStatus());
            }

            BasicOCSPResp basicResp = (BasicOCSPResp) ocspResp.getResponseObject();
            if (basicResp == null) {
                return RevocationResult.error("OCSP", "No basic OCSP response");
            }

            // Check all single responses
            for (SingleResp singleResp : basicResp.getResponses()) {
                CertificateStatus certStatus = singleResp.getCertStatus();
                if (certStatus == CertificateStatus.GOOD) {
                    return RevocationResult.good("OCSP");
                } else if (certStatus instanceof RevokedStatus) {
                    RevokedStatus revokedStatus = (RevokedStatus) certStatus;
                    Long revDate = revokedStatus.getRevocationTime() != null ?
                            revokedStatus.getRevocationTime().getTime() : null;
                    String reason = "UNSPECIFIED";
                    if (revokedStatus.hasRevocationReason()) {
                        reason = getRevocationReasonString(revokedStatus.getRevocationReason());
                    }
                    return RevocationResult.revoked("OCSP", revDate, reason);
                } else if (certStatus instanceof UnknownStatus) {
                    return RevocationResult.unknown("OCSP", "Certificate status unknown to OCSP responder");
                }
            }

            return RevocationResult.unknown("OCSP", "No matching response found");

        } catch (java.net.SocketTimeoutException e) {
            return RevocationResult.error("OCSP", "Timeout connecting to OCSP responder: " + ocspUrl);
        } catch (Exception e) {
            return RevocationResult.error("OCSP", "Error checking OCSP: " + e.getMessage());
        }
    }

    /**
     * Convert OCSP/CRL revocation reason code to string.
     */
    private String getRevocationReasonString(int reason) {
        switch (reason) {
            case 0: return "UNSPECIFIED";
            case 1: return "KEY_COMPROMISE";
            case 2: return "CA_COMPROMISE";
            case 3: return "AFFILIATION_CHANGED";
            case 4: return "SUPERSEDED";
            case 5: return "CESSATION_OF_OPERATION";
            case 6: return "CERTIFICATE_HOLD";
            case 8: return "REMOVE_FROM_CRL";
            case 9: return "PRIVILEGE_WITHDRAWN";
            case 10: return "AA_COMPROMISE";
            default: return "UNKNOWN(" + reason + ")";
        }
    }

    /**
     * Check certificate revocation status using the best available method.
     * Tries OCSP first (faster), then falls back to CRL.
     *
     * @param cert the certificate to check
     * @param issuerCert the issuer certificate (may be null if only CRL is available)
     * @param timeoutMs connection timeout in milliseconds
     * @return RevocationResult indicating the status
     * @deprecated <b>Blocking, and not used by the live scan path.</b> Performs synchronous
     *             OCSP and CRL fetches on the calling thread and falls back to
     *             {@link #checkCRL} — both violate the pure-NIO, non-blocking, no-CRL
     *             revocation policy. It also cannot express the {@code NOT_SUPPORTED} vs
     *             {@code UNKNOWN} distinction the grader relies on (it collapses
     *             "no OCSP/CRL" to {@code UNKNOWN}), so it mis-penalizes short-lived-cert
     *             CAs. Use {@code NIORevocationChecker.checkRevocation(cert, issuer, cb)}
     *             (callback-based, stapled-OCSP-first, soft-fail) instead. Do not confuse
     *             with that method despite the shared name.
     */
    @Deprecated
    public RevocationResult checkRevocation(X509Certificate cert, X509Certificate issuerCert, int timeoutMs) {
        if (cert == null) {
            return RevocationResult.error("NONE", "Certificate is null");
        }

        // Try OCSP first (faster, more current)
        if (issuerCert != null) {
            List<String> ocspUrls = extractOCSPResponderURLs(cert);
            for (String ocspUrl : ocspUrls) {
                RevocationResult result = checkOCSP(cert, issuerCert, ocspUrl, timeoutMs);
                if (result.getStatus() != RevocationStatus.ERROR) {
                    return result;
                }
                // If error, try next URL or fall back to CRL
            }
        }

        // Fall back to CRL
        List<String> crlUrls = extractCRLDistributionPoints(cert);
        for (String crlUrl : crlUrls) {
            RevocationResult result = checkCRL(cert, crlUrl, timeoutMs);
            if (result.getStatus() != RevocationStatus.ERROR) {
                return result;
            }
            // If error, try next URL
        }

        // No working revocation method found
        if (extractOCSPResponderURLs(cert).isEmpty() && crlUrls.isEmpty()) {
            return RevocationResult.unknown("NONE", "No CRL or OCSP information in certificate");
        }
        return RevocationResult.error("NONE", "All revocation checks failed");
    }

    // ==================== Cipher Suite Classification ====================

    /**
     * Cipher suite strength classification
     */
    public enum CipherStrength {
        /** Modern, secure cipher suite (AES-GCM, ChaCha20) */
        STRONG,
        /** Acceptable cipher suite (AES-CBC with HMAC) */
        ACCEPTABLE,
        /** Weak cipher suite (3DES, RC4) */
        WEAK,
        /** Insecure cipher suite (NULL, export, DES) */
        INSECURE,
        /** Unknown cipher suite */
        UNKNOWN
    }

    /**
     * Parsed cipher suite components
     */
    public static class CipherComponents {
        public final String name;
        public final String keyExchange;
        public final String authentication;
        public final String encryption;
        public final String mac;
        public final CipherStrength strength;
        public final boolean forwardSecrecy;

        public CipherComponents(String name, String keyExchange, String authentication,
                               String encryption, String mac, CipherStrength strength, boolean forwardSecrecy) {
            this.name = name;
            this.keyExchange = keyExchange;
            this.authentication = authentication;
            this.encryption = encryption;
            this.mac = mac;
            this.strength = strength;
            this.forwardSecrecy = forwardSecrecy;
        }
    }

    /**
     * Classify cipher suite strength by name.
     *
     * @param cipherSuiteName the cipher suite name (e.g., "TLS_AES_256_GCM_SHA384")
     * @return the strength classification
     */
    public CipherStrength classifyCipherSuiteStrength(String cipherSuiteName) {
        if (cipherSuiteName == null) return CipherStrength.UNKNOWN;

        String upper = cipherSuiteName.toUpperCase();

        // Insecure ciphers
        if (upper.contains("NULL") || upper.contains("EXPORT") ||
            upper.contains("_DES_") || upper.contains("ANON") ||
            upper.contains("MD5") || upper.contains("RC2")) {
            return CipherStrength.INSECURE;
        }

        // Weak ciphers
        if (upper.contains("3DES") || upper.contains("RC4") ||
            upper.contains("IDEA") || upper.contains("SEED") ||
            upper.contains("CAMELLIA")) {
            return CipherStrength.WEAK;
        }

        // Strong TLS 1.3 ciphers
        if (upper.startsWith("TLS_AES_") || upper.startsWith("TLS_CHACHA20_")) {
            return CipherStrength.STRONG;
        }

        // Strong ciphers with GCM or ChaCha20
        if (upper.contains("GCM") || upper.contains("CHACHA20") || upper.contains("CCM")) {
            return CipherStrength.STRONG;
        }

        // AES-CBC is acceptable
        if (upper.contains("AES") && upper.contains("CBC")) {
            return CipherStrength.ACCEPTABLE;
        }

        // Other AES modes
        if (upper.contains("AES")) {
            return CipherStrength.ACCEPTABLE;
        }

        return CipherStrength.UNKNOWN;
    }

    /**
     * Parse cipher suite name into components.
     *
     * @param cipherSuiteName the cipher suite name
     * @return parsed components
     */
    public CipherComponents parseCipherSuite(String cipherSuiteName) {
        if (cipherSuiteName == null) {
            return new CipherComponents("UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN",
                    CipherStrength.UNKNOWN, false);
        }

        String upper = cipherSuiteName.toUpperCase();
        CipherStrength strength = classifyCipherSuiteStrength(cipherSuiteName);

        // TLS 1.3 cipher suites (simpler format: TLS_AES_256_GCM_SHA384)
        if (upper.startsWith("TLS_AES_") || upper.startsWith("TLS_CHACHA20_")) {
            String encryption = extractEncryption(upper);
            String mac = extractMAC(upper);
            // TLS 1.3 always uses ephemeral key exchange
            return new CipherComponents(cipherSuiteName, "ECDHE/DHE", "Cert", encryption, mac, strength, true);
        }

        // TLS 1.2 and earlier (format: TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384)
        String keyExchange = extractKeyExchange(upper);
        String authentication = extractAuthentication(upper);
        String encryption = extractEncryption(upper);
        String mac = extractMAC(upper);
        boolean forwardSecrecy = upper.contains("DHE") || upper.contains("ECDHE");

        return new CipherComponents(cipherSuiteName, keyExchange, authentication, encryption, mac,
                strength, forwardSecrecy);
    }

    private String extractKeyExchange(String cipherName) {
        if (cipherName.contains("ECDHE")) return "ECDHE";
        if (cipherName.contains("DHE") || cipherName.contains("EDH")) return "DHE";
        if (cipherName.contains("ECDH")) return "ECDH";
        if (cipherName.contains("DH_")) return "DH";
        if (cipherName.contains("RSA")) return "RSA";
        if (cipherName.contains("PSK")) return "PSK";
        if (cipherName.contains("SRP")) return "SRP";
        return "UNKNOWN";
    }

    private String extractAuthentication(String cipherName) {
        if (cipherName.contains("_RSA_") || cipherName.contains("RSA_WITH")) return "RSA";
        if (cipherName.contains("ECDSA")) return "ECDSA";
        if (cipherName.contains("DSS")) return "DSS";
        if (cipherName.contains("ANON")) return "ANON";
        if (cipherName.contains("PSK")) return "PSK";
        return "RSA";
    }

    private String extractEncryption(String cipherName) {
        if (cipherName.contains("CHACHA20_POLY1305")) return "CHACHA20-POLY1305";
        if (cipherName.contains("AES_256_GCM")) return "AES-256-GCM";
        if (cipherName.contains("AES_128_GCM")) return "AES-128-GCM";
        if (cipherName.contains("AES_256_CCM")) return "AES-256-CCM";
        if (cipherName.contains("AES_128_CCM")) return "AES-128-CCM";
        if (cipherName.contains("AES_256_CBC")) return "AES-256-CBC";
        if (cipherName.contains("AES_128_CBC")) return "AES-128-CBC";
        if (cipherName.contains("AES256")) return "AES-256";
        if (cipherName.contains("AES128") || cipherName.contains("AES_")) return "AES-128";
        if (cipherName.contains("3DES")) return "3DES";
        if (cipherName.contains("DES_")) return "DES";
        if (cipherName.contains("RC4")) return "RC4";
        if (cipherName.contains("NULL")) return "NULL";
        return "UNKNOWN";
    }

    private String extractMAC(String cipherName) {
        if (cipherName.contains("SHA384")) return "SHA384";
        if (cipherName.contains("SHA256")) return "SHA256";
        if (cipherName.contains("SHA1") || cipherName.endsWith("SHA")) return "SHA1";
        if (cipherName.contains("MD5")) return "MD5";
        if (cipherName.contains("GCM") || cipherName.contains("CCM") || cipherName.contains("POLY1305")) {
            return "AEAD";
        }
        return "UNKNOWN";
    }

    // ==================== Protocol Version Classification ====================

    /**
     * Protocol version security classification
     */
    public enum ProtocolSecurity {
        /** Secure protocol (TLS 1.2, TLS 1.3) */
        SECURE,
        /** Deprecated protocol (TLS 1.0, TLS 1.1) */
        DEPRECATED,
        /** Critical security risk (SSLv2, SSLv3) */
        CRITICAL,
        /** Unknown protocol */
        UNKNOWN
    }

    /**
     * Classify protocol version security.
     *
     * @param protocolVersion the protocol version string (e.g., "TLSv1.3", "SSLv3")
     * @return security classification
     */
    public ProtocolSecurity classifyProtocolVersionSecurity(String protocolVersion) {
        if (protocolVersion == null) return ProtocolSecurity.UNKNOWN;

        String normalized = protocolVersion.toUpperCase().replace(" ", "");

        // TLS 1.3 and TLS 1.2 are secure
        if (normalized.contains("1.3") || normalized.contains("1.2")) {
            return ProtocolSecurity.SECURE;
        }

        // TLS 1.0 and TLS 1.1 are deprecated
        if (normalized.contains("1.1") || normalized.contains("1.0")) {
            return ProtocolSecurity.DEPRECATED;
        }

        // SSLv3 and SSLv2 are critical security risks
        if (normalized.contains("SSL") || normalized.contains("V3") || normalized.contains("V2")) {
            return ProtocolSecurity.CRITICAL;
        }

        return ProtocolSecurity.UNKNOWN;
    }

    /**
     * Check if a protocol version supports PQC key exchange.
     *
     * @param protocolVersion the protocol version string
     * @return true if the protocol can support PQC (TLS 1.3 only)
     */
    public boolean protocolSupportsPQC(String protocolVersion) {
        if (protocolVersion == null) return false;
        String normalized = protocolVersion.toUpperCase().replace(" ", "");
        return normalized.contains("1.3");
    }

    // ---- SSH key forms of a SubjectCredential (2026-12-02) ----
    // A SubjectCredential keeps a private key as PKCS#8 bytes (its sealed secret) and the public
    // key as X.509 bytes. The methods below generate or import a key pair into one, and derive
    // the two forms SSH needs: the PEM text a client logs in with and the authorized_keys line.
    // Key generation is CryptoUtil (Bouncy Castle); the SSH file and line formats are MINA SSHD's.

    /**
     * Generates a key pair of {@code type} into {@code sc}: the type {@code PUBLIC_KEY}, the
     * private key as the secret (PKCS#8), the public key as {@code public_data} (X.509) and the
     * algorithm in canonical form.
     */
    public void generateKeyPairInto(org.zoxweb.shared.security.SubjectCredential sc, CryptoConst.PKInfo type)
            throws GeneralSecurityException {
        KeyPair kp = CryptoUtil.generateKeyPair(type);
        sc.setCredentialType(org.zoxweb.shared.security.CredentialInfo.Type.PUBLIC_KEY);
        sc.setSecret(kp.getPrivate().getEncoded());
        sc.setPublicData(kp.getPublic().getEncoded());
        sc.setAlgorithm(type.toCanonicalID());
    }

    /**
     * Reads the content of an SSH private key file (OpenSSH, PEM, or PuTTY {@code .ppk}
     * version 2 or 3) into {@code sc}, as
     * {@link #generateKeyPairInto} leaves one. An EC key is stored with its curve by name and its
     * public point inside, the form every reader takes. The stored forms are read back before
     * the method returns, so a key that would fail at its first login fails here.
     *
     * @param passphrase the file's passphrase; null or empty for a file that is not encrypted
     * @throws GeneralSecurityException when the passphrase is missing or wrong, or the key is not RSA, EC (NIST curve) or Ed25519
     * @throws IOException              when the content is not a private key file
     */
    public void importSSHPrivateKeyInto(org.zoxweb.shared.security.SubjectCredential sc, byte[] keyFile, String passphrase)
            throws IOException, GeneralSecurityException {
        // a PuTTY file says so in its first line; everything else goes to the OpenSSH and PEM readers
        org.apache.sshd.common.config.keys.loader.KeyPairResourceParser parser = isPuttyKeyFile(keyFile)
                ? org.apache.sshd.putty.PuttyKeyUtils.DEFAULT_INSTANCE
                : org.apache.sshd.common.util.security.SecurityUtils.getKeyPairResourceParser();
        Iterable<KeyPair> pairs = parser.loadKeyPairs(null,
                org.apache.sshd.common.NamedResource.ofName("private key"),
                passphrase == null || passphrase.isEmpty() ? null : org.apache.sshd.common.config.keys.FilePasswordProvider.of(passphrase),
                new ByteArrayInputStream(keyFile));
        KeyPair kp = pairs == null || !pairs.iterator().hasNext() ? null : pairs.iterator().next();
        if (kp == null) throw new IOException("No private key was found in the file");
        String algorithm = sshKeyAlgorithm(kp.getPublic());
        byte[] pkcs8 = kp.getPrivate().getEncoded(), x509 = kp.getPublic().getEncoded();
        if (kp.getPrivate() instanceof java.security.interfaces.ECPrivateKey
                && kp.getPublic() instanceof java.security.interfaces.ECPublicKey) {
            java.security.interfaces.ECPrivateKey ecPrivate = (java.security.interfaces.ECPrivateKey) kp.getPrivate();
            java.security.interfaces.ECPublicKey ecPublic = (java.security.interfaces.ECPublicKey) kp.getPublic();
            String curve = algorithm.substring(algorithm.indexOf(':') + 1);
            org.bouncycastle.jce.spec.ECNamedCurveParameterSpec p = org.bouncycastle.jce.ECNamedCurveTable.getParameterSpec(curve);
            java.security.spec.ECParameterSpec named = new org.bouncycastle.jce.spec.ECNamedCurveSpec(curve, p.getCurve(), p.getG(), p.getN(), p.getH());
            KeyFactory kf = KeyFactory.getInstance(CryptoConst.PKInfo.EC_256.getType(), SecUtil.BC_PROVIDER);
            x509 = kf.generatePublic(new java.security.spec.ECPublicKeySpec(ecPublic.getW(), named)).getEncoded();
            org.bouncycastle.asn1.x9.X962Parameters curveId = new org.bouncycastle.asn1.x9.X962Parameters(
                    org.bouncycastle.asn1.x9.ECNamedCurveTable.getOID(curve));
            org.bouncycastle.asn1.sec.ECPrivateKey body = new org.bouncycastle.asn1.sec.ECPrivateKey(p.getN().bitLength(),
                    ecPrivate.getS(),
                    org.bouncycastle.asn1.x509.SubjectPublicKeyInfo.getInstance(x509).getPublicKeyData(), curveId);
            pkcs8 = new org.bouncycastle.asn1.pkcs.PrivateKeyInfo(new org.bouncycastle.asn1.x509.AlgorithmIdentifier(
                    org.bouncycastle.asn1.x9.X9ObjectIdentifiers.id_ecPublicKey, curveId), body).getEncoded();
        }
        if (pkcs8 == null || x509 == null) throw new GeneralSecurityException("The key cannot be encoded");
        sc.setCredentialType(org.zoxweb.shared.security.CredentialInfo.Type.PUBLIC_KEY);
        sc.setSecret(pkcs8);
        sc.setPublicData(x509);
        sc.setAlgorithm(algorithm);
        String line = toSSHPublicKeyLine(sc, null);
        byte[] pem = toPKCS8PEM(sc);
        try {
            Iterable<KeyPair> again = org.apache.sshd.common.util.security.SecurityUtils.getKeyPairResourceParser().loadKeyPairs(null,
                    org.apache.sshd.common.NamedResource.ofName("stored key"), null, new ByteArrayInputStream(pem));
            if (again == null || !again.iterator().hasNext()
                    || !line.equals(org.apache.sshd.common.config.keys.PublicKeyEntry.toString(again.iterator().next().getPublic()).trim()))
                throw new GeneralSecurityException("The key does not read back from its stored form");
        } finally {
            Arrays.fill(pem, (byte) 0);
        }
    }

    /**
     * @return true when {@code keyFile} is a PuTTY private key file ({@code .ppk}): its first line starts with {@code PuTTY-User-Key-File-}
     */
    public boolean isPuttyKeyFile(byte[] keyFile) {
        byte[] head = "PuTTY-User-Key-File-".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        if (keyFile == null || keyFile.length < head.length) return false;
        for (int i = 0; i < head.length; i++) if (keyFile[i] != head[i]) return false;
        return true;
    }

    /**
     * @return the canonical algorithm of a public key SSH can use: {@code RSA:3072}, {@code EC:secp256r1}, {@code EdDSA:Ed25519}
     * @throws GeneralSecurityException for any other key
     */
    public String sshKeyAlgorithm(PublicKey key) throws GeneralSecurityException {
        if (key instanceof java.security.interfaces.RSAPublicKey)
            return CryptoConst.PKInfo.RSA_2048.getType() + ":" + ((java.security.interfaces.RSAPublicKey) key).getModulus().bitLength();
        if (key instanceof java.security.interfaces.ECPublicKey) {
            int bits = ((java.security.interfaces.ECPublicKey) key).getParams().getCurve().getField().getFieldSize();
            CryptoConst.PKInfo curve = bits == 256 ? CryptoConst.PKInfo.EC_256 : bits == 384 ? CryptoConst.PKInfo.EC_384
                    : bits == 521 ? CryptoConst.PKInfo.EC_521 : null;
            if (curve == null) throw new GeneralSecurityException("An EC key on a curve SSH does not use");
            return curve.toCanonicalID();
        }
        String name = String.valueOf(key.getAlgorithm());
        if (name.equalsIgnoreCase("Ed25519") || name.equalsIgnoreCase("EdDSA")) return CryptoConst.PKInfo.ED_25519.toCanonicalID();
        throw new GeneralSecurityException("A " + name + " key is not an SSH key");
    }

    /**
     * The private key of {@code sc} as an unencrypted PKCS#8 PEM text, in bytes so the caller can
     * wipe it: the content of a private key file an SSH client reads.
     */
    public byte[] toPKCS8PEM(org.zoxweb.shared.security.SubjectCredential sc) {
        byte[] pkcs8 = sc.getSecret();
        if (pkcs8 == null || pkcs8.length == 0) throw new IllegalArgumentException("The credential holds no private key");
        byte[] body = Base64.getMimeEncoder(64, new byte[]{'\n'}).encode(pkcs8);
        byte[] head = "-----BEGIN PRIVATE KEY-----\n".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] tail = "\n-----END PRIVATE KEY-----\n".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] pem = new byte[head.length + body.length + tail.length];
        System.arraycopy(head, 0, pem, 0, head.length);
        System.arraycopy(body, 0, pem, head.length, body.length);
        System.arraycopy(tail, 0, pem, head.length + body.length, tail.length);
        Arrays.fill(body, (byte) 0);
        return pem;
    }

    /**
     * @return the public key of {@code sc}, from its X.509 bytes and its algorithm
     */
    public PublicKey toPublicKey(org.zoxweb.shared.security.SubjectCredential sc) throws GeneralSecurityException {
        byte[] x509 = sc.getPublicData();
        String algorithm = sc.getAlgorithm();
        if (x509 == null || algorithm == null || algorithm.indexOf(':') < 1)
            throw new GeneralSecurityException("The credential holds no public key");
        String type = algorithm.substring(0, algorithm.indexOf(':'));
        return KeyFactory.getInstance(type, SecUtil.BC_PROVIDER).generatePublic(new java.security.spec.X509EncodedKeySpec(x509));
    }

    /**
     * The public key of {@code sc} as the line a server's {@code authorized_keys} takes:
     * {@code ssh-ed25519 AAAA… comment}. The comment is left out when null or blank.
     */
    public String toSSHPublicKeyLine(org.zoxweb.shared.security.SubjectCredential sc, String comment) throws GeneralSecurityException {
        String line = org.apache.sshd.common.config.keys.PublicKeyEntry.toString(toPublicKey(sc)).trim();
        return comment == null || comment.trim().isEmpty() ? line : line + " " + comment.trim();
    }

}

package io.xlogistx.scan.grade;

import io.xlogistx.scan.model.ProbePolicy;
import io.xlogistx.scan.result.ProbeResult;
import org.zoxweb.shared.util.NVGenericMap;
import org.zoxweb.shared.util.NVStringList;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Derives an SSL-Labs-style letter grade and a PQC-readiness rating from a
 * {@link ProbeResult}'s facts. This is the post-record "rules" layer the engine was designed
 * to feed — it makes no network calls, only interprets recorded facts.
 * <p>
 * Grading (simplified): {@code T} for a chain-trust failure; {@code F} for a revoked cert or
 * SSLv3; {@code C}/{@code B} when deprecated TLS 1.0/1.1 are accepted; an insecure suite
 * (RC4, NULL, EXPORT, single DES, anonymous kx) caps at {@code C}; a weak suite (static-RSA
 * key exchange, i.e. no forward secrecy, or 3DES) caps at {@code B}; a forward-secret CBC
 * suite is an advisory only; otherwise {@code A}. See {@link CipherPosture}. A certificate
 * signed with SHA-1, MD5 or MD2, or with an insecure key (RSA under 1024 bits, EC under 160),
 * grades {@code F}; a small key (RSA under 2048 bits, EC under 224) caps at {@code B}; one that
 * expires within {@link #EXPIRING_SOON_DAYS} days is an advisory only. See
 * {@link #certificateCap}.
 * <p>
 * A letter is only awarded on evidence. {@code A} requires that the protocol-version
 * enumeration actually ran ({@code enumerate-versions}); a shallow probe that merely
 * negotiated TLSv1.3 grades {@code null}, because a single negotiation cannot show whether
 * the server still accepts TLSv1.0. A negotiated *deprecated* version does downgrade, since
 * that is positive evidence of a bad posture. Non-TLS services also grade {@code null}.
 */
public final class Grade {

    /**
     * The PQC verdict: {@code PQC_READY} when a hybrid group was negotiated; {@code PQC_CAPABLE}
     * when TLS 1.3 was negotiated with a classical group (the server can be upgraded by enabling
     * a hybrid — v1's PARTIAL); {@code CLASSICAL_ONLY} when the negotiated version is TLS 1.2 or
     * older (no PQC key exchange exists there — v1's NOT_READY); {@code UNKNOWN} otherwise.
     */
    public enum Pqc { PQC_READY, PQC_CAPABLE, CLASSICAL_ONLY, UNKNOWN }

    /**
     * The single authoritative certificate-trust verdict, so a consumer reads one value instead
     * of re-deriving trust from {@code cert-validity}, {@code cert-chain-trust},
     * {@code cert-chain-time-valid} and {@code revocation-status} separately.
     */
    public enum TrustVerdict {
        TRUSTED,
        EXPIRED,
        NOT_YET_VALID,
        UNTRUSTED_CHAIN,
        CHAIN_TIME_INVALID,
        REVOKED,
        UNKNOWN
    }

    private final String letter;   // null = not a TLS service
    private final Pqc pqc;
    private final TrustVerdict verdict;
    private final String reason;
    private final List<String> advisories;
    // What the definition's own policy says about the result; null when it declares none.
    // Set after the grade is computed and read by nothing that computes it.
    private ProbePolicy.Outcome policy;

    private Grade(String letter, Pqc pqc, TrustVerdict verdict, String reason, List<String> advisories) {
        this.letter = letter;
        this.pqc = pqc;
        this.verdict = verdict;
        this.reason = reason;
        this.advisories = advisories == null ? Collections.emptyList() : advisories;
    }

    /** @return the letter grade (A/B/C/F/T), or {@code null} for a non-TLS service. */
    public String letter() {
        return letter;
    }

    public Pqc pqc() {
        return pqc;
    }

    /** The certificate-trust verdict; {@link TrustVerdict#UNKNOWN} when trust was not established. */
    public TrustVerdict verdict() {
        return verdict;
    }

    /** Human-readable explanation of {@link #verdict()}. */
    public String reason() {
        return reason;
    }

    /** Report-only findings (e.g. hostname mismatch) that do not change the verdict. */
    public List<String> advisories() {
        return advisories;
    }

    /**
     * The outcome of the probe definition's own policy (2026-12-14), or {@code null} when the
     * definition declares none. It never changes the letter, the PQC readiness or the trust verdict.
     */
    public ProbePolicy.Outcome policy() {
        return policy;
    }

    @Override
    public String toString() {
        String base = "grade=" + (letter != null ? letter : "N/A") + " pqc=" + pqc + " trust=" + verdict;
        // Advisories are part of the verdict a reader sees on the console: a letter that stays A
        // because forward-secret CBC is only advisory must still say so (§P24).
        String text = advisories.isEmpty() ? base : base + " advisories=" + advisories;
        return policy == null ? text : text + " " + policy;
    }

    /** Render the derived verdict for an API response, alongside the recorded facts. */
    public NVGenericMap toNVGenericMap() {
        NVGenericMap nvgm = new NVGenericMap("Grade");
        if (letter != null) nvgm.add("letter", letter);
        nvgm.add("pqc-readiness", pqc.name());
        nvgm.add("trust-verdict", verdict.name());
        if (reason != null) nvgm.add("trust-reason", reason);
        if (!advisories.isEmpty()) nvgm.add(new NVStringList("advisories", advisories));
        if (policy != null) nvgm.add(policy.toNVGenericMap());
        return nvgm;
    }

    public static Grade of(ProbeResult r) {
        Grade g = grade(r);
        ProbePolicy declared = r.getPolicy();
        if (declared != null) {
            try {
                g.policy = declared.evaluate(r.toNVGenericMap());
            } catch (RuntimeException e) {
                // a policy must never cost a scan its grade: the grade stands without it
            }
        }
        return g;
    }

    /** The grade itself: letter, PQC readiness, trust verdict and advisories, from the recorded facts. */
    private static Grade grade(ProbeResult r) {
        Pqc pqc = pqcReadiness(r);
        List<String> advisories = advisoriesOf(r);
        if (r.getTlsState() == ProbeResult.TlsState.NONE) {
            // Not a TLS service: no letter and no trust judgement to make.
            return new Grade(null, pqc, TrustVerdict.UNKNOWN, null, advisories);
        }

        Grade trust = trustOf(r, pqc, advisories);
        if (trust != null) {
            return trust; // a trust failure outranks protocol/cipher posture
        }

        List<String> versions = r.getSupportedProtocolVersions();
        boolean enumerated = versions != null && !versions.isEmpty();
        // Without the enumeration sweep the only protocol evidence is the version that was
        // actually negotiated. That can prove a bad posture (a server that negotiates TLSv1.0)
        // but never a good one — negotiating TLSv1.3 says nothing about whether TLSv1.0 is
        // still accepted — so a shallow probe gets no letter rather than an unearned A.
        List<String> evidence = enumerated
                ? versions
                : (r.getTlsVersion() != null
                        ? Collections.singletonList(r.getTlsVersion())
                        : Collections.<String>emptyList());
        String letter;
        if (contains(evidence, "SSLv3")) {
            letter = "F";
        } else if (contains(evidence, "TLSv1.0")) {
            letter = "C";
        } else if (contains(evidence, "TLSv1.1")) {
            letter = "B";
        } else {
            letter = enumerated ? "A" : null;
        }
        CipherPosture ciphers = CipherPosture.of(r);
        if (ciphers.insecure) {
            // RC4, NULL, EXPORT, single DES or anonymous key exchange: an attacker needs no
            // downgrade to exploit these, so they cost more than a merely weak suite.
            letter = letter == null ? "C" : worseOf(letter, "C");
        } else if (ciphers.weak) {
            // Static-RSA key exchange (no forward secrecy) or 3DES (SWEET32): capped at B, as
            // SSL Labs does. A CBC suite that IS forward-secret is only an advisory — see
            // advisoriesOf — because the defect there is the MAC-then-encrypt construction,
            // not the key exchange, and SSL Labs keeps A for ECDHE + AES-CBC.
            letter = letter == null ? "B" : worseOf(letter, "B");
        }
        // An obsolete certificate lowers the letter as SSL Labs does (2026-12-07), and like a
        // deprecated negotiated version it is positive evidence, so it grades a shallow probe too.
        String certCap = certificateCap(r);
        if (certCap != null) {
            letter = letter == null ? certCap : worseOf(letter, certCap);
        }
        boolean anchored = "TRUSTED".equalsIgnoreCase(r.getCertChainTrust());
        return new Grade(letter, pqc,
                anchored ? TrustVerdict.TRUSTED : TrustVerdict.UNKNOWN,
                anchored
                        ? "Certificate chain anchors to a trusted Root CA [" + r.getCertChainTrust() + "]"
                        : "Certificate trust could not be established"
                          + (r.getCertChainTrust() != null ? " [" + r.getCertChainTrust() + "]" : ""),
                advisories);
    }

    /**
     * The trust failures that outrank everything else, in v1's precedence order: an expired or
     * not-yet-valid leaf, a chain that does not anchor to a trusted Root CA, an expired
     * intermediate/root, or a confirmed revocation. Hostname mismatch is deliberately absent —
     * it is report-only. Returns {@code null} when no failure applies.
     */
    private static Grade trustOf(ProbeResult r, Pqc pqc, List<String> advisories) {
        String validity = r.getCertValidity();
        if ("EXPIRED".equalsIgnoreCase(validity)) {
            return new Grade("T", pqc, TrustVerdict.EXPIRED,
                    "Certificate is EXPIRED (notAfter " + r.getCertNotAfter() + ") - renew immediately",
                    advisories);
        }
        if ("NOT_YET_VALID".equalsIgnoreCase(validity)) {
            return new Grade("T", pqc, TrustVerdict.NOT_YET_VALID,
                    "Certificate is NOT YET VALID (notBefore " + r.getCertNotBefore()
                            + ") - check server clock / issuance",
                    advisories);
        }
        String trust = r.getCertChainTrust();
        if (trust != null && !"TRUSTED".equalsIgnoreCase(trust) && !"UNKNOWN".equalsIgnoreCase(trust)) {
            return new Grade("T", pqc, TrustVerdict.UNTRUSTED_CHAIN,
                    "Certificate chain does not anchor to a trusted Root CA [" + trust + "]"
                            + (r.getCertChainTrustMessage() != null ? ": " + r.getCertChainTrustMessage() : ""),
                    advisories);
        }
        if (Boolean.FALSE.equals(r.getCertChainTimeValid())) {
            return new Grade("T", pqc, TrustVerdict.CHAIN_TIME_INVALID,
                    "An intermediate/root certificate in the chain is expired or not yet valid",
                    advisories);
        }
        if ("REVOKED".equalsIgnoreCase(r.getRevocationStatus())) {
            return new Grade("F", pqc, TrustVerdict.REVOKED, "Certificate is REVOKED", advisories);
        }
        return null;
    }

    /**
     * Report-only findings and remediation text: recorded and surfaced, but never a trust failure
     * on their own. The wording is v1's ({@code PQCScanResult} / {@code ProtocolVersionTester}
     * recommendations), so a reader of either generation's report sees the same advice.
     */
    static List<String> advisoriesOf(ProbeResult r) {
        List<String> out = new ArrayList<>();
        // Certificate renewal — the trust verdict names the failure; this is the action to take.
        if ("EXPIRED".equalsIgnoreCase(r.getCertValidity())) {
            out.add("Certificate is EXPIRED (notAfter " + r.getCertNotAfter() + ") - renew immediately");
        } else if ("NOT_YET_VALID".equalsIgnoreCase(r.getCertValidity())) {
            out.add("Certificate is NOT YET VALID (notBefore " + r.getCertNotBefore()
                    + ") - check server clock / issuance");
        } else {
            long days = daysLeft(r.getCertNotAfter());
            if (days >= 0 && days <= EXPIRING_SOON_DAYS) {
                out.add("Certificate expires in " + days + (days == 1 ? " day" : " days")
                        + " (notAfter " + r.getCertNotAfter() + ") - renew it");
            }
        }
        // An obsolete certificate: the facts are the leaf's own, so the action is a reissue.
        String sigAlg = r.getCertSignatureAlgorithm();
        if (obsoleteSignatureHash(sigAlg)) {
            out.add("Certificate is signed with an obsolete hash (" + sigAlg
                    + ") - reissue it with SHA-256 or stronger");
        }
        int keySize = r.getCertPublicKeySize();
        if (keySize > 0) {
            String keyType = r.getCertPublicKeyType();
            if ("RSA".equalsIgnoreCase(keyType) && keySize < MIN_RSA_KEY_BITS) {
                out.add("Certificate public key is too small (RSA " + keySize
                        + " bits) - reissue it with RSA " + MIN_RSA_KEY_BITS + " or larger or an EC key");
            } else if ("ECDSA".equalsIgnoreCase(keyType) && keySize < MIN_EC_KEY_BITS) {
                out.add("Certificate public key is too small (EC " + keySize
                        + " bits) - reissue it with P-256 or larger");
            }
        }
        String trust = r.getCertChainTrust();
        if (trust != null && !"TRUSTED".equalsIgnoreCase(trust) && !"UNKNOWN".equalsIgnoreCase(trust)) {
            out.add("Certificate chain does not anchor to a trusted Root CA [" + trust + "]"
                    + (r.getCertChainTrustMessage() != null ? ": " + r.getCertChainTrustMessage() : "")
                    + " - install the missing intermediate or obtain a certificate from a trusted CA");
        }
        if (Boolean.FALSE.equals(r.getCertChainTimeValid())) {
            out.add("An intermediate/root certificate in the chain is expired or not yet valid - replace it");
        }
        if ("REVOKED".equalsIgnoreCase(r.getRevocationStatus())) {
            out.add("Certificate is REVOKED"
                    + (r.getRevocationReason() != null ? " (" + r.getRevocationReason() + ")" : "")
                    + " - renew immediately");
        }
        if (Boolean.FALSE.equals(r.getCertHostnameValid())) {
            out.add("Certificate does not match the scanned hostname"
                    + (r.getCertHostnameMessage() != null ? ": " + r.getCertHostnameMessage() : ""));
        }
        // Protocol posture: what to disable, and what to enable for PQC.
        List<String> versions = r.getSupportedProtocolVersions();
        boolean enumerated = versions != null && !versions.isEmpty();
        if (contains(versions, "SSLv3")) {
            out.add("CRITICAL: Disable SSLv3 (vulnerable to POODLE attack)");
        }
        if (contains(versions, "TLSv1.0")) {
            out.add("Disable TLS 1.0 (deprecated, PCI DSS non-compliant)");
        }
        if (contains(versions, "TLSv1.1")) {
            out.add("Disable TLS 1.1 (deprecated, PCI DSS non-compliant)");
        }
        boolean tls13 = enumerated ? contains(versions, "TLSv1.3") : "TLSv1.3".equals(r.getTlsVersion());
        boolean anyTls = enumerated || r.getTlsVersion() != null;
        if (anyTls && !tls13) {
            out.add("Upgrade to TLS 1.3 for PQC support");
        }
        // PQC key exchange: TLS 1.3 negotiated with a classical group is one config change away.
        if (r.getPqcStatus() == ProbeResult.PqcStatus.CLASSICAL) {
            out.add("Enable PQC hybrid key exchange (X25519MLKEM768 or SecP256r1MLKEM768)");
        }
        if (Boolean.FALSE.equals(r.getCertPqcReady()) && r.getPqcStatus() == ProbeResult.PqcStatus.PQC) {
            out.add("Consider migrating to PQC certificates (ML-DSA) for full quantum resistance "
                    + "- the key exchange is PQC-hybrid but the certificate signature is classical");
        }
        List<String> groups = r.getSupportedGroups();
        if (groups != null && !groups.isEmpty() && !acceptsPqcGroup(groups)) {
            out.add("Server accepts no post-quantum key-exchange group (offered X25519MLKEM768, "
                    + "SecP256r1MLKEM768, SecP384r1MLKEM1024; accepted " + String.join(", ", groups) + ")");
        }
        CipherPosture ciphers = CipherPosture.of(r);
        if (ciphers.insecure) {
            out.add("Server accepts an insecure cipher suite (RC4, NULL, EXPORT, DES or anonymous key exchange)");
        }
        if (!ciphers.forwardSecretCbc.isEmpty()) {
            out.add("CBC suites accepted: " + String.join(", ", ciphers.forwardSecretCbc)
                    + "; prefer AEAD (GCM/CHACHA20) suites");
        }
        return out;
    }

    /**
     * What the accepted cipher suites say about the posture, classified once per result.
     * <p>
     * Three tiers, in the order SSL Labs applies them: <b>insecure</b> (RC4, NULL, EXPORT,
     * single DES, anonymous key exchange — cap C); <b>weak</b> (static-RSA key exchange, i.e.
     * no forward secrecy, or 3DES — cap B); and <b>forward-secret CBC</b> (ECDHE/DHE with an
     * AES-CBC or Camellia-CBC suite — advisory only, letter unchanged). The structured
     * {@code supported-cipher-suite-details} decide forward secrecy when present; a result that
     * carries only the flat name list (an older report, or a hand-built one) is classified from
     * the suite name, where {@code TLS_RSA_WITH_*} / {@code SSL_RSA_WITH_*} is the static-RSA
     * shape and every {@code *DHE*} suite is forward-secret.
     */
    static final class CipherPosture {
        final boolean insecure;
        final boolean weak;
        final List<String> forwardSecretCbc;

        private CipherPosture(boolean insecure, boolean weak, List<String> forwardSecretCbc) {
            this.insecure = insecure;
            this.weak = weak;
            this.forwardSecretCbc = forwardSecretCbc;
        }

        static CipherPosture of(ProbeResult r) {
            List<String> names = r.getSupportedCipherSuites();
            if (names == null || names.isEmpty()) {
                return new CipherPosture(false, false, Collections.emptyList());
            }
            java.util.Map<String, Boolean> fsByName = new java.util.HashMap<>();
            List<ProbeResult.CipherSuiteInfo> details = r.getSupportedCipherSuiteDetails();
            if (details != null) {
                for (ProbeResult.CipherSuiteInfo d : details) {
                    if (d != null && d.name != null) {
                        fsByName.put(d.name.toUpperCase(), d.forwardSecrecy);
                    }
                }
            }
            boolean insecure = false;
            boolean weak = false;
            List<String> fsCbc = new ArrayList<>();
            for (String c : names) {
                if (c == null) continue;
                String u = c.toUpperCase();
                if (isInsecure(u)) {
                    insecure = true;
                    continue;
                }
                Boolean fs = fsByName.get(u);
                boolean forwardSecret = fs != null ? fs : nameSaysForwardSecret(u);
                boolean tripleDes = u.contains("3DES");
                if (!forwardSecret || tripleDes) {
                    weak = true;
                } else if (u.contains("CBC")) {
                    fsCbc.add(c);
                }
            }
            return new CipherPosture(insecure, weak, Collections.unmodifiableList(fsCbc));
        }

        /** The suites no downgrade is needed to break. */
        static boolean isInsecure(String u) {
            boolean singleDes = u.contains("_DES_") && !u.contains("3DES");
            return u.contains("RC4") || u.contains("NULL") || u.contains("EXPORT") || singleDes
                    || u.contains("_ANON_");
        }

        /**
         * Name-based forward-secrecy inference for results without structured details. TLS 1.3
         * suites ({@code TLS_AES_*}, {@code TLS_CHACHA20_*}) are always ephemeral; every
         * {@code ECDHE}/{@code DHE} suite is; {@code TLS_RSA_WITH_*}, {@code SSL_RSA_WITH_*},
         * static {@code TLS_ECDH_*}/{@code TLS_DH_*} (no E) and PSK-only suites are not.
         */
        static boolean nameSaysForwardSecret(String u) {
            if (u.startsWith("TLS_AES_") || u.startsWith("TLS_CHACHA20_")) {
                return true;
            }
            if (u.contains("ECDHE") || u.contains("_DHE_")) {
                return true;
            }
            return false;
        }
    }

    /** True when any accepted named group is an ML-KEM hybrid. Report-only: the letter never moves on it. */
    private static boolean acceptsPqcGroup(List<String> groups) {
        for (String g : groups) {
            if (g != null && g.toUpperCase().contains("MLKEM")) {
                return true;
            }
        }
        return false;
    }

    private static Pqc pqcReadiness(ProbeResult r) {
        if (r.getPqcStatus() == null) return Pqc.UNKNOWN;
        switch (r.getPqcStatus()) {
            case PQC: return Pqc.PQC_READY;
            case CLASSICAL: return Pqc.PQC_CAPABLE;     // TLS 1.3, classical group: upgradeable
            case NOT_READY: return Pqc.CLASSICAL_ONLY;  // TLS <= 1.2: no PQC path on that version
            default: return Pqc.UNKNOWN;
        }
    }

    /** A valid certificate with this many days left, or fewer, is reported as expiring soon. */
    static final int EXPIRING_SOON_DAYS = 30;
    /** An RSA certificate key under this size is reported as too small. */
    static final int MIN_RSA_KEY_BITS = 2048;
    /** An EC certificate key under this size is reported as too small. */
    static final int MIN_EC_KEY_BITS = 224;

    /** An RSA certificate key under this size is insecure: {@code F}. */
    static final int INSECURE_RSA_KEY_BITS = 1024;
    /** An EC certificate key under this size is insecure: {@code F}. */
    static final int INSECURE_EC_KEY_BITS = 160;

    /** True when the leaf is signed with SHA-1, MD5 or MD2. */
    private static boolean obsoleteSignatureHash(String sigAlg) {
        if (sigAlg == null) return false;
        String u = sigAlg.toUpperCase();
        return u.contains("SHA1") || u.contains("SHA-1") || u.contains("MD5") || u.contains("MD2");
    }

    /**
     * The worst letter the leaf certificate allows, or {@code null} when it sets no limit:
     * {@code F} for a signature hash of SHA-1, MD5 or MD2 and for an insecure key (RSA under
     * 1024 bits, EC under 160); {@code B} for a small key (RSA under 2048 bits, EC under 224).
     * Expiring soon never lowers the letter.
     */
    static String certificateCap(ProbeResult r) {
        if (obsoleteSignatureHash(r.getCertSignatureAlgorithm())) {
            return "F";
        }
        int bits = r.getCertPublicKeySize();
        if (bits <= 0) return null;
        String type = r.getCertPublicKeyType();
        if ("RSA".equalsIgnoreCase(type)) {
            return bits < INSECURE_RSA_KEY_BITS ? "F" : bits < MIN_RSA_KEY_BITS ? "B" : null;
        }
        if ("ECDSA".equalsIgnoreCase(type)) {
            return bits < INSECURE_EC_KEY_BITS ? "F" : bits < MIN_EC_KEY_BITS ? "B" : null;
        }
        return null;
    }

    /**
     * Whole days from now to {@code notAfter} (the ISO instant the probe recorded), or -1 when
     * the date is missing, unreadable or already past.
     */
    private static long daysLeft(String notAfter) {
        if (notAfter == null) return -1;
        try {
            long days = java.time.Duration.between(java.time.Instant.now(),
                    java.time.Instant.parse(notAfter)).toDays();
            return days < 0 ? -1 : days;
        } catch (java.time.format.DateTimeParseException e) {
            return -1;
        }
    }

    private static boolean contains(List<String> list, String v) {
        return list != null && list.contains(v);
    }

    // Return the worse (later in A..F) of two letter grades (ignoring T which is handled earlier).
    private static String worseOf(String a, String b) {
        return rank(a) >= rank(b) ? a : b;
    }

    /** The letters this class awards: A, B, C and F (T is decided before posture is looked at). */
    private static int rank(String g) {
        switch (g) {
            case "A": return 0;
            case "B": return 1;
            case "C": return 2;
            case "F": return 3;
            default: return 0;
        }
    }
}

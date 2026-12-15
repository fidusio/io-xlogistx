package io.xlogistx.scan.model;

import org.zoxweb.shared.util.GetNameValue;
import org.zoxweb.shared.util.NVGenericMap;
import org.zoxweb.shared.util.NVGenericMapList;
import org.zoxweb.shared.util.NVStringList;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * The optional {@code policy} of a {@link ProbeDefinition}: what the definition itself says to
 * flag in the facts its probe records. A policy is data, like the rest of a definition: each
 * rule names one recorded fact, one comparison and the values to flag, so a new advisory is a
 * new probe file and not new code.
 * <p>
 * A rule reads a fact by the name it has in the result's JSON ({@code supported-groups},
 * {@code cert-public-key-size}, ...). A name that starts with {@code cert-chain.} is read from
 * every certificate of the recorded chain ({@code cert-chain.public-key-size}). Exactly one
 * comparison per rule:
 * <ul>
 *   <li>{@code anyOf}: flag each value of the fact that is in the list;</li>
 *   <li>{@code notIn}: flag each value of the fact that is not in the list;</li>
 *   <li>{@code lessThan}: flag each numeric value of the fact under the number.</li>
 * </ul>
 * An optional {@code when} limits a rule to results (or chain certificates) where another fact
 * has a given value. Text is compared without case.
 * <p>
 * A definition without a policy is untouched by this class. Evaluation makes no network call
 * and never throws: a rule whose fact was not recorded, or that fails, is listed under
 * {@code not-evaluated}.
 */
public class ProbePolicy {

    public static final String HIGH = "HIGH";
    public static final String MEDIUM = "MEDIUM";
    public static final String INFO = "INFO";

    public static final String PASS = "PASS";
    public static final String PASS_WITH_NOTES = "PASS_WITH_NOTES";
    public static final String FAIL = "FAIL";

    /** A fact name with this prefix is read from each certificate of {@code cert-chain}. */
    public static final String CHAIN_PREFIX = "cert-chain.";
    private static final String CHAIN_FACT = "cert-chain";

    /** {@code when}: the rule applies only where {@code fact} has the value {@code is}. */
    public static class Condition {
        private String fact;
        private String is;

        public String getFact() {
            return fact;
        }

        public String getIs() {
            return is;
        }
    }

    /** One rule of a policy. */
    public static class Rule {
        private String id;
        private String severity;
        private String fact;
        private List<String> anyOf;
        private List<String> notIn;
        private Double lessThan;
        private Condition when;
        private String title;
        private String fix;

        public String getId() {
            return id;
        }

        public String getSeverity() {
            return severity;
        }

        public String getFact() {
            return fact;
        }

        public List<String> getAnyOf() {
            return anyOf;
        }

        public List<String> getNotIn() {
            return notIn;
        }

        public Double getLessThan() {
            return lessThan;
        }

        public Condition getWhen() {
            return when;
        }

        public String getTitle() {
            return title;
        }

        public String getFix() {
            return fix;
        }
    }

    private String id;
    private String label;
    private List<Rule> rules;

    public String getId() {
        return id;
    }

    /** The word the policy uses for what it flags, e.g. {@code NSA-flagged}; may be null. */
    public String getLabel() {
        return label;
    }

    public List<Rule> getRules() {
        return rules != null ? rules : Collections.<Rule>emptyList();
    }

    // ==================== Validation (at load) ====================

    /**
     * Structural validation, called by the loader for a definition that declares a policy.
     *
     * @throws IllegalArgumentException naming the probe and the rule at fault
     */
    public void validate(String probeName) {
        String where = "Probe " + probeName + " policy";
        if (id == null || id.isEmpty()) {
            throw new IllegalArgumentException(where + " has no id");
        }
        if (rules == null || rules.isEmpty()) {
            throw new IllegalArgumentException(where + " '" + id + "' has no rules");
        }
        Set<String> seen = new HashSet<>();
        for (Rule r : rules) {
            if (r == null || r.id == null || r.id.isEmpty()) {
                throw new IllegalArgumentException(where + " has a rule without an id");
            }
            String rule = where + " rule '" + r.id + "'";
            if (!seen.add(r.id)) {
                throw new IllegalArgumentException(rule + " is declared twice");
            }
            if (!HIGH.equals(r.severity) && !MEDIUM.equals(r.severity) && !INFO.equals(r.severity)) {
                throw new IllegalArgumentException(rule + " severity must be HIGH, MEDIUM or INFO, got '"
                        + r.severity + "'");
            }
            if (r.fact == null || r.fact.isEmpty() || CHAIN_PREFIX.equals(r.fact)) {
                throw new IllegalArgumentException(rule + " names no fact");
            }
            if (r.title == null || r.title.isEmpty()) {
                throw new IllegalArgumentException(rule + " has no title");
            }
            int comparisons = (r.anyOf != null ? 1 : 0) + (r.notIn != null ? 1 : 0) + (r.lessThan != null ? 1 : 0);
            if (comparisons != 1) {
                throw new IllegalArgumentException(rule + " must declare exactly one of anyOf, notIn, lessThan");
            }
            if ((r.anyOf != null && r.anyOf.isEmpty()) || (r.notIn != null && r.notIn.isEmpty())) {
                throw new IllegalArgumentException(rule + " has an empty value list");
            }
            if (r.when != null && (r.when.fact == null || r.when.fact.isEmpty()
                    || r.when.is == null || r.when.is.isEmpty())) {
                throw new IllegalArgumentException(rule + " 'when' needs both fact and is");
            }
        }
    }

    // ==================== Evaluation ====================

    /** One flagged rule: its declared id, severity, title and fix, and the values that tripped it. */
    public static final class Finding {
        public final String id;
        public final String severity;
        public final String title;
        public final List<String> evidence;
        public final String fix;

        Finding(Rule rule, List<String> evidence) {
            this.id = rule.id;
            this.severity = rule.severity;
            this.title = rule.title;
            this.evidence = Collections.unmodifiableList(new ArrayList<>(evidence));
            this.fix = rule.fix;
        }

        @Override
        public String toString() {
            return severity + " " + id + evidence;
        }
    }

    /** What a policy says about one result. */
    public static final class Outcome {
        private final String policyId;
        private final String label;
        private final String verdict;
        private final List<Finding> findings;
        private final List<String> notEvaluated;

        Outcome(String policyId, String label, String verdict, List<Finding> findings, List<String> notEvaluated) {
            this.policyId = policyId;
            this.label = label;
            this.verdict = verdict;
            this.findings = Collections.unmodifiableList(findings);
            this.notEvaluated = Collections.unmodifiableList(notEvaluated);
        }

        public String policyId() {
            return policyId;
        }

        /** {@code FAIL} with a HIGH finding, {@code PASS_WITH_NOTES} with only lower ones, else {@code PASS}. */
        public String verdict() {
            return verdict;
        }

        public List<Finding> findings() {
            return findings;
        }

        /** The rules that could not be judged, each with its reason. */
        public List<String> notEvaluated() {
            return notEvaluated;
        }

        /** The first finding of this rule id, or {@code null}. */
        public Finding finding(String ruleId) {
            for (Finding f : findings) {
                if (f.id.equals(ruleId)) return f;
            }
            return null;
        }

        /** The outcome as fields, named {@code policy}, for the grade's output. */
        public NVGenericMap toNVGenericMap() {
            NVGenericMap nvgm = new NVGenericMap("policy");
            nvgm.add("id", policyId);
            if (label != null) nvgm.add("label", label);
            nvgm.add("verdict", verdict);
            if (!findings.isEmpty()) {
                NVGenericMapList list = new NVGenericMapList("findings");
                for (Finding f : findings) {
                    NVGenericMap fm = new NVGenericMap();
                    fm.add("id", f.id);
                    fm.add("severity", f.severity);
                    fm.add("title", f.title);
                    fm.add(new NVStringList("evidence", f.evidence));
                    if (f.fix != null) fm.add("fix", f.fix);
                    list.add(fm);
                }
                nvgm.add(list);
            }
            if (!notEvaluated.isEmpty()) nvgm.add(new NVStringList("not-evaluated", notEvaluated));
            return nvgm;
        }

        @Override
        public String toString() {
            return "policy=" + verdict + " [" + policyId + "]" + (findings.isEmpty() ? "" : " findings=" + findings);
        }
    }

    /**
     * Judge recorded facts against this policy.
     *
     * @param facts a result's facts as its JSON carries them ({@code ProbeResult.toNVGenericMap()})
     */
    public Outcome evaluate(NVGenericMap facts) {
        List<Finding> findings = new ArrayList<>();
        List<String> notEvaluated = new ArrayList<>();
        boolean high = false;
        for (Rule rule : getRules()) {
            try {
                List<String> flagged = new ArrayList<>();
                boolean judged = rule.fact.startsWith(CHAIN_PREFIX)
                        ? judgeChain(rule, facts, flagged)
                        : judgeFact(rule, facts, flagged);
                if (!judged) {
                    notEvaluated.add(rule.id + ": " + rule.fact + " was not recorded");
                } else if (!flagged.isEmpty()) {
                    findings.add(new Finding(rule, flagged));
                    high |= HIGH.equals(rule.severity);
                }
            } catch (RuntimeException e) {
                notEvaluated.add(rule.id + ": " + e);
            }
        }
        String verdict = high ? FAIL : findings.isEmpty() ? PASS : PASS_WITH_NOTES;
        return new Outcome(id, label, verdict, findings, notEvaluated);
    }

    /** A rule on a fact of the result itself. False when the fact (or the condition's fact) is absent. */
    private static boolean judgeFact(Rule rule, NVGenericMap facts, List<String> flagged) {
        if (rule.when != null) {
            List<String> actual = values(facts, rule.when.fact);
            if (actual.isEmpty()) return false;
            if (!containsIgnoreCase(actual, rule.when.is)) return true; // the rule does not apply here
        }
        List<String> values = values(facts, rule.fact);
        if (values.isEmpty()) return false;
        for (String v : values) {
            if (flags(rule, v)) flagged.add(v);
        }
        return true;
    }

    /** A rule on a fact of each chain certificate; evidence names the certificate. False when no certificate carries the fact. */
    private static boolean judgeChain(Rule rule, NVGenericMap facts, List<String> flagged) {
        String key = rule.fact.substring(CHAIN_PREFIX.length());
        boolean judged = false;
        for (NVGenericMap cert : maps(facts, CHAIN_FACT)) {
            if (rule.when != null) {
                boolean onCert = rule.when.fact.startsWith(CHAIN_PREFIX);
                List<String> actual = onCert
                        ? values(cert, rule.when.fact.substring(CHAIN_PREFIX.length()))
                        : values(facts, rule.when.fact);
                if (actual.isEmpty()) continue;
                if (!containsIgnoreCase(actual, rule.when.is)) {
                    judged = true; // looked at, and the rule does not apply to this certificate
                    continue;
                }
            }
            List<String> values = values(cert, key);
            if (values.isEmpty()) continue;
            judged = true;
            for (String v : values) {
                if (flags(rule, v)) flagged.add(describe(cert) + ": " + v);
            }
        }
        return judged;
    }

    private static boolean flags(Rule rule, String value) {
        if (rule.anyOf != null) {
            return containsIgnoreCase(rule.anyOf, value);
        }
        if (rule.notIn != null) {
            return !containsIgnoreCase(rule.notIn, value);
        }
        try {
            return Double.parseDouble(value.trim()) < rule.lessThan;
        } catch (NumberFormatException e) {
            return false; // lessThan judges numbers only
        }
    }

    /** {@code intermediate CN=E7,O=Let's Encrypt,C=US}: which certificate a chain finding is about. */
    private static String describe(NVGenericMap cert) {
        List<String> role = values(cert, "role");
        List<String> subject = values(cert, "subject");
        String r = role.isEmpty() ? "certificate" : role.get(0);
        return subject.isEmpty() ? r : r + " " + subject.get(0);
    }

    private static boolean containsIgnoreCase(List<String> list, String value) {
        for (String s : list) {
            if (s != null && s.equalsIgnoreCase(value)) return true;
        }
        return false;
    }

    /** The values of a fact as text: each element of a list fact, or the one value of a scalar; empty when absent. */
    private static List<String> values(NVGenericMap map, String key) {
        GetNameValue<?> gnv = map.get(key);
        if (gnv == null || gnv.getValue() == null) {
            return Collections.emptyList();
        }
        Object v = gnv.getValue();
        List<String> out = new ArrayList<>();
        if (v instanceof List<?>) {
            for (Object o : (List<?>) v) {
                if (o != null && !(o instanceof NVGenericMap)) out.add(o.toString());
            }
        } else if (!v.toString().isEmpty()) {
            out.add(v.toString());
        }
        return out;
    }

    private static List<NVGenericMap> maps(NVGenericMap map, String key) {
        GetNameValue<?> gnv = map.get(key);
        List<NVGenericMap> out = new ArrayList<>();
        if (gnv != null && gnv.getValue() instanceof List<?>) {
            for (Object o : (List<?>) gnv.getValue()) {
                if (o instanceof NVGenericMap) out.add((NVGenericMap) o);
            }
        }
        return out;
    }
}

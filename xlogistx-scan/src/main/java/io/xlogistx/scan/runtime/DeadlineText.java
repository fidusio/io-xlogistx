package io.xlogistx.scan.runtime;

/**
 * The text an {@code expect} pattern is matched against, with a deadline: once the deadline has
 * passed, reading a character throws {@link Expired}, which ends the match.
 * <p>
 * {@code java.util.regex} has no time limit of its own, and a pattern that backtracks heavily
 * can run for minutes on a few dozen characters. It reads its input one character at a time
 * through {@link #charAt(int)}, so a deadline checked there stops it wherever it is. The clock is
 * read once every {@value #CHECK_EVERY} characters, which costs an ordinary match nothing
 * measurable.
 */
final class DeadlineText implements CharSequence {

    /** Thrown out of a match that ran past its deadline. Carries no stack trace: it is a signal. */
    static final class Expired extends RuntimeException {
        Expired() {
            super("pattern match ran past its deadline", null, false, false);
        }
    }

    private static final int CHECK_EVERY = 1024;

    private final CharSequence text;
    private final long deadlineNanos;
    private int reads;

    /**
     * @param text          what the pattern is matched against
     * @param deadlineNanos a {@link System#nanoTime()} value after which the match is ended
     */
    DeadlineText(CharSequence text, long deadlineNanos) {
        this.text = text;
        this.deadlineNanos = deadlineNanos;
    }

    @Override
    public char charAt(int index) {
        if (++reads % CHECK_EVERY == 0 && System.nanoTime() - deadlineNanos > 0) {
            throw new Expired();
        }
        return text.charAt(index);
    }

    @Override
    public int length() {
        return text.length();
    }

    @Override
    public CharSequence subSequence(int start, int end) {
        return new DeadlineText(text.subSequence(start, end), deadlineNanos);
    }

    @Override
    public String toString() {
        return text.toString();
    }
}

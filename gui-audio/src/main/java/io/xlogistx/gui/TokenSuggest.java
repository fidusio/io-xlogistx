package io.xlogistx.gui;

import javax.swing.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import java.awt.event.FocusAdapter;
import java.awt.event.FocusEvent;
import java.awt.event.KeyAdapter;
import java.awt.event.KeyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.function.Supplier;

/**
 * Offers known values while a list is typed in a text field (2026-12-18, built for the To and Cc
 * fields of an email form: addresses already used are offered instead of typed again). The field
 * holds several values separated by commas, semicolons or white space; the one being typed, at
 * the caret, is matched against the known values and the matches drop under the field. A click,
 * or Down / Up then Enter, puts the picked value in place of what was typed; Escape closes the
 * list. Values already in the field are not offered again. Nothing is offered for an empty
 * piece, so the field behaves as a plain one until a letter is typed.
 */
public final class TokenSuggest {

    /** The most matches shown at once. */
    public static final int MAX = 8;

    private final JTextField field;
    private final Supplier<? extends Collection<String>> known;
    private final JPopupMenu popup = new JPopupMenu();
    private final DefaultListModel<String> model = new DefaultListModel<>();
    private final JList<String> list = new JList<>(model);
    private boolean accepting;

    private TokenSuggest(JTextField field, Supplier<? extends Collection<String>> known) {
        this.field = field;
        this.known = known;
        popup.setFocusable(false);
        list.setFocusable(false);
        list.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        popup.setBorder(BorderFactory.createLineBorder(UITokens.border()));
        popup.add(list);
        list.addMouseListener(new MouseAdapter() {
            @Override
            public void mousePressed(MouseEvent e) {
                int row = list.locationToIndex(e.getPoint());
                if (row >= 0) accept(model.get(row));
            }
        });
        field.getDocument().addDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent e) {
                later();
            }

            public void removeUpdate(DocumentEvent e) {
                later();
            }

            public void changedUpdate(DocumentEvent e) {
            }
        });
        field.addKeyListener(new KeyAdapter() {
            @Override
            public void keyPressed(KeyEvent e) {
                if (!popup.isVisible()) return;
                int at = list.getSelectedIndex();
                switch (e.getKeyCode()) {
                    case KeyEvent.VK_DOWN:
                        list.setSelectedIndex(Math.min(model.size() - 1, at + 1));
                        break;
                    case KeyEvent.VK_UP:
                        list.setSelectedIndex(Math.max(0, at - 1));
                        break;
                    case KeyEvent.VK_ENTER:
                        if (at < 0) return;
                        accept(model.get(at));
                        break;
                    case KeyEvent.VK_ESCAPE:
                        popup.setVisible(false);
                        break;
                    default:
                        return;
                }
                e.consume();
            }
        });
        field.addFocusListener(new FocusAdapter() {
            @Override
            public void focusLost(FocusEvent e) {
                popup.setVisible(false);
            }
        });
    }

    /**
     * Makes {@code field} offer the values of {@code known}, asked again each time something is
     * typed, so values learnt meanwhile are offered too.
     */
    public static TokenSuggest install(JTextField field, Supplier<? extends Collection<String>> known) {
        return new TokenSuggest(field, known);
    }

    // the caret is where the document says only after the edit is through
    private void later() {
        if (!accepting) SwingUtilities.invokeLater(this::refresh);
    }

    private void refresh() {
        List<String> found = offered();
        model.clear();
        for (String s : found) model.addElement(s);
        if (found.isEmpty() || !field.isShowing() || !field.hasFocus()) {
            popup.setVisible(false);
            return;
        }
        list.setSelectedIndex(0);
        list.setVisibleRowCount(found.size());
        popup.pack();
        popup.show(field, 0, field.getHeight());
        popup.setPopupSize(Math.max(field.getWidth(), popup.getPreferredSize().width), popup.getPreferredSize().height);
    }

    /** What the field offers as it stands: the matches of the piece at the caret. */
    public List<String> offered() {
        String text = field.getText();
        int[] piece = pieceAt(text, Math.min(field.getCaretPosition(), text.length()));
        return matches(known.get(), text.substring(piece[0], piece[1]), pieces(text), MAX);
    }

    /** Puts {@code value} in place of the piece at the caret, followed by a comma when it ends the field. */
    public void accept(String value) {
        String text = field.getText();
        int[] piece = pieceAt(text, Math.min(field.getCaretPosition(), text.length()));
        boolean last = text.substring(piece[1]).trim().isEmpty();
        String next = text.substring(0, piece[0]) + value + (last ? ", " : text.substring(piece[1]));
        accepting = true;
        try {
            field.setText(next);
            field.setCaretPosition(last ? next.length() : piece[0] + value.length());
        } finally {
            accepting = false;
        }
        popup.setVisible(false);
    }

    private static boolean separator(char c) {
        return c == ',' || c == ';' || Character.isWhitespace(c);
    }

    /** The start and the end of the piece the caret is in or just after: no separator inside. */
    public static int[] pieceAt(String text, int caret) {
        int start = caret, end = caret;
        while (start > 0 && !separator(text.charAt(start - 1))) start--;
        while (end < text.length() && !separator(text.charAt(end))) end++;
        return new int[]{start, end};
    }

    /** The pieces of a field's text, without the separators. */
    public static List<String> pieces(String text) {
        List<String> out = new ArrayList<>();
        for (String p : (text == null ? "" : text).split("[,;\\s]+")) if (!p.isEmpty()) out.add(p);
        return out;
    }

    /**
     * The known values that contain {@code typed}, case ignored: those that start with it first,
     * each in the order of {@code known}, at most {@code max}. A value equal to one of
     * {@code present} is left out, so what is already in the field (the typed piece included,
     * once it is complete) is not offered. Nothing for an empty {@code typed}.
     */
    public static List<String> matches(Collection<String> known, String typed, Collection<String> present, int max) {
        String t = typed == null ? "" : typed.trim().toLowerCase(Locale.ROOT);
        List<String> out = new ArrayList<>();
        if (t.isEmpty() || known == null) return out;
        List<String> inside = new ArrayList<>();
        for (String k : known) {
            if (k == null || k.trim().isEmpty()) continue;
            boolean there = false;
            if (present != null) for (String p : present) there |= p.equalsIgnoreCase(k);
            if (there) continue;
            String low = k.toLowerCase(Locale.ROOT);
            if (low.startsWith(t)) out.add(k);
            else if (low.contains(t)) inside.add(k);
        }
        out.addAll(inside);
        return out.size() > max ? new ArrayList<>(out.subList(0, max)) : out;
    }
}

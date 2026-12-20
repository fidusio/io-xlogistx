package io.xlogistx.gui;

import javax.swing.*;
import javax.swing.text.*;
import javax.swing.undo.UndoManager;
import java.awt.*;
import java.awt.event.ActionEvent;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import java.awt.font.TextAttribute;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;

/**
 * A small word-processor-like editor: a toolbar over a writing area, where the text looks as it
 * will be read. No mark and no tag is ever shown.
 * <p>
 * <b>What can be written:</b> bold, italic, underline, a text colour, a link, two heading sizes,
 * a bullet list and a numbered list. No table and no picture.
 * <p>
 * <b>What it gives back:</b> {@link #getHTML()}, an HTML document written out by this class from
 * the styled text (inline styles only, nothing loaded from anywhere, so a mail program shows it
 * as it is), and {@link #getPlainText()}, the same message as plain lines.
 * {@link #viewer(String)} shows such a document read-only, on white, as its reader sees it.
 * <p>
 * <b>Texts:</b> the toolbar's buttons carry default tooltips; an application gives its own with
 * {@link #button(Tool)} (and {@code GUIUtil.applyProp}) and {@link #setLinkPrompt}.
 * <p>
 * <b>Keys:</b> Ctrl+B, Ctrl+I, Ctrl+U, Ctrl+Z (undo), Ctrl+Y (redo). Enter in an empty list item
 * leaves the list; Enter at the end of a heading starts a normal paragraph.
 */
public class RichTextEditor extends JPanel {

    /** The toolbar's buttons, in their order. */
    public enum Tool {
        BOLD("Bold (Ctrl+B)"),
        ITALIC("Italic (Ctrl+I)"),
        UNDERLINE("Underline (Ctrl+U)"),
        HEADING1("Large heading"),
        HEADING2("Small heading"),
        BULLETS("Bullet list"),
        NUMBERS("Numbered list"),
        LINK("Link: make the selected text a link, or change or remove the link under the caret"),
        COLOR("Text colour"),
        CLEAR("Clear the formatting of the selected text");

        private final String tip;

        Tool(String tip) {
            this.tip = tip;
        }

        /** The default tooltip. */
        public String tip() {
            return tip;
        }
    }

    /** What a paragraph is. */
    public enum Block {NORMAL, HEADING1, HEADING2, BULLET, NUMBER}

    /** The paragraph attribute that holds a {@link Block}. */
    static final String BLOCK = "rte.block";
    /** The character attribute that holds a link's address. */
    static final String LINK = "rte.link";

    /** The colour a link is written and sent in. */
    public static final Color LINK_COLOR = new Color(0x1A5FB4);
    /** The colours the Text colour button offers; the first entry, null, is the usual text colour. */
    static final Color[] PALETTE = {null, new Color(0xC01C28), new Color(0xE66100), new Color(0x26A269),
            new Color(0x1A5FB4), new Color(0x813D9C), new Color(0x5E5C64)};

    private static final float H1_SCALE = 1.6f, H2_SCALE = 1.3f;
    private static final int LIST_INDENT = 26;
    /** The font and colours every document starts with; a mail program has no theme to take them from. */
    static final String BODY_STYLE = "font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#222222";

    private final JTextPane pane = new JTextPane();
    private final StyledEditorKit kit = new Kit();
    private final UndoManager undo = new UndoManager();
    private final JPanel toolBar = new JPanel(new WrapLayout(FlowLayout.LEFT, 2, 2));
    private final Map<Tool, AbstractButton> buttons = new EnumMap<Tool, AbstractButton>(Tool.class);
    private String linkTitle = "Link";
    private String linkMessage = "The address the text opens (empty removes the link):";
    /** Asks for a link's address: the present one in, the new one out (null = leave as it is). */
    UnaryOperator<String> linkPrompt = new UnaryOperator<String>() {
        @Override
        public String apply(String present) {
            Object answer = JOptionPane.showInputDialog(RichTextEditor.this, linkMessage, linkTitle,
                    JOptionPane.PLAIN_MESSAGE, null, null, present);
            return answer == null ? null : answer.toString();
        }
    };

    public RichTextEditor() {
        super(new BorderLayout());
        pane.setEditorKit(kit);
        pane.setDocument(kit.createDefaultDocument());
        pane.setMargin(new Insets(6, 8, 6, 8));
        applyLook();
        pane.getDocument().addUndoableEditListener(undo);
        // a list's numbers depend on the paragraphs before it: paint all again after a change
        pane.getDocument().addDocumentListener(new javax.swing.event.DocumentListener() {
            public void insertUpdate(javax.swing.event.DocumentEvent e) {
                pane.repaint();
            }

            public void removeUpdate(javax.swing.event.DocumentEvent e) {
                pane.repaint();
            }

            public void changedUpdate(javax.swing.event.DocumentEvent e) {
                pane.repaint();
            }
        });
        pane.addCaretListener(e -> SwingUtilities.invokeLater(this::showState));

        toolBar.setOpaque(false);
        addTool(Tool.BOLD, true, glyph("B", Font.BOLD, false), () -> toggle(StyleConstants.Bold));
        addTool(Tool.ITALIC, true, glyph("I", Font.ITALIC, false), () -> toggle(StyleConstants.Italic));
        addTool(Tool.UNDERLINE, true, glyph("U", Font.PLAIN, true), () -> toggle(StyleConstants.Underline));
        addTool(Tool.HEADING1, true, glyph("H1", Font.BOLD, false), () -> toggleBlock(Block.HEADING1));
        addTool(Tool.HEADING2, true, glyph("H2", Font.BOLD, false), () -> toggleBlock(Block.HEADING2));
        addTool(Tool.BULLETS, true, new ListIcon(false), () -> toggleBlock(Block.BULLET));
        addTool(Tool.NUMBERS, true, new ListIcon(true), () -> toggleBlock(Block.NUMBER));
        addTool(Tool.LINK, false, new LinkIcon(), this::editLink);
        addTool(Tool.COLOR, false, new ColorIcon(), this::pickColor);
        addTool(Tool.CLEAR, false, glyph("Tx", Font.ITALIC, false), this::clearFormatting);

        JScrollPane scroll = new JScrollPane(pane);
        add(toolBar, BorderLayout.NORTH);
        add(scroll, BorderLayout.CENTER);

        int menu = InputEvent.CTRL_MASK;
        try {
            menu = Toolkit.getDefaultToolkit().getMenuShortcutKeyMask();
        } catch (HeadlessException noKeyboard) {
            // no keyboard to ask: Ctrl
        }
        key(KeyStroke.getKeyStroke(KeyEvent.VK_B, menu), "rte.bold", () -> toggle(StyleConstants.Bold));
        key(KeyStroke.getKeyStroke(KeyEvent.VK_I, menu), "rte.italic", () -> toggle(StyleConstants.Italic));
        key(KeyStroke.getKeyStroke(KeyEvent.VK_U, menu), "rte.underline", () -> toggle(StyleConstants.Underline));
        key(KeyStroke.getKeyStroke(KeyEvent.VK_Z, menu), "rte.undo", () -> {
            if (undo.canUndo()) undo.undo();
        });
        key(KeyStroke.getKeyStroke(KeyEvent.VK_Y, menu), "rte.redo", () -> {
            if (undo.canRedo()) undo.redo();
        });
        key(KeyStroke.getKeyStroke(KeyEvent.VK_Z, menu | InputEvent.SHIFT_MASK), "rte.redo", () -> {
            if (undo.canRedo()) undo.redo();
        });
        final Action lineBreak = pane.getActionMap().get(DefaultEditorKit.insertBreakAction);
        pane.getActionMap().put(DefaultEditorKit.insertBreakAction, new AbstractAction() {
            @Override
            public void actionPerformed(ActionEvent e) {
                enter(lineBreak, e);
            }
        });
    }

    /**
     * Gives the text the writing area's own font and colour: a styled document starts in a
     * fixed-width font and in black whatever the look and feel, which is unreadable on a dark one.
     */
    private void applyLook() {
        Font f = pane.getFont();
        Color fg = pane.getForeground();
        Style usual = pane.getStyledDocument().getStyle(StyleContext.DEFAULT_STYLE);
        if (usual == null || f == null) return;
        StyleConstants.setFontFamily(usual, f.getFamily());
        StyleConstants.setFontSize(usual, f.getSize());
        if (fg != null) StyleConstants.setForeground(usual, fg);
    }

    @Override
    public void updateUI() {
        super.updateUI();
        // the constructor has not run yet the first time
        if (pane != null) SwingUtilities.invokeLater(this::applyLook);
    }

    // ── the public face ─────────────────────────────────────────────────────────────────────

    /** The writing area, to name it, give it a tooltip or listen to it. */
    public JTextPane getTextPane() {
        return pane;
    }

    /** One of the toolbar's buttons, to give it the application's own name and tooltip. */
    public AbstractButton button(Tool tool) {
        return buttons.get(tool);
    }

    /** The title and the sentence of the question that asks for a link's address. */
    public void setLinkPrompt(String title, String message) {
        if (title != null) linkTitle = title;
        if (message != null) linkMessage = message;
    }

    /** Replaces everything with plain text: one normal paragraph per line, no formatting. */
    public void setText(String plain) {
        try {
            StyledDocument doc = pane.getStyledDocument();
            doc.remove(0, doc.getLength());
            doc.insertString(0, plain == null ? "" : plain.replace("\r\n", "\n"), new SimpleAttributeSet());
            // not a replace: that would cut the paragraphs off the document's usual font and colour
            SimpleAttributeSet normal = new SimpleAttributeSet();
            normal.addAttribute(BLOCK, Block.NORMAL);
            doc.setParagraphAttributes(0, doc.getLength() + 1, normal, false);
            pane.setCaretPosition(0);
            undo.discardAllEdits();
        } catch (BadLocationException e) {
            throw new IllegalStateException(e);
        }
    }

    /** True when nothing but white space is written. */
    public boolean isEmpty() {
        return pane.getText().trim().isEmpty();
    }

    /** The message as an HTML document; the empty string when nothing is written. */
    public String getHTML() {
        return isEmpty() ? "" : toHTML(pane.getStyledDocument());
    }

    /** The message as plain lines: {@code - } before a bullet, {@code 1. } before a numbered item. */
    public String getPlainText() {
        return toPlainText(pane.getStyledDocument());
    }

    @Override
    public void setEnabled(boolean enabled) {
        super.setEnabled(enabled);
        pane.setEnabled(enabled);
        for (AbstractButton b : buttons.values()) b.setEnabled(enabled);
    }

    // ── what the buttons do ─────────────────────────────────────────────────────────────────

    /** Turns bold, italic or underline on or off: on the selection, or for what is typed next. */
    public void toggle(Object key) {
        boolean on = !Boolean.TRUE.equals(kit.getInputAttributes().getAttribute(key));
        if (pane.getSelectionStart() != pane.getSelectionEnd()) {
            // a selection that is all on goes off, anything else goes on
            on = !allRuns(pane.getSelectionStart(), pane.getSelectionEnd(), key);
        }
        SimpleAttributeSet set = new SimpleAttributeSet();
        set.addAttribute(key, on);
        pane.setCharacterAttributes(set, false);
        showState();
    }

    /** Makes the paragraphs of the selection that kind, or normal again when they all are it already. */
    public void toggleBlock(Block block) {
        StyledDocument doc = pane.getStyledDocument();
        int start = pane.getSelectionStart(), end = pane.getSelectionEnd();
        boolean all = true;
        for (int p = start; ; ) {
            Element para = doc.getParagraphElement(p);
            if (block(para) != block) all = false;
            if (para.getEndOffset() > end || para.getEndOffset() > doc.getLength()) break;
            p = para.getEndOffset();
        }
        SimpleAttributeSet set = new SimpleAttributeSet();
        set.addAttribute(BLOCK, all ? Block.NORMAL : block);
        doc.setParagraphAttributes(start, Math.max(0, end - start), set, false);
        pane.revalidate();
        pane.repaint();
        showState();
    }

    /** Asks for an address and puts it on the selection; with nothing selected the address itself is written. */
    public void editLink() {
        StyledDocument doc = pane.getStyledDocument();
        int start = pane.getSelectionStart(), end = pane.getSelectionEnd();
        if (start == end) {
            // inside a link: the whole link is what is edited
            Element run = doc.getCharacterElement(Math.max(0, start - (start > 0 && linkAt(start) == null ? 1 : 0)));
            if (run.getAttributes().getAttribute(LINK) != null) {
                start = run.getStartOffset();
                end = Math.min(run.getEndOffset(), doc.getLength());
            }
        }
        String present = start < end ? linkAt(start) : null;
        String answer = linkPrompt.apply(present == null ? "https://" : present);
        if (answer == null) return;
        String address = answer.trim();
        boolean remove = address.isEmpty() || address.equals("https://");
        try {
            if (start == end) {
                if (remove) return;
                doc.insertString(start, address, linkAttributes(address));
                doc.insertString(start + address.length(), " ", new SimpleAttributeSet());
                pane.setCaretPosition(start + address.length() + 1);
            } else if (remove) {
                removeAttributes(start, end, LINK, StyleConstants.Underline, StyleConstants.Foreground);
            } else {
                doc.setCharacterAttributes(start, end - start, linkAttributes(address), false);
            }
        } catch (BadLocationException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Gives the selection a colour, or the usual text colour again with {@code null}. */
    public void setColor(Color color) {
        if (color == null) {
            if (pane.getSelectionStart() != pane.getSelectionEnd())
                removeAttributes(pane.getSelectionStart(), pane.getSelectionEnd(), StyleConstants.Foreground);
            kit.getInputAttributes().removeAttribute(StyleConstants.Foreground);
            return;
        }
        SimpleAttributeSet set = new SimpleAttributeSet();
        StyleConstants.setForeground(set, color);
        pane.setCharacterAttributes(set, false);
    }

    /** Takes every format off the selection and makes its paragraphs normal; the text stays. */
    public void clearFormatting() {
        StyledDocument doc = pane.getStyledDocument();
        int start = pane.getSelectionStart(), end = pane.getSelectionEnd();
        if (start != end) doc.setCharacterAttributes(start, end - start, new SimpleAttributeSet(), true);
        SimpleAttributeSet normal = new SimpleAttributeSet();
        normal.addAttribute(BLOCK, Block.NORMAL);
        doc.setParagraphAttributes(start, Math.max(0, end - start), normal, false);
        MutableAttributeSet input = kit.getInputAttributes();
        input.removeAttributes(input);
        pane.revalidate();
        pane.repaint();
        showState();
    }

    private void pickColor() {
        JPopupMenu menu = new JPopupMenu();
        menu.setLayout(new GridLayout(1, PALETTE.length, 2, 2));
        for (final Color c : PALETTE) {
            JMenuItem item = new JMenuItem(new Swatch(c));
            item.setMargin(new Insets(2, 2, 2, 2));
            item.addActionListener(e -> setColor(c));
            menu.add(item);
        }
        AbstractButton b = buttons.get(Tool.COLOR);
        menu.show(b, 0, b.getHeight());
    }

    /** Enter: an empty list item leaves the list; after a heading the new paragraph is normal. */
    private void enter(Action lineBreak, ActionEvent e) {
        StyledDocument doc = pane.getStyledDocument();
        Element para = doc.getParagraphElement(pane.getCaretPosition());
        Block block = block(para);
        boolean empty = para.getEndOffset() - para.getStartOffset() <= 1;
        SimpleAttributeSet normal = new SimpleAttributeSet();
        normal.addAttribute(BLOCK, Block.NORMAL);
        if (empty && (block == Block.BULLET || block == Block.NUMBER)) {
            doc.setParagraphAttributes(para.getStartOffset(), 0, normal, false);
            showState();
            return;
        }
        lineBreak.actionPerformed(e);
        Element next = doc.getParagraphElement(pane.getCaretPosition());
        if ((block == Block.HEADING1 || block == Block.HEADING2) && next.getEndOffset() - next.getStartOffset() <= 1) {
            doc.setParagraphAttributes(next.getStartOffset(), 0, normal, false);
        }
        showState();
    }

    // ── helpers ─────────────────────────────────────────────────────────────────────────────

    private void addTool(Tool tool, boolean toggle, Icon icon, final Runnable action) {
        AbstractButton b = toggle ? new JToggleButton(icon) : new JButton(icon);
        b.setName("richText." + tool.name().toLowerCase());
        b.setToolTipText(tool.tip());
        b.setFocusable(false);
        b.putClientProperty("JButton.buttonType", "toolBarButton");
        b.setMargin(new Insets(3, 5, 3, 5));
        b.addActionListener(e -> {
            action.run();
            pane.requestFocusInWindow();
        });
        buttons.put(tool, b);
        toolBar.add(b);
    }

    private void key(KeyStroke stroke, String name, final Runnable action) {
        pane.getInputMap().put(stroke, name);
        pane.getActionMap().put(name, new AbstractAction() {
            @Override
            public void actionPerformed(ActionEvent e) {
                action.run();
            }
        });
    }

    /** The toolbar shows what the caret stands in. */
    private void showState() {
        AttributeSet in = kit.getInputAttributes();
        buttons.get(Tool.BOLD).setSelected(StyleConstants.isBold(in));
        buttons.get(Tool.ITALIC).setSelected(StyleConstants.isItalic(in));
        buttons.get(Tool.UNDERLINE).setSelected(StyleConstants.isUnderline(in) && in.getAttribute(LINK) == null);
        Block block = block(pane.getStyledDocument().getParagraphElement(pane.getCaretPosition()));
        buttons.get(Tool.HEADING1).setSelected(block == Block.HEADING1);
        buttons.get(Tool.HEADING2).setSelected(block == Block.HEADING2);
        buttons.get(Tool.BULLETS).setSelected(block == Block.BULLET);
        buttons.get(Tool.NUMBERS).setSelected(block == Block.NUMBER);
    }

    private boolean allRuns(int start, int end, Object key) {
        StyledDocument doc = pane.getStyledDocument();
        for (int p = start; p < end; ) {
            Element run = doc.getCharacterElement(p);
            if (!Boolean.TRUE.equals(run.getAttributes().getAttribute(key))) return false;
            p = run.getEndOffset();
        }
        return true;
    }

    private String linkAt(int position) {
        Object link = pane.getStyledDocument().getCharacterElement(position).getAttributes().getAttribute(LINK);
        return link == null ? null : link.toString();
    }

    private static SimpleAttributeSet linkAttributes(String address) {
        SimpleAttributeSet set = new SimpleAttributeSet();
        set.addAttribute(LINK, address);
        StyleConstants.setUnderline(set, true);
        StyleConstants.setForeground(set, LINK_COLOR);
        return set;
    }

    /** Takes attributes off a range, run by run, leaving each run's other attributes. */
    private void removeAttributes(int start, int end, Object... keys) {
        StyledDocument doc = pane.getStyledDocument();
        List<int[]> runs = new ArrayList<int[]>();
        List<AttributeSet> sets = new ArrayList<AttributeSet>();
        for (int p = start; p < end; ) {
            Element run = doc.getCharacterElement(p);
            int to = Math.min(run.getEndOffset(), end);
            SimpleAttributeSet copy = new SimpleAttributeSet(run.getAttributes());
            for (Object key : keys) copy.removeAttribute(key);
            runs.add(new int[]{p, to - p});
            sets.add(copy);
            p = to;
        }
        for (int i = 0; i < runs.size(); i++) doc.setCharacterAttributes(runs.get(i)[0], runs.get(i)[1], sets.get(i), true);
    }

    static Block block(Element paragraph) {
        Object b = paragraph == null ? null : paragraph.getAttributes().getAttribute(BLOCK);
        return b instanceof Block ? (Block) b : Block.NORMAL;
    }

    /** The number of a numbered paragraph: its place in the run of numbered paragraphs it is in. */
    static int number(Element paragraph) {
        Element parent = paragraph.getParentElement();
        int at = parent.getElementIndex(paragraph.getStartOffset()), n = 1;
        for (int i = at - 1; i >= 0 && block(parent.getElement(i)) == Block.NUMBER; i--) n++;
        return n;
    }

    // ── the styled text written out ─────────────────────────────────────────────────────────

    /** The styled text as an HTML document: inline styles only, nothing referred to from outside. */
    static String toHTML(StyledDocument doc) {
        StringBuilder out = new StringBuilder("<html><body style=\"").append(BODY_STYLE).append("\">\n");
        Element root = doc.getDefaultRootElement();
        int count = paragraphs(doc);
        Block open = null;
        for (int i = 0; i < count; i++) {
            Element para = root.getElement(i);
            Block block = block(para);
            boolean list = block == Block.BULLET || block == Block.NUMBER;
            if (open != null && open != block) {
                out.append(open == Block.BULLET ? "</ul>\n" : "</ol>\n");
                open = null;
            }
            if (list && open == null) {
                out.append(block == Block.BULLET ? "<ul" : "<ol").append(" style=\"margin:0 0 0 26px;padding:0\">\n");
                open = block;
            }
            String inner = runsHTML(doc, para);
            switch (block) {
                case HEADING1:
                    out.append("<h1 style=\"font-size:22px;margin:0\">").append(inner).append("</h1>\n");
                    break;
                case HEADING2:
                    out.append("<h2 style=\"font-size:18px;margin:0\">").append(inner).append("</h2>\n");
                    break;
                case BULLET:
                case NUMBER:
                    out.append("<li>").append(inner).append("</li>\n");
                    break;
                default:
                    out.append("<p style=\"margin:0\">").append(inner.isEmpty() ? "<br>" : inner).append("</p>\n");
            }
        }
        if (open != null) out.append(open == Block.BULLET ? "</ul>\n" : "</ol>\n");
        return out.append("</body></html>").toString();
    }

    /** The paragraphs to write: all but the empty ones at the end. */
    private static int paragraphs(StyledDocument doc) {
        Element root = doc.getDefaultRootElement();
        int count = root.getElementCount();
        while (count > 0 && text(doc, root.getElement(count - 1)).trim().isEmpty()) count--;
        return count;
    }

    private static String text(StyledDocument doc, Element e) {
        try {
            int end = Math.min(e.getEndOffset(), doc.getLength());
            String s = end <= e.getStartOffset() ? "" : doc.getText(e.getStartOffset(), end - e.getStartOffset());
            return s.endsWith("\n") ? s.substring(0, s.length() - 1) : s;
        } catch (BadLocationException ex) {
            throw new IllegalStateException(ex);
        }
    }

    /** A paragraph's runs as {text, attributes}, neighbours of one format joined, empty ones left out. */
    private static List<Object[]> runs(StyledDocument doc, Element para) {
        List<Object[]> out = new ArrayList<Object[]>();
        for (int i = 0; i < para.getElementCount(); i++) {
            Element run = para.getElement(i);
            String text = text(doc, run);
            if (text.isEmpty()) continue;
            AttributeSet a = new SimpleAttributeSet(run.getAttributes());
            Object[] last = out.isEmpty() ? null : out.get(out.size() - 1);
            if (last != null && ((AttributeSet) last[1]).isEqual(a)) last[0] = last[0] + text;
            else out.add(new Object[]{text, a});
        }
        return out;
    }

    private static String runsHTML(StyledDocument doc, Element para) {
        StringBuilder out = new StringBuilder();
        for (Object[] run : runs(doc, para)) {
            String text = (String) run[0];
            AttributeSet a = (AttributeSet) run[1];
            Object link = a.getAttribute(LINK);
            String body = escape(text).replace("\t", "&nbsp;&nbsp;&nbsp;&nbsp;").replace("  ", " &nbsp;");
            if (StyleConstants.isUnderline(a) && link == null) body = "<u>" + body + "</u>";
            if (StyleConstants.isItalic(a)) body = "<i>" + body + "</i>";
            if (StyleConstants.isBold(a)) body = "<b>" + body + "</b>";
            if (link != null) {
                body = "<a href=\"" + escape(link.toString()) + "\" style=\"color:" + hex(LINK_COLOR) + "\">" + body + "</a>";
            } else if (a.isDefined(StyleConstants.Foreground)) {
                body = "<span style=\"color:" + hex(StyleConstants.getForeground(a)) + "\">" + body + "</span>";
            }
            out.append(body);
        }
        return out.toString();
    }

    /** The styled text as plain lines. */
    static String toPlainText(StyledDocument doc) {
        StringBuilder out = new StringBuilder();
        Element root = doc.getDefaultRootElement();
        int count = paragraphs(doc);
        for (int i = 0; i < count; i++) {
            Element para = root.getElement(i);
            Block block = block(para);
            if (block == Block.BULLET) out.append("- ");
            else if (block == Block.NUMBER) out.append(number(para)).append(". ");
            for (Object[] run : runs(doc, para)) {
                String text = (String) run[0];
                Object link = ((AttributeSet) run[1]).getAttribute(LINK);
                out.append(text);
                if (link != null && !text.trim().isEmpty() && !text.trim().equals(link.toString())) out.append(" (").append(link).append(')');
            }
            if (i < count - 1) out.append('\n');
        }
        return out.toString();
    }

    /** Plain text as an HTML document of the same look: one paragraph per line. */
    public static String htmlOf(String plain) {
        StringBuilder out = new StringBuilder("<html><body style=\"").append(BODY_STYLE).append("\">\n");
        for (String line : (plain == null ? "" : plain.replace("\r\n", "\n")).split("\n", -1)) {
            String body = escape(line).replace("\t", "&nbsp;&nbsp;&nbsp;&nbsp;").replace("  ", " &nbsp;");
            out.append("<p style=\"margin:0\">").append(body.isEmpty() ? "<br>" : body).append("</p>\n");
        }
        return out.append("</body></html>").toString();
    }

    static String escape(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    private static String hex(Color c) {
        return String.format("#%02x%02x%02x", c.getRed(), c.getGreen(), c.getBlue());
    }

    // ── a message shown as its reader sees it ───────────────────────────────────────────────

    /**
     * A read-only view of a message, on white as a mail program shows it: an HTML document as it
     * is, plain text as paragraphs. Use {@link #show(JEditorPane, String)} to show another one.
     */
    public static JEditorPane viewer(String content) {
        JEditorPane view = new JEditorPane();
        view.setEditable(false);
        view.setContentType("text/html");
        // sizes in px mean screen points, as in a mail program (Swing enlarges them otherwise)
        view.putClientProperty(JEditorPane.W3C_LENGTH_UNITS, Boolean.TRUE);
        view.setBackground(Color.WHITE);
        view.setForeground(new Color(0x222222));
        view.setMargin(new Insets(8, 10, 8, 10));
        show(view, content);
        return view;
    }

    /** Shows a message in a view made by {@link #viewer(String)}. */
    public static void show(JEditorPane view, String content) {
        String c = content == null ? "" : content;
        String start = c.trim().toLowerCase();
        boolean html = start.startsWith("<html") || start.startsWith("<!doctype html");
        view.setText(html ? c : htmlOf(c));
        view.setCaretPosition(0);
    }

    // ── how the styled text is drawn ────────────────────────────────────────────────────────

    /** The editor kit: paragraphs that draw their bullet or number, runs that follow a heading's size. */
    private static final class Kit extends StyledEditorKit {
        @Override
        public ViewFactory getViewFactory() {
            final ViewFactory usual = super.getViewFactory();
            return new ViewFactory() {
                @Override
                public View create(Element e) {
                    if (AbstractDocument.ContentElementName.equals(e.getName())) return new RunView(e);
                    if (AbstractDocument.ParagraphElementName.equals(e.getName())) return new BlockView(e);
                    return usual.create(e);
                }
            };
        }
    }

    /** A run of text; inside a heading it is bold and larger. */
    private static final class RunView extends LabelView {
        RunView(Element e) {
            super(e);
        }

        @Override
        public Font getFont() {
            Font f = super.getFont();
            Block block = block(getElement().getParentElement());
            if (block == Block.HEADING1) return f.deriveFont(Font.BOLD | f.getStyle(), f.getSize2D() * H1_SCALE);
            if (block == Block.HEADING2) return f.deriveFont(Font.BOLD | f.getStyle(), f.getSize2D() * H2_SCALE);
            return f;
        }
    }

    /** A paragraph; a list item is indented and draws its bullet or its number in the indent. */
    private static final class BlockView extends ParagraphView {
        BlockView(Element e) {
            super(e);
        }

        private boolean isList() {
            Block b = block(getElement());
            return b == Block.BULLET || b == Block.NUMBER;
        }

        @Override
        protected void setPropertiesFromAttributes() {
            super.setPropertiesFromAttributes();
            if (isList()) setInsets(getTopInset(), (short) (getLeftInset() + LIST_INDENT), getBottomInset(), getRightInset());
        }

        @Override
        public void paint(Graphics g, Shape a) {
            super.paint(g, a);
            if (!isList()) return;
            Container c = getContainer();
            Rectangle r = a.getBounds();
            Font f = c == null ? g.getFont() : c.getFont();
            String mark = block(getElement()) == Block.BULLET ? "•" : number(getElement()) + ".";
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            g2.setFont(f);
            g2.setColor(c == null ? Color.DARK_GRAY : (c.isEnabled() ? c.getForeground() : Color.GRAY));
            FontMetrics fm = g2.getFontMetrics();
            g2.drawString(mark, r.x + getLeftInset() - 6 - fm.stringWidth(mark), r.y + getTopInset() + fm.getAscent());
            g2.dispose();
        }
    }

    // ── the toolbar's pictures ──────────────────────────────────────────────────────────────

    private static Icon glyph(final String text, final int style, final boolean underline) {
        return new Icon() {
            private Font font(Component c) {
                Font f = c.getFont().deriveFont(style);
                if (!underline) return f;
                Map<TextAttribute, Object> map = new HashMap<TextAttribute, Object>();
                map.put(TextAttribute.UNDERLINE, TextAttribute.UNDERLINE_ON);
                return f.deriveFont(map);
            }

            public void paintIcon(Component c, Graphics g, int x, int y) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
                g2.setFont(font(c));
                g2.setColor(c.isEnabled() ? c.getForeground() : UITokens.muted());
                FontMetrics fm = g2.getFontMetrics();
                g2.drawString(text, x + (getIconWidth() - fm.stringWidth(text)) / 2, y + (getIconHeight() - fm.getHeight()) / 2 + fm.getAscent());
                g2.dispose();
            }

            public int getIconWidth() {
                return text.length() > 1 ? 22 : 16;
            }

            public int getIconHeight() {
                return 16;
            }
        };
    }

    /** Three lines with a dot or a digit before each. */
    private static final class ListIcon implements Icon {
        private final boolean numbers;

        ListIcon(boolean numbers) {
            this.numbers = numbers;
        }

        public void paintIcon(Component c, Graphics g, int x, int y) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            g2.setColor(c.isEnabled() ? c.getForeground() : UITokens.muted());
            g2.setFont(c.getFont().deriveFont(7f));
            for (int i = 0; i < 3; i++) {
                int cy = y + 3 + i * 5;
                if (numbers) g2.drawString(String.valueOf(i + 1), x, cy + 3);
                else g2.fillOval(x + 1, cy - 1, 3, 3);
                g2.fillRect(x + 7, cy, 9, 1);
            }
            g2.dispose();
        }

        public int getIconWidth() {
            return 16;
        }

        public int getIconHeight() {
            return 16;
        }
    }

    /** Two links of a chain. */
    private static final class LinkIcon implements Icon {
        public void paintIcon(Component c, Graphics g, int x, int y) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(c.isEnabled() ? c.getForeground() : UITokens.muted());
            g2.setStroke(new BasicStroke(1.5f));
            g2.drawRoundRect(x + 1, y + 5, 8, 6, 6, 6);
            g2.drawRoundRect(x + 7, y + 5, 8, 6, 6, 6);
            g2.dispose();
        }

        public int getIconWidth() {
            return 16;
        }

        public int getIconHeight() {
            return 16;
        }
    }

    /** The letter A over a bar of colour. */
    private static final class ColorIcon implements Icon {
        public void paintIcon(Component c, Graphics g, int x, int y) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            g2.setFont(c.getFont().deriveFont(Font.BOLD, 11f));
            g2.setColor(c.isEnabled() ? c.getForeground() : UITokens.muted());
            FontMetrics fm = g2.getFontMetrics();
            g2.drawString("A", x + (16 - fm.stringWidth("A")) / 2, y + 10);
            g2.setColor(PALETTE[1]);
            g2.fillRect(x + 2, y + 13, 12, 3);
            g2.dispose();
        }

        public int getIconWidth() {
            return 16;
        }

        public int getIconHeight() {
            return 16;
        }
    }

    /** One colour of the palette; the usual text colour is drawn as the letter A. */
    private static final class Swatch implements Icon {
        private final Color color;

        Swatch(Color color) {
            this.color = color;
        }

        public void paintIcon(Component c, Graphics g, int x, int y) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            if (color == null) {
                g2.setColor(UITokens.text());
                g2.setFont(c.getFont().deriveFont(Font.BOLD));
                FontMetrics fm = g2.getFontMetrics();
                g2.drawString("A", x + (16 - fm.stringWidth("A")) / 2, y + (16 - fm.getHeight()) / 2 + fm.getAscent());
            } else {
                g2.setColor(color);
                g2.fillRect(x, y, 16, 16);
            }
            g2.dispose();
        }

        public int getIconWidth() {
            return 16;
        }

        public int getIconHeight() {
            return 16;
        }
    }
}

package io.xlogistx.gui;

import org.junit.jupiter.api.Test;

import javax.imageio.ImageIO;
import javax.swing.*;
import javax.swing.text.DefaultEditorKit;
import javax.swing.text.StyleConstants;
import java.awt.*;
import java.awt.event.ActionEvent;
import java.awt.image.BufferedImage;
import java.io.File;

import static org.junit.jupiter.api.Assertions.*;

/**
 * {@link RichTextEditor} (2026-12-20): what is written with the toolbar comes back as a clean
 * HTML document and as plain lines; a heading is drawn larger; Enter leaves an empty list item
 * and a heading; a link is put on, changed and removed. With {@code -Drender.dir} (or
 * {@code RENDER_DIR}) the editor and the read-only view are painted.
 */
public class RichTextEditorTest {

    private static void select(RichTextEditor e, String piece) {
        String all = e.getTextPane().getText().replace("\r\n", "\n");
        int at = all.indexOf(piece);
        assertTrue(at >= 0, piece);
        e.getTextPane().select(at, at + piece.length());
    }

    private static void enter(RichTextEditor e) {
        e.getTextPane().getActionMap().get(DefaultEditorKit.insertBreakAction)
                .actionPerformed(new ActionEvent(e.getTextPane(), ActionEvent.ACTION_PERFORMED, "\n"));
    }

    private static RichTextEditor sample() {
        RichTextEditor e = new RichTextEditor();
        e.setText("Review of the gateway\nThe report is attached & <signed>.\n\nfirst point\nsecond point\nstep one\nstep two\nSee the page for more.");
        select(e, "Review of the gateway");
        e.toggleBlock(RichTextEditor.Block.HEADING1);
        select(e, "report");
        e.toggle(StyleConstants.Bold);
        select(e, "attached");
        e.toggle(StyleConstants.Italic);
        e.toggle(StyleConstants.Underline);
        select(e, "first point\nsecond point");
        e.toggleBlock(RichTextEditor.Block.BULLET);
        select(e, "step one\nstep two");
        e.toggleBlock(RichTextEditor.Block.NUMBER);
        select(e, "second");
        e.setColor(RichTextEditor.PALETTE[1]);
        e.linkPrompt = present -> "https://example.org/r";
        select(e, "the page");
        e.editLink();
        return e;
    }

    @Test
    void whatIsWrittenComesBackAsHTMLAndAsText() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            RichTextEditor e = sample();
            assertEquals("<html><body style=\"" + RichTextEditor.BODY_STYLE + "\">\n"
                    + "<h1 style=\"font-size:22px;margin:0\">Review of the gateway</h1>\n"
                    + "<p style=\"margin:0\">The <b>report</b> is <i><u>attached</u></i> &amp; &lt;signed&gt;.</p>\n"
                    + "<p style=\"margin:0\"><br></p>\n"
                    + "<ul style=\"margin:0 0 0 26px;padding:0\">\n<li>first point</li>\n"
                    + "<li><span style=\"color:#c01c28\">second</span> point</li>\n</ul>\n"
                    + "<ol style=\"margin:0 0 0 26px;padding:0\">\n<li>step one</li>\n<li>step two</li>\n</ol>\n"
                    + "<p style=\"margin:0\">See <a href=\"https://example.org/r\" style=\"color:#1a5fb4\">the page</a> for more.</p>\n"
                    + "</body></html>", e.getHTML());
            assertEquals("Review of the gateway\nThe report is attached & <signed>.\n\n- first point\n- second point\n"
                    + "1. step one\n2. step two\nSee the page (https://example.org/r) for more.", e.getPlainText());

            RichTextEditor empty = new RichTextEditor();
            assertTrue(empty.isEmpty());
            assertEquals("", empty.getHTML(), "nothing written: no document");
            empty.setText("one\n two  spaces\n\n");
            assertEquals("<html><body style=\"" + RichTextEditor.BODY_STYLE + "\">\n<p style=\"margin:0\">one</p>\n"
                    + "<p style=\"margin:0\"> two &nbsp;spaces</p>\n</body></html>", empty.getHTML(), "the empty lines at the end are left out");
            assertEquals(empty.getHTML(), RichTextEditor.htmlOf("one\n two  spaces"));
        });
    }

    @Test
    void togglesGoOffAgainAndClearTakesEverythingOff() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            RichTextEditor e = new RichTextEditor();
            e.setText("alpha beta\ngamma");
            select(e, "alpha");
            e.toggle(StyleConstants.Bold);
            assertTrue(e.getHTML().contains("<b>alpha</b> beta"), e.getHTML());
            select(e, "alpha beta");
            e.toggle(StyleConstants.Bold);
            assertTrue(e.getHTML().contains("<b>alpha beta</b>"), "a selection that is partly bold becomes bold");
            e.toggle(StyleConstants.Bold);
            assertFalse(e.getHTML().contains("<b>"), "all bold: off");

            select(e, "gamma");
            e.toggleBlock(RichTextEditor.Block.BULLET);
            assertTrue(e.getHTML().contains("<li>gamma</li>"));
            e.toggleBlock(RichTextEditor.Block.BULLET);
            assertFalse(e.getHTML().contains("<li>"), "a list item toggled again is a normal paragraph");

            // a link is changed and removed
            e.linkPrompt = present -> "https://a.example";
            select(e, "beta");
            e.editLink();
            assertTrue(e.getHTML().contains("<a href=\"https://a.example\""));
            String[] seen = {null};
            e.linkPrompt = present -> {
                seen[0] = present;
                return "";
            };
            e.getTextPane().setCaretPosition(e.getTextPane().getText().indexOf("beta") + 2);
            e.editLink();
            assertEquals("https://a.example", seen[0], "the caret inside a link: its address is what is asked about");
            assertFalse(e.getHTML().contains("<a "), "an empty address removes the link");
            assertFalse(e.getHTML().contains("<u>") || e.getHTML().contains("color:#1a5fb4"), e.getHTML());

            select(e, "alpha beta\ngamma");
            e.toggle(StyleConstants.Italic);
            e.toggleBlock(RichTextEditor.Block.HEADING2);
            e.clearFormatting();
            assertEquals(RichTextEditor.htmlOf("alpha beta\ngamma"), e.getHTML(), "cleared: plain paragraphs");
        });
    }

    @Test
    void enterLeavesAnEmptyListItemAndAHeading() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            RichTextEditor e = new RichTextEditor();
            e.setText("title");
            e.toggleBlock(RichTextEditor.Block.HEADING1);
            e.getTextPane().setCaretPosition(5);
            enter(e);
            e.getTextPane().replaceSelection("text");
            assertEquals("title\ntext", e.getPlainText());
            assertTrue(e.getHTML().contains("<p style=\"margin:0\">text</p>"), "the line after a heading is a normal paragraph: " + e.getHTML());

            e.toggleBlock(RichTextEditor.Block.NUMBER);
            enter(e);
            e.getTextPane().replaceSelection("more");
            assertEquals("title\n1. text\n2. more", e.getPlainText(), "Enter in a list item starts the next item");
            enter(e);
            enter(e);
            e.getTextPane().replaceSelection("after");
            assertEquals("title\n1. text\n2. more\nafter", e.getPlainText(), "Enter in an empty item leaves the list");
        });
    }

    @Test
    void aHeadingIsDrawnLargerAndTheEditorIsPainted() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            RichTextEditor e = new RichTextEditor();
            e.setText("one line");
            e.getTextPane().setSize(400, 1000);
            int plain = e.getTextPane().getPreferredSize().height;
            e.toggleBlock(RichTextEditor.Block.HEADING1);
            e.getTextPane().setSize(400, 1000);
            int heading = e.getTextPane().getPreferredSize().height;
            assertTrue(heading > plain + 4, "heading " + heading + " against " + plain);
            e.toggleBlock(RichTextEditor.Block.HEADING1);
            assertEquals(plain, e.getTextPane().getPreferredSize().height, "and back");

            String dir = System.getProperty("render.dir", System.getenv("RENDER_DIR"));
            if (dir == null || dir.trim().isEmpty()) return;
            try {
                RichTextEditor s = sample();
                paint(s, 560, 260, new File(dir, "rich-editor.png"));
                JEditorPane view = RichTextEditor.viewer(s.getHTML());
                paint(view, 560, 220, new File(dir, "rich-viewer.png"));
            } catch (Exception ex) {
                throw new IllegalStateException(ex);
            }
        });
    }

    private static void paint(JComponent c, int w, int h, File file) throws Exception {
        c.setSize(w, h);
        layoutAll(c);
        layoutAll(c);
        BufferedImage img = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = img.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        c.paint(g);
        g.dispose();
        ImageIO.write(img, "png", file);
    }

    private static void layoutAll(Component c) {
        c.invalidate();
        if (c instanceof Container) {
            Container k = (Container) c;
            for (Component child : k.getComponents()) layoutAll(child);
            k.doLayout();
            for (Component child : k.getComponents()) layoutAll(child);
        }
    }
}

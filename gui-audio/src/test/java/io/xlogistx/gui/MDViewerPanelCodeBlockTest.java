package io.xlogistx.gui;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import javax.imageio.ImageIO;
import javax.swing.*;
import javax.swing.text.html.HTMLEditorKit;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.File;
import java.lang.management.ManagementFactory;

import static org.junit.jupiter.api.Assertions.*;

/**
 * A large code block is drawn as several consecutive blocks (2026-12-07): Swing's HTML reader
 * allocates with the square of the lines in one {@code <pre>}, and a chat with an attached
 * scan report ran an application out of memory. The cut must change nothing a reader can
 * see or copy. With {@code -Drender.dir} the lines around a cut are painted.
 */
class MDViewerPanelCodeBlockTest {

    @BeforeAll
    static void headless() {
        System.setProperty("java.awt.headless", "true");
    }

    private static String json(int lines) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < lines; i++) {
            sb.append("    {\"host\": \"10.0.0.").append(i % 250).append("\", \"n\": ").append(i)
                    .append(", \"note\": \"a < b && c > d\"},\n");
        }
        return sb.toString();
    }

    private static int count(String text, String part) {
        int n = 0;
        for (int i = text.indexOf(part); i >= 0; i = text.indexOf(part, i + part.length())) n++;
        return n;
    }

    @Test
    void aSmallBlockAndHtmlWithoutCodeAreLeftAsTheyAre() {
        String small = "<p>text</p>\n<pre><code class=\"language-json\">" + json(MDViewerPanel.CODE_BLOCK_MAX_LINES) + "</code></pre>\n";
        assertSame(small, MDViewerPanel.cutLargeCodeBlocks(small), "exactly the limit: not cut");
        String none = "<h1>Title</h1><p>no code here</p>";
        assertSame(none, MDViewerPanel.cutLargeCodeBlocks(none));
        assertNull(MDViewerPanel.cutLargeCodeBlocks(null));
        // raw html inside a pre: a cut could fall inside a tag pair, so it is left alone
        StringBuilder raw = new StringBuilder("<pre>");
        for (int i = 0; i < 500; i++) raw.append("<b>line ").append(i).append("</b>\n");
        String withMarkup = raw.append("</pre>").toString();
        assertSame(withMarkup, MDViewerPanel.cutLargeCodeBlocks(withMarkup));
    }

    @Test
    void aLargeBlockIsCutAtLineBreaksAndKeepsEveryCharacter() {
        int lines = 2 * MDViewerPanel.CODE_BLOCK_MAX_LINES + 30;
        String body = json(lines).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
        String html = "<p>before</p>\n<pre><code class=\"language-json\">" + body + "</code></pre>\n<p>after</p>\n"
                + "<pre><code>short\n</code></pre>\n";
        String cut = MDViewerPanel.cutLargeCodeBlocks(html);
        assertEquals(1, count(cut, "<pre class=\"cut-first\"><code class=\"language-json\">"));
        assertEquals(1, count(cut, "<pre class=\"cut-mid\"><code class=\"language-json\">"));
        assertEquals(1, count(cut, "<pre class=\"cut-last\"><code class=\"language-json\">"));
        assertTrue(cut.startsWith("<p>before</p>\n") && cut.endsWith("<p>after</p>\n<pre><code>short\n</code></pre>\n"), "the rest is untouched");
        // taking the cuts out gives back the block: no character added, lost or moved
        String joined = cut.replace("</code></pre><pre class=\"cut-mid\"><code class=\"language-json\">", "")
                .replace("</code></pre><pre class=\"cut-last\"><code class=\"language-json\">", "")
                .replace("<pre class=\"cut-first\">", "<pre>");
        assertEquals(html, joined);

        // a block that is exactly two full pieces ends on a last piece, not an empty one
        String two = "<pre><code>" + json(2 * MDViewerPanel.CODE_BLOCK_MAX_LINES).replace("\"", "&quot;").replace("<", "&lt;").replace(">", "&gt;").replace("&&", "&amp;&amp;") + "</code></pre>";
        String twoCut = MDViewerPanel.cutLargeCodeBlocks(two);
        assertEquals(1, count(twoCut, "cut-first"));
        assertEquals(0, count(twoCut, "cut-mid"));
        assertEquals(1, count(twoCut, "cut-last"));
        assertEquals(0, count(twoCut, "<code></code>"), "no empty piece");
    }

    @Test
    void whatASelectionCopiesIsTheSameAsFromOneBlock() throws Exception {
        final String md = "Report:\n\n```json\n" + json(350) + "```\n\nDone.";
        SwingUtilities.invokeAndWait(() -> {
            MDViewerPanel viewer = new MDViewerPanel(md);
            assertEquals(md, viewer.getMarkdown(), "the markdown handed back is what was set");
            JEditorPane cut = viewer.getEditorPane();
            cut.selectAll();
            String cutText = cut.getSelectedText();

            // the same document drawn the old way, as one block
            org.commonmark.parser.Parser parser = org.commonmark.parser.Parser.builder().build();
            String html = org.commonmark.renderer.html.HtmlRenderer.builder().build().render(parser.parse(md));
            assertEquals(1, count(html, "<pre>"));
            JEditorPane whole = new JEditorPane();
            whole.setEditorKit(new HTMLEditorKit());
            whole.setText("<html><body>" + html + "</body></html>");
            whole.selectAll();
            assertEquals(whole.getSelectedText(), cutText);
            assertTrue(cutText.contains("\"n\": 349"), "the last line is there");
        });
    }

    @Test
    void aLargeReportNoLongerCostsGigabytesToShow() throws Exception {
        StringBuilder sb = new StringBuilder("```json\n");
        while (sb.length() < 300_000) sb.append(json(100));
        final String md = sb.append("```").toString();
        final com.sun.management.ThreadMXBean threads = (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
        final long[] allocated = new long[1];
        SwingUtilities.invokeAndWait(() -> {
            long before = threads.getThreadAllocatedBytes(Thread.currentThread().getId());
            MDViewerPanel viewer = new MDViewerPanel(md);
            viewer.getEditorPane().setSize(900, 100000);
            viewer.getEditorPane().getPreferredSize();
            allocated[0] = threads.getThreadAllocatedBytes(Thread.currentThread().getId()) - before;
        });
        // one block cost about 4,000 MB for this size; cut, it measures about 250 MB
        assertTrue(allocated[0] < 1024L * 1024 * 1024, "allocated " + (allocated[0] >> 20) + " MB");
    }

    @Test
    void theCutDoesNotShow() throws Exception {
        final String out = System.getProperty("render.dir", System.getenv("RENDER_DIR"));
        final String md = "A report:\n\n```json\n" + json(130) + "```\n\nText after the block.";
        SwingUtilities.invokeAndWait(() -> {
            MDViewerPanel viewer = new MDViewerPanel(md);
            JEditorPane pane = viewer.getEditorPane();
            pane.setSize(760, 100000);
            int height = pane.getPreferredSize().height;
            pane.setSize(760, height);
            // the same text as one block is exactly as tall: no gap was added at the cut
            org.commonmark.parser.Parser parser = org.commonmark.parser.Parser.builder().build();
            String html = org.commonmark.renderer.html.HtmlRenderer.builder().build().render(parser.parse(md));
            MDViewerPanel plain = new MDViewerPanel("x");
            plain.getEditorPane().setText("<html><body>" + html + "</body></html>");
            plain.getEditorPane().setSize(760, 100000);
            assertEquals(plain.getEditorPane().getPreferredSize().height, height, "as tall as one block");
            if (out == null) return;
            try {
                // lines 90 to 110 of the block: the cut is after line 100
                BufferedImage img = new BufferedImage(760, 420, BufferedImage.TYPE_INT_RGB);
                Graphics2D g = img.createGraphics();
                g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
                g.translate(0, -(height * 88 / 136));
                pane.paint(g);
                g.dispose();
                ImageIO.write(img, "png", new File(out, "md-code-block-cut.png"));
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        });
    }
}

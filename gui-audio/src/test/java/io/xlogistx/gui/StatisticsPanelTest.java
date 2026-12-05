package io.xlogistx.gui;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.zoxweb.shared.util.GetNameDescriptionDisplay;
import org.zoxweb.shared.util.NVGenericMap;
import org.zoxweb.shared.util.NVPair;

import javax.imageio.ImageIO;
import javax.swing.*;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.File;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * {@link StatisticsPanel} shows whatever an application hands it: tiles, blocks and a table
 * built from the first reading, values following the next ones, the page built again only when
 * its shape changes, and the last figures kept when the source fails. With {@code -Drender.dir}
 * the page is painted.
 */
class StatisticsPanelTest {

    /** An application's own texts, as it would keep them. */
    enum Text implements GetNameDescriptionDisplay {
        PAGE("stats", "Statistics", "What the application is using right now"),
        DISK("stats.disk", "Disk", "Space used on the data disk"),
        JOBS("stats.jobs", "Jobs", "Jobs running"),
        QUEUE("stats.queue", "Queue", "The work waiting"),
        WORKERS("stats.workers", "Workers", "The workers"),
        CLIENTS("stats.clients", "Clients", "Who is connected"),
        CLIENTS_NONE("stats.clients.empty", "none", "No client is connected"),
        CLIENT("client", "Client", "Column"),
        ADDRESS("address", "Address", "Column");

        private final String name, display, description;

        Text(String name, String display, String description) {
            this.name = name;
            this.display = display;
            this.description = description;
        }

        @Override
        public String getName() {
            return name;
        }

        @Override
        public String getDisplayName() {
            return display;
        }

        @Override
        public String getDescription() {
            return description;
        }
    }

    @BeforeAll
    static void headless() {
        System.setProperty("java.awt.headless", "true");
    }

    /** One reading, as an application builds it: zoxweb values only. */
    private static NVGenericMap reading(double disk, String jobs, String waiting, String[]... clients) {
        NVGenericMap data = new NVGenericMap("reading");
        data.add(StatisticsPanel.tile("stats.disk", Math.round(disk * 100) + "%", "of 500 GB", disk));
        data.add(StatisticsPanel.tile("stats.jobs", jobs, null, -1));
        data.add(new NVGenericMap("stats.queue").build(new NVPair("Waiting", waiting)).build(new NVPair("Oldest", "12 s")));
        data.add(new NVGenericMap("stats.workers").build(new NVPair("Busy", "3 of 8")));
        List<NVGenericMap> rows = new ArrayList<NVGenericMap>();
        for (String[] c : clients) rows.add(new NVGenericMap(c[0]).build("client", c[0]).build("address", c[1]));
        data.add(StatisticsPanel.table("stats.clients", Arrays.asList("client", "address"), rows));
        return data;
    }

    @Test
    void thePageShowsTheReadingAndFollowsTheNextOne() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            AtomicReference<NVGenericMap> data = new AtomicReference<NVGenericMap>(reading(0.4, "2", "17", new String[]{"alpha", "10.0.0.5"}, new String[]{"beta", "10.0.0.6"}));
            StatisticsPanel panel = new StatisticsPanel(Text.PAGE, data::get, Text.values());
            assertEquals("stats", panel.getName());
            JLabel disk = find(panel, "stats.disk");
            assertEquals("40%", disk.getText());
            assertEquals("of 500 GB", this.<JLabel>find(panel, "stats.disk.note").getText());
            JProgressBar bar = find(panel, "stats.disk.bar");
            assertEquals(400, bar.getValue());
            assertFalse(this.<JProgressBar>find(panel, "stats.jobs.bar").isVisible(), "no share, no bar");
            assertNotNull(find(panel, "stats.queue"));
            JTable table = find(panel, "stats.clients");
            assertEquals(2, table.getRowCount());
            assertEquals("Address", table.getColumnName(1), "the heading is the column's label");
            assertEquals("10.0.0.6", table.getValueAt(1, 1));
            assertFalse(table.isCellEditable(0, 0));
            assertEquals("2", this.<JLabel>find(panel, "stats.clients.count").getText());
            render(panel, "statistics-generic.png");

            // the next reading changes values only: the same components show it
            data.set(reading(0.95, "0", "0"));
            panel.refresh();
            assertSame(disk, find(panel, "stats.disk"), "a new value builds nothing again");
            assertEquals("95%", disk.getText());
            assertEquals(950, bar.getValue());
            assertEquals(UITokens.danger(), bar.getForeground());
            assertEquals(0, table.getRowCount());
            assertEquals("none", this.<JLabel>find(panel, "stats.clients.count").getText());

            // a source that fails or has nothing leaves the last figures up
            data.set(null);
            panel.refresh();
            assertEquals("95%", disk.getText());
            StatisticsPanel failing = new StatisticsPanel(Text.PAGE, () -> {
                throw new IllegalStateException("no reading");
            });
            assertNull(find(failing, "stats.disk"), "nothing to show yet, and no failure");

            // another shape: the page is built again, without a table
            NVGenericMap other = new NVGenericMap("reading");
            other.add(StatisticsPanel.tile("stats.jobs", "5", "running", -1));
            other.add(StatisticsPanel.tile("unlabelled", "1", null, -1));
            data.set(other);
            panel.refresh();
            assertNull(find(panel, "stats.disk"));
            assertNull(find(panel, "stats.clients"));
            assertEquals("5", this.<JLabel>find(panel, "stats.jobs").getText());
            assertNotNull(find(panel, "unlabelled"), "an entry without a label is shown under its own name");
        });
    }

    @SuppressWarnings("unchecked")
    private <T extends JComponent> T find(Container root, String name) {
        for (Component c : root.getComponents()) {
            if (name.equals(c.getName())) return (T) c;
            if (c instanceof Container) {
                T hit = find((Container) c, name);
                if (hit != null) return hit;
            }
        }
        return null;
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

    private static void render(JComponent c, String file) {
        String out = System.getProperty("render.dir", System.getenv("RENDER_DIR"));
        if (out == null) return;
        try {
            c.setSize(900, 560);
            layoutAll(c);
            layoutAll(c);
            BufferedImage img = new BufferedImage(c.getWidth(), c.getHeight(), BufferedImage.TYPE_INT_RGB);
            Graphics2D g = img.createGraphics();
            g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            c.paint(g);
            g.dispose();
            ImageIO.write(img, "png", new File(out, file));
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}

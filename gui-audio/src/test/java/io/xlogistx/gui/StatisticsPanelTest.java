package io.xlogistx.gui;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.zoxweb.server.util.AppStatistics;
import org.zoxweb.shared.data.VMInfo;
import org.zoxweb.shared.util.GetNameDescriptionDisplay;
import org.zoxweb.shared.util.NVDouble;
import org.zoxweb.shared.util.NamedValue;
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
 * {@link StatisticsPanel} draws the generic part by itself from a snapshot (memory, processor,
 * the application and background task lists) and, after it, what the application added to the
 * snapshot's properties: a big figure, a labelled list, a table. Values follow the next
 * snapshot, the page is built again only when its shape changes, and the last figures stay
 * when the source fails. With {@code -Drender.dir} the page is painted.
 */
class StatisticsPanelTest {

    /** An application's own texts, as it would keep them. */
    enum Text implements GetNameDescriptionDisplay {
        PAGE("stats", "Statistics", "What the application is using right now"),
        JOBS("stats.jobs", "Jobs", "Jobs running"),
        QUEUE("stats.queue", "Queue", "The work waiting"),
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

    /** A snapshot with fixed memory and load, and what an application adds to its properties. */
    private static VMInfo snapshot(double load, String jobs, String waiting, String[]... clients) {
        VMInfo info = AppStatistics.runtime();
        info.setCoreCount(8);
        info.setUsedMemory(512L * 1024 * 1024);
        info.setTotalMemory(1024L * 1024 * 1024);
        info.setMaxMemory(2048L * 1024 * 1024);
        info.getProperties().add(new NVDouble(AppStatistics.CPU_LOAD, load));
        if (jobs == null) return info;
        NVGenericMap properties = info.getProperties();
        properties.add(StatisticsPanel.tile("stats.jobs", jobs, "running", -1));
        properties.add(new NVGenericMap("stats.queue").build(new NVPair("Waiting", waiting)).build(new NVPair("Oldest", "12 s")));
        properties.add(new NVGenericMap("raw").build(new NVPair("internal", "x")));
        List<NVGenericMap> rows = new ArrayList<NVGenericMap>();
        for (String[] c : clients) rows.add(new NVGenericMap(c[0]).build("client", c[0]).build("address", c[1]));
        properties.add(StatisticsPanel.table("stats.clients", Arrays.asList("client", "address"), rows));
        return info;
    }

    @Test
    void anApplicationThatAddsNothingHasTheGenericPage() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            StatisticsPanel panel = new StatisticsPanel(Text.PAGE, () -> snapshot(0.25, null, null));
            assertEquals("512.0 MB", this.<JLabel>find(panel, StatisticsPanel.MEMORY).getText());
            assertEquals("of 2.00 GB allowed", this.<JLabel>find(panel, StatisticsPanel.MEMORY + ".note").getText());
            assertEquals(250, this.<JProgressBar>find(panel, StatisticsPanel.MEMORY + ".bar").getValue());
            assertEquals("25%", this.<JLabel>find(panel, StatisticsPanel.PROCESSOR).getText());
            assertEquals("2.0 of 8 cores", this.<JLabel>find(panel, StatisticsPanel.PROCESSOR + ".note").getText());
            assertNotNull(find(panel, StatisticsPanel.APPLICATION));
            assertNotNull(find(panel, StatisticsPanel.TASKS));
            render(panel, "statistics-generic.png");

            // the refresh rate: one second to start with, the reader picks another
            JComboBox<Integer> rate = find(panel, "stats" + StatisticsPanel.REFRESH);
            assertEquals(4, rate.getItemCount());
            assertEquals(1, rate.getSelectedItem());
            assertEquals(1000, panel.getRefreshMillis());
            int[] heard = {0};
            panel.setOnRefreshChange(ms -> heard[0] = ms);
            rate.setSelectedItem(5);
            assertEquals(5000, panel.getRefreshMillis(), "a pick applies at once");
            assertEquals(5000, heard[0], "and the application hears it");
            panel.setRefreshMillis(10_000);
            assertEquals(10, rate.getSelectedItem());
            assertEquals(5000, heard[0], "a rate set by the application is not reported back to it");
            panel.setRefreshMillis(4200);
            assertEquals(5, rate.getSelectedItem(), "the nearest offered rate");
            assertEquals(3000, new StatisticsPanel(Text.PAGE, () -> snapshot(0.25, null, null), 3000).getRefreshMillis());

            NVGenericMap reading = StatisticsPanel.reading(snapshot(0.25, null, null), null);
            assertEquals(Arrays.asList(StatisticsPanel.MEMORY, StatisticsPanel.PROCESSOR, StatisticsPanel.APPLICATION, StatisticsPanel.TASKS),
                    Arrays.asList(reading.getAllNames()));
            NVGenericMap application = reading.getNV(StatisticsPanel.APPLICATION);
            for (String line : new String[]{"Memory in use", "Memory limit", "Processor cores", "Threads", "Running for"}) {
                assertNotNull(application.get(line), line);
            }
            assertNull(application.get("Task workers"), "a task figure is in its own list");
            assertNotNull(reading.<NVGenericMap>getNV(StatisticsPanel.TASKS).get("Task workers"));
            // no load known: no bar
            NVGenericMap unknown = StatisticsPanel.reading(snapshot(-1, null, null), null);
            assertEquals("Not available", unknown.<NamedValue<String>>getNV(StatisticsPanel.PROCESSOR).getValue());
        });
    }

    @Test
    void whatTheApplicationAddsIsShownAfterTheGenericPart() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            AtomicReference<VMInfo> info = new AtomicReference<VMInfo>(snapshot(0.4, "2", "17", new String[]{"alpha", "10.0.0.5"}, new String[]{"beta", "10.0.0.6"}));
            StatisticsPanel panel = new StatisticsPanel(Text.PAGE, info::get, Text.values());
            assertEquals("stats", panel.getName());
            JLabel jobs = find(panel, "stats.jobs");
            assertEquals("2", jobs.getText());
            assertEquals("running", this.<JLabel>find(panel, "stats.jobs.note").getText());
            assertFalse(this.<JProgressBar>find(panel, "stats.jobs.bar").isVisible(), "no share, no bar");
            assertNotNull(find(panel, StatisticsPanel.MEMORY), "the generic part is still there");
            assertNotNull(find(panel, "stats.queue"), "a nested map with a label is a list");
            assertNull(find(panel, "raw"), "a nested map without a label is not shown");
            JTable table = find(panel, "stats.clients");
            assertEquals(2, table.getRowCount());
            assertEquals("Address", table.getColumnName(1), "the heading is the column's label");
            assertEquals("10.0.0.6", table.getValueAt(1, 1));
            assertFalse(table.isCellEditable(0, 0));
            assertEquals("2", this.<JLabel>find(panel, "stats.clients.count").getText());
            render(panel, "statistics-with-additions.png");

            // the application's additions are not repeated in the generic list
            NVGenericMap application = StatisticsPanel.reading(info.get(), Arrays.asList("stats.queue")).getNV(StatisticsPanel.APPLICATION);
            for (String name : application.getAllNames()) {
                assertFalse(name.toLowerCase().contains("stats") || name.toLowerCase().contains("raw"), name);
            }

            // the next snapshot changes values only: the same components show it
            info.set(snapshot(0.95, "0", "0"));
            panel.refresh();
            assertSame(jobs, find(panel, "stats.jobs"), "a new value builds nothing again");
            assertEquals("0", jobs.getText());
            JProgressBar bar = find(panel, StatisticsPanel.PROCESSOR + ".bar");
            assertEquals(950, bar.getValue());
            assertEquals(UITokens.danger(), bar.getForeground());
            assertEquals(0, table.getRowCount());
            assertEquals("none", this.<JLabel>find(panel, "stats.clients.count").getText());

            // a source that fails or has nothing leaves the last figures up
            info.set(null);
            panel.refresh();
            assertEquals("0", jobs.getText());
            StatisticsPanel failing = new StatisticsPanel(Text.PAGE, () -> {
                throw new IllegalStateException("no snapshot");
            });
            assertNull(find(failing, StatisticsPanel.MEMORY), "nothing to show yet, and no failure");

            // another shape: the page is built again, without the additions
            info.set(snapshot(0.1, null, null));
            panel.refresh();
            assertNull(find(panel, "stats.jobs"));
            assertNull(find(panel, "stats.clients"));
            assertNotNull(find(panel, StatisticsPanel.MEMORY));
        });
    }

    /** The Free memory button every page has (2026-12-07): collect, say what was freed, read the figures again. */
    @Test
    void freeMemoryRunsTheCollectionSaysWhatWasFreedAndReadsTheFiguresAgain() throws Exception {
        final long mb = 1024L * 1024;
        final AtomicReference<Long> used = new AtomicReference<Long>(210 * mb);
        final java.util.concurrent.atomic.AtomicInteger collections = new java.util.concurrent.atomic.AtomicInteger();
        final AtomicReference<StatisticsPanel> built = new AtomicReference<StatisticsPanel>();
        SwingUtilities.invokeAndWait(() -> {
            StatisticsPanel panel = new StatisticsPanel(Text.PAGE, () -> {
                VMInfo info = snapshot(0.25, null, null);
                info.setUsedMemory(used.get());
                return info;
            });
            panel.setMemoryActions(used::get, () -> {
                collections.incrementAndGet();
                used.set(170 * mb);
            });
            built.set(panel);
            JButton free = find(panel, "stats" + StatisticsPanel.FREE_MEMORY);
            assertEquals("Free memory", free.getText());
            assertNotNull(free.getToolTipText());
            assertEquals("", this.<JLabel>find(panel, "stats" + StatisticsPanel.FREE_MEMORY_STATUS).getText());
            assertEquals("210.0 MB", this.<JLabel>find(panel, StatisticsPanel.MEMORY).getText());
            free.doClick();
            assertFalse(free.isEnabled(), "disabled while the collection runs");
        });
        final StatisticsPanel panel = built.get();
        final JButton free = find(panel, "stats" + StatisticsPanel.FREE_MEMORY);
        long deadline = System.currentTimeMillis() + 5000;
        while (!free.isEnabled() && System.currentTimeMillis() < deadline) Thread.sleep(20);
        SwingUtilities.invokeAndWait(() -> {
            assertTrue(free.isEnabled());
            assertEquals(1, collections.get());
            assertEquals("Freed 40.0 MB: 210.0 MB in use before, 170.0 MB now.",
                    this.<JLabel>find(panel, "stats" + StatisticsPanel.FREE_MEMORY_STATUS).getText());
            assertEquals("170.0 MB", this.<JLabel>find(panel, StatisticsPanel.MEMORY).getText(), "read again at once");
            render(panel, "statistics-free-memory.png");
        });
        assertEquals("Nothing to free: 180.0 MB in use.", StatisticsPanel.memoryResult(170 * mb, 180 * mb),
                "a figure that grew meanwhile is not reported as freed");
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

package io.xlogistx.gui;

import net.miginfocom.swing.MigLayout;
import org.zoxweb.shared.util.Const;
import org.zoxweb.server.util.AppStatistics;
import org.zoxweb.server.util.RuntimeUtil;
import org.zoxweb.shared.data.VMInfo;
import org.zoxweb.shared.util.GetNameDescriptionDisplay;
import org.zoxweb.shared.util.GetNameValue;
import org.zoxweb.shared.util.NVDouble;
import org.zoxweb.shared.util.NVGenericMap;
import org.zoxweb.shared.util.NVGenericMapList;
import org.zoxweb.shared.util.NVStringList;
import org.zoxweb.shared.util.NamedValue;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.IntConsumer;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

/**
 * A read-only page of an application's live figures (2026-12-05, moved here from no-sneak so
 * any application can show its own), in the {@link PagePanel} frame and the {@link UITokens}
 * look. It reads one zoxweb {@link VMInfo}, usually {@link AppStatistics#runtime()}, again on a
 * timer while it is on screen.
 *
 * <p><b>The generic part is drawn by the panel itself</b>, the same for every application: the
 * big figures {@link #MEMORY} and {@link #PROCESSOR}, and the lists {@link #APPLICATION}
 * (every line {@link AppStatistics#rows} gives for the object's fields and plain properties) and
 * {@link #TASKS} (the task processor and scheduler maps). An application that adds nothing
 * has a complete page: {@code new StatisticsPanel(page, AppStatistics::runtime)}.</p>
 *
 * <p><b>The application's own part is what it adds to the object's properties</b>, the
 * {@link NVGenericMap} of {@link VMInfo#getProperties()}, shown after the generic part:</p>
 * <ul>
 * <li>a {@link NamedValue} with a string value: one more <b>big figure</b>. The value is the
 * figure; its properties carry {@link #NOTE} and {@link #SHARE} ({@link #tile} builds one);</li>
 * <li>a nested {@link NVGenericMap} <b>that has a label</b>: one more <b>titled list</b>, a
 * line per entry, its name the label and its value the text. A nested map without a label is
 * raw data for other readers and is not shown;</li>
 * <li>a {@link NamedValue} holding an {@link NVGenericMapList}: the <b>table</b> at the bottom
 * (the first one). Its property {@link #COLUMNS} lists the cell keys and each row maps a key
 * to a value ({@link #table} builds one).</li>
 * </ul>
 * The words of the application's part are the labels given at construction, found by each
 * entry's name (display name = the text, description = the tooltip); the label named
 * {@code <table name>.empty} is what the count reads with no row. A label named like a generic
 * entry replaces its words. A source that throws or returns null leaves the last figures up.
 *
 * <p>The refresh rate is the reader's choice: a box on the title's line offers
 * {@link #REFRESH_SECONDS} (1, 3, 5 and 10 seconds) and a pick applies at once.
 * {@link #setOnRefreshChange} tells an application that wants to remember it.</p>
 *
 * <p>A <b>Free memory</b> button follows the box on every application's page (2026-12-07): a
 * press runs {@link RuntimeUtil#invokeGC()} off the event thread, says beside the button how
 * much was in use before and after, and reads the figures again at once. Everything else on
 * the page is read-only.</p>
 *
 * <p>Component names, for tests and harnesses: the page is the page descriptor's name; a big
 * figure's value label is the entry's name, its note {@code <name>.note} and its bar
 * {@code <name>.bar}; a list is its map's name; the table is its name and its count label
 * {@code <name>.count}.</p>
 */
public class StatisticsPanel extends JPanel {

    /** The usual time between two readings. */
    public static final int REFRESH_MS = Const.TimeInMillis.SECOND.asInt();
    /** The refresh rates the page offers, in seconds (2026-12-05; "like 1 second, 3 seconds, 5 seconds, and 10 seconds"). */
    public static final int[] REFRESH_SECONDS = {1, 3, 5, 10};
    /** Added to the page's name: the component name of the refresh rate box. */
    public static final String REFRESH = ".refresh";
    /** Suffix of the Free memory button's component name, after the page's name (2026-12-07). */
    public static final String FREE_MEMORY = ".freeMemory";
    /** Suffix of the component name of the line that says what a Free memory press released. */
    public static final String FREE_MEMORY_STATUS = ".freeMemory.status";

    /** The generic big figure: memory in use, against the limit. */
    public static final String MEMORY = "statistics.memory";
    /** The generic big figure: the share of the processor in use. */
    public static final String PROCESSOR = "statistics.processor";
    /** The generic list: the application's memory, cores, threads and running time. */
    public static final String APPLICATION = "statistics.application";
    /** The generic list: the background task queues. */
    public static final String TASKS = "statistics.tasks";

    private static final String TASK_PROCESSOR = "task-processor", TASK_SCHEDULER = "task-scheduler";
    // the words of the generic part: {text, tooltip}
    private static final Map<String, String[]> GENERIC = new HashMap<String, String[]>();

    static {
        GENERIC.put(MEMORY, new String[]{"Memory in use", "Memory the application holds, against the most it may take"});
        GENERIC.put(PROCESSOR, new String[]{"Processor", "How much of this machine's processor the application is using"});
        GENERIC.put(APPLICATION, new String[]{"Application", "Memory, processor and threads of the whole program"});
        GENERIC.put(TASKS, new String[]{"Background tasks", "The queues the application runs its background work on"});
    }

    /** Property of a tile: the line under its figure, a string. */
    public static final String NOTE = "note";
    /** Property of a tile: 0..1 for a thin bar under the note (amber from 0.75, red from 0.9); absent or negative for no bar. */
    public static final String SHARE = "share";
    /** Property of a table: its column keys, in order, an {@link NVStringList}. */
    public static final String COLUMNS = "columns";
    /** Added to a table's name: the label whose display name the count reads with no row. */
    public static final String EMPTY = ".empty";

    /** A tile: {@code name} is its key, {@code value} the figure, {@code note} may be null, {@code share} negative for no bar. */
    public static NamedValue<String> tile(String name, String value, String note, double share) {
        NamedValue<String> tile = new NamedValue<String>(name, value);
        if (note != null) tile.getProperties().add(NOTE, note);
        tile.getProperties().add(new NVDouble(SHARE, share));
        return tile;
    }

    /** A table: {@code name} is its key, {@code columns} the cell keys in order, each row a map from a column key to the cell's value. */
    public static NamedValue<NVGenericMapList> table(String name, List<String> columns, List<NVGenericMap> rows) {
        NamedValue<NVGenericMapList> table = new NamedValue<NVGenericMapList>(name, new NVGenericMapList(name, new ArrayList<NVGenericMap>(rows)));
        table.getProperties().add(new NVStringList(COLUMNS, new ArrayList<String>(columns)));
        return table;
    }

    /**
     * What the page shows for one snapshot, as one map in display order: the generic big
     * figures, the application's own, the generic lists, the application's labelled lists and
     * its table. No Swing, no clock.
     *
     * @param info  the snapshot, with whatever the application added to its properties
     * @param lists the names of the nested maps to show as lists (the names that have a label)
     */
    public static NVGenericMap reading(VMInfo info, Collection<String> lists) {
        NVGenericMap data = new NVGenericMap("statistics");

        long used = info.getUsedMemory(), max = info.getMaxMemory();
        boolean limited = max > 0 && max != Long.MAX_VALUE;
        data.add(tile(MEMORY, AppStatistics.formatBytes(used),
                limited ? "of " + AppStatistics.formatBytes(max) + " allowed" : "no limit set",
                limited ? Math.max(0, Math.min(1, (double) used / max)) : -1));
        Object raw = info.getProperties().getValue(AppStatistics.CPU_LOAD);
        double load = raw instanceof Number ? ((Number) raw).doubleValue() : -1;
        int cores = info.getCoreCount();
        if (load < 0 || Double.isNaN(load)) {
            data.add(tile(PROCESSOR, "Not available", cores + " cores", -1));
        } else {
            load = Math.min(1, load);
            data.add(tile(PROCESSOR, Math.round(load * 100) + "%", String.format(Locale.ROOT, "%.1f of %d cores", load * cores, cores), load));
        }

        // the application list is read from the object's fields and plain properties only, so
        // a plain figure added later shows by itself and nothing the application displays
        // elsewhere on the page is repeated in it
        VMInfo plain = new VMInfo();
        plain.setCoreCount(cores);
        plain.setUsedMemory(used);
        plain.setTotalMemory(info.getTotalMemory());
        plain.setMaxMemory(max);
        NVGenericMap tasks = new NVGenericMap(TASKS);
        List<GetNameValue<?>> own = new ArrayList<GetNameValue<?>>();
        for (GetNameValue<?> p : info.getProperties().values()) {
            if (p instanceof NVGenericMap) {
                NVGenericMap m = (NVGenericMap) p;
                if (TASK_PROCESSOR.equals(m.getName()) || TASK_SCHEDULER.equals(m.getName())) {
                    for (GetNameValue<String> r : AppStatistics.rowsOf(m)) tasks.add(r);
                } else if (lists != null && lists.contains(m.getName())) {
                    NVGenericMap list = new NVGenericMap(m.getName());
                    for (GetNameValue<?> line : m.values()) {
                        if (!(line instanceof NVGenericMap)) list.add(line);
                    }
                    own.add(list);
                }
            } else if (p instanceof NamedValue) {
                own.add(p);
            } else {
                plain.getProperties().add(p);
            }
        }
        NVGenericMap application = new NVGenericMap(APPLICATION);
        for (GetNameValue<String> r : AppStatistics.rows(plain)) application.add(r);

        for (GetNameValue<?> p : own) {
            if (p instanceof NamedValue && !(p.getValue() instanceof NVGenericMapList)) data.add(p);
        }
        data.add(application);
        if (!tasks.isEmpty()) data.add(tasks);
        for (GetNameValue<?> p : own) {
            if (!(p instanceof NamedValue) || p.getValue() instanceof NVGenericMapList) data.add(p);
        }
        return data;
    }

    private final Supplier<VMInfo> source;
    private final PagePanel page;
    private final Map<String, GetNameDescriptionDisplay> labels = new LinkedHashMap<String, GetNameDescriptionDisplay>();
    private final Map<String, TileView> tiles = new LinkedHashMap<String, TileView>();
    private final Map<String, GroupView> groups = new LinkedHashMap<String, GroupView>();
    private final List<JComponent> built = new ArrayList<JComponent>();
    private final Timer timer;
    private final JComboBox<Integer> refreshBox = new JComboBox<Integer>();
    private IntConsumer onRefreshChange;
    private boolean settingRefresh;
    private final JButton freeMemory = new JButton("Free memory");
    private final JLabel freeMemoryStatus = new JLabel();
    private LongSupplier memoryUsed = () -> RuntimeUtil.vmSnapshot().getUsedMemory();
    private Runnable memoryCollect = RuntimeUtil::invokeGC;
    private String shape;
    private DefaultTableModel tableModel;
    private JLabel tableCount;

    /** A page read every second. */
    public StatisticsPanel(GetNameDescriptionDisplay page, Supplier<VMInfo> source, GetNameDescriptionDisplay... labels) {
        this(page, source, REFRESH_MS, labels);
    }

    /**
     * @param page      name = the panel's name, display name = the title, description = the line under it
     * @param source    the snapshot, asked on the event thread: it must answer at once
     * @param refreshMs the time between two readings
     * @param labels    the words for what the application added, found by the entry's name
     */
    public StatisticsPanel(GetNameDescriptionDisplay page, Supplier<VMInfo> source, int refreshMs, GetNameDescriptionDisplay... labels) {
        super(new BorderLayout());
        this.source = source;
        if (labels != null) {
            for (GetNameDescriptionDisplay l : labels) this.labels.put(l.getName(), l);
        }
        setName(page.getName());
        this.page = new PagePanel(page.getDisplayName(), page.getDescription());
        add(this.page, BorderLayout.CENTER);
        timer = new Timer(refreshMs, e -> {
            if (isShowing()) refresh();
        });

        // the refresh rate, on the title's line: a pick applies at once
        for (int seconds : REFRESH_SECONDS) refreshBox.addItem(seconds);
        refreshBox.setName(page.getName() + REFRESH);
        refreshBox.setToolTipText("How often the figures are read again");
        refreshBox.setRenderer(new DefaultListCellRenderer() {
            @Override
            public Component getListCellRendererComponent(JList<?> list, Object value, int index, boolean selected, boolean focus) {
                String text = value instanceof Integer ? (((Integer) value) == 1 ? "1 second" : value + " seconds") : "";
                return super.getListCellRendererComponent(list, text, index, selected, focus);
            }
        });
        refreshBox.addActionListener(e -> {
            Object picked = refreshBox.getSelectedItem();
            if (settingRefresh || !(picked instanceof Integer)) return;
            int ms = ((Integer) picked) * Const.TimeInMillis.SECOND.asInt();
            applyRefresh(ms);
            if (onRefreshChange != null) onRefreshChange.accept(ms);
        });
        JLabel every = new JLabel("Refresh every");
        every.setForeground(UITokens.muted());
        this.page.action(every);
        this.page.action(refreshBox);

        // Free memory, after the refresh rate: part of every application's page
        freeMemory.setName(page.getName() + FREE_MEMORY);
        freeMemory.setToolTipText("Ask Java to release the memory nothing uses any more, now. Nothing is closed or lost.");
        freeMemory.addActionListener(e -> freeMemory());
        freeMemoryStatus.setName(page.getName() + FREE_MEMORY_STATUS);
        freeMemoryStatus.setForeground(UITokens.muted());
        this.page.action(freeMemory);
        this.page.action(freeMemoryStatus);
        setRefreshMillis(refreshMs);
        refresh();
    }

    /**
     * What the Free memory button reads and runs; zoxweb-core's {@link RuntimeUtil} unless a
     * test or an application with its own way sets them.
     *
     * @param used    the memory in use, in bytes, read before and after a collection
     * @param collect the collection, run off the event thread
     */
    public void setMemoryActions(LongSupplier used, Runnable collect) {
        this.memoryUsed = used;
        this.memoryCollect = collect;
    }

    // A press: read, collect off the event thread with the button disabled, read again, say
    // the outcome and show the figures at once.
    private void freeMemory() {
        final LongSupplier used = memoryUsed;
        final Runnable collect = memoryCollect;
        final long before = used.getAsLong();
        freeMemory.setEnabled(false);
        freeMemoryStatus.setText("Freeing memory…");
        new SwingWorker<Long, Void>() {
            @Override
            protected Long doInBackground() {
                collect.run();
                return used.getAsLong();
            }

            @Override
            protected void done() {
                freeMemory.setEnabled(true);
                long after;
                try {
                    after = get();
                } catch (Exception e) {
                    after = used.getAsLong();
                }
                freeMemoryStatus.setText(memoryResult(before, after));
                refresh();
            }
        }.execute();
    }

    /** What the page says after a collection: what was freed, or that nothing was (a figure that grew is never reported as freed). */
    static String memoryResult(long before, long after) {
        long freed = before - after;
        return freed > 0
                ? "Freed " + AppStatistics.formatBytes(freed) + ": " + AppStatistics.formatBytes(before)
                        + " in use before, " + AppStatistics.formatBytes(after) + " now."
                : "Nothing to free: " + AppStatistics.formatBytes(after) + " in use.";
    }

    /** The time between two readings, in milliseconds. */
    public int getRefreshMillis() {
        return timer.getDelay();
    }

    /**
     * Sets the time between two readings and shows it in the refresh rate box: the offered
     * rate nearest to {@code refreshMs} is selected when it is not one of them. The change
     * listener is not told; it hears only a pick made on the page.
     */
    public void setRefreshMillis(int refreshMs) {
        int best = REFRESH_SECONDS[0];
        for (int seconds : REFRESH_SECONDS) {
            if (Math.abs(seconds * 1000L - refreshMs) < Math.abs(best * 1000L - refreshMs)) best = seconds;
        }
        settingRefresh = true;
        try {
            refreshBox.setSelectedItem(best);
        } finally {
            settingRefresh = false;
        }
        applyRefresh(best * Const.TimeInMillis.SECOND.asInt());
    }

    /** Who hears, in milliseconds, a refresh rate picked on the page: an application that remembers it. */
    public void setOnRefreshChange(IntConsumer listener) {
        this.onRefreshChange = listener;
    }

    private void applyRefresh(int ms) {
        timer.setDelay(ms);
        timer.setInitialDelay(ms);
        if (timer.isRunning()) timer.restart();
    }

    // read only while the panel is on screen
    @Override
    public void addNotify() {
        super.addNotify();
        timer.start();
    }

    @Override
    public void removeNotify() {
        timer.stop();
        super.removeNotify();
    }

    /** Reads the figures again and shows them. A source that fails leaves the last figures up. */
    public void refresh() {
        NVGenericMap data;
        try {
            VMInfo info = source.get();
            if (info == null) return;
            data = reading(info, labels.keySet());
        } catch (RuntimeException e) {
            return;
        }
        List<NamedValue<?>> tileData = new ArrayList<NamedValue<?>>();
        List<NVGenericMap> groupData = new ArrayList<NVGenericMap>();
        NamedValue<?> table = null;
        for (GetNameValue<?> entry : data.values()) {
            if (entry instanceof NVGenericMap) {
                groupData.add((NVGenericMap) entry);
            } else if (entry instanceof NamedValue && entry.getValue() instanceof NVGenericMapList) {
                if (table == null) table = (NamedValue<?>) entry;
            } else if (entry instanceof NamedValue) {
                tileData.add((NamedValue<?>) entry);
            }
        }
        List<String> columns = table == null ? null : columnsOf(table);
        String now = names(tileData) + "|" + names(groupData) + "|" + (table == null ? "" : table.getName() + columns);
        if (!now.equals(shape)) {
            build(tileData, groupData, table, columns);
            shape = now;
        }
        for (NamedValue<?> t : tileData) tiles.get(t.getName()).show(t);
        for (NVGenericMap g : groupData) groups.get(g.getName()).show(g.values());
        if (table != null) {
            List<NVGenericMap> rows = ((NVGenericMapList) table.getValue()).getValue();
            tableModel.setRowCount(rows.size());
            for (int r = 0; r < rows.size(); r++) {
                for (int c = 0; c < columns.size(); c++) {
                    String cell = text(rows.get(r).getValue(columns.get(c)));
                    if (!cell.equals(tableModel.getValueAt(r, c))) tableModel.setValueAt(cell, r, c);
                }
            }
            tableCount.setText(rows.isEmpty() ? display(table.getName() + EMPTY, "0") : String.valueOf(rows.size()));
        }
    }

    private static String names(List<? extends GetNameValue<?>> entries) {
        StringBuilder sb = new StringBuilder();
        for (GetNameValue<?> e : entries) sb.append(e.getName()).append(',');
        return sb.toString();
    }

    private static List<String> columnsOf(NamedValue<?> table) {
        Object columns = table.getProperties().getValue(COLUMNS);
        List<String> out = new ArrayList<String>();
        if (columns instanceof List) {
            for (Object c : (List<?>) columns) out.add(String.valueOf(c));
        }
        return out;
    }

    private static String text(Object value) {
        return value == null ? "" : String.valueOf(value);
    }

    /** The words for an entry: its label's display name, else {@code fallback}. */
    private String display(String name, String fallback) {
        GetNameDescriptionDisplay l = labels.get(name);
        if (l != null && l.getDisplayName() != null && !l.getDisplayName().isEmpty()) return l.getDisplayName();
        return GENERIC.containsKey(name) ? GENERIC.get(name)[0] : fallback;
    }

    private String tooltip(String name) {
        GetNameDescriptionDisplay l = labels.get(name);
        if (l != null) return l.getDescription();
        return GENERIC.containsKey(name) ? GENERIC.get(name)[1] : null;
    }

    /** Built from a reading's shape; built again only when the shape changes, never for a new value. */
    private void build(List<NamedValue<?>> tileData, List<NVGenericMap> groupData, NamedValue<?> table, List<String> columns) {
        // the page keeps its title block; everything under it is this panel's
        for (JComponent old : built) page.remove(old);
        built.clear();
        tiles.clear();
        groups.clear();
        tableModel = null;
        tableCount = null;

        if (!tileData.isEmpty()) {
            StringBuilder cols = new StringBuilder();
            for (int i = 0; i < tileData.size(); i++) cols.append("[grow,fill,sg t]");
            JPanel row = new JPanel(new MigLayout("insets 0, gapx 12, fillx", cols.toString()));
            row.setOpaque(false);
            for (NamedValue<?> t : tileData) {
                TileView view = new TileView(t.getName(), display(t.getName(), t.getName()), tooltip(t.getName()));
                tiles.put(t.getName(), view);
                row.add(view, "wmin 0");
            }
            page.add(row, "growx");
            built.add(row);
        }

        if (!groupData.isEmpty()) {
            StringBuilder cols = new StringBuilder();
            for (int i = 0; i < groupData.size(); i++) cols.append("[grow,fill]");
            JPanel row = new JPanel(new MigLayout("insets 0, gapx 12, fillx", cols.toString()));
            row.setOpaque(false);
            for (NVGenericMap g : groupData) {
                GroupView view = new GroupView(g.getName(), display(g.getName(), g.getName()), tooltip(g.getName()));
                groups.put(g.getName(), view);
                row.add(view, "wmin 0, growy, aligny top");
            }
            page.add(row, "growx");
            built.add(row);
        }

        if (table != null) {
            JPanel head = new JPanel(new MigLayout("insets 0, gapx 8", "[][]push"));
            head.setOpaque(false);
            JLabel title = new JLabel(display(table.getName(), table.getName()));
            title.setToolTipText(tooltip(table.getName()));
            title.setFont(UITokens.font(Font.BOLD, 1f));
            head.add(title);
            tableCount = new JLabel();
            tableCount.setName(table.getName() + ".count");
            tableCount.setForeground(UITokens.muted());
            tableCount.setFont(UITokens.font(Font.PLAIN, -1f));
            head.add(tableCount);
            page.add(head, "growx, gaptop 4");
            built.add(head);

            List<String> headings = new ArrayList<String>();
            for (String c : columns) headings.add(display(c, c));
            tableModel = new DefaultTableModel(headings.toArray(), 0) {
                @Override
                public boolean isCellEditable(int row, int column) {
                    return false;
                }
            };
            JTable view = Tables.style(new JTable(tableModel));
            view.setName(table.getName());
            view.setToolTipText(tooltip(table.getName()));
            view.setRowSelectionAllowed(false);
            view.setFocusable(false);
            JScrollPane scroll = new JScrollPane(view);
            scroll.setBorder(BorderFactory.createEmptyBorder());
            scroll.getViewport().setBackground(UITokens.surface());
            scroll.setMinimumSize(new Dimension(0, 0));
            built.add(page.card(scroll, "grow, push, hmin 90"));
        } else {
            // without a table something else takes the height left, so the rows stay at the top
            JPanel rest = new JPanel();
            rest.setOpaque(false);
            page.add(rest, "grow, push");
            built.add(rest);
        }
        page.revalidate();
        page.repaint();
    }

    /** One headline figure: the caption, the value in large type, a note, and a thin bar when it is a share. */
    private static final class TileView extends JPanel {
        private final JLabel value = new JLabel(" "), note = new JLabel(" ");
        private final JProgressBar bar = new JProgressBar(0, 1000);

        TileView(String name, String caption, String tooltip) {
            super(new MigLayout("insets 12 14 12 14, wrap 1, gapy 2, fillx", "[grow,fill]"));
            setBackground(UITokens.surface());
            setBorder(BorderFactory.createLineBorder(UITokens.border()));
            JLabel c = new JLabel(caption);
            c.setToolTipText(tooltip);
            c.setForeground(UITokens.muted());
            c.setFont(UITokens.font(Font.PLAIN, -1f));
            add(c, "wmin 0");
            value.setName(name);
            value.setFont(UITokens.font(Font.BOLD, 9f));
            add(value, "wmin 0");
            note.setName(name + ".note");
            note.setForeground(UITokens.muted());
            add(note, "wmin 0");
            bar.setName(name + ".bar");
            bar.setBorderPainted(false);
            bar.setForeground(UITokens.accent());
            add(bar, "h 4!, gaptop 6, hidemode 0");
        }

        void show(NamedValue<?> t) {
            value.setText(text(t.getValue()));
            String n = text(t.getProperties().getValue(NOTE));
            note.setText(n.isEmpty() ? " " : n);
            Object raw = t.getProperties().getValue(SHARE);
            double share = raw instanceof Number ? ((Number) raw).doubleValue() : -1;
            // the bar keeps its place when hidden, so the tiles stay the same height
            bar.setVisible(share >= 0);
            if (share >= 0) {
                bar.setValue((int) Math.round(Math.min(1, share) * 1000));
                bar.setForeground(share >= 0.9 ? UITokens.danger() : share >= 0.75 ? UITokens.warn() : UITokens.accent());
            }
        }
    }

    /** A titled block of label / value lines; the lines are built once and only their values change. */
    private static final class GroupView extends JPanel {
        private final JPanel grid = new JPanel(new MigLayout("insets 0, wrap 2, gapx 16, gapy 5, fillx", "[grow,fill][right]"));
        private final List<String> labels = new ArrayList<String>();
        private final List<JLabel> values = new ArrayList<JLabel>();

        GroupView(String name, String title, String tooltip) {
            super(new MigLayout("insets 12 14 14 14, wrap 1, gapy 8, fillx", "[grow,fill]"));
            setName(name);
            setBackground(UITokens.surface());
            setBorder(BorderFactory.createLineBorder(UITokens.border()));
            JLabel t = new JLabel(title);
            t.setToolTipText(tooltip);
            t.setFont(UITokens.font(Font.BOLD, 1f));
            add(t);
            grid.setOpaque(false);
            add(grid, "wmin 0");
        }

        void show(GetNameValue<?>[] rows) {
            List<String> fresh = new ArrayList<String>();
            for (GetNameValue<?> r : rows) fresh.add(r.getName());
            if (!fresh.equals(labels)) {
                grid.removeAll();
                labels.clear();
                values.clear();
                for (GetNameValue<?> r : rows) {
                    JLabel l = new JLabel(r.getName());
                    l.setForeground(UITokens.muted());
                    grid.add(l, "wmin 0");
                    // a value is never cut: it keeps its width and the label gives way
                    JLabel v = new JLabel();
                    grid.add(v, "wmin pref");
                    labels.add(r.getName());
                    values.add(v);
                }
                grid.revalidate();
            }
            for (int i = 0; i < rows.length; i++) {
                JLabel v = values.get(i);
                String text = text(rows[i].getValue());
                if (!text.equals(v.getText())) {
                    v.setText(text);
                    grid.revalidate();
                }
            }
        }
    }
}

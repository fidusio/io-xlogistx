package io.xlogistx.gui;

import net.miginfocom.swing.MigLayout;
import org.zoxweb.shared.util.Const;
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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

/**
 * A read-only page of live figures (2026-12-05, moved here from no-sneak so any application can
 * show its own): a row of headline tiles, a row of titled blocks of label / value lines and an
 * optional table, in the {@link PagePanel} frame and the {@link UITokens} look. The panel knows
 * nothing about what the figures mean, and it has no data classes of its own: one reading is a
 * zoxweb {@link NVGenericMap}, read again on a timer while the panel is on screen, whose
 * entries are, in order:
 * <ul>
 * <li>a {@link NamedValue} with a string value: a <b>tile</b>. The value is the figure; its
 * properties carry {@link #NOTE} and {@link #SHARE} ({@link #tile} builds one);</li>
 * <li>a nested {@link NVGenericMap}: a <b>block</b>. Each entry is a line, its name the label
 * and its value the text;</li>
 * <li>a {@link NamedValue} holding an {@link NVGenericMapList}: the <b>table</b> (the first
 * one). Its property {@link #COLUMNS} lists the cell keys and each row maps a key to a value
 * ({@link #table} builds one).</li>
 * </ul>
 * The words shown are not data: the labels given at construction name each tile, block,
 * table and column by the entry's name (display name = the text, description = the tooltip;
 * an entry without a label shows its own name), and the label named
 * {@code <table name>.empty} is what the count reads with no row. A source that throws or
 * returns null leaves the last figures up.
 *
 * <p>Component names, for tests and harnesses: the page is the page descriptor's name; a tile's
 * value label is the tile's name, its note {@code <name>.note} and its bar {@code <name>.bar};
 * a block is its map's name; the table is its name and its count label {@code <name>.count}.</p>
 */
public class StatisticsPanel extends JPanel {

    /** The usual time between two readings. */
    public static final int REFRESH_MS = Const.TimeInMillis.SECOND.asInt();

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

    private final Supplier<NVGenericMap> source;
    private final PagePanel page;
    private final Map<String, GetNameDescriptionDisplay> labels = new LinkedHashMap<String, GetNameDescriptionDisplay>();
    private final Map<String, TileView> tiles = new LinkedHashMap<String, TileView>();
    private final Map<String, GroupView> groups = new LinkedHashMap<String, GroupView>();
    private final List<JComponent> built = new ArrayList<JComponent>();
    private final Timer timer;
    private String shape;
    private DefaultTableModel tableModel;
    private JLabel tableCount;

    /** A page read every second. */
    public StatisticsPanel(GetNameDescriptionDisplay page, Supplier<NVGenericMap> source, GetNameDescriptionDisplay... labels) {
        this(page, source, REFRESH_MS, labels);
    }

    /**
     * @param page      name = the panel's name, display name = the title, description = the line under it
     * @param source    one reading, asked on the event thread: it must answer at once
     * @param refreshMs the time between two readings
     * @param labels    the words for the entries of a reading, found by the entry's name
     */
    public StatisticsPanel(GetNameDescriptionDisplay page, Supplier<NVGenericMap> source, int refreshMs, GetNameDescriptionDisplay... labels) {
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
        refresh();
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
            data = source.get();
        } catch (RuntimeException e) {
            return;
        }
        if (data == null) return;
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
        return l == null || l.getDisplayName() == null || l.getDisplayName().isEmpty() ? fallback : l.getDisplayName();
    }

    private String tooltip(String name) {
        GetNameDescriptionDisplay l = labels.get(name);
        return l == null ? null : l.getDescription();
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

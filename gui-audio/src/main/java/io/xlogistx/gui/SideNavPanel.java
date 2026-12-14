package io.xlogistx.gui;

import com.formdev.flatlaf.FlatClientProperties;
import net.miginfocom.swing.MigLayout;

import javax.swing.AbstractButton;
import javax.swing.BorderFactory;
import javax.swing.ButtonGroup;
import javax.swing.Icon;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JToggleButton;
import javax.swing.ScrollPaneConstants;
import javax.swing.Scrollable;
import javax.swing.SwingConstants;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.Rectangle;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.IntConsumer;

/**
 * The application's one navigation column: sections of flat toggle items keyed by a String,
 * one of which is selected, plus a footer slot for actions that are not pages (help, version).
 * It selects, it does not navigate: the host listens with {@link #onSelect} and shows the page,
 * and when the host navigates by itself it calls {@link #select}, which highlights the item
 * without firing, so the two never loop. The list of sections and items scrolls when the window
 * is too short for it (2026-12-14); the footer does not scroll. The column's right edge is a
 * handle (same day): dragged, the column gets wider or narrower between {@link #MIN_WIDTH} and
 * {@link #MAX_WIDTH}; a double click puts {@link #WIDTH} back; {@link #onWidthChange} hears it.
 * <pre>
 * SideNavPanel nav = new SideNavPanel();
 * nav.section("scan", "Scan");
 * nav.item(Screen.SCAN, scanIcon);            // an enum constant: its name is the key,
 * nav.item(Screen.SCAN_HISTORY, clockIcon);   // its display name the text, its description the tooltip
 * nav.section("admin", "Admin");
 * nav.item("acl", shieldIcon, "Access control");
 * nav.setSectionVisible("admin", isAdmin);
 * nav.onSelect(key -&gt; navigator.show(Screen.valueOf(key)));
 * nav.select(Screen.SCAN);                    // by the option, or by its key
 * </pre>
 * Every item is a {@link ComponentRef} over what it was added with (2026-10-27): {@link #ref}
 * and {@link #refs} hand them back, the key is the ref's name.
 */
public class SideNavPanel extends JPanel {

    /** The column's width in pixels when nobody changed it. */
    public static final int WIDTH = 232;
    /** The narrowest and the widest the column can be dragged to. */
    public static final int MIN_WIDTH = 160, MAX_WIDTH = 520;
    /** The width of the strip on the column's right edge that is dragged to resize it. */
    public static final int HANDLE_WIDTH = 5;

    private final ButtonGroup group = new ButtonGroup();
    private final Map<String, JToggleButton> items = new LinkedHashMap<>();
    private final Map<String, ComponentRef<Object>> refs = new LinkedHashMap<>();
    private final Map<String, Section> sections = new LinkedHashMap<>();
    private final List<Consumer<String>> listeners = new ArrayList<>();
    private final JPanel body = new Body();
    private final JScrollPane scroll = new JScrollPane(body,
            ScrollPaneConstants.VERTICAL_SCROLLBAR_AS_NEEDED, ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
    private final JPanel footer = new JPanel(new MigLayout("insets 0 12 14 12, wrap 1, gapy 2, fillx", "[grow,fill]"));
    private final JComponent handle = new JPanel();
    private final List<IntConsumer> widthListeners = new ArrayList<>();
    private int columnWidth = WIDTH;
    private Section current;
    private String selected;

    /**
     * The sections and items: as wide as the column, as tall as its items need, so a window too
     * short for them scrolls the list and the footer stays in view.
     */
    private static final class Body extends JPanel implements Scrollable {
        Body() {
            super(new MigLayout("insets 10 12 8 12, wrap 1, gapy 2, fillx, hidemode 3", "[grow,fill]"));
        }

        @Override
        public Dimension getPreferredScrollableViewportSize() {
            return getPreferredSize();
        }

        @Override
        public int getScrollableUnitIncrement(Rectangle visible, int orientation, int direction) {
            return 38; // one item and its gap
        }

        @Override
        public int getScrollableBlockIncrement(Rectangle visible, int orientation, int direction) {
            return Math.max(38, visible.height - 38);
        }

        @Override
        public boolean getScrollableTracksViewportWidth() {
            return true;
        }

        @Override
        public boolean getScrollableTracksViewportHeight() {
            return false;
        }
    }

    private static final class Section {
        final JLabel header;
        final List<JToggleButton> items = new ArrayList<>();

        Section(JLabel header) {
            this.header = header;
        }
    }

    public SideNavPanel() {
        super(new BorderLayout());
        setBackground(UITokens.surfaceAlt());
        setBorder(BorderFactory.createMatteBorder(0, 0, 0, 1, UITokens.border()));
        setPreferredSize(new Dimension(WIDTH, 10));
        body.setOpaque(false);
        footer.setOpaque(false);
        scroll.setBorder(BorderFactory.createEmptyBorder());
        scroll.setOpaque(false);
        scroll.getViewport().setOpaque(false);
        JPanel column = new JPanel(new BorderLayout());
        column.setOpaque(false);
        column.add(scroll, BorderLayout.CENTER);
        column.add(footer, BorderLayout.SOUTH);
        add(column, BorderLayout.CENTER);
        add(buildHandle(), BorderLayout.EAST);
    }

    /** The strip on the right edge: dragged, the column follows; a double click puts {@link #WIDTH} back. */
    private JComponent buildHandle() {
        handle.setOpaque(false);
        handle.setName("sideNav.resize");
        handle.setPreferredSize(new Dimension(HANDLE_WIDTH, 10));
        handle.setCursor(Cursor.getPredefinedCursor(Cursor.E_RESIZE_CURSOR));
        MouseAdapter drag = new MouseAdapter() {
            private int fromX, fromWidth;

            @Override
            public void mousePressed(MouseEvent e) {
                fromX = e.getXOnScreen();
                fromWidth = columnWidth;
            }

            @Override
            public void mouseDragged(MouseEvent e) {
                setColumnWidth(fromWidth + e.getXOnScreen() - fromX);
            }

            @Override
            public void mouseReleased(MouseEvent e) {
                if (columnWidth != fromWidth) fireWidth();
            }

            @Override
            public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2 && columnWidth != WIDTH) {
                    setColumnWidth(WIDTH);
                    fireWidth();
                }
            }
        };
        handle.addMouseListener(drag);
        handle.addMouseMotionListener(drag);
        return handle;
    }

    private void fireWidth() {
        for (IntConsumer l : widthListeners) l.accept(columnWidth);
    }

    /** The strip that is dragged to resize the column, for a tooltip. */
    public JComponent getResizeHandle() {
        return handle;
    }

    /** The column's width in pixels. */
    public int getColumnWidth() {
        return columnWidth;
    }

    /**
     * Sets the column's width, kept between {@link #MIN_WIDTH} and {@link #MAX_WIDTH}, and lays
     * the host out again. It does not tell the {@link #onWidthChange} listeners: they hear what
     * the user did.
     */
    public void setColumnWidth(int width) {
        int w = Math.max(MIN_WIDTH, Math.min(MAX_WIDTH, width));
        if (w == columnWidth) return;
        columnWidth = w;
        setPreferredSize(new Dimension(w, 10));
        revalidate();
        if (getParent() != null) {
            getParent().revalidate();
            getParent().repaint();
        }
    }

    /** Called with the new width when the user has finished a drag, or reset the width with a double click. */
    public void onWidthChange(IntConsumer listener) {
        widthListeners.add(listener);
    }

    /** Starts a section: an uppercase muted heading; the items added next belong to it. */
    public void section(String key, String title) {
        JLabel header = new JLabel(title.toUpperCase());
        header.setFont(UITokens.font(Font.BOLD, -2f));
        header.setForeground(UITokens.muted());
        header.setBorder(BorderFactory.createEmptyBorder(12, 12, 4, 12));
        body.add(header);
        current = new Section(header);
        sections.put(key, current);
    }

    /** Adds a page item under the current section, keyed and labelled by hand. @return the toggle, for badges */
    public JToggleButton item(String key, Icon icon, String label) {
        JToggleButton b = new JToggleButton();
        return add(b, new ComponentRef<Object>(b, key, null, label), icon);
    }

    /**
     * Adds a page item for an option (an enum constant that names, labels and describes itself):
     * the ref's name is the item's key, its display name the text, its description the tooltip.
     *
     * @return the item's ref; its component is the toggle
     */
    public <S> ComponentRef<S> item(S option, Icon icon) {
        JToggleButton b = new JToggleButton();
        ComponentRef<S> ref = new ComponentRef<S>(b, option);
        add(b, ref, icon);
        return ref;
    }

    @SuppressWarnings("unchecked")
    private JToggleButton add(JToggleButton b, ComponentRef<?> ref, Icon icon) {
        final String key = ref.getName();
        GUIUtil.applyProp(ref); // name, text and tooltip from the ref
        b.setIcon(icon);
        styleItem(b);
        b.addActionListener(e -> {
            selected = key;
            for (Consumer<String> l : listeners) l.accept(key);
        });
        group.add(b);
        items.put(key, b);
        refs.put(key, (ComponentRef<Object>) ref);
        body.add(b);
        if (current != null) current.items.add(b);
        return b;
    }

    /** The item's ref for a key, or null. */
    @SuppressWarnings("unchecked")
    public <S> ComponentRef<S> ref(String key) {
        return (ComponentRef<S>) refs.get(key);
    }

    /** Every item's ref, in the order added. */
    public List<ComponentRef<Object>> refs() {
        return new ArrayList<ComponentRef<Object>>(refs.values());
    }

    /** Highlights the item added for this option without firing; null or unknown clears the selection. */
    public void select(Object option) {
        for (Map.Entry<String, ComponentRef<Object>> e : refs.entrySet()) {
            if (option != null && option.equals(e.getValue().getSource())) {
                select(e.getKey());
                return;
            }
        }
        select((String) null);
    }

    /** Adds a footer action: styled like an item but not a page (help, about, sign out). */
    public JButton footerAction(Icon icon, String label, Runnable action) {
        JButton b = new JButton(label, icon);
        styleItem(b);
        b.setForeground(UITokens.muted());
        b.addActionListener(e -> action.run());
        footer.add(b);
        return b;
    }

    /** Adds any component to the footer (a version line, a badge). */
    public <C extends JComponent> C footer(C component) {
        footer.add(component, "growx");
        return component;
    }

    /** Called with the item key on every click. */
    public void onSelect(Consumer<String> listener) {
        listeners.add(listener);
    }

    /** Highlights an item without firing the listeners; unknown keys clear the selection. */
    public void select(String key) {
        JToggleButton b = items.get(key);
        if (b != null) {
            selected = key;
            b.setSelected(true);
            // a page shown from elsewhere (the View menu, a link): its item is brought into view
            if (b.getHeight() > 0) b.scrollRectToVisible(new Rectangle(0, 0, b.getWidth(), b.getHeight()));
        } else {
            selected = null;
            group.clearSelection();
        }
    }

    /** The selected item's key, or null. */
    public String getSelected() {
        return selected;
    }

    public void setItemVisible(String key, boolean visible) {
        JToggleButton b = items.get(key);
        if (b != null) b.setVisible(visible);
    }

    /** Shows or hides a section heading and every item under it. */
    public void setSectionVisible(String key, boolean visible) {
        Section s = sections.get(key);
        if (s == null) return;
        s.header.setVisible(visible);
        for (JToggleButton b : s.items) b.setVisible(visible);
        revalidate();
        repaint();
    }

    private static void styleItem(AbstractButton b) {
        b.setHorizontalAlignment(SwingConstants.LEFT);
        b.setIconTextGap(10);
        b.setFocusPainted(false);
        b.setFont(UITokens.font(Font.BOLD, 0f));
        b.putClientProperty(FlatClientProperties.BUTTON_TYPE, FlatClientProperties.BUTTON_TYPE_TOOLBAR_BUTTON);
        b.putClientProperty(FlatClientProperties.STYLE,
                "arc: 10; margin: 8,12,8,12;"
                        + " toolbar.hoverBackground: " + hex(UITokens.color("xlogistx.navHover", null, 0xECECF2)) + ";"
                        + " toolbar.pressedBackground: " + hex(UITokens.accentSoft()) + ";"
                        + " toolbar.selectedBackground: " + hex(UITokens.accentSoft()) + ";"
                        + " selectedForeground: " + hex(UITokens.accentText()));
        b.setMinimumSize(new Dimension(0, 36));
    }

    private static String hex(Color c) {
        return String.format("#%02X%02X%02X", c.getRed(), c.getGreen(), c.getBlue());
    }
}

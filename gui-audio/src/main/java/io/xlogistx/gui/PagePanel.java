package io.xlogistx.gui;

import net.miginfocom.swing.MigLayout;

import javax.swing.BorderFactory;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Container;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.Insets;
import java.awt.LayoutManager;
import java.awt.event.ComponentAdapter;
import java.awt.event.ComponentEvent;
import java.util.ArrayList;
import java.util.List;

/**
 * The frame every application page shares: a title and a one-line description over the recessed
 * ground, the page's actions on the title's line right after it (on the left since 2026-11-12;
 * they were at the head's right end), the description on the line under them, and one or more
 * white cards below. An action never gets narrower than its preferred width, so a narrow window
 * cuts the description, never a button's text: a long title gives way first (cut with dots, whole
 * in its tooltip), and when the actions still do not fit after it they take the lines under the
 * title, wrapping whole (2026-12-20). Nothing a page holds makes it wider than the room it is
 * given: rows and cards shrink (or are clipped) inside the page.
 * <pre>
 * PagePanel page = new PagePanel("Backup", "Export this store, or restore one.");
 * page.action(exportButton);
 * page.card(backupForm);
 * </pre>
 * Cards stretch to the page's width; the last card added with {@link #card} takes the remaining
 * height. Everything inside a card is the caller's.
 */
public class PagePanel extends JPanel {

    private final JPanel head = new JPanel(new MigLayout("insets 0, wrap 1, gapy 2"));
    private final JPanel titleLine = new JPanel(new TitleLineLayout());
    private final JLabel titleLabel;

    public PagePanel(String title, String description) {
        super(new MigLayout("insets 20 24 24 24, wrap 1, gapy 14, fill, hidemode 3", "[grow,fill]", "[]"));
        setBackground(UITokens.ground());
        head.setOpaque(false);
        titleLine.setOpaque(false);
        titleLabel = new JLabel(title);
        titleLabel.setFont(UITokens.font(Font.BOLD, 8f));
        // the title is what gives way in a narrow page (2026-12-20): the actions after it keep
        // their size. A long title kept its width before, and the last action ran past the edge
        titleLabel.setToolTipText(title);
        titleLine.add(titleLabel);
        // a wrapped line knows its height only once it has its width: lay the head out again then
        titleLine.addComponentListener(new ComponentAdapter() {
            private int width = -1;

            @Override
            public void componentResized(ComponentEvent e) {
                if (titleLine.getWidth() == width) return;
                width = titleLine.getWidth();
                titleLine.revalidate();
            }
        });
        head.add(titleLine, "wmin 0");
        if (description != null && !description.isEmpty()) {
            JLabel d = new JLabel(description);
            d.setForeground(UITokens.muted());
            head.add(d, "wmin 0");
        }
        add(head, "growx, wmin 0");
    }

    /** The page's title. */
    public JLabel getTitleLabel() {
        return titleLabel;
    }

    /** A control on the title's line, after the title and the actions added before it. */
    public <C extends JComponent> C action(C component) {
        titleLine.add(component);
        return component;
    }

    /** Wraps {@code content} in a white bordered card that takes the remaining height. */
    public JPanel card(JComponent content) {
        return card(content, "grow, push");
    }

    /** Wraps {@code content} in a card added with explicit MigLayout constraints. */
    public JPanel card(JComponent content, String constraints) {
        JPanel card = new JPanel(new BorderLayout());
        card.setBackground(UITokens.surface());
        card.setBorder(BorderFactory.createLineBorder(UITokens.border()));
        card.add(content, BorderLayout.CENTER);
        add(card, constraints + ", wmin 0");
        return card;
    }

    /** Adds any component as a row between the header and the cards (a toolbar, a notice). */
    public <C extends JComponent> C row(C component) {
        add(component, "growx, wmin 0");
        return component;
    }

    /**
     * The title's line: the title first, then the actions at their preferred width. When all
     * fit, one line. When they do not, the title shrinks, down to {@link #TITLE_MIN}; when that is
     * not enough, the title keeps the first line and the actions wrap on the lines under it.
     */
    private static final class TitleLineLayout implements LayoutManager {
        private static final int TITLE_GAP = 16, GAP = 12, ROW_GAP = 4, TITLE_MIN = 120;

        @Override
        public void addLayoutComponent(String name, Component c) {
        }

        @Override
        public void removeLayoutComponent(Component c) {
        }

        @Override
        public Dimension preferredLayoutSize(Container parent) {
            Insets in = parent.getInsets();
            // what one line needs: the title, then the actions
            int width = 0, actions = 0;
            for (int i = 0; i < parent.getComponentCount(); i++) {
                Component c = parent.getComponent(i);
                if (!c.isVisible()) continue;
                if (i > 0) width += actions++ == 0 ? TITLE_GAP : GAP;
                width += c.getPreferredSize().width;
            }
            int room = parent.getWidth() > 0 ? parent.getWidth() - in.left - in.right : Integer.MAX_VALUE;
            return new Dimension(width + in.left + in.right, arrange(parent, room, false) + in.top + in.bottom);
        }

        @Override
        public Dimension minimumLayoutSize(Container parent) {
            return new Dimension(0, preferredLayoutSize(parent).height);
        }

        @Override
        public void layoutContainer(Container parent) {
            Insets in = parent.getInsets();
            arrange(parent, parent.getWidth() - in.left - in.right, true);
        }

        /** Places the pieces in {@code room} points when {@code apply}; returns the height they take. */
        private int arrange(Container parent, int room, boolean apply) {
            Insets in = parent.getInsets();
            Component title = parent.getComponentCount() > 0 ? parent.getComponent(0) : null;
            if (title == null) return 0;
            List<Component> actions = new ArrayList<Component>();
            int actionsWidth = 0, actionsHeight = 0;
            for (int i = 1; i < parent.getComponentCount(); i++) {
                Component c = parent.getComponent(i);
                if (!c.isVisible()) continue;
                Dimension d = c.getPreferredSize();
                actionsWidth += (actions.isEmpty() ? 0 : GAP) + d.width;
                actionsHeight = Math.max(actionsHeight, d.height);
                actions.add(c);
            }
            Dimension t = title.isVisible() ? title.getPreferredSize() : new Dimension(0, 0);
            int afterTitle = actions.isEmpty() ? 0 : TITLE_GAP + actionsWidth;
            if (t.width + afterTitle <= room || Math.min(t.width, TITLE_MIN) + afterTitle <= room) {
                // one line; the title takes what the actions leave
                int height = Math.max(t.height, actionsHeight);
                int titleWidth = Math.max(0, Math.min(t.width, room - afterTitle));
                if (apply) {
                    title.setBounds(in.left, in.top + (height - t.height) / 2, titleWidth, t.height);
                    int x = in.left + titleWidth + TITLE_GAP;
                    for (Component c : actions) {
                        Dimension d = c.getPreferredSize();
                        c.setBounds(x, in.top + (height - d.height) / 2, d.width, d.height);
                        x += d.width + GAP;
                    }
                }
                return height;
            }
            // the title's own line, then the actions, wrapping whole
            if (apply) title.setBounds(in.left, in.top, Math.max(0, Math.min(t.width, room)), t.height);
            int y = t.height + ROW_GAP, x = 0, rowHeight = 0;
            List<Component> row = new ArrayList<Component>();
            for (Component c : actions) {
                Dimension d = c.getPreferredSize();
                if (!row.isEmpty() && x + GAP + d.width > room) {
                    if (apply) place(row, in, y, rowHeight);
                    y += rowHeight + ROW_GAP;
                    row.clear();
                    x = 0;
                    rowHeight = 0;
                }
                x += (row.isEmpty() ? 0 : GAP) + d.width;
                rowHeight = Math.max(rowHeight, d.height);
                row.add(c);
            }
            if (apply) place(row, in, y, rowHeight);
            return y + rowHeight;
        }

        private static void place(List<Component> row, Insets in, int y, int rowHeight) {
            int x = in.left;
            for (Component c : row) {
                Dimension d = c.getPreferredSize();
                c.setBounds(x, in.top + y + (rowHeight - d.height) / 2, d.width, d.height);
                x += d.width + GAP;
            }
        }
    }
}

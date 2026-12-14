package io.xlogistx.gui;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.zoxweb.shared.util.GetDescription;
import org.zoxweb.shared.util.GetDisplayName;

import javax.swing.JToggleButton;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * {@link SideNavPanel} items as {@link ComponentRef}s: an enum item is keyed by the constant's
 * name, labelled by its display name and explained by its description; selecting by option
 * highlights without firing; a click fires the key; the hand-keyed item still works.
 */
public class SideNavPanelTest {

    @BeforeAll
    static void headless() {
        System.setProperty("java.awt.headless", "true");
    }

    enum Page implements GetDisplayName, GetDescription {
        SCAN("Scan", "Targets and ports"), HISTORY("Scan History", "Every report");

        final String dn, d;

        Page(String dn, String d) {
            this.dn = dn;
            this.d = d;
        }

        @Override public String getDisplayName() { return dn; }
        @Override public String getDescription() { return d; }
    }

    @Test
    void enumItemsAreKeyedLabelledAndExplainedByTheEnum() {
        SideNavPanel nav = new SideNavPanel();
        nav.section("scan", "Scan");
        ComponentRef<Page> ref = nav.item(Page.HISTORY, null);
        JToggleButton b = ref.getComponent();
        assertEquals("Scan History", b.getText());
        assertEquals("Every report", b.getToolTipText());
        assertSame(Page.HISTORY, ref.getSource());
        assertSame(ref, nav.ref("HISTORY"));
        assertEquals(1, nav.refs().size());
    }

    @Test
    void selectByOptionHighlightsWithoutFiring() {
        SideNavPanel nav = new SideNavPanel();
        nav.item(Page.SCAN, null);
        nav.item(Page.HISTORY, null);
        List<String> fired = new ArrayList<>();
        nav.onSelect(fired::add);
        nav.select(Page.HISTORY);
        assertEquals("HISTORY", nav.getSelected());
        assertTrue(fired.isEmpty(), "select never fires");
        nav.select((Object) "not an item");
        assertNull(nav.getSelected());
        nav.<Page>ref("SCAN").<JToggleButton>getComponent().doClick();
        assertEquals(java.util.Arrays.asList("SCAN"), fired);
        assertEquals("SCAN", nav.getSelected());
    }

    @Test
    void aShortColumnScrollsItsItemsAndKeepsTheFooter() {
        SideNavPanel nav = new SideNavPanel();
        for (int section = 0; section < 4; section++) {
            nav.section("s" + section, "Section " + section);
            for (int item = 0; item < 4; item++) nav.item("i" + section + "-" + item, null, "Item " + section + "-" + item);
        }
        javax.swing.JButton help = nav.footerAction(null, "Help", () -> { });
        nav.setSize(SideNavPanel.WIDTH, 300);
        layoutAll(nav);

        javax.swing.JScrollPane scroll = (javax.swing.JScrollPane) javax.swing.SwingUtilities
                .getAncestorOfClass(javax.swing.JScrollPane.class, nav.ref("i0-0").getComponent());
        assertNotNull(scroll, "the items are in a scroll pane");
        assertNull(javax.swing.SwingUtilities.getAncestorOfClass(javax.swing.JScrollPane.class, help), "the footer does not scroll");
        java.awt.Component list = scroll.getViewport().getView();
        assertTrue(list.getHeight() > scroll.getViewport().getHeight(), "the list is taller than the room it has");
        assertEquals(scroll.getViewport().getWidth(), list.getWidth(), "the list is as wide as the column: no sideways scroll");
        java.awt.Rectangle footer = javax.swing.SwingUtilities.convertRectangle(help.getParent(), help.getBounds(), nav);
        assertTrue(footer.y >= 0 && footer.y + footer.height <= 300, "the footer is inside the short column");

        // the last item is below the fold until it is selected
        JToggleButton last = nav.<Object>ref("i3-3").getComponent();
        java.awt.Rectangle view = scroll.getViewport().getViewRect();
        assertFalse(view.contains(last.getBounds()), "the last item starts out of view");
        last.scrollRectToVisible(new java.awt.Rectangle(0, 0, last.getWidth(), last.getHeight()));
        assertTrue(scroll.getViewport().getViewRect().contains(last.getBounds()), "it can be scrolled into view");

        // tall enough: nothing to scroll
        nav.setSize(SideNavPanel.WIDTH, 2000);
        layoutAll(nav);
        assertTrue(list.getHeight() <= scroll.getViewport().getHeight(), "a tall column shows every item");
    }

    @Test
    void theRightEdgeIsDraggedToResizeTheColumn() {
        SideNavPanel nav = new SideNavPanel();
        nav.item(Page.SCAN, null);
        javax.swing.JPanel host = new javax.swing.JPanel(new java.awt.BorderLayout());
        host.add(nav, java.awt.BorderLayout.WEST);
        host.add(new javax.swing.JPanel(), java.awt.BorderLayout.CENTER);
        host.setSize(1000, 400);
        layoutAll(host);
        assertEquals(SideNavPanel.WIDTH, nav.getWidth());

        List<Integer> heard = new ArrayList<>();
        nav.onWidthChange(heard::add);
        javax.swing.JComponent handle = nav.getResizeHandle();
        assertEquals(java.awt.Cursor.E_RESIZE_CURSOR, handle.getCursor().getType());
        assertEquals(nav.getWidth() - handle.getWidth() - 1, handle.getX(), "the handle is the column's right edge, inside its border line");

        // dragged 80 to the right: wider, the host follows, the listener hears it once, at the release
        mouse(handle, java.awt.event.MouseEvent.MOUSE_PRESSED, 500, 1);
        mouse(handle, java.awt.event.MouseEvent.MOUSE_DRAGGED, 540, 1);
        mouse(handle, java.awt.event.MouseEvent.MOUSE_DRAGGED, 580, 1);
        assertTrue(heard.isEmpty(), "nothing is reported during the drag");
        mouse(handle, java.awt.event.MouseEvent.MOUSE_RELEASED, 580, 1);
        layoutAll(host);
        assertEquals(SideNavPanel.WIDTH + 80, nav.getWidth());
        assertEquals(java.util.Arrays.asList(SideNavPanel.WIDTH + 80), heard);

        // the bounds hold
        mouse(handle, java.awt.event.MouseEvent.MOUSE_PRESSED, 500, 1);
        mouse(handle, java.awt.event.MouseEvent.MOUSE_DRAGGED, 5000, 1);
        assertEquals(SideNavPanel.MAX_WIDTH, nav.getColumnWidth());
        mouse(handle, java.awt.event.MouseEvent.MOUSE_DRAGGED, -5000, 1);
        assertEquals(SideNavPanel.MIN_WIDTH, nav.getColumnWidth());
        mouse(handle, java.awt.event.MouseEvent.MOUSE_RELEASED, -5000, 1);

        // a double click puts the usual width back
        heard.clear();
        mouse(handle, java.awt.event.MouseEvent.MOUSE_CLICKED, 0, 2);
        assertEquals(SideNavPanel.WIDTH, nav.getColumnWidth());
        assertEquals(java.util.Arrays.asList(SideNavPanel.WIDTH), heard);

        // set by the host (a remembered width): applied within the bounds, not reported back
        heard.clear();
        nav.setColumnWidth(300);
        assertEquals(300, nav.getColumnWidth());
        nav.setColumnWidth(10);
        assertEquals(SideNavPanel.MIN_WIDTH, nav.getColumnWidth());
        assertTrue(heard.isEmpty());
    }

    private static void mouse(java.awt.Component c, int id, int xOnScreen, int clicks) {
        java.awt.event.MouseEvent e = new java.awt.event.MouseEvent(c, id, System.currentTimeMillis(), 0,
                2, 10, xOnScreen, 10, clicks, false, java.awt.event.MouseEvent.BUTTON1);
        for (java.awt.event.MouseListener l : c.getMouseListeners()) {
            if (id == java.awt.event.MouseEvent.MOUSE_PRESSED) l.mousePressed(e);
            else if (id == java.awt.event.MouseEvent.MOUSE_RELEASED) l.mouseReleased(e);
            else if (id == java.awt.event.MouseEvent.MOUSE_CLICKED) l.mouseClicked(e);
        }
        if (id == java.awt.event.MouseEvent.MOUSE_DRAGGED)
            for (java.awt.event.MouseMotionListener l : c.getMouseMotionListeners()) l.mouseDragged(e);
    }

    private static void layoutAll(java.awt.Container c) {
        c.invalidate();
        c.doLayout();
        for (java.awt.Component child : c.getComponents())
            if (child instanceof java.awt.Container) layoutAll((java.awt.Container) child);
    }

    @Test
    void handKeyedItemStillWorks() {
        SideNavPanel nav = new SideNavPanel();
        JToggleButton b = nav.item("acl", null, "Access control");
        assertEquals("Access control", b.getText());
        assertNull(b.getToolTipText());
        assertNull(nav.ref("acl").getSource());
        nav.select("acl");
        assertEquals("acl", nav.getSelected());
    }
}

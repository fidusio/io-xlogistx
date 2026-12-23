package io.xlogistx.gui;

import com.formdev.flatlaf.FlatLightLaf;
import net.miginfocom.swing.MigLayout;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import javax.swing.JButton;
import javax.swing.JPanel;
import javax.swing.LookAndFeel;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import java.awt.Component;
import java.awt.Container;
import java.awt.Point;

import static org.junit.jupiter.api.Assertions.*;

/**
 * A page whose title is too long for the window (2026-12-20, a chat named by a long sentence):
 * the title gives way, cut with dots and whole in its tooltip, and the actions after it keep
 * their size and stay inside the page. Before, the title kept its width and the last action
 * (New chat on the conversation page) ran past the page's right edge and was cut.
 */
public class PagePanelLongTitleTest {

    private static LookAndFeel before;

    @BeforeAll
    static void flatLaf() throws Exception {
        System.setProperty("java.awt.headless", "true");
        before = UIManager.getLookAndFeel();
        SwingUtilities.invokeAndWait(FlatLightLaf::setup);
    }

    @AfterAll
    static void restore() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            try {
                UIManager.setLookAndFeel(before);
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        });
    }

    @Test
    void theActionsKeepTheirSizeWhenTheTitleIsTooLong() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            String title = "Review the TLS posture of every host of the lab network and say which certificates expire first";
            PagePanel page = new PagePanel(title, "provider · model · 12 messages");
            // the conversation page's shape: one panel of buttons as the action
            JPanel actions = new JPanel(new MigLayout("insets 0, gapx 8"));
            JButton allChats = new JButton("All chats");
            JButton edit = new JButton("Edit");
            JButton newChat = new JButton("New chat");
            actions.add(allChats);
            actions.add(edit);
            actions.add(newChat);
            page.action(actions);
            page.card(new JPanel());

            for (int width : new int[]{1300, 900, 620}) {
                page.setSize(width, 500);
                layout(page);
                for (JButton b : new JButton[]{allChats, edit, newChat}) {
                    assertEquals(b.getPreferredSize().width, b.getWidth(), b.getText() + " keeps its width at " + width);
                    Point p = SwingUtilities.convertPoint(b, 0, 0, page);
                    assertTrue(p.x + b.getWidth() <= width - 24, b.getText() + " is inside the page at " + width + ": ends at " + (p.x + b.getWidth()));
                }
            }
            assertEquals(title, page.getTitleLabel().getToolTipText(), "the whole title is the tooltip");
        });
    }

    private static void layout(Component c) {
        c.invalidate();
        if (c instanceof Container) {
            for (Component child : ((Container) c).getComponents()) child.invalidate();
        }
        c.doLayout();
        if (c instanceof Container) {
            for (Component child : ((Container) c).getComponents()) layout(child);
        }
    }
}

package io.xlogistx.gui;

import org.junit.jupiter.api.Test;

import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * {@link TokenSuggest} (2026-12-18): the piece at the caret is matched against the known values,
 * what is already in the field is not offered again, and a pick replaces the piece.
 */
public class TokenSuggestTest {

    private static final List<String> KNOWN = Arrays.asList("ann@example.org", "bob@example.org", "joann@example.org", "carl@test.net");

    @Test
    void thePieceAtTheCaretIsTheOneMatched() {
        assertArrayEquals(new int[]{0, 2}, TokenSuggest.pieceAt("an", 2));
        assertArrayEquals(new int[]{17, 19}, TokenSuggest.pieceAt("bob@example.org, an", 19));
        assertArrayEquals(new int[]{0, 3}, TokenSuggest.pieceAt("bob; ann@example.org", 1));
        assertArrayEquals(new int[]{5, 5}, TokenSuggest.pieceAt("bob, ", 5), "nothing typed after a separator");
        assertEquals(Arrays.asList("a", "b", "c"), TokenSuggest.pieces(" a, b;c "));
    }

    @Test
    void matchesStartWithTheTypedTextFirstAndSkipWhatIsThere() {
        assertEquals(Arrays.asList("ann@example.org", "joann@example.org"), TokenSuggest.matches(KNOWN, "AN", Arrays.asList("AN"), 8));
        assertEquals(Arrays.asList("joann@example.org"), TokenSuggest.matches(KNOWN, "ann", Arrays.asList("ann@example.org", "ann"), 8),
                "an address already in the field is not offered again");
        assertEquals(Arrays.asList(), TokenSuggest.matches(KNOWN, "", Arrays.asList(), 8), "nothing typed, nothing offered");
        assertEquals(Arrays.asList(), TokenSuggest.matches(KNOWN, "zed", Arrays.asList(), 8));
        assertEquals(2, TokenSuggest.matches(KNOWN, "example", Arrays.asList(), 2).size(), "at most the number asked for");
        assertEquals(Arrays.asList(), TokenSuggest.matches(null, "a", null, 8));
    }

    @Test
    void aPickReplacesThePieceInTheField() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            JTextField field = new JTextField();
            TokenSuggest suggest = TokenSuggest.install(field, () -> KNOWN);
            field.setText("bob@example.org, car");
            field.setCaretPosition(field.getText().length());
            assertEquals(Arrays.asList("carl@test.net"), suggest.offered());
            suggest.accept("carl@test.net");
            assertEquals("bob@example.org, carl@test.net, ", field.getText(), "ready for the next address");
            assertEquals(Arrays.asList(), suggest.offered());

            field.setText("an, bob@example.org");
            field.setCaretPosition(2);
            assertEquals(Arrays.asList("ann@example.org", "joann@example.org"), suggest.offered());
            suggest.accept("ann@example.org");
            assertEquals("ann@example.org, bob@example.org", field.getText(), "the rest of the field stands");
        });
    }
}

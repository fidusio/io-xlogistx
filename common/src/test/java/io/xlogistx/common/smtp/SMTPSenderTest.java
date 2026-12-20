package io.xlogistx.common.smtp;

import io.xlogistx.shared.data.SMTPConfig;
import jakarta.mail.BodyPart;
import jakarta.mail.Message;
import jakarta.mail.Part;
import jakarta.mail.internet.MimeMessage;
import jakarta.mail.internet.MimeMultipart;
import org.junit.jupiter.api.Test;
import org.zoxweb.server.util.GSONUtil;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Properties;

import static org.junit.jupiter.api.Assertions.*;

/**
 * What {@link SMTPSender} puts on the wire, checked without a mail server: the session
 * properties (how the connection is encrypted, the timeouts) and the composed mail (plain
 * text with no attachment, multipart/mixed with attachments).
 */
public class SMTPSenderTest {

    private static SMTPConfig config(int port) {
        return new SMTPConfig("smtp.example.org", port, "postmaster@example.org", "secret");
    }

    private static byte[] bytes(BodyPart part) throws Exception {
        ByteArrayOutputStream ret = new ByteArrayOutputStream();
        try (java.io.InputStream is = part.getInputStream()) {
            byte[] buffer = new byte[1024];
            int read;
            while ((read = is.read(buffer)) != -1)
                ret.write(buffer, 0, read);
        }
        return ret.toByteArray();
    }

    private static SMTPMessage message() {
        SMTPMessage ret = new SMTPMessage("Report", "The report is attached.");
        ret.addRecipient(EmailRecipient.Type.TO, "to@example.org");
        ret.addRecipient(EmailRecipient.Type.CC, "cc@example.org");
        return ret;
    }

    @Test
    public void port465IsImplicitTLS() {
        Properties props = SMTPSender.sessionProperties(config(465));
        assertEquals("true", props.get("mail.smtp.ssl.enable"));
        assertNull(props.get("mail.smtp.starttls.enable"));
        assertEquals("true", props.get("mail.smtp.auth"));
    }

    @Test
    public void anyOtherPortRequiresSTARTTLS() {
        for (int port : new int[]{587, 25, 2525}) {
            Properties props = SMTPSender.sessionProperties(config(port));
            assertNull(props.get("mail.smtp.ssl.enable"), "port " + port);
            assertEquals("true", props.get("mail.smtp.starttls.enable"), "port " + port);
            assertEquals("true", props.get("mail.smtp.starttls.required"), "port " + port);
        }
    }

    @Test
    public void timeoutsAreSet() {
        Properties props = SMTPSender.sessionProperties(config(587));
        assertEquals("" + SMTPSender.CONNECT_TIMEOUT_MILLIS, props.get("mail.smtp.connectiontimeout"));
        assertEquals("" + SMTPSender.IO_TIMEOUT_MILLIS, props.get("mail.smtp.timeout"));
        assertEquals("" + SMTPSender.IO_TIMEOUT_MILLIS, props.get("mail.smtp.writetimeout"));
    }

    @Test
    public void trustIsOnlySetWhenAsked() {
        assertNull(SMTPSender.sessionProperties(config(465)).get("mail.smtp.ssl.trust"));
        SMTPConfig trusted = config(465);
        trusted.setTrusted(true);
        assertEquals("smtp.example.org", SMTPSender.sessionProperties(trusted).get("mail.smtp.ssl.trust"));
    }

    @Test
    public void noAttachmentIsPlainText() throws Exception {
        MimeMessage mail = SMTPSender.toMimeMessage(null, config(465), message());
        assertTrue(mail.isMimeType("text/plain"), mail.getContentType());
        assertEquals("The report is attached.", mail.getContent());
        assertEquals("Report", mail.getSubject());
        assertEquals("postmaster@example.org", mail.getFrom()[0].toString());
        assertEquals("to@example.org", mail.getRecipients(Message.RecipientType.TO)[0].toString());
        assertEquals("cc@example.org", mail.getRecipients(Message.RecipientType.CC)[0].toString());
    }

    @Test
    public void fromOfTheMessageWinsOverTheLogin() throws Exception {
        SMTPMessage message = message();
        message.setFrom("reports@example.org");
        assertEquals("reports@example.org", SMTPSender.toMimeMessage(null, config(465), message).getFrom()[0].toString());
    }

    @Test
    public void attachmentsMakeAMultipartMail() throws Exception {
        byte[] pdf = "%PDF-1.7 not a real one".getBytes(StandardCharsets.US_ASCII);
        byte[] blob = {1, 2, 3, 4};
        SMTPMessage message = message();
        message.addAttachment("chat-report.pdf", pdf);
        message.addAttachment("raw.bin", blob);

        MimeMessage mail = SMTPSender.toMimeMessage(null, config(587), message);
        // through the wire form and back, as the recipient reads it
        ByteArrayOutputStream wire = new ByteArrayOutputStream();
        mail.writeTo(wire);
        MimeMessage read = new MimeMessage(null, new java.io.ByteArrayInputStream(wire.toByteArray()));

        assertTrue(read.isMimeType("multipart/mixed"), read.getContentType());
        MimeMultipart parts = (MimeMultipart) read.getContent();
        assertEquals(3, parts.getCount());

        BodyPart text = parts.getBodyPart(0);
        assertTrue(text.isMimeType("text/plain"));
        assertEquals("The report is attached.", text.getContent());

        BodyPart first = parts.getBodyPart(1);
        assertTrue(first.isMimeType("application/pdf"), first.getContentType());
        assertEquals("chat-report.pdf", first.getFileName());
        assertEquals(Part.ATTACHMENT, first.getDisposition());
        assertArrayEquals(pdf, bytes(first));

        BodyPart second = parts.getBodyPart(2);
        assertTrue(second.isMimeType("application/octet-stream"), second.getContentType());
        assertEquals("raw.bin", second.getFileName());
        assertArrayEquals(blob, bytes(second));
    }

    private static final String HTML = "<html><body style=\"font-family:Arial\"><h1>Review</h1>"
            + "<p style=\"margin:0\">The <b>report</b> is attached &amp; signed.</p><p style=\"margin:0\"><br></p>"
            + "<ul><li>one</li><li>two</li></ul>"
            + "<p style=\"margin:0\">See <a href=\"https://example.org/r\">the page</a>.</p></body></html>";
    private static final String HTML_AS_TEXT = "Review\nThe report is attached & signed.\n\n- one\n- two\nSee the page (https://example.org/r).";

    @Test
    public void htmlIsFoundByItsStart() {
        assertTrue(SMTPSender.isHTML(HTML));
        assertTrue(SMTPSender.isHTML("  \n<!DOCTYPE html><html></html>"));
        assertFalse(SMTPSender.isHTML("The report is attached."));
        assertFalse(SMTPSender.isHTML("a < b, see <html> later"));
        assertFalse(SMTPSender.isHTML(null));
    }

    @Test
    public void htmlBecomesReadableText() {
        assertEquals(HTML_AS_TEXT, SMTPSender.htmlToText(HTML));
        assertEquals("", SMTPSender.htmlToText(null));
    }

    @Test
    public void htmlWithNoAttachmentGoesInBothForms() throws Exception {
        SMTPMessage message = message();
        message.setContent(HTML);
        MimeMessage mail = SMTPSender.toMimeMessage(null, config(465), message);
        ByteArrayOutputStream wire = new ByteArrayOutputStream();
        mail.writeTo(wire);
        MimeMessage read = new MimeMessage(null, new java.io.ByteArrayInputStream(wire.toByteArray()));
        assertTrue(read.isMimeType("multipart/alternative"), read.getContentType());
        MimeMultipart forms = (MimeMultipart) read.getContent();
        assertEquals(2, forms.getCount());
        assertTrue(forms.getBodyPart(0).isMimeType("text/plain"));
        assertEquals(HTML_AS_TEXT, ((String) forms.getBodyPart(0).getContent()).replace("\r\n", "\n"));
        assertTrue(forms.getBodyPart(1).isMimeType("text/html"), forms.getBodyPart(1).getContentType());
        assertEquals(HTML, forms.getBodyPart(1).getContent());
    }

    @Test
    public void htmlWithAnAttachmentKeepsBothFormsFirst() throws Exception {
        SMTPMessage message = message();
        message.setContent(HTML);
        message.addAttachment("chat-report.pdf", new byte[]{1, 2, 3});
        MimeMessage mail = SMTPSender.toMimeMessage(null, config(587), message);
        ByteArrayOutputStream wire = new ByteArrayOutputStream();
        mail.writeTo(wire);
        MimeMessage read = new MimeMessage(null, new java.io.ByteArrayInputStream(wire.toByteArray()));
        assertTrue(read.isMimeType("multipart/mixed"), read.getContentType());
        MimeMultipart parts = (MimeMultipart) read.getContent();
        assertEquals(2, parts.getCount());
        assertTrue(parts.getBodyPart(0).isMimeType("multipart/alternative"), parts.getBodyPart(0).getContentType());
        MimeMultipart forms = (MimeMultipart) parts.getBodyPart(0).getContent();
        assertTrue(forms.getBodyPart(0).isMimeType("text/plain"));
        assertTrue(forms.getBodyPart(1).isMimeType("text/html"));
        assertEquals(HTML, forms.getBodyPart(1).getContent());
        assertEquals("chat-report.pdf", parts.getBodyPart(1).getFileName());
    }

    @Test
    public void attachmentTypeFollowsTheFileName() {
        assertEquals("application/pdf", SMTPSender.attachmentType("a.PDF"));
        assertEquals("image/png", SMTPSender.attachmentType("shot.png"));
        assertEquals("text/plain", SMTPSender.attachmentType("notes.txt"));
        assertEquals(SMTPSender.DEFAULT_ATTACHMENT_TYPE, SMTPSender.attachmentType("no-extension"));
        assertEquals(SMTPSender.DEFAULT_ATTACHMENT_TYPE, SMTPSender.attachmentType("odd.zzz"));
        assertEquals(SMTPSender.DEFAULT_ATTACHMENT_TYPE, SMTPSender.attachmentType(null));
    }

    @Test
    public void anAttachmentNeedsAFileName() {
        assertThrows(IllegalArgumentException.class, () -> message().addAttachment(" ", new byte[]{1}));
        assertEquals(0, message().getAttachments().length);
    }

    @Test
    public void attachmentsSurviveJSON() throws Exception {
        SMTPMessage message = message();
        message.addAttachment("chat-report.pdf", new byte[]{9, 8, 7});
        String json = GSONUtil.toJSON(message, false, false, true);
        SMTPMessage back = GSONUtil.fromJSON(json, SMTPMessage.class);
        assertEquals(1, back.getAttachments().length);
        assertEquals("chat-report.pdf", back.getAttachments()[0].getName());
        assertArrayEquals(new byte[]{9, 8, 7}, back.getAttachments()[0].getData());
    }
}

package io.xlogistx.common.smtp;


import io.xlogistx.shared.data.SMTPConfig;
import jakarta.activation.DataHandler;
import jakarta.mail.*;
import jakarta.mail.internet.InternetAddress;
import jakarta.mail.internet.MimeBodyPart;
import jakarta.mail.internet.MimeMessage;
import jakarta.mail.internet.MimeMultipart;
import jakarta.mail.util.ByteArrayDataSource;
import org.zoxweb.shared.data.DataContent;
import org.zoxweb.shared.http.HTTPMediaType;
import org.zoxweb.shared.util.SUS;

import java.util.LinkedHashSet;
import java.util.Properties;
import java.util.Set;


/**
 * Sends an {@link SMTPMessage} through the server an {@link SMTPConfig} describes.
 * <p>
 * The connection is always encrypted: port {@value #IMPLICIT_TLS_PORT} speaks TLS from the first
 * byte, every other port (587, 25, 2525 ...) starts plain and must upgrade with STARTTLS before
 * the login; a server that does not offer STARTTLS is refused. A message with attachments goes
 * out as {@code multipart/mixed}, its content as the first part; one without is plain text.
 * <p>
 * A content that is an HTML document ({@link #isHTML}: it starts with {@code <html} or
 * {@code <!doctype html}) is sent in two forms together, {@code multipart/alternative}: the
 * plain text made from it ({@link #htmlToText}) first, the HTML second, so a mail program that
 * shows no HTML still shows a readable message. Nothing on the message says which it is: the
 * sender finds out by itself.
 */
public class SMTPSender
{
    /** The port on which SMTP is wrapped in TLS from the first byte. */
    public static final int IMPLICIT_TLS_PORT = 465;
    /** Milliseconds allowed to open the connection. */
    public static final int CONNECT_TIMEOUT_MILLIS = 15_000;
    /** Milliseconds allowed for one read or one write on an open connection. */
    public static final int IO_TIMEOUT_MILLIS = 60_000;
    /** The type of an attachment whose file name says nothing known. */
    public static final String DEFAULT_ATTACHMENT_TYPE = HTTPMediaType.APPLICATION_OCTET_STREAM.getValue();

    private SMTPSender() {}

    /**
     * Send an email message
     * @param cfg the smtp server config user must use secure server config
     * @param smtpMessage to be send
     * @return STMPMessage with canonical ID set.
     * @throws MessagingException in case of failure
     */
    public static SMTPMessage sendEmail(SMTPConfig cfg,
                                        SMTPMessage smtpMessage)
            throws MessagingException
    {
        Session session = Session.getInstance(sessionProperties(cfg),
                new jakarta.mail.Authenticator() {
                    protected PasswordAuthentication getPasswordAuthentication() {
                        return new PasswordAuthentication(cfg.getUser(), cfg.getPassword());
                    }
                });

        MimeMessage message = toMimeMessage(session, cfg, smtpMessage);
        Transport.send(message);
        smtpMessage.setCanonicalID(message.getMessageID());

        return smtpMessage;
    }

    /**
     * The mail session properties for a server: its address, the login, the way the connection
     * is encrypted (by the port, see the class comment) and the timeouts.
     * @param cfg the smtp server config
     * @return the properties to open a session with
     */
    public static Properties sessionProperties(SMTPConfig cfg)
    {
        Properties props = new Properties();
        props.put("mail.smtp.host", cfg.getHost());
        props.put("mail.smtp.port", "" + cfg.getPort());
        if (cfg.getPort() == IMPLICIT_TLS_PORT) {
            props.put("mail.smtp.ssl.enable", "true");
        } else {
            props.put("mail.smtp.starttls.enable", "true");
            props.put("mail.smtp.starttls.required", "true");
        }
        props.put("mail.smtp.auth", "true");
        if (cfg.isTrusted())
            props.put("mail.smtp.ssl.trust", cfg.getHost());
        props.put("mail.smtp.connectiontimeout", "" + CONNECT_TIMEOUT_MILLIS);
        props.put("mail.smtp.timeout", "" + IO_TIMEOUT_MILLIS);
        props.put("mail.smtp.writetimeout", "" + IO_TIMEOUT_MILLIS);
        return props;
    }

    /**
     * Compose the mail to put on the wire, without sending it.
     * @param session the mail session, may be null to only build the message
     * @param cfg the smtp server config, its user is the sender when the message names none
     * @param smtpMessage the message to compose
     * @return the composed mail, plain text or multipart/mixed when it has attachments
     * @throws MessagingException if an address or a part is not valid
     */
    public static MimeMessage toMimeMessage(Session session, SMTPConfig cfg, SMTPMessage smtpMessage)
            throws MessagingException
    {
        MimeMessage message = new MimeMessage(session);
        String from = smtpMessage.getFrom();
        if(SUS.isEmpty(from))
            from = cfg.getUser();
        message.setFrom(new InternetAddress(from));


        setRecipients(EmailRecipient.Type.TO, message, smtpMessage.getTo());
        setRecipients(EmailRecipient.Type.CC, message, smtpMessage.getCC());
        setRecipients(EmailRecipient.Type.BCC, message, smtpMessage.getBCC());
        setRecipients(EmailRecipient.Type.REPLY_TO, message, smtpMessage.getReplyTo());

        message.setSubject(smtpMessage.getSubject(), "UTF-8");
        String content = smtpMessage.getContent() != null ? smtpMessage.getContent() : "";

        DataContent[] attachments = smtpMessage.getAttachments();
        boolean html = isHTML(content);
        if (attachments.length == 0) {
            if (html)
                message.setContent(alternative(content));
            else
                message.setText(content, "UTF-8");
        } else {
            MimeMultipart mixed = new MimeMultipart("mixed");
            MimeBodyPart text = new MimeBodyPart();
            if (html)
                text.setContent(alternative(content));
            else
                text.setText(content, "UTF-8");
            mixed.addBodyPart(text);
            for (DataContent attachment : attachments) {
                byte[] data = attachment.getData() != null ? attachment.getData() : new byte[0];
                MimeBodyPart part = new MimeBodyPart();
                part.setDataHandler(new DataHandler(new ByteArrayDataSource(data, attachmentType(attachment.getName()))));
                part.setFileName(attachment.getName());
                part.setDisposition(Part.ATTACHMENT);
                mixed.addBodyPart(part);
            }
            message.setContent(mixed);
        }
        message.saveChanges();
        return message;
    }

    /**
     * The two forms of an HTML content, the plain text first and the HTML last (a mail program
     * shows the last one it can).
     */
    private static MimeMultipart alternative(String html) throws MessagingException
    {
        MimeMultipart ret = new MimeMultipart("alternative");
        MimeBodyPart plain = new MimeBodyPart();
        plain.setText(htmlToText(html), "UTF-8");
        ret.addBodyPart(plain);
        MimeBodyPart rich = new MimeBodyPart();
        rich.setText(html, "UTF-8", "html");
        ret.addBodyPart(rich);
        return ret;
    }

    /**
     * Whether a message's content is an HTML document: it starts, after any white space, with
     * {@code <html} or {@code <!doctype html}, in any case.
     * @param content the message's content, may be null
     * @return true for an HTML document, false for plain text
     */
    public static boolean isHTML(String content)
    {
        if (content == null)
            return false;
        String start = content.trim();
        if (start.length() > 20)
            start = start.substring(0, 20);
        start = start.toLowerCase();
        return start.startsWith("<html") || start.startsWith("<!doctype html");
    }

    /**
     * The plain text of an HTML content, for the reader whose mail program shows no HTML: one
     * line per paragraph, heading, list item and line break, {@code - } before a list item, a
     * link as {@code text (address)}, every other tag dropped and the entities read back.
     * @param html the HTML, may be null
     * @return the text, never null
     */
    public static String htmlToText(String html)
    {
        if (html == null)
            return "";
        String s = html.replaceAll("(?is)<(head|style|script)\\b.*?</\\1\\s*>", "");
        s = s.replaceAll("\\s+", " ");
        // a link whose text is not its address keeps the address beside it
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("(?is)<a\\b[^>]*?href\\s*=\\s*\"([^\"]*)\"[^>]*>(.*?)</a\\s*>").matcher(s);
        StringBuffer linked = new StringBuffer();
        while (m.find()) {
            String address = m.group(1).trim();
            String text = m.group(2).replaceAll("(?s)<[^>]*>", "").trim();
            String shown = text.isEmpty() || text.equals(address) || ("mailto:" + text).equals(address)
                    ? (text.isEmpty() ? address : text) : text + " (" + address + ")";
            m.appendReplacement(linked, java.util.regex.Matcher.quoteReplacement(shown));
        }
        m.appendTail(linked);
        s = linked.toString();
        s = s.replaceAll("(?i)<li\\b[^>]*>", "- ");
        s = s.replaceAll("(?i)<br\\s*/?>|</(p|div|h[1-6]|li|tr)\\s*>", "\n");
        s = s.replaceAll("(?s)<[^>]*>", "");
        s = s.replace("&nbsp;", " ").replace("&lt;", "<").replace("&gt;", ">")
                .replace("&quot;", "\"").replace("&#39;", "'").replace("&amp;", "&");
        StringBuilder ret = new StringBuilder();
        for (String line : s.split("\n", -1))
            ret.append(line.trim()).append('\n');
        return ret.toString().replaceAll("\n{3,}", "\n\n").trim();
    }

    /**
     * The MIME type of an attachment, read from its file name's extension.
     * @param fileName the attachment's file name
     * @return the type, {@link #DEFAULT_ATTACHMENT_TYPE} when the extension is not a known one
     */
    public static String attachmentType(String fileName)
    {
        String name = SUS.trimOrNull(fileName);
        if (name == null || name.indexOf('.') == -1)
            return DEFAULT_ATTACHMENT_TYPE;
        HTTPMediaType type = HTTPMediaType.lookupByExtension(name);
        return type != null ? type.getValue() : DEFAULT_ATTACHMENT_TYPE;
    }

    private static void setRecipients(EmailRecipient.Type type, Message message, String ...recipients) throws MessagingException {
        Set<Address> replyTo = new LinkedHashSet<Address>();


        for(String recipient : recipients ) {
            switch (type) {
                case TO:
                    message.addRecipient(Message.RecipientType.TO, new InternetAddress(recipient));
                    break;
                case CC:
                    message.addRecipient(Message.RecipientType.CC, new InternetAddress(recipient));
                    break;
                case BCC:
                    message.addRecipient(Message.RecipientType.BCC, new InternetAddress(recipient));
                    break;
                case REPLY_TO:
                    replyTo.add(new InternetAddress(recipient));
                    break;
            }
        }
        if(replyTo.size() > 0)
            message.setReplyTo(replyTo.toArray(new InternetAddress[replyTo.size()]));
    }
}

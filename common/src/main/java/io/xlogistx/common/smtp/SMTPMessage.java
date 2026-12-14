package io.xlogistx.common.smtp;

import org.zoxweb.shared.data.CanonicalIDImpl;
import org.zoxweb.shared.data.DataContent;

import org.zoxweb.shared.filters.FilterType;
import org.zoxweb.shared.util.*;


public class SMTPMessage
        extends CanonicalIDImpl {

    public enum Param
            implements GetNVConfig {

        FROM(NVConfigManager.createNVConfig("from", "From", "From", true, true, false, false, String.class, FilterType.EMAIL)),
        TO(NVConfigManager.createNVConfig("to", "To destination", "To", true, true, NVStringList.class)),
        CC(NVConfigManager.createNVConfig("cc", "Carbon Copy", "Cc", true, true, NVStringList.class)),
        BCC(NVConfigManager.createNVConfig("bcc", "Blind Carbon Copy", "Bcc", true, true, NVStringList.class)),
        REPLY_TO(NVConfigManager.createNVConfig("reply_to", "Reply To", "Reply-To", true, true, NVStringList.class)),
        SUBJECT(NVConfigManager.createNVConfig("subject", "Subject", "Subject", true, true, String.class)),
        CONTENT(NVConfigManager.createNVConfig("content", "Message content", "Content", true, true, String.class)),
        // the files sent with the message: name = the file name the recipient sees, data = its bytes
        ATTACHMENTS(NVConfigManager.createNVConfigEntity("attachments", "Files sent with the message", "Attachments", false, true, DataContent[].class, NVConfigEntity.ArrayType.LIST)),
        ;
        private final NVConfig nvc;

        Param(NVConfig nvc) {
            this.nvc = nvc;
        }

        public NVConfig getNVConfig() {
            return nvc;
        }
    }


    public static final NVConfigEntity NVC_SMTP_MESSAGE = new NVConfigEntityPortable
            (
                    "smtp_message",
                    null,
                    "SMTPMessage",
                    true,
                    false,
                    false,
                    false,
                    SMTPMessage.class,
                    SUS.extractNVConfigs(Param.values()),
                    null,
                    false,
                    CanonicalIDImpl.NVC_CANONICAL_ID_IMPL
            );


    public SMTPMessage() {
        super(NVC_SMTP_MESSAGE);
    }

    public SMTPMessage(String subject, String message) {
        this();
        setSubject(subject);
        setContent(message);
    }


    public void setFrom(String from) {
        setValue(Param.FROM, from);
    }

    public String getFrom() {
        return lookupValue(Param.FROM);
    }

    public void setSubject(String subject) {
        setValue(Param.SUBJECT, subject);
    }

    public String getSubject() {
        return lookupValue(Param.SUBJECT);
    }


    public void setContent(String content) {
        setValue(Param.CONTENT, content);
    }

    public String getContent() {
        return lookupValue(Param.CONTENT);
    }


    public String[] getTo() {
        return ((NVStringList) lookup(Param.TO)).getValues();
    }

    public String[] getBCC() {
        return ((NVStringList) lookup(Param.BCC)).getValues();
    }

    public String[] getCC() {
        return ((NVStringList) lookup(Param.CC)).getValues();
    }


    public String[] getReplyTo() {
        return ((NVStringList) lookup(Param.REPLY_TO)).getValues();
    }


    public void addRecipients(EmailRecipient... recipients) {
        for (EmailRecipient recipient : recipients) {
            addRecipient(recipient.getRecipientType(), recipient.getEmail());
        }
    }

    public void addRecipient(EmailRecipient.Type type, String email) {
        if (type == null)
            type = EmailRecipient.Type.TO;
        email = FilterType.EMAIL.validate(email);
        NVStringList toAdd = null;
        switch (type) {

            case TO:
                toAdd = (NVStringList) lookup(Param.TO);
                break;
            case CC:
                toAdd = (NVStringList) lookup(Param.CC);
                break;
            case BCC:
                toAdd = (NVStringList) lookup(Param.BCC);
                break;
            case REPLY_TO:
                toAdd = (NVStringList) lookup(Param.REPLY_TO);
                break;
        }
        toAdd.getValue().add(email);
    }


    /**
     * The files sent with the message, in the order they were added.
     * @return the attachments, an empty array when there are none
     */
    public DataContent[] getAttachments() {
        ArrayValues<NVEntity> attachments = lookup(Param.ATTACHMENTS);
        NVEntity[] values = attachments.values();
        DataContent[] ret = new DataContent[values.length];
        for (int i = 0; i < values.length; i++)
            ret[i] = (DataContent) values[i];
        return ret;
    }

    /**
     * Attach a file to the message.
     * @param fileName the name the recipient sees, its extension tells the file's type
     * @param data the file's bytes
     * @return the attachment as added
     */
    public DataContent addAttachment(String fileName, byte[] data) {
        DataContent attachment = new DataContent();
        attachment.setName(fileName);
        attachment.setData(data);
        return addAttachment(attachment);
    }

    /**
     * Attach a file to the message.
     * @param attachment its name is the file name the recipient sees, its data the file's bytes
     * @return the attachment
     */
    public DataContent addAttachment(DataContent attachment) {
        SUS.checkIfNulls("Null attachment", attachment);
        if (SUS.isEmpty(attachment.getName()))
            throw new IllegalArgumentException("An attachment needs a file name");
        ArrayValues<NVEntity> attachments = lookup(Param.ATTACHMENTS);
        attachments.add(attachment);
        return attachment;
    }


}

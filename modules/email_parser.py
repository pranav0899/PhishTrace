from email import policy
from email.parser import BytesParser


def parse_email(file_bytes):
    """Read the raw bytes of a .eml file and return its contents as a dictionary."""

    # 1. Reject empty files
    if not file_bytes or not file_bytes.strip():
        raise ValueError("The file is empty.")

    # 2. Try to parse the email
    try:
        message = BytesParser(policy=policy.default).parsebytes(file_bytes)
    except Exception as error:
        raise ValueError(f"The file could not be parsed as an email: {error}")

    # 3. Reject files that don't look like emails at all
    if not any(message.get(h) for h in ("From", "To", "Subject", "Date")):
        raise ValueError("This file does not look like a valid email (no From, To, Subject or Date).")

    # 4. Walk through every part of the email
    body_text = ""
    body_html = ""
    attachments = []

    for part in message.walk():
        # Containers (multipart/...) hold other parts, so skip them
        if part.get_content_maintype() == "multipart":
            continue

        filename = part.get_filename()
        disposition = part.get_content_disposition()

        # Anything with a filename or marked "attachment" is an attachment
        if filename or disposition == "attachment":
            payload = part.get_payload(decode=True) or b""
            attachments.append({
                "filename": filename or "(no name)",
                "content_type": part.get_content_type(),
                "size": len(payload),
                "content": payload,   # kept in memory only, NEVER executed
            })
            continue

        # Otherwise it's a body part
        content_type = part.get_content_type()
        try:
            if content_type == "text/plain" and not body_text:
                body_text = part.get_content()
            elif content_type == "text/html" and not body_html:
                body_html = part.get_content()
        except Exception:
            pass   # a damaged part should not crash the whole parser

    # 5. Collect headers (a list, because some headers like Received repeat)
    headers = [(name, str(value)) for name, value in message.items()]
    received = [str(r) for r in message.get_all("Received", [])]

    return {
        "sender": str(message.get("From", "")),
        "receiver": str(message.get("To", "")),
        "subject": str(message.get("Subject", "")),
        "date": str(message.get("Date", "")),
        "reply_to": str(message.get("Reply-To", "")),
        "message_id": str(message.get("Message-ID", "")),
        "body_text": body_text,
        "body_html": body_html,
        "attachments": attachments,
        "headers": headers,
        "received": received,
    }
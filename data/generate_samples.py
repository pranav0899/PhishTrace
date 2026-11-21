"""Creates SAFE synthetic test emails for PhishTrace.

Every file is made-up test data. Nothing here is real malware: the "program"
is just the two letters MZ followed by a sentence of text.
"""
from email.message import EmailMessage
from pathlib import Path

OUT_FOLDER = Path(__file__).parent / "sample_emails"
OUT_FOLDER.mkdir(parents=True, exist_ok=True)


def save(message, filename):
    (OUT_FOLDER / filename).write_bytes(message.as_bytes())
    print("Created", filename)


# ---------------------------------------------------------------
# 1. A normal, harmless email with no attachments
# ---------------------------------------------------------------
normal = EmailMessage()
normal["From"] = "Priya Sharma <priya.sharma@example.com>"
normal["To"] = "pranav.test@example.com"
normal["Subject"] = "Notes from today's lecture"
normal["Date"] = "Tue, 17 Nov 2026 18:30:00 +0530"
normal["Message-ID"] = "<lecture-notes-001@example.com>"
normal["Authentication-Results"] = (
    "mx.example.com; spf=pass smtp.mailfrom=example.com; "
    "dkim=pass header.d=example.com; dmarc=pass header.from=example.com"
)
normal.set_content(
    "Hi Pranav,\n\n"
    "Here are my notes from today's lecture. Let me know if anything is unclear.\n\n"
    "Priya\n"
)
save(normal, "normal_email.eml")

# ---------------------------------------------------------------
# 2. An email with six different attachments
# ---------------------------------------------------------------
FAKE_PROGRAM = b"MZ" + b"This is NOT a real program. Harmless test data for PhishTrace.\n"
FAKE_ZIP = b"PK\x03\x04" + b"harmless test data"

with_attachments = EmailMessage()
with_attachments["From"] = "Accounts Team <accounts@invoices-example.example>"
with_attachments["To"] = "pranav.test@example.com"
with_attachments["Subject"] = "Documents for your review"
with_attachments["Date"] = "Wed, 18 Nov 2026 11:00:00 +0530"
with_attachments["Message-ID"] = "<attach-test-001@invoices-example.example>"
with_attachments.set_content("Please find the attached documents.\n")

with_attachments.add_attachment(
    FAKE_PROGRAM, maintype="application", subtype="octet-stream",
    filename="invoice.pdf.exe")
with_attachments.add_attachment(
    b"%PDF-1.4\n% harmless test file\n", maintype="application", subtype="pdf",
    filename="report.pdf")
with_attachments.add_attachment(
    FAKE_PROGRAM, maintype="image", subtype="jpeg",
    filename="photo.jpg")
with_attachments.add_attachment(
    FAKE_ZIP, maintype="application", subtype="octet-stream",
    filename="macro.docm")
with_attachments.add_attachment(
    b"Just some plain notes.\n", maintype="text", subtype="plain",
    filename="notes.txt")
with_attachments.add_attachment(
    FAKE_ZIP, maintype="application", subtype="octet-stream",
    filename="archive.zip")
save(with_attachments, "attachments_sample.eml")

print("Done. Files are in:", OUT_FOLDER)
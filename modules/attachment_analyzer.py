import hashlib
import mimetypes

# --- Lists used for checking file names ---------------------------------

# Programs and scripts that can run code when opened
HIGH_RISK_EXTENSIONS = {
    "exe", "scr", "bat", "cmd", "com", "pif", "msi", "dll", "cpl",
    "js", "jse", "vbs", "vbe", "wsf", "wsh", "ps1", "hta", "jar",
    "lnk", "reg", "xll",
}
# Disk images and similar containers that are often used to hide programs
MEDIUM_RISK_EXTENSIONS = {"iso", "img", "vhd", "chm", "apk", "one"}
# Office files that can contain macros
MACRO_EXTENSIONS = {"docm", "xlsm", "pptm", "dotm", "xlam"}
# Archives: contents cannot be inspected here
ARCHIVE_EXTENSIONS = {"zip", "rar", "7z", "gz", "tar", "tgz"}
# Web pages sent as attachments are sometimes fake login forms
WEB_EXTENSIONS = {"html", "htm", "xhtml", "shtml", "svg"}
# Harmless-looking endings that attackers put before the real one
DECOY_EXTENSIONS = {
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    "jpg", "jpeg", "png", "gif", "txt", "zip",
}
EXECUTABLE_EXTENSIONS = {"exe", "dll", "scr", "com", "cpl", "sys", "ocx"}

# --- File signatures (the first bytes of a file) -------------------------

SIGNATURES = [
    (b"MZ", "pe", "Windows executable (PE)"),
    (b"%PDF", "pdf", "PDF document"),
    (b"\x89PNG\r\n\x1a\n", "png", "PNG image"),
    (b"\xff\xd8\xff", "jpeg", "JPEG image"),
    (b"GIF87a", "gif", "GIF image"),
    (b"GIF89a", "gif", "GIF image"),
    (b"PK\x03\x04", "zip", "ZIP container (also DOCX/XLSX/PPTX/JAR)"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole", "Legacy Office file (OLE)"),
    (b"Rar!\x1a\x07", "rar", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7z", "7-Zip archive"),
    (b"\x1f\x8b", "gzip", "GZIP archive"),
    (b"\x7fELF", "elf", "Linux executable (ELF)"),
    (b"{\\rtf", "rtf", "RTF document"),
]

# Which signature kinds are acceptable for each extension
EXPECTED_KINDS = {
    "pdf": {"pdf"},
    "png": {"png"},
    "jpg": {"jpeg"},
    "jpeg": {"jpeg"},
    "gif": {"gif"},
    "zip": {"zip"},
    "docx": {"zip"}, "xlsx": {"zip"}, "pptx": {"zip"},
    "docm": {"zip"}, "xlsm": {"zip"}, "pptm": {"zip"},
    "jar": {"zip"}, "apk": {"zip"},
    "doc": {"ole", "rtf"}, "xls": {"ole"}, "ppt": {"ole"},
    "exe": {"pe"}, "dll": {"pe"}, "scr": {"pe"},
    "rar": {"rar"}, "7z": {"7z"}, "gz": {"gzip"},
    "rtf": {"rtf"},
}

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}


def calculate_sha256(file_bytes):
    """Return the SHA-256 fingerprint of some bytes as 64 hex characters."""
    return hashlib.sha256(file_bytes).hexdigest()


def detect_signature(file_bytes):
    """Look at the first bytes of a file. Returns (kind, description)."""
    for magic, kind, description in SIGNATURES:
        if file_bytes.startswith(magic):
            return kind, description
    return None, "Unknown or plain text"


def format_size(number_of_bytes):
    if number_of_bytes < 1024:
        return f"{number_of_bytes} B"
    if number_of_bytes < 1024 * 1024:
        return f"{number_of_bytes / 1024:.1f} KB"
    return f"{number_of_bytes / (1024 * 1024):.1f} MB"


def split_filename(filename):
    """'invoice.pdf.exe' -> ('invoice', ['pdf'], 'exe')"""
    parts = filename.lower().strip().split(".")
    if len(parts) < 2:
        return parts[0], [], ""
    return parts[0], parts[1:-1], parts[-1].strip()


def analyze_attachment(attachment):
    """Examine one attachment. The file is never saved, opened or executed."""
    filename = attachment.get("filename") or "(no name)"
    content = attachment.get("content") or b""
    declared_type = (attachment.get("content_type") or "").lower()

    findings = []

    def add(severity, indicator, detail):
        findings.append({
            "category": "Attachment",
            "item": filename,
            "severity": severity,
            "indicator": indicator,
            "detail": detail,
        })

    _, middle_extensions, extension = split_filename(filename)
    guessed_type = mimetypes.guess_type(filename)[0] or ""
    kind, kind_label = detect_signature(content)

    # 1. Dangerous file extensions
    if extension in HIGH_RISK_EXTENSIONS:
        add("high", "Risky file extension",
            f"'.{extension}' files can run code when opened.")
    elif extension in MEDIUM_RISK_EXTENSIONS:
        add("medium", "Potentially risky file extension",
            f"'.{extension}' files are sometimes used to deliver malicious programs.")
    elif extension in MACRO_EXTENSIONS:
        add("medium", "Macro-enabled Office file",
            f"'.{extension}' files can contain macros that run code.")
    elif extension in WEB_EXTENSIONS:
        add("medium", "Web page attachment",
            f"'.{extension}' attachments are sometimes used as fake login pages.")
    elif extension in ARCHIVE_EXTENSIONS:
        add("low", "Archive file",
            "The contents of an archive cannot be inspected here, "
            "so anything inside is unchecked.")

    # 2. Double extension, e.g. invoice.pdf.exe
    if (extension in HIGH_RISK_EXTENSIONS
            and any(e in DECOY_EXTENSIONS for e in middle_extensions)):
        add("high", "Double file extension",
            f"The name looks like a harmless '.{middle_extensions[-1]}' file "
            f"but really ends in '.{extension}'.")

    # 3. Hidden text-direction trick in the filename
    if "\u202e" in filename:
        add("high", "Right-to-left override in filename",
            "A hidden character can make the end of a file name display backwards, "
            "disguising the real extension.")

    # 4. Empty attachment
    if len(content) == 0:
        add("low", "Empty attachment", "The attachment contains no data.")
    else:
        # 5. Extension compared with real content
        if kind in ("pe", "elf") and extension not in EXECUTABLE_EXTENSIONS:
            add("high", "Executable content disguised as another file type",
                f"The name ends in '.{extension or '(none)'}' but the content starts like "
                f"a program ({kind_label}).")
        elif extension in EXPECTED_KINDS and kind and kind not in EXPECTED_KINDS[extension]:
            add("medium", "File extension does not match content",
                f"The name ends in '.{extension}' but the content looks like: {kind_label}.")
        elif extension in EXPECTED_KINDS and kind is None:
            add("info", "File signature not recognized",
                f"No known '.{extension}' signature was found. The file may be plain text, "
                "damaged, or a type this tool does not recognise. This is not proof of anything.")

    # 6. Declared MIME type compared with the type implied by the filename
    generic = ("", "application/octet-stream")
    if declared_type not in generic and guessed_type not in generic:
        if declared_type.split("/")[0] != guessed_type.split("/")[0]:
            add("low", "Declared type differs from file name",
                f"The email declares '{declared_type}' but the file name suggests '{guessed_type}'.")

    highest = "none"
    if findings:
        highest = max((f["severity"] for f in findings), key=lambda s: SEVERITY_ORDER[s])

    return {
        "filename": filename,
        "extension": extension or "(none)",
        "declared_type": declared_type or "(none)",
        "guessed_type": guessed_type or "(unknown)",
        "detected_type": kind_label,
        "size": len(content),
        "size_text": format_size(len(content)),
        "sha256": calculate_sha256(content),
        "highest_severity": highest,
        "findings": findings,
    }


def analyze_attachments(attachments):
    """Analyze every attachment in the email."""
    return [analyze_attachment(a) for a in attachments]
from modules.attachment_analyzer import (
    analyze_attachment, calculate_sha256, detect_signature, split_filename,
)


def attachment(filename, content, content_type="application/octet-stream"):
    return {"filename": filename, "content": content, "content_type": content_type}


def titles(result):
    return [f["indicator"] for f in result["findings"]]


def test_split_filename():
    assert split_filename("invoice.pdf.exe") == ("invoice", ["pdf"], "exe")
    assert split_filename("README") == ("readme", [], "")


def test_signature_detection():
    assert detect_signature(b"%PDF-1.4")[0] == "pdf"
    assert detect_signature(b"MZ....")[0] == "pe"
    assert detect_signature(b"PK\x03\x04...")[0] == "zip"
    assert detect_signature(b"just text")[0] is None


def test_double_extension_executable():
    result = analyze_attachment(attachment("invoice.pdf.exe", b"MZ fake test data"))
    assert "Risky file extension" in titles(result)
    assert "Double file extension" in titles(result)
    assert result["highest_severity"] == "high"


def test_executable_disguised_as_image():
    result = analyze_attachment(attachment("photo.jpg", b"MZ fake test data", "image/jpeg"))
    assert "Executable content disguised as another file type" in titles(result)


def test_extension_that_does_not_match_content():
    png = b"\x89PNG\r\n\x1a\n" + b"x" * 20
    result = analyze_attachment(attachment("report.pdf", png, "application/pdf"))
    assert "File extension does not match content" in titles(result)


def test_unrecognised_signature_is_info_only():
    result = analyze_attachment(attachment("invoice.exe", b"Hello world"))
    assert "File signature not recognized" in titles(result)
    info = [f for f in result["findings"] if f["indicator"] == "File signature not recognized"]
    assert info[0]["severity"] == "info"


def test_macro_and_archive_files():
    assert "Macro-enabled Office file" in titles(analyze_attachment(attachment("m.docm", b"PK\x03\x04x")))
    assert "Archive file" in titles(analyze_attachment(attachment("a.zip", b"PK\x03\x04x")))


def test_right_to_left_override_in_filename():
    result = analyze_attachment(attachment("invoice\u202efdp.exe", b"MZ fake"))
    assert "Right-to-left override in filename" in titles(result)


def test_empty_attachment():
    result = analyze_attachment(attachment("empty.txt", b"", "text/plain"))
    assert "Empty attachment" in titles(result)


def test_clean_files_have_no_findings():
    pdf = analyze_attachment(attachment("report.pdf", b"%PDF-1.4\n% test\n", "application/pdf"))
    txt = analyze_attachment(attachment("notes.txt", b"plain notes", "text/plain"))
    assert pdf["findings"] == []
    assert txt["findings"] == []
    assert txt["highest_severity"] == "none"


def test_attachment_hash_is_recorded():
    result = analyze_attachment(attachment("a.txt", b"hello world", "text/plain"))
    assert result["sha256"] == calculate_sha256(b"hello world")
    assert result["size"] == 11
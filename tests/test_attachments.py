import hashlib

import pytest

from phish_triage.attachments import check_attachment, extensions
from phish_triage.parser import Attachment


def flags(name, data=b"plain bytes"):
    info, _ = check_attachment(Attachment(name, "application/octet-stream", data))
    return set(info.flags)


def test_extensions():
    assert extensions("Invoice.PDF.exe") == ["pdf", "exe"]
    assert extensions("README") == []


def test_benign_pdf():
    assert flags("report.pdf", b"%PDF-1.4") == set()


@pytest.mark.parametrize("name", ["setup.exe", "payload.js", "run.vbs", "script.ps1", "doc.lnk"])
def test_executables(name):
    assert "attachment_executable" in flags(name)


def test_double_extension():
    assert flags("invoice.pdf.exe") == {"attachment_executable", "attachment_double_extension"}


def test_dots_in_a_normal_name_are_not_a_double_extension():
    assert flags("q3.final.pdf") == set()


@pytest.mark.parametrize("name", ["budget.xlsm", "letter.docm", "deck.pptm"])
def test_macro_office(name):
    assert flags(name) == {"attachment_macro"}


def test_disk_image_and_archive():
    assert flags("shipping_label.iso") == {"attachment_disk_image"}
    assert flags("photos.zip") == {"attachment_archive"}


def test_executable_content_with_a_harmless_name():
    assert flags("scan.pdf", b"MZ\x90\x00fake") == {"attachment_type_mismatch"}


def test_hash_and_size():
    data = b"hello attachment"
    info, findings = check_attachment(Attachment("a.txt", "text/plain", data))
    assert info.sha256 == hashlib.sha256(data).hexdigest()
    assert info.size == len(data)
    assert findings == []

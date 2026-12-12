"""Attachment checks: hashes, risky extensions and files that lie about their type."""

import hashlib
from dataclasses import dataclass, field

from .findings import Finding
from .parser import Attachment

# Things that run code when double-clicked on Windows, or disk images that
# are used to sneak those past filters.
EXECUTABLE_EXTENSIONS = {
    "exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe",
    "wsf", "hta", "ps1", "jar", "msi", "lnk", "dll", "cpl",
}
DISK_IMAGE_EXTENSIONS = {"iso", "img", "vhd", "vhdx"}
MACRO_EXTENSIONS = {"docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppsm"}
ARCHIVE_EXTENSIONS = {"zip", "rar", "7z", "gz", "tar", "cab"}
# Extensions people trust, used to spot "invoice.pdf.exe"
DECOY_EXTENSIONS = {"pdf", "doc", "docx", "xls", "xlsx", "txt", "jpg", "jpeg", "png", "csv", "rtf"}


@dataclass
class AttachmentInfo:
    filename: str
    content_type: str
    size: int
    sha256: str
    flags: list[str] = field(default_factory=list)


def extensions(filename: str) -> list[str]:
    """'Invoice.PDF.exe' -> ['pdf', 'exe'] (lowercase, without the base name)."""
    parts = filename.strip().strip(".").lower().split(".")
    return parts[1:] if len(parts) > 1 else []


def check_attachment(att: Attachment) -> tuple[AttachmentInfo, list[Finding]]:
    info = AttachmentInfo(
        filename=att.filename,
        content_type=att.content_type,
        size=len(att.data),
        sha256=hashlib.sha256(att.data).hexdigest(),
    )
    findings: list[Finding] = []

    def flag(rule: str, detail: str) -> None:
        info.flags.append(rule)
        findings.append(Finding(rule, "attachment", f"{att.filename}: {detail}"))

    exts = extensions(att.filename)
    last = exts[-1] if exts else ""

    if last in EXECUTABLE_EXTENSIONS:
        flag("attachment_executable", f".{last} files run code when opened")
    elif last in DISK_IMAGE_EXTENSIONS:
        flag("attachment_disk_image", f".{last} disk images are used to slip files past filters")
    elif last in MACRO_EXTENSIONS:
        flag("attachment_macro", f".{last} is a macro-enabled Office file")
    elif last in ARCHIVE_EXTENSIONS:
        flag("attachment_archive", f".{last} archive, contents not inspected")

    if len(exts) >= 2 and exts[-2] in DECOY_EXTENSIONS and last not in DECOY_EXTENSIONS:
        flag("attachment_double_extension", f"double extension .{exts[-2]}.{last} hides the real type")

    # Windows executables start with the bytes "MZ". If the name says
    # anything else, the file is lying about what it is.
    if att.data.startswith(b"MZ") and last not in EXECUTABLE_EXTENSIONS:
        flag("attachment_type_mismatch", "content is a Windows executable but the name says otherwise")
    return info, findings


def check_attachments(attachments: list[Attachment]) -> tuple[list[AttachmentInfo], list[Finding]]:
    infos: list[AttachmentInfo] = []
    findings: list[Finding] = []
    for att in attachments:
        info, found = check_attachment(att)
        infos.append(info)
        findings.extend(found)
    return infos, findings

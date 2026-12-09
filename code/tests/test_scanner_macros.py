"""Office macro inspection: MS-OVBA decompression, MS-CFB parsing and VBA heuristics.

Samples are generated programmatically: a minimal MS-CFB writer and an MS-OVBA compressor
build synthetic vbaProject.bin containers. No real malware is used.
"""

from __future__ import annotations

import io
import struct
import zipfile
from pathlib import Path

import pytest

from usb_analyzer.storage_scanner.analyzer import (
    CfbError,
    CompoundFile,
    OvbaError,
    decompress_ovba,
    extract_vba_modules,
)
from usb_analyzer.storage_scanner.scanner import scan_path
from usb_analyzer.storage_scanner.signatures import SignatureEngine

_END = 0xFFFFFFFE
_FREE = 0xFFFFFFFF
_NOSTREAM = 0xFFFFFFFF


# ----------------------------------------------------------------------------- builders


def ovba_compress(data: bytes) -> bytes:
    """Greedy MS-OVBA 2.4.1.3 compressor (test helper)."""
    out = bytearray(b"\x01")
    for cstart in range(0, len(data), 4096):
        chunk = data[cstart : cstart + 4096]
        body = bytearray()
        pos = 0
        while pos < len(chunk):
            flag_pos = len(body)
            body.append(0)
            flags = 0
            for bit in range(8):
                if pos >= len(chunk):
                    break
                best_len = best_off = 0
                if pos > 0:
                    bit_count = max((pos - 1).bit_length(), 4)
                    max_len = (0xFFFF >> bit_count) + 3
                    for cand in range(pos - 1, -1, -1):
                        length = 0
                        while length < max_len and pos + length < len(chunk) and chunk[cand + length] == chunk[pos + length]:
                            length += 1
                        if length > best_len:
                            best_len, best_off = length, pos - cand
                if best_len >= 3:
                    token = ((best_off - 1) << (16 - bit_count)) | (best_len - 3)
                    body += struct.pack("<H", token)
                    flags |= 1 << bit
                    pos += best_len
                else:
                    body.append(chunk[pos])
                    pos += 1
            body[flag_pos] = flags
        header = 0x8000 | 0x3000 | (len(body) + 2 - 3)
        out += struct.pack("<H", header) + body
    return bytes(out)


def build_cfb(tree: dict) -> bytes:
    """Minimal MS-CFB v3 writer: dict = storage, bytes = stream (< 4096 -> mini stream)."""
    ss = 512
    entries: list[dict] = []

    def add(name: str, node: object) -> int:
        idx = len(entries)
        is_storage = isinstance(node, dict)
        entries.append(
            {
                "name": name,
                "type": 5 if idx == 0 else (1 if is_storage else 2),
                "left": _NOSTREAM,
                "right": _NOSTREAM,
                "child": _NOSTREAM,
                "data": None if is_storage else node,
                "start": _END,
                "size": 0,
            }
        )
        if is_storage:
            kids = [add(k, v) for k, v in node.items()]  # type: ignore[union-attr]
            if kids:
                entries[idx]["child"] = kids[0]
                for a, b in zip(kids, kids[1:], strict=False):
                    entries[a]["right"] = b
        return idx

    add("Root Entry", tree)
    mini = bytearray()
    minifat: list[int] = []
    big: list[dict] = []
    for e in entries:
        if e["type"] != 2:
            continue
        d = e["data"]
        e["size"] = len(d)
        if not d:
            continue
        if len(d) < 4096:
            start = len(mini) // 64
            n = (len(d) + 63) // 64
            e["start"] = start
            minifat += [start + i + 1 for i in range(n - 1)] + [_END]
            mini += d + b"\x00" * (n * 64 - len(d))
        else:
            big.append(e)

    def nsec(n: int) -> int:
        return (n + ss - 1) // ss

    dir_raw = bytearray()
    n_dir = nsec(128 * len(entries))
    n_minifat = nsec(4 * len(minifat)) if minifat else 0
    n_mini = nsec(len(mini)) if mini else 0
    n_big = [nsec(len(e["data"])) for e in big]
    content = n_dir + n_minifat + n_mini + sum(n_big)
    n_fat = 1
    while n_fat * (ss // 4) < content + n_fat:
        n_fat += 1
    fat: list[int] = [0xFFFFFFFD] * n_fat
    sid = n_fat

    def chain(count: int) -> int:
        nonlocal sid
        if count == 0:
            return _END
        first = sid
        for i in range(count):
            fat.append(sid + 1 if i < count - 1 else _END)
            sid += 1
        return first

    first_dir = chain(n_dir)
    first_minifat = chain(n_minifat)
    first_mini = chain(n_mini)
    for e, n in zip(big, n_big, strict=True):
        e["start"] = chain(n)
    entries[0]["start"] = first_mini
    entries[0]["size"] = len(mini)
    fat += [_FREE] * (n_fat * (ss // 4) - len(fat))

    for e in entries:
        name = e["name"].encode("utf-16-le") + b"\x00\x00"
        raw = name.ljust(64, b"\x00") + struct.pack("<HBB", len(name), e["type"], 1)
        raw += struct.pack("<III", e["left"], e["right"], e["child"]) + b"\x00" * 16 + b"\x00" * 4 + b"\x00" * 16
        raw += struct.pack("<IQ", e["start"], e["size"])
        dir_raw += raw
    dir_raw = dir_raw.ljust(n_dir * ss, b"\x00")

    header = bytearray(512)
    header[0:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into("<HHHHH", header, 0x18, 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<IIIIIIIII", header, 0x28, 0, n_fat, first_dir, 0, 4096, first_minifat, n_minifat, _END, 0)
    difat = list(range(n_fat)) + [_FREE] * (109 - n_fat)
    struct.pack_into("<109I", header, 0x4C, *difat)

    body = bytearray()
    body += struct.pack(f"<{len(fat)}I", *fat)
    body += dir_raw
    if minifat:
        mf = minifat + [_FREE] * (n_minifat * (ss // 4) - len(minifat))
        body += struct.pack(f"<{len(mf)}I", *mf)
    body += bytes(mini).ljust(n_mini * ss, b"\x00")
    for e, n in zip(big, n_big, strict=True):
        body += e["data"].ljust(n * ss, b"\x00")
    return bytes(header) + bytes(body)


def _rec(rec_id: int, data: bytes) -> bytes:
    return struct.pack("<HI", rec_id, len(data)) + data


def build_vba_project(modules: dict[str, str], *, wrap_storage: str | None = None) -> bytes:
    """vbaProject.bin-style OLE container with a compressed dir stream and module streams."""
    d = bytearray()
    d += _rec(0x0001, struct.pack("<I", 1))
    d += _rec(0x0002, struct.pack("<I", 0x409))
    d += _rec(0x0003, struct.pack("<H", 1252))
    d += _rec(0x0004, b"VBAProject")
    d += struct.pack("<HI", 0x0009, 4) + struct.pack("<IH", 1, 0)  # PROJECTVERSION (6 data bytes)
    d += _rec(0x000F, struct.pack("<H", len(modules)))
    d += _rec(0x0013, struct.pack("<H", 0xFFFF))
    vba: dict[str, bytes] = {}
    for name in modules:
        d += _rec(0x0019, name.encode("cp1252"))
        d += _rec(0x001A, name.encode("cp1252"))
        d += _rec(0x0032, name.encode("utf-16-le"))
        d += _rec(0x0031, struct.pack("<I", 0))
        d += _rec(0x0021, b"")
        d += _rec(0x002B, b"")
    d += _rec(0x0010, b"")
    vba["dir"] = ovba_compress(bytes(d))
    vba["_VBA_PROJECT"] = b"\xcc\x61\xff\xff\x00\x00\x00"
    for name, source in modules.items():
        vba[name] = ovba_compress(source.encode("cp1252"))
    project_storage: dict = {"VBA": vba, "PROJECT": b'ID="{00000000-0000-0000-0000-000000000000}"\r\n'}
    tree = {wrap_storage: project_storage} if wrap_storage else project_storage
    if wrap_storage:
        tree["WordDocument"] = b"\x00" * 5000  # regular-sector stream
    return build_cfb(tree)


_MALICIOUS_LIKE_SOURCE = (
    'Attribute VB_Name = "Module1"\r\n'
    "Sub AutoOpen()\r\n"
    '    Dim r\r\n'
    '    r = Shell("cmd.exe /c echo harmless-test-marker", 0)\r\n'
    "End Sub\r\n"
)


def _docm_with(project: bytes, part: str = "word/vbaProject.bin") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("word/document.xml", "<w:document/>")
        zf.writestr(part, project)
    return buf.getvalue()


# ----------------------------------------------------------------------------- tests


def test_ovba_decompress_matches_ms_ovba_spec_example() -> None:
    # [MS-OVBA] 3.2.3 worked example.
    compressed = bytes.fromhex(
        "012FB000236161616263646582660070616768696A01380861"
        "6B6C00306D6E6F70067102700410727374757610777879" "7A003C"
    )
    assert decompress_ovba(compressed) == b"#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa"


@pytest.mark.parametrize("payload", [b"", b"a", b"abcabcabcabc" * 50, bytes(range(256)) * 40])
def test_ovba_round_trip(payload: bytes) -> None:
    assert decompress_ovba(ovba_compress(payload)) == payload


def test_ovba_rejects_malformed_and_oversized_input() -> None:
    with pytest.raises(OvbaError, match="signature byte"):
        decompress_ovba(b"\x02\x00\x00")  # wrong signature byte
    with pytest.raises(OvbaError, match="invalid chunk signature"):
        decompress_ovba(b"\x01\xff\x0f" + b"\x00" * 10)  # bad chunk signature bits
    with pytest.raises(OvbaError, match="before chunk start"):
        decompress_ovba(b"\x01\x05\xb0\x01\x00\x10")  # copy token before any literal
    with pytest.raises(OvbaError, match="exceeds limit"):
        decompress_ovba(ovba_compress(b"A" * 20000), max_output=4096)


def test_cfb_rejects_loops_and_garbage() -> None:
    with pytest.raises(CfbError, match="not an OLE compound file"):
        CompoundFile(b"not an ole file" * 100)
    data = bytearray(build_vba_project({"Module1": "Sub Foo()\r\nEnd Sub\r\n"}))
    # Make the directory chain point at itself (sector loop).
    first_dir = struct.unpack_from("<I", data, 0x30)[0]
    struct.pack_into("<I", data, 512 + first_dir * 4, first_dir)
    with pytest.raises(CfbError, match="sector chain loop"):
        CompoundFile(bytes(data))


def test_extract_vba_modules_from_vba_project_and_legacy_doc() -> None:
    project = build_vba_project({"Module1": _MALICIOUS_LIKE_SOURCE, "ThisDocument": "Sub Helper()\r\nEnd Sub\r\n"})
    result = extract_vba_modules(project)
    assert result["vba_present"] is True
    names = {m["name"] for m in result["modules"]}
    assert names == {"Module1", "ThisDocument"}
    src = next(m["source"] for m in result["modules"] if m["name"] == "Module1")
    assert "Sub AutoOpen()" in src and "Shell(" in src

    legacy = build_vba_project({"Module1": _MALICIOUS_LIKE_SOURCE}, wrap_storage="Macros")
    legacy_result = extract_vba_modules(legacy)
    assert legacy_result["vba_present"] is True
    assert "AutoOpen" in legacy_result["modules"][0]["source"]


def test_docm_autoopen_shell_macro_is_flagged_with_decoded_evidence(tmp_path: Path) -> None:
    (tmp_path / "invoice.docm").write_bytes(_docm_with(build_vba_project({"Module1": _MALICIOUS_LIKE_SOURCE})))
    res = scan_path(tmp_path, signature_engine=SignatureEngine())
    finding = res.files[0]

    assert "office_macro_present" in finding.flags
    assert "office_macro_autoexec_suspicious_call" in finding.flags
    assert "yara:Macro_AutoExec_Suspicious_Call" in finding.flags
    assert finding.classification == "suspicious"  # heuristic: never confirmed_malicious
    assert finding.is_threat is True
    macros = finding.metadata["office_macros"]
    assert macros[0]["module"] == "Module1"
    assert "AutoOpen" in macros[0]["auto_exec"]
    assert any("Shell(" in line for line in macros[0]["evidence"])
    vba_match = next(m for m in finding.yara_matches if m["rule"] == "Macro_AutoExec_Suspicious_Call")
    assert vba_match["vba_module"] == "Module1"
    assert vba_match["archive_member"].endswith("word/vbaProject.bin")
    assert finding.coverage["complete"] is True


def test_xlsm_benign_macro_without_autoexec_is_not_suspicious(tmp_path: Path) -> None:
    source = 'Attribute VB_Name = "Module1"\r\nFunction AddTwo(x)\r\n    AddTwo = x + 2\r\nEnd Function\r\n'
    (tmp_path / "budget.xlsm").write_bytes(_docm_with(build_vba_project({"Module1": source}), part="xl/vbaProject.bin"))
    finding = scan_path(tmp_path, signature_engine=SignatureEngine()).files[0]
    assert "office_macro_present" in finding.flags
    assert not any(f.startswith("office_macro_autoexec") for f in finding.flags)
    assert finding.classification == "untrusted"
    assert finding.metadata["office_macros"][0]["auto_exec"] == []


def test_legacy_doc_ole_macro_is_inspected(tmp_path: Path) -> None:
    (tmp_path / "old.doc").write_bytes(build_vba_project({"Module1": _MALICIOUS_LIKE_SOURCE}, wrap_storage="Macros"))
    finding = scan_path(tmp_path, signature_engine=SignatureEngine()).files[0]
    assert "office_macro_autoexec_suspicious_call" in finding.flags
    assert finding.classification == "suspicious"


def test_unparsable_vba_project_is_never_clean(tmp_path: Path) -> None:
    (tmp_path / "broken.docm").write_bytes(_docm_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 600))
    finding = scan_path(tmp_path, signature_engine=SignatureEngine()).files[0]
    assert "office_macro_container_unparsed" in finding.flags
    assert finding.coverage["complete"] is False
    assert any("VBA project could not be parsed" in note for note in finding.scan_notes)
    assert finding.classification not in ("clean", "excluded")

#!/usr/bin/env python3
"""Add `<uses-permission android:name="android.permission.INTERNET"/>` to a
*binary* AndroidManifest.xml (AXML).

The gadget's listen socket needs the INTERNET permission; an app without it dies
with "Unable to create socket: Operation not permitted". We patch the binary
manifest directly so the caller can keep `apktool d -r` (which never recompiles
resources and so leaves the manifest as binary AXML).

Approach: parse the chunks, append the two missing pool strings
("uses-permission", "android.permission.INTERNET"), reuse the existing "name"
string and android-namespace URI, then splice a START_TAG/END_TAG pair for the
permission in just before the first <application> (or <activity>) tag. Existing
string indices are preserved because we only append.

Usage: inject_internet.py <AndroidManifest.xml>   (edits in place; no-op if present)
"""
import struct
import sys

RES_XML_TYPE = 0x0003
RES_STRING_POOL_TYPE = 0x0001
RES_XML_START_ELEMENT = 0x0102
RES_XML_END_ELEMENT = 0x0103

UTF8_FLAG = 1 << 8
PERM = "android.permission.INTERNET"
ANDROID_URI = "http://schemas.android.com/apk/res/android"


def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def u32(b, o): return struct.unpack_from("<I", b, o)[0]


# --------------------------------------------------------------- string pool
def parse_pool(buf, off):
    """Return (strings, flags, styleCount, chunk_size)."""
    typ = u16(buf, off)
    assert typ == RES_STRING_POOL_TYPE, f"expected string pool at {off}, got {typ:#x}"
    size = u32(buf, off + 4)
    string_count = u32(buf, off + 8)
    style_count = u32(buf, off + 12)
    flags = u32(buf, off + 16)
    strings_start = u32(buf, off + 20)
    is_utf8 = bool(flags & UTF8_FLAG)
    offsets_base = off + 28
    strings = []
    for i in range(string_count):
        so = u32(buf, offsets_base + 4 * i)
        p = off + strings_start + so
        if is_utf8:
            n_chars, p = _utf8_len(buf, p)
            n_bytes, p = _utf8_len(buf, p)
            strings.append(buf[p:p + n_bytes].decode("utf-8"))
        else:
            n, p = _utf16_len(buf, p)
            strings.append(buf[p:p + 2 * n].decode("utf-16-le"))
    return strings, flags, style_count, size, is_utf8


def _utf8_len(buf, p):
    v = buf[p]; p += 1
    if v & 0x80:
        v = ((v & 0x7F) << 8) | buf[p]; p += 1
    return v, p


def _utf16_len(buf, p):
    v = u16(buf, p); p += 2
    if v & 0x8000:
        v = ((v & 0x7FFF) << 16) | u16(buf, p); p += 2
    return v, p


def _enc_utf8_len(n):
    if n > 0x7F:
        return bytes([(n >> 8) | 0x80, n & 0xFF])
    return bytes([n])


def _enc_utf16_len(n):
    if n > 0x7FFF:
        hi = (n >> 16) | 0x8000
        return struct.pack("<HH", hi, n & 0xFFFF)
    return struct.pack("<H", n)


def build_pool(strings, flags, style_count, is_utf8, original_style_region):
    """Rebuild a string-pool chunk from `strings` (styles preserved verbatim)."""
    # string data
    data = bytearray()
    offsets = []
    for s in strings:
        offsets.append(len(data))
        if is_utf8:
            raw = s.encode("utf-8")
            data += _enc_utf8_len(len(s))      # char count
            data += _enc_utf8_len(len(raw))    # byte count
            data += raw
            data += b"\x00"
        else:
            raw = s.encode("utf-16-le")
            data += _enc_utf16_len(len(s))
            data += raw
            data += b"\x00\x00"
    while len(data) % 4:
        data += b"\x00"

    header_size = 28
    off_arr = b"".join(struct.pack("<I", o) for o in offsets)
    style_off_arr = b""  # styles preserved only when style_count==0 (asserted)
    strings_start = header_size + len(off_arr) + len(style_off_arr)
    styles_start = 0
    body = off_arr + style_off_arr + bytes(data)
    size = header_size + len(body)
    chunk = struct.pack("<HHIIIIII",
                        RES_STRING_POOL_TYPE, header_size, size,
                        len(strings), style_count, flags,
                        strings_start, styles_start)
    return chunk + body


# --------------------------------------------------------------- element chunks
def start_tag(line, ns_uri_idx, name_idx, attrs):
    """attrs: list of (ns_idx, name_idx, rawvalue_idx, datatype, data)."""
    n = len(attrs)
    body = struct.pack("<II", 0xFFFFFFFF, name_idx)          # ns, name
    body += struct.pack("<HHHHHH", 0x14, 0x14, n, 0, 0, 0)   # attr layout + counts
    for a_ns, a_name, a_raw, a_type, a_data in attrs:
        body += struct.pack("<IIIHBBI", a_ns, a_name, a_raw,
                            0x08, 0x00, a_type, a_data)
    header = struct.pack("<HHIII", RES_XML_START_ELEMENT, 16,
                         16 + len(body), line, 0xFFFFFFFF)
    return header + body


def end_tag(line, name_idx):
    body = struct.pack("<II", 0xFFFFFFFF, name_idx)
    header = struct.pack("<HHIII", RES_XML_END_ELEMENT, 16,
                         16 + len(body), line, 0xFFFFFFFF)
    return header + body


# --------------------------------------------------------------- main
def main():
    path = sys.argv[1]
    buf = bytearray(open(path, "rb").read())

    assert u16(buf, 0) == RES_XML_TYPE, "not a binary AXML manifest"
    total = u32(buf, 4)

    pool_off = u16(buf, 2)  # headerSize of root == 8; pool immediately follows
    pool_off = 8
    strings, flags, style_count, pool_size, is_utf8 = parse_pool(buf, pool_off)
    if style_count != 0:
        raise SystemExit("[internet] manifest string pool uses styles; unsupported")

    if PERM in strings:
        print("[internet] INTERNET permission already present; skipping")
        return

    # indices we can reuse
    def find(s):
        return strings.index(s) if s in strings else None

    name_idx = find("name")
    android_idx = find(ANDROID_URI)
    if name_idx is None or android_idx is None:
        raise SystemExit("[internet] manifest lacks expected 'name'/android-ns strings")

    # append the two new strings
    up_idx = len(strings); strings.append("uses-permission")
    perm_idx = len(strings); strings.append(PERM)

    new_pool = build_pool(strings, flags, style_count, is_utf8, None)

    # locate the insertion point: first <application> or <activity> START_TAG.
    app_idx = find("application")
    act_idx = find("activity")
    targets = {i for i in (app_idx, act_idx) if i is not None}

    # walk chunks after the (old) string pool to find that element's file offset.
    old_pool_end = pool_off + pool_size
    insert_pos = None
    p = old_pool_end
    while p < total:
        ctype = u16(buf, p)
        csize = u32(buf, p + 4)
        if ctype == RES_XML_START_ELEMENT:
            nm = u32(buf, p + 16 + 4)  # name index sits after ns
            if nm in targets:
                insert_pos = p
                break
        p += csize
    if insert_pos is None:
        raise SystemExit("[internet] could not find <application>/<activity> to anchor")

    # build the permission element (line number cosmetic)
    perm_attr = (android_idx, name_idx, perm_idx, 0x03, perm_idx)  # TYPE_STRING
    frag = start_tag(1, android_idx, up_idx, [perm_attr]) + end_tag(1, up_idx)

    # reassemble: [root hdr][new pool][chunks up to insert][frag][rest]
    head = buf[:pool_off]
    tail = buf[old_pool_end:]
    new = bytearray(head) + new_pool + tail
    # splice fragment: its offset shifted by pool size delta
    delta = len(new_pool) - pool_size
    ins = insert_pos + delta
    new = new[:ins] + frag + new[ins:]

    # fix root chunk total size
    struct.pack_into("<I", new, 4, len(new))
    open(path, "wb").write(new)
    print(f"[internet] added INTERNET permission (+{len(frag)} bytes)")


if __name__ == "__main__":
    main()

# Reapply Gemini Desktop proxy patches after an update replaces app-*.
#
# Window traffic: the asar blacklist rejects --proxy-server. One string in that
# list is renamed so the switch is allowed. The exe ELECTRONASAR hash is updated
# to match.
#
# Native login (libcurl inside gemini_native.node): with no system proxy the
# request sets CURLOPT_NOPROXY to "*" and never sets CURLOPT_PROXY, so the
# transfer goes direct and times out. That "*" call is intercepted. When the
# process command line has --proxy-server=, the stub sets CURLOPT_PROXY to that
# value (scheme included) and replaces "*" with localhost,127.0.0.1.
# Nothing is hardcoded.
#
# Does not enable Clash TUN, Windows system proxy, or persistent HTTP_PROXY.
# Does not edit shortcuts, autostart, or *.bak-before-proxy.

import argparse
import ctypes
import hashlib
import json
import os
import struct
import sys
from pathlib import Path

NEEDLE = "--proxy-server="
BLACKLIST_OLD = b'browser-subprocess-path","proxy-server","proxy-pac-url"'
BLACKLIST_NEW = b'browser-subprocess-path","proxy-servex","proxy-pac-url"'
BLOCK_SIZE = 4194304


class Asm:
    def __init__(self):
        self.buf = bytearray()
        self.labels = {}
        self.fixups = []

    def here(self):
        return len(self.buf)

    def label(self, name):
        if name in self.labels:
            raise SystemExit(f"duplicate label {name}")
        self.labels[name] = len(self.buf)

    def raw(self, data):
        self.buf += data

    def u8(self, label):
        at = len(self.buf)
        self.buf += b"\x00"
        self.fixups.append((at, "rel8", label))

    def u32(self, label):
        at = len(self.buf)
        self.buf += b"\x00\x00\x00\x00"
        self.fixups.append((at, "rel32", label))

    def rip(self, target):
        at = len(self.buf)
        self.buf += b"\x00\x00\x00\x00"
        kind = "rip_label" if isinstance(target, str) else "rip"
        self.fixups.append((at, kind, target))

    def rip_tail(self, target, tail):
        """RIP-relative disp32 followed by `tail` immediate bytes."""
        at = len(self.buf)
        self.buf += b"\x00\x00\x00\x00"
        self.fixups.append((at, "rip_tail", (target, tail)))

    def finish(self, base_rva):
        for at, kind, target in self.fixups:
            if kind == "rel8":
                rel = self.labels[target] - (at + 1)
                if not -128 <= rel <= 127:
                    raise SystemExit(f"rel8 {target} out of range ({rel})")
                self.buf[at] = rel & 0xFF
            elif kind == "rel32":
                rel = self.labels[target] - (at + 4)
                self.buf[at : at + 4] = struct.pack("<i", rel)
            elif kind == "rip":
                rel = target - (base_rva + at + 4)
                self.buf[at : at + 4] = struct.pack("<i", rel)
            elif kind == "rip_tail":
                target_rva, tail = target
                rel = target_rva - (base_rva + at + 4 + tail)
                self.buf[at : at + 4] = struct.pack("<i", rel)
            elif kind == "rip_label":
                rel = self.labels[target] - (at + 4)
                self.buf[at : at + 4] = struct.pack("<i", rel)
            elif kind == "rel32_abs":
                rel = target - (base_rva + at + 4)
                self.buf[at : at + 4] = struct.pack("<i", rel)
            else:
                raise SystemExit(kind)
        return bytes(self.buf)

    def rel32_abs(self, rva):
        at = len(self.buf)
        self.buf += b"\x00\x00\x00\x00"
        self.fixups.append((at, "rel32_abs", rva))


PROXY_OPT = 0x2714  # CURLOPT_PROXY
NOPROXY_OPT = 0x27C1  # CURLOPT_NOPROXY
BUF_CAP = 96  # ASCII bytes, not counting the state byte
SETOPT_MOV = b"\x44\x89\xC2\x4D\x89\xC8"  # mov edx, r8d; mov r8, r9
STUB_SIG = b"\x41\x81\xF8\xC1\x27\x00\x00"  # cmp r8d, CURLOPT_NOPROXY
CURL_PATTERN = b"\x41\xB8\x14\x27\x00\x00\xE8"
NOPROXY_PATTERN = b"\x41\xB8\xC1\x27\x00\x00\xE8"
BYPASS_TEXT = b"localhost,127.0.0.1\x00"
APPLY_SIG = b"\x50\x51\x52\x41\x50\x41\x51\x48\x83\xEC\x20"


def build_stub(base_rva, original_rva, buf_rva, apply_rva, needle_rva):
    """On CURLOPT_NOPROXY == "*", jump to apply_rva instead of the wrapper.

    The hooked call passes the curl object in rcx, the easy handle in rdx, the
    option in r8d and the value in r9. Only r8d == CURLOPT_NOPROXY and a value
    whose first two bytes are '*' and NUL reach the scanner. A command-line
    --proxy-server= value is cached at buf_rva. With no switch, r9 is left
    alone. .text is not writable, so the cache is not in the cave. The actual
    curl_easy_setopt(CURLOPT_PROXY) lives at apply_rva because this cave is full.
    The UTF-16 switch needle lives at needle_rva (google_i slack), because the
    malloc_h cave is only 316 bytes.
    """
    a = Asm()
    # State 0: not scanned yet. 1: hand the cached URL to apply. Failed scans keep 0.
    a.raw(b"\x41\x81\xF8")
    a.raw(struct.pack("<I", NOPROXY_OPT))
    a.raw(b"\x0F\x85")
    a.u32("pass")
    a.raw(b"\x4D\x85\xC9")  # test r9, r9
    a.raw(b"\x0F\x84")
    a.u32("pass")
    a.raw(b"\x66\x41\x83\x39\x2A")  # cmp word ptr [r9], '*'  (also requires a NUL)
    a.raw(b"\x0F\x85")
    a.u32("pass")
    a.raw(b"\x80\x3D")  # cmp byte ptr [rip+buf], 1
    a.rip_tail(buf_rva, 1)
    a.raw(b"\x01")
    a.raw(b"\x0F\x84")
    a.u32("use")
    # State stays 0 until a usable switch is cached. Failed scans rescan on the
    # next call instead of storing a separate failure state (saves 13 bytes).

    a.label("build")
    a.raw(b"\x51\x52\x41\x50\x41\x51\x56")  # rcx rdx r8 r9 rsi
    a.raw(b"\x65\x48\x8B\x04\x25\x60\x00\x00\x00")  # mov rax, gs:[0x60]
    a.raw(b"\x48\x8B\x40\x20")  # ProcessParameters
    a.raw(b"\x0F\xB7\x48\x70")  # command-line length in bytes
    a.raw(b"\x48\xD1\xE9")
    a.raw(b"\x48\x8B\x70\x78")  # buffer
    a.raw(b"\x4C\x8D\x1C\x4E")  # lea r11, [rsi+rcx*2]
    a.raw(b"\x4C\x8D\x15")  # lea r10, [rip+needle]
    a.rip(needle_rva)

    a.label("scan")
    a.raw(b"\x48\x8D\x46\x1E")  # 15 wchars
    a.raw(b"\x49\x3B\xC3")  # cmp rax, r11
    a.raw(b"\x0F\x87")
    a.u32("fallback")
    a.raw(b"\xB9\x0F\x00\x00\x00")
    a.raw(b"\x4D\x89\xD0")  # mov r8, r10
    a.raw(b"\x49\x89\xF1")  # mov r9, rsi
    a.label("cmpw")
    a.raw(b"\x41\x0F\xB7\x00")
    a.raw(b"\x66\x41\x3B\x01")
    a.raw(b"\x75")
    a.u8("next")
    a.raw(b"\x49\x83\xC0\x02")
    a.raw(b"\x49\x83\xC1\x02")
    a.raw(b"\xFF\xC9")
    a.raw(b"\x75")
    a.u8("cmpw")
    a.raw(b"\xEB")
    a.u8("found")
    a.label("next")
    a.raw(b"\x48\x83\xC6\x02")
    a.raw(b"\xEB")
    a.u8("scan")

    a.label("found")
    a.raw(b"\x4D\x39\xD9")  # cmp r9, r11
    a.raw(b"\x0F\x83")
    a.u32("fallback")
    a.raw(b"\x66\x41\x83\x39\x22")  # leading quote
    a.raw(b"\x75")
    a.u8("value")
    a.raw(b"\x49\x83\xC1\x02")
    a.label("value")
    a.raw(b"\x4D\x89\xCA")  # mov r10, r9
    a.label("vend")
    a.raw(b"\x4D\x39\xD9")
    a.raw(b"\x73")
    a.u8("vend_done")
    a.raw(b"\x41\x0F\xB7\x01")
    a.raw(b"\x83\xF8\x20")
    a.raw(b"\x74")
    a.u8("vend_done")
    a.raw(b"\x83\xF8\x22")
    a.raw(b"\x74")
    a.u8("vend_done")
    a.raw(b"\x83\xF8\x09")
    a.raw(b"\x74")
    a.u8("vend_done")
    a.raw(b"\x49\x83\xC1\x02")
    a.raw(b"\xEB")
    a.u8("vend")

    a.label("vend_done")
    a.raw(b"\x4C\x89\xC9")  # mov rcx, r9
    a.raw(b"\x4C\x29\xD1")  # sub rcx, r10
    a.raw(b"\x48\x83\xF9\x02")
    a.raw(b"\x0F\x82")
    a.u32("fallback")
    a.raw(b"\x48\xD1\xE9")  # wchar count
    a.raw(b"\x48\x83\xF9")
    a.raw(bytes([BUF_CAP - 1]))
    a.raw(b"\x0F\x87")
    a.u32("fallback")
    a.raw(b"\x4C\x89\xD6")  # mov rsi, r10
    a.raw(b"\x4C\x8D\x15")  # lea r10, [rip+buf+1]
    a.rip(buf_rva + 1)
    a.label("copy")
    a.raw(b"\x0F\xB7\x06")
    a.raw(b"\x83\xF8\x7F")  # ASCII only
    a.raw(b"\x0F\x83")
    a.u32("fallback")
    a.raw(b"\x41\x88\x02")
    a.raw(b"\x48\x83\xC6\x02")
    a.raw(b"\x49\x83\xC2\x01")
    a.raw(b"\x48\xFF\xC9")
    a.raw(b"\x75")
    a.u8("copy")
    a.raw(b"\x41\xC6\x02\x00")
    a.raw(b"\xC6\x05")  # mov byte ptr [rip+buf], 1
    a.rip_tail(buf_rva, 1)
    a.raw(b"\x01")
    a.raw(b"\x5E\x41\x59\x41\x58\x5A\x59")
    a.raw(b"\xE9")
    a.u32("use")

    a.label("fallback")
    a.raw(b"\x5E\x41\x59\x41\x58\x5A\x59")

    a.label("pass")
    a.raw(b"\xE9")
    a.rel32_abs(original_rva)
    a.label("use")
    a.raw(b"\xE9")
    a.rel32_abs(apply_rva)

    code = a.finish(base_rva)
    if not code.startswith(STUB_SIG):
        raise SystemExit("stub encode failed")
    meta = {
        "pass": a.labels["pass"],
        "use": a.labels["use"],
    }
    return code, meta


def build_apply(base_rva, pass_rva, buf_rva, setopt_rva, bypass_rva):
    """curl_easy_setopt(handle, CURLOPT_PROXY, cached URL), then r9 = bypass.

    Entered with the original wrapper arguments. rdx is the easy handle. The
    stack is back to the caller's alignment on the way to pass_rva, which jumps
    to the real wrapper. The bypass string is an existing literal in the image.
    """
    a = Asm()
    a.raw(b"\x50\x51\x52\x41\x50\x41\x51")  # rax rcx rdx r8 r9; 5 pushes align
    a.raw(b"\x48\x83\xEC\x20")
    a.raw(b"\x48\x8B\x4C\x24\x30")  # saved rdx, the easy handle
    a.raw(b"\xBA")
    a.raw(struct.pack("<I", PROXY_OPT))
    a.raw(b"\x4C\x8D\x05")  # lea r8, [rip+buf+1]
    a.rip(buf_rva + 1)
    a.raw(b"\xE8")
    a.rel32_abs(setopt_rva)
    a.raw(b"\x48\x83\xC4\x20")
    a.raw(b"\x41\x59\x41\x58\x5A\x59\x58")  # r9 r8 rdx rcx rax
    a.raw(b"\x4C\x8D\x0D")  # lea r9, [rip+bypass]
    a.rip(bypass_rva)
    a.raw(b"\xE9")
    a.rel32_abs(pass_rva)
    code = a.finish(base_rva)
    if not code.startswith(APPLY_SIG):
        raise SystemExit("apply encode failed")
    call_at = code.find(b"\xE8")
    if call_at < 0:
        raise SystemExit("apply is missing the setopt call")
    return code, {"setopt_call": call_at}


def parse_pe(data):
    if data[:2] != b"MZ":
        raise SystemExit("not a PE file")
    e = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e : e + 4] != b"PE\x00\x00":
        raise SystemExit("not a PE file")
    num = struct.unpack_from("<H", data, e + 6)[0]
    opt_size = struct.unpack_from("<H", data, e + 20)[0]
    magic = struct.unpack_from("<H", data, e + 24)[0]
    if magic != 0x20B:
        raise SystemExit(f"expected PE32+ ({magic:#x})")
    section_align = struct.unpack_from("<I", data, e + 24 + 32)[0]
    sections = []
    off = e + 24 + opt_size
    for i in range(num):
        o = off + i * 40
        name = data[o : o + 8].split(b"\x00", 1)[0].decode("ascii", "replace")
        vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", data, o + 8)
        chars = struct.unpack_from("<I", data, o + 36)[0]
        sections.append(
            {
                "name": name,
                "vsize": vsize,
                "va": va,
                "rawsize": rawsize,
                "rawptr": rawptr,
                "chars": chars,
                "header_off": o,
            }
        )
    return {
        "e": e,
        "sections": sections,
        "opt_size": opt_size,
        "section_align": section_align,
    }


def rva_to_off(pe, rva):
    for s in pe["sections"]:
        span = max(s["vsize"], s["rawsize"])
        if s["va"] <= rva < s["va"] + span:
            delta = rva - s["va"]
            if delta >= s["rawsize"]:
                return None
            return s["rawptr"] + delta
    return None


def find_imports(data, pe):
    e = pe["e"]
    # PE32+ data directory starts at optional+112. Import is index 1.
    imp_rva = struct.unpack_from("<I", data, e + 24 + 112 + 8)[0]
    off = rva_to_off(pe, imp_rva)
    found = {}
    while True:
        ilt, _time, _fwd, name_rva, iat = struct.unpack_from("<IIIII", data, off)
        if name_rva == 0 and iat == 0:
            break
        name_off = rva_to_off(pe, name_rva)
        dll = data[name_off : data.find(b"\x00", name_off)].decode()
        slot = iat
        desc = rva_to_off(pe, ilt or iat)
        idx = 0
        while True:
            thunk = struct.unpack_from("<Q", data, desc)[0]
            if thunk == 0:
                break
            if not (thunk & (1 << 63)):
                hint_off = rva_to_off(pe, thunk & 0x7FFFFFFF)
                fname = data[hint_off + 2 : data.find(b"\x00", hint_off + 2)].decode()
                found[(dll.lower(), fname)] = slot
            desc += 8
            slot += 8
            idx += 1
        off += 20
    return found


def find_text(pe):
    for s in pe["sections"]:
        if s["name"] == ".text":
            return s
    raise SystemExit(".text not found")


def file_rva(text, file_off):
    return text["va"] + (file_off - text["rawptr"])


def writable_cache(pe):
    """Zero-filled bytes past .data VirtualSize, still inside its last page."""
    data = next((s for s in pe["sections"] if s["name"] == ".data"), None)
    if data is None:
        raise SystemExit(".data not found")
    if not (data["chars"] & 0x80000000):
        raise SystemExit(".data is not writable")
    nxt = min(s["va"] for s in pe["sections"] if s["va"] > data["va"])
    page = pe["section_align"]
    commit_end = (data["va"] + data["vsize"] + page - 1) & ~(page - 1)
    limit = min(commit_end, nxt)
    buf = (data["va"] + data["vsize"] + 0x14) & ~15
    if buf + 1 + BUF_CAP > limit:
        raise SystemExit(
            f"no writable padding for the proxy cache ({buf:#x}..{limit:#x})"
        )
    return buf


def find_curl_call(data, text):
    blob = data[text["rawptr"] : text["rawptr"] + text["rawsize"]]
    hits = []
    idx = 0
    while True:
        at = blob.find(CURL_PATTERN, idx)
        if at < 0:
            break
        hits.append(text["rawptr"] + at + 6)
        idx = at + 1
    if len(hits) != 1:
        raise SystemExit(f"expected 1 CURLOPT_PROXY call, found {len(hits)}")
    return hits[0]


def assert_setopt_wrapper(data, pe, rva):
    off = rva_to_off(pe, rva)
    if off is None:
        raise SystemExit(f"setopt wrapper {rva:#x} is not in the file")
    window = data[off : off + 0x80]
    if SETOPT_MOV not in window:
        raise SystemExit(
            f"{rva:#x} does not pass r8d/r9 through to curl_easy_setopt"
        )


def find_star_noproxy(data, pe, text):
    """The CURLOPT_NOPROXY call whose value is the literal "*"."""
    blob = data[text["rawptr"] : text["rawptr"] + text["rawsize"]]
    hits = []
    idx = 0
    while True:
        at = blob.find(NOPROXY_PATTERN, idx)
        if at < 0:
            break
        window_at = max(0, at - 24)
        window = blob[window_at:at]
        lea_at = window.rfind(b"\x4C\x8D\x0D")
        if lea_at >= 0 and lea_at + 7 <= len(window):
            disp = struct.unpack_from("<i", window, lea_at + 3)[0]
            lea_rva = text["va"] + window_at + lea_at
            str_off = rva_to_off(pe, lea_rva + 7 + disp)
            if str_off is not None and data[str_off : str_off + 2] == b"*\x00":
                hits.append(text["rawptr"] + at + 6)
        idx = at + 1
    if len(hits) != 1:
        raise SystemExit(f"expected 1 CURLOPT_NOPROXY \"*\" call, found {len(hits)}")
    return hits[0]


def find_bypass(data, pe):
    needle = BYPASS_TEXT
    hits = []
    start = 0
    while True:
        at = data.find(needle, start)
        if at < 0:
            break
        for sec in pe["sections"]:
            if sec["rawptr"] <= at < sec["rawptr"] + sec["rawsize"]:
                hits.append(sec["va"] + (at - sec["rawptr"]))
                break
        start = at + 1
    if len(hits) != 1:
        raise SystemExit(f"expected 1 bypass literal, found {list(map(hex, hits))}")
    return hits[0]


def find_setopt(data, pe, wrapper_rva):
    off = rva_to_off(pe, wrapper_rva)
    window = data[off : off + 0x80]
    at = window.find(SETOPT_MOV)
    if at < 0 or window[at + len(SETOPT_MOV)] != 0xE8:
        raise SystemExit(f"curl_easy_setopt call not found in {wrapper_rva:#x}")
    rel = struct.unpack_from("<i", window, at + len(SETOPT_MOV) + 1)[0]
    call_rva = wrapper_rva + at + len(SETOPT_MOV)
    return call_rva + 5 + rel


def find_stub_cave(data, pe, text, noproxy_off):
    """Executable padding in malloc_h for the hook stub (316 bytes available)."""
    sec = next((s for s in pe["sections"] if s["name"] == "malloc_h"), None)
    if sec is None:
        raise SystemExit("malloc_h not found")
    if not (sec["chars"] & 0x20000000):
        raise SystemExit("malloc_h is not executable")
    nxt = min(s["va"] for s in pe["sections"] if s["va"] > sec["va"])
    if sec["va"] + sec["rawsize"] > nxt:
        raise SystemExit("malloc_h raw size overlaps the next section")
    call_rva = file_rva(text, noproxy_off)
    disp = struct.unpack_from("<i", data, noproxy_off + 1)[0]
    target = call_rva + 5 + disp
    if sec["va"] <= target < sec["va"] + sec["rawsize"]:
        off = sec["rawptr"] + (target - sec["va"])
        if bytes(data[off : off + len(STUB_SIG)]) == STUB_SIG:
            return target, off, sec
    start = sec["va"] + sec["vsize"]
    off = sec["rawptr"] + (start - sec["va"])
    end = sec["rawptr"] + sec["rawsize"]
    if end - off < 316 or any(b != 0xCC for b in data[off:end]):
        raise SystemExit(f"malloc_h slack is unusable ({start:#x})")
    return start, off, sec


def find_apply_cave(data, pe):
    """Executable padding in google_i for apply + UTF-16 needle."""
    sec = next((s for s in pe["sections"] if s["name"] == "google_i"), None)
    if sec is None:
        raise SystemExit("google_i not found")
    if not (sec["chars"] & 0x20000000):
        raise SystemExit("google_i is not executable")
    nxt = min(s["va"] for s in pe["sections"] if s["va"] > sec["va"])
    if sec["va"] + sec["rawsize"] > nxt:
        raise SystemExit("google_i raw size overlaps the next section")
    raw = data[sec["rawptr"] : sec["rawptr"] + sec["rawsize"]]
    at = raw.find(APPLY_SIG)
    if at >= 0:
        return sec["va"] + at, sec["rawptr"] + at, sec
    start = (sec["va"] + sec["vsize"] + 15) & ~15
    off = sec["rawptr"] + (start - sec["va"])
    end = sec["rawptr"] + sec["rawsize"]
    if end - off < 120 or any(b != 0xCC for b in data[off:end]):
        raise SystemExit(f"google_i slack is unusable ({start:#x})")
    return start, off, sec


def assert_no_function(data, pe, start, end):
    pdata = next(s for s in pe["sections"] if s["name"] == ".pdata")
    blob = data[pdata["rawptr"] : pdata["rawptr"] + pdata["rawsize"]]
    for i in range(0, len(blob) - 11, 12):
        begin, finish, _unwind = struct.unpack_from("<III", blob, i)
        if begin < end and finish > start:
            raise SystemExit(
                f"apply cave {start:#x} overlaps function {begin:#x}-{finish:#x}"
            )


def patch_node(path, dry):
    data = bytearray(Path(path).read_bytes())
    original_len = len(data)
    pe = parse_pe(data)
    imports = find_imports(data, pe)
    winhttp = imports.get(("winhttp.dll", "WinHttpGetIEProxyConfigForCurrentUser"))
    if winhttp is None:
        raise SystemExit(f"missing WinHttpGetIEProxyConfigForCurrentUser in {path}")
    text = find_text(pe)
    curl_off = find_curl_call(data, text)
    noproxy_off = find_star_noproxy(data, pe, text)
    curl_rva = file_rva(text, curl_off)
    original = curl_rva + 5 + struct.unpack_from("<i", data, curl_off + 1)[0]
    assert_setopt_wrapper(data, pe, original)
    setopt_rva = find_setopt(data, pe, original)
    buf_rva = writable_cache(pe)
    bypass_rva = find_bypass(data, pe)
    stub_rva, stub_off, malloc = find_stub_cave(data, pe, text, noproxy_off)
    apply_rva, apply_off, gi = find_apply_cave(data, pe)
    _probe, meta = build_stub(stub_rva, original, buf_rva, 0, 0)
    pass_rva = stub_rva + meta["pass"]
    apply, apply_meta = build_apply(apply_rva, pass_rva, buf_rva, setopt_rva, bypass_rva)
    needle_rva = (apply_rva + len(apply) + 1) & ~1
    needle = NEEDLE.encode("utf-16le")
    stub, meta = build_stub(stub_rva, original, buf_rva, apply_rva, needle_rva)
    if len(stub) != len(_probe):
        raise SystemExit("stub layout changed between builds")
    stub_end = stub_off + len(stub)
    malloc_end = malloc["rawptr"] + malloc["rawsize"]
    if stub_end > malloc_end:
        raise SystemExit(
            f"stub is {len(stub)} bytes, malloc_h slack only has {malloc_end - stub_off}"
        )
    needle_off = gi["rawptr"] + (needle_rva - gi["va"])
    needle_end = needle_off + len(needle)
    gi_end = gi["rawptr"] + gi["rawsize"]
    if needle_off < apply_off + len(apply) or needle_end > gi_end:
        raise SystemExit(
            f"apply {len(apply)} + needle {len(needle)} do not fit google_i slack"
        )
    assert_no_function(data, pe, stub_rva, stub_rva + len(stub))
    assert_no_function(data, pe, apply_rva, needle_rva + len(needle))
    prefix_before = bytes(data[text["rawptr"] : text["rawptr"] + text["rawsize"]])
    print(
        f"node {path}\n"
        f"  setopt wrapper {original:#x} curl_easy_setopt {setopt_rva:#x}\n"
        f"  noproxy \"*\" call file {noproxy_off:#x}\n"
        f"  stub file {stub_off:#x} rva {stub_rva:#x} {len(stub)} bytes (malloc_h)\n"
        f"  apply file {apply_off:#x} rva {apply_rva:#x} {len(apply)} bytes (google_i)\n"
        f"  needle rva {needle_rva:#x} {len(needle)} bytes (google_i)\n"
        f"  bypass rva {bypass_rva:#x}\n"
        f"  cache rva {buf_rva:#x} (writable .data padding)\n"
        f"  malloc_h VirtualSize {malloc['vsize']:#x} -> {malloc['rawsize']:#x}\n"
        f"  google_i VirtualSize {gi['vsize']:#x} -> {gi['rawsize']:#x}"
    )
    verify_stub(stub, stub_rva, original, buf_rva, apply_rva, needle_rva, meta)
    verify_apply(apply, apply_rva, pass_rva, buf_rva, setopt_rva, bypass_rva)
    info = {
        "cave_rva": stub_rva,
        "pass": meta["pass"],
        "buf_rva": buf_rva,
        "setopt_rva": setopt_rva,
        "apply_rva": apply_rva,
    }
    if dry:
        return info
    # Leave the CURLOPT_PROXY call on the real wrapper. The no-proxy path
    # never reaches it; pointing it at this stub would see r8d != NOPROXY.
    noproxy_rva = file_rva(text, noproxy_off)
    data[noproxy_off : noproxy_off + 5] = b"\xE8" + struct.pack(
        "<i", stub_rva - (noproxy_rva + 5)
    )
    data[stub_off:stub_end] = stub
    for i in range(stub_end, malloc_end):
        data[i] = 0xCC
    data[apply_off : apply_off + len(apply)] = apply
    data[needle_off:needle_end] = needle
    for i in range(needle_end, gi_end):
        data[i] = 0xCC
    allowed = [(noproxy_off, noproxy_off + 5)]
    prefix = bytes(data[text["rawptr"] : text["rawptr"] + text["rawsize"]])
    stray = [
        text["rawptr"] + n
        for n, (old, new) in enumerate(zip(prefix_before, prefix))
        if old != new and not any(start <= text["rawptr"] + n < stop for start, stop in allowed)
    ]
    if stray:
        raise SystemExit(f"patch touched unexpected bytes {list(map(hex, stray[:8]))}")
    struct.pack_into("<I", data, malloc["header_off"] + 8, malloc["rawsize"])
    struct.pack_into("<I", data, gi["header_off"] + 8, gi["rawsize"])
    if find_curl_call(data, text) != curl_off:
        raise SystemExit("stub introduced a second CURLOPT_PROXY pattern")
    if find_star_noproxy(data, pe, text) != noproxy_off:
        raise SystemExit("stub hid the CURLOPT_NOPROXY call")
    if len(data) != original_len:
        raise SystemExit("node size changed")
    Path(path).write_bytes(data)
    fix_checksum(path)
    print("  wrote node and updated PE checksum")
    return info


def verify_stub(stub, base_rva, original_rva, buf_rva, apply_rva, needle_rva, meta):
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

    if stub[meta["pass"]] != 0xE9:
        raise SystemExit("pass path is not a jmp")
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    insns = list(md.disasm(stub, base_rva))
    listing = "\n".join(f"{i.address:#x} {i.mnemonic} {i.op_str}" for i in insns)
    if not insns or insns[0].mnemonic != "cmp":
        raise SystemExit("stub did not disassemble\n" + listing)
    if "int3" in listing:
        raise SystemExit("stub contains int3\n" + listing)
    covered = insns[-1].address + insns[-1].size - base_rva
    if covered != len(stub):
        raise SystemExit(f"disassembly covered {covered} of {len(stub)} code bytes\n" + listing)
    allowed = {buf_rva, buf_rva + 1, needle_rva}
    rip_hits = set()
    jump_out = []
    for insn in insns:
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                dest = insn.address + insn.size + op.mem.disp
                rip_hits.add(dest)
                if dest not in allowed:
                    raise SystemExit(f"rip target {dest:#x} is outside the stub\n" + listing)
            if op.type == X86_OP_IMM and insn.mnemonic.startswith("j"):
                if not (base_rva <= op.imm < base_rva + len(stub)):
                    jump_out.append(op.imm)
    if rip_hits != allowed:
        raise SystemExit(f"rip refs {sorted(map(hex, rip_hits))} != {sorted(map(hex, allowed))}")
    if jump_out != [original_rva, apply_rva]:
        raise SystemExit(f"jumps leave the stub for {list(map(hex, jump_out))}")
    print(f"  disassembled {len(insns)} instructions, rip refs ok")


def verify_apply(code, base_rva, pass_rva, buf_rva, setopt_rva, bypass_rva):
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    insns = list(md.disasm(code, base_rva))
    listing = "\n".join(f"{i.address:#x} {i.mnemonic} {i.op_str}" for i in insns)
    if not insns or "int3" in listing:
        raise SystemExit("apply did not disassemble\n" + listing)
    covered = insns[-1].address + insns[-1].size - base_rva
    if covered != len(code):
        raise SystemExit(f"apply covered {covered} of {len(code)}\n" + listing)
    rip_hits = set()
    jump_out = []
    calls = []
    for insn in insns:
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                dest = insn.address + insn.size + op.mem.disp
                rip_hits.add(dest)
            if op.type == X86_OP_IMM and insn.mnemonic.startswith("j"):
                jump_out.append(op.imm)
            if op.type == X86_OP_IMM and insn.mnemonic == "call":
                calls.append(op.imm)
    if rip_hits != {buf_rva + 1, bypass_rva}:
        raise SystemExit(f"apply rip refs {sorted(map(hex, rip_hits))}\n" + listing)
    if jump_out != [pass_rva]:
        raise SystemExit(f"apply jumps {list(map(hex, jump_out))}\n" + listing)
    if calls != [setopt_rva]:
        raise SystemExit(f"apply calls {list(map(hex, calls))}\n" + listing)
    if "qword ptr [rsp + 0x30]" not in listing:
        raise SystemExit("apply does not reload the easy handle\n" + listing)
    print(f"  apply {len(insns)} instructions, setopt call ok")


def fix_checksum(path):
    imagehlp = ctypes.WinDLL("imagehlp")
    header = ctypes.c_ulong()
    check = ctypes.c_ulong()
    rc = imagehlp.MapFileAndCheckSumW(
        str(path), ctypes.byref(header), ctypes.byref(check)
    )
    if rc != 0:
        raise SystemExit(f"MapFileAndCheckSumW failed ({rc}) for {path}")
    data = bytearray(Path(path).read_bytes())
    e = struct.unpack_from("<I", data, 0x3C)[0]
    struct.pack_into("<I", data, e + 24 + 64, check.value)
    Path(path).write_bytes(data)


def asar_parts(data):
    pickle = struct.unpack_from("<I", data, 4)[0]
    json_len = struct.unpack_from("<I", data, 12)[0]
    if json_len > pickle or 16 + json_len > len(data):
        raise SystemExit("asar header is not the expected layout")
    return pickle, json_len, 8 + pickle


def file_record(header, parts):
    node = header
    for part in parts:
        node = node.get("files", {}).get(part)
        if node is None:
            return None
    return node


def patch_asar(asar_path, exe_path, dry):
    data = bytearray(Path(asar_path).read_bytes())
    _pickle, json_len, data_start = asar_parts(data)
    raw_json = bytes(data[16 : 16 + json_len])
    header = json.loads(raw_json)
    rec = file_record(header, ["src", "main.js"])
    if rec is None or "offset" not in rec:
        raise SystemExit("src/main.js not found in asar header")
    file_off = data_start + int(rec["offset"])
    file_size = int(rec["size"])
    blob = bytes(data[file_off : file_off + file_size])
    count = blob.count(BLACKLIST_OLD)
    already = blob.count(BLACKLIST_NEW)
    if count == 0 and already == 1:
        header_hash = hashlib.sha256(raw_json).hexdigest()
        print(f"asar already allows --proxy-server ({header_hash})")
        if not dry:
            ensure_exe_hash(exe_path, header_hash, dry=False)
        return False
    if count != 1:
        raise SystemExit(f"blacklist context found {count} times, expected 1")
    blob = blob.replace(BLACKLIST_OLD, BLACKLIST_NEW, 1)
    digest = hashlib.sha256(blob).hexdigest()
    blocks = []
    for i in range(0, len(blob), BLOCK_SIZE):
        blocks.append(hashlib.sha256(blob[i : i + BLOCK_SIZE]).hexdigest())
    old_hash = rec["integrity"]["hash"]
    old_blocks = rec["integrity"]["blocks"]
    if len(blocks) != len(old_blocks):
        raise SystemExit("main.js block count changed")
    expected = 1 + sum(1 for block in old_blocks if block == old_hash)
    if raw_json.count(old_hash.encode()) != expected:
        raise SystemExit(
            f"main.js hash appears {raw_json.count(old_hash.encode())} times, expected {expected}"
        )
    new_json = bytearray(raw_json)
    def replace_hex(src, dst):
        src_b, dst_b = src.encode(), dst.encode()
        n = new_json.count(src_b)
        if n == 0 and src == dst:
            return 0
        if n == 0:
            raise SystemExit(f"hash {src} not in asar header")
        start = 0
        for _ in range(n):
            at = new_json.find(src_b, start)
            new_json[at : at + len(src_b)] = dst_b
            start = at + len(dst_b)
        return n

    replace_hex(old_hash, digest)
    for old, new in zip(old_blocks, blocks):
        if old != old_hash:
            replace_hex(old, new)
    if len(new_json) != json_len:
        raise SystemExit("asar JSON length changed")
    # The bytes we just wrote must parse and must describe this file.
    check = json.loads(bytes(new_json))
    got = file_record(check, ["src", "main.js"])["integrity"]
    if got["hash"] != digest or got["blocks"] != blocks:
        raise SystemExit("updated asar header does not match the new main.js hash")
    header_hash = hashlib.sha256(new_json).hexdigest()
    print(f"asar main.js hash {old_hash} -> {digest}")
    print(f"asar header hash {header_hash}")
    if dry:
        return False
    data[file_off : file_off + file_size] = blob
    data[16 : 16 + json_len] = new_json
    Path(asar_path).write_bytes(data)
    ensure_exe_hash(exe_path, header_hash, dry=False)
    return True


def ensure_exe_hash(exe_path, header_hash, dry):
    data = bytearray(Path(exe_path).read_bytes())
    marker = b'resources\\\\app.asar'
    # The resource is UTF-8 JSON. Also accept a single-backslash form.
    at = data.find(b'[{"file":"resources\\\\app.asar"')
    if at < 0:
        at = data.find(b'[{"file":"resources\\app.asar"')
    if at < 0:
        raise SystemExit("ELECTRONASAR resource not found in Gemini.exe")
    end = data.find(b"}]", at)
    blob = bytes(data[at : end + 2])
    try:
        info = json.loads(blob.decode())
    except json.JSONDecodeError as exc:
        raise SystemExit(f"ELECTRONASAR JSON is unreadable: {exc}") from exc
    if not isinstance(info, list) or not info or info[0].get("alg") != "SHA256":
        raise SystemExit(f"unexpected ELECTRONASAR payload {blob[:80]!r}")
    current = info[0].get("value", "")
    if current == header_hash:
        print("exe ELECTRONASAR already matches the asar header")
        return False
    if len(current) != 64 or len(header_hash) != 64:
        raise SystemExit("asar hash length is not 64 hex chars")
    value_at = data.find(current.encode(), at)
    if value_at < 0 or value_at > end:
        raise SystemExit("could not locate the hash inside ELECTRONASAR")
    print(f"exe hash {current} -> {header_hash}")
    if dry:
        return False
    data[value_at : value_at + 64] = header_hash.encode()
    Path(exe_path).write_bytes(data)
    fix_checksum(exe_path)
    print("  wrote Gemini.exe resource and PE checksum")
    return True


def find_install():
    root = Path(os.environ["LOCALAPPDATA"]) / "Google" / "Gemini"
    apps = []
    for child in root.glob("app-*"):
        if (child / "Gemini.exe").is_file() and (
            child / "resources" / "app.asar"
        ).is_file():
            apps.append(child)
    if not apps:
        raise SystemExit(f"no Gemini app-* directory under {root}")

    def version_key(path):
        parts = []
        for piece in path.name.split("-", 1)[-1].split("."):
            parts.append(int(piece) if piece.isdigit() else 0)
        return parts

    apps.sort(key=version_key)
    app = apps[-1]
    node = app / "resources" / "app.asar.unpacked" / "src" / "gemini_native.node"
    if not node.is_file():
        raise SystemExit(f"missing {node}")
    return app, app / "Gemini.exe", app / "resources" / "app.asar", node


def gemini_running():
    import subprocess

    ids = []
    for image in ("Gemini.exe", "GeminiAppLauncher.exe"):
        out = subprocess.check_output(
            ["tasklist", "/FI", f"IMAGENAME eq {image}", "/FO", "CSV", "/NH"],
            text=True,
            errors="replace",
        )
        for line in out.splitlines():
            if image.lower() not in line.lower():
                continue
            parts = [part.strip('"') for part in line.split('","')]
            if len(parts) >= 2 and parts[1].isdigit():
                ids.append(int(parts[1]))
    return ids


def test_stub(node_path):
    """Call the hook in a copy. curl_easy_setopt and the wrapper jmp are stubs."""
    import subprocess
    import textwrap

    helper = Path(os.environ["TEMP"]) / "gemini-proxy-stub-test.py"
    helper.write_text(
        textwrap.dedent(
            r"""
            import ctypes
            import struct
            import sys

            node = sys.argv[1]
            cave_rva = int(sys.argv[2], 16)
            pass_rva = int(sys.argv[3], 16)
            setopt_rva = int(sys.argv[4], 16)
            expect = sys.argv[5]
            dll = ctypes.WinDLL(node)
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.VirtualProtect.argtypes = [
                ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)
            ]
            k32.VirtualProtect.restype = ctypes.c_int
            k32.FlushInstructionCache.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
            k32.FlushInstructionCache.restype = ctypes.c_int
            k32.GetCurrentProcess.restype = ctypes.c_void_p
            k32.GetCommandLineW.restype = ctypes.c_wchar_p
            print("cmdline=" + k32.GetCommandLineW(), flush=True)
            base = dll._handle
            record = (ctypes.c_uint64 * 4)()
            rec_addr = ctypes.addressof(record)
            recorder = b"\x48\xB8" + struct.pack("<Q", rec_addr)
            recorder += b"\x48\x89\x10\x4C\x89\x40\x08\xFF\x40\x10\x31\xC0\xC3"
            old = ctypes.c_uint32()

            def poke(addr, blob):
                if not k32.VirtualProtect(ctypes.c_void_p(addr), len(blob), 0x40, ctypes.byref(old)):
                    sys.exit(f"VirtualProtect failed at {addr:#x}")
                ctypes.memmove(addr, blob, len(blob))
                k32.FlushInstructionCache(k32.GetCurrentProcess(), ctypes.c_void_p(addr), len(blob))

            poke(base + setopt_rva, recorder)
            poke(base + pass_rva, b"\x4C\x89\xC8\xC3\x90")  # mov rax, r9; ret; nop
            proto = ctypes.CFUNCTYPE(
                ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64
            )
            fn = proto(base + cave_rva)
            sentinel_buf = ctypes.create_string_buffer(b"ORIG")
            sentinel = ctypes.addressof(sentinel_buf)
            star_buf = ctypes.create_string_buffer(b"*")
            star = ctypes.addressof(star_buf)

            def call(option, value):
                return fn(0x11, 0x22, option, value)

            def url_of():
                ptr = record[1]
                if not ptr:
                    return ""
                return ctypes.string_at(ptr).decode("ascii")

            ignored = call(0x27C1, sentinel)
            other = call(1, sentinel)
            count_before = record[2]
            first = call(0x27C1, star)
            seen_opt = record[0]
            seen_url = url_of()
            second = call(0x27C1, star)
            got = ""
            if first not in (sentinel, star):
                got = ctypes.string_at(first).decode("ascii")
            print(
                f"ignored={ignored == sentinel} other={other == sentinel} "
                f"r9={got!r} cached={first == second} setopt={seen_opt:#x} url={seen_url!r} "
                f"count={record[2]} before={count_before}"
            )
            if ignored != sentinel or other != sentinel or first != second or count_before:
                sys.exit(2)
            if expect == "-":
                if first != star or record[2] or seen_url:
                    sys.exit(3)
            else:
                if got != "localhost,127.0.0.1" or seen_opt != 0x2714 or seen_url != expect:
                    sys.exit(4)
                if record[2] != 2:
                    sys.exit(5)
            """
        ),
        encoding="utf-8",
    )
    info = patch_node(node_path, dry=True)
    py = sys.executable
    node = str(node_path)
    cave = hex(info["cave_rva"])
    slot = hex(info["cave_rva"] + info["pass"])
    setopt = hex(info["setopt_rva"])
    proxy = "--proxy-server=http://127.0.0.1:7777"
    cases = [
        ("shortcut", "http://127.0.0.1:7777", [proxy, "--proxy-bypass-list=localhost;127.0.0.1;<local>"]),
        ("socks", "socks5://10.1.2.3:9050", ["--proxy-server=socks5://10.1.2.3:9050"]),
        ("absent", "-", []),
    ]
    try:
        for name, expect, extra in cases:
            cmd = [py, str(helper), node, cave, slot, setopt, expect, *extra]
            print(f"test {name}")
            proc = subprocess.run(cmd, text=True, capture_output=True, timeout=60)
            print(proc.stdout.strip())
            if proc.returncode != 0:
                print(proc.stderr)
                raise SystemExit(f"stub test {name} failed ({proc.returncode})")
    finally:
        helper.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="report only")
    parser.add_argument("--test", action="store_true", help="call the stub after patching")
    parser.add_argument("--node", type=Path, help="patch this gemini_native.node instead of the install")
    parser.add_argument("--skip-asar", action="store_true")
    args = parser.parse_args()
    if args.node:
        if args.node.name.endswith(".bak-before-proxy"):
            raise SystemExit("refusing to patch a backup")
        running = []
        if not args.check:
            # A private copy can be patched while Gemini is open. The install cannot.
            pass
        patch_node(args.node, dry=args.check)
        if args.test and not args.check:
            test_stub(args.node)
        return
    running = gemini_running()
    if running and not args.check:
        raise SystemExit(f"Gemini is running (pid {running}). Close it before patching.")
    _app, exe, asar, node = find_install()
    print(f"install {_app}")
    if not args.skip_asar:
        patch_asar(asar, exe, dry=args.check)
    patch_node(node, dry=args.check)
    if args.test and not args.check:
        test_stub(node)


if __name__ == "__main__":
    main()

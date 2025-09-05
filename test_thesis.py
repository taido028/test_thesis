#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Static-only Triage Suggester — v4.1 (Environment-Aware + Scoring + YARA)

Tính năng:
- Phân loại mẫu (PE, .NET, ELF, APK, JAR, Office, PDF, Script, …) — static only
- Sinh profile (sha256, size, entropy, chuỗi, …)
- Chấm điểm rule theo family/đặc trưng → chọn Top (2) tool ưu tiên + 1 tool khác (Other)
- OS-aware: Windows/Linux/macOS
- Tích hợp YARA: --yara rules.yar → lưu match vào profile, bias điểm theo tag
- Không thực thi mẫu

CLI:
  python static_triage_suggester.py <sample> [--env auto|windows|linux|mac] [--json]
                                     [--rules rules.yaml] [--yara rules.yar]

Gợi ý:
- Với .NET: ưu tiên dnSpyEx/ILSpy
- Với ELF “thật”: r2/readelf/Ghidra
- Với ELF warm-up (flag-like hoặc file nhỏ, nhiều chuỗi): strings/FLOSS
"""

from __future__ import annotations
import argparse, json, math, os, platform, re, shutil, struct, sys, zipfile, subprocess
from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Optional

# PyYAML là tuỳ chọn (để nạp rules ngoài). Không có vẫn chạy với DEFAULT_RULES.
try:
    import yaml  # type: ignore
except Exception:
    yaml = None

# ----------------------------- Heuristics & Regex -----------------------------
ASCII_RE = re.compile(rb"[ -~]{4,}")  # ASCII strings (>=4)
FLAG_LIKE_RE = re.compile(r"flag\{[^\n\r\t}]{0,128}\}", re.IGNORECASE)

# ----------------------------- Utilities -------------------------------------
def file_size(path: str) -> int:
    try:
        return os.path.getsize(path)
    except Exception:
        return 0

def read_head(path: str, n: int = 4096) -> bytes:
    try:
        with open(path, "rb") as f:
            return f.read(n)
    except Exception:
        return b""

def read_all(path: str, max_bytes: int = 4 * 1024 * 1024) -> bytes:
    try:
        with open(path, "rb") as f:
            return f.read(max_bytes)
    except Exception:
        return b""

def sha256_hex(path: str) -> str:
    import hashlib
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ""

def entropy(data: bytes) -> float:
    """Shannon entropy (ước lượng trên tối đa 1MB)"""
    if not data:
        return 0.0
    data = data[:1024 * 1024]
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    ent = 0.0
    for c in freq:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return round(ent, 3)

def extract_ascii_strings(data: bytes, min_len: int = 4) -> List[str]:
    res = []
    for m in ASCII_RE.finditer(data):
        s = m.group().decode("ascii", errors="ignore")
        if len(s) >= min_len:
            res.append(s)
    return res

# ----------------------------- YARA Integration -------------------------------
def run_yara_scan(rules_path: str, sample_path: str) -> Dict[str, Any]:
    """
    Trả về {"ok": bool, "matches": [{"rule":..., "tags":[...]}], "error": str|None}
    Ưu tiên dùng yara-python; nếu không có thì gọi binary 'yara'/'yara64.exe'.
    """
    # Cách 1: yara-python
    try:
        import yara  # type: ignore
        try:
            c = yara.compile(filepath=rules_path)
            m = c.match(sample_path)
            matches = []
            for hit in m:
                matches.append({"rule": hit.rule, "tags": list(hit.tags)})
            return {"ok": True, "matches": matches, "error": None}
        except Exception as e:
            return {"ok": False, "matches": [], "error": f"yara-python failed: {e}"}
    except Exception:
        pass

    # Cách 2: gọi binary
    candidates = ["yara", "yara64.exe", "yara32.exe"]
    exe = None
    for c in candidates:
        if shutil.which(c):
            exe = c
            break
    if not exe:
        return {"ok": False, "matches": [], "error": "YARA not found (install yara or yara-python)"}

    try:
        # -g: show tags (format tuỳ phiên bản; parse đơn giản)
        cp = subprocess.run([exe, "-g", rules_path, sample_path],
                            capture_output=True, text=True, timeout=60)
        if cp.returncode not in (0, 1):  # 0=match found; 1=no match
            return {"ok": False, "matches": [], "error": cp.stderr.strip() or "yara exited with error"}

        matches = []
        for line in cp.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            # Ví dụ: RuleName [tag1, tag2] E:\path\sample.bin
            rule = line.split(" ", 1)[0]
            tags = []
            lb = line.find("["); rb = line.find("]")
            if lb != -1 and rb != -1 and rb > lb:
                tags = [t.strip() for t in line[lb + 1:rb].split(",") if t.strip()]
            matches.append({"rule": rule, "tags": tags})
        return {"ok": True, "matches": matches, "error": None}
    except Exception as e:
        return {"ok": False, "matches": [], "error": str(e)}

# ----------------------------- Profile + Detection ----------------------------
@dataclass
class Profile:
    sha256: str
    size: int
    family: str   # pe-native | pe-dotnet | elf | apk | jar | office | pdf | script | lnk | unknown
    os: Optional[str] = None   # windows | linux | android | macos | None
    arch: Optional[str] = None # x86 | x64 | arm | aarch64 | None
    traits: Dict[str, Any] = None
    path: str = ""

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        if d.get("traits") is None:
            d["traits"] = {}
        return d

def detect_family(path: str) -> Profile:
    head = read_head(path, 8192)
    data = read_all(path, 1024 * 1024)
    size = file_size(path)
    sha = sha256_hex(path)

    fam = "unknown"
    os_name = None
    arch = None

    # Chuỗi & heuristics strings-first
    strings = extract_ascii_strings(data[:262144])
    joined = "\n".join(strings)[:200000]
    str_count = len(strings)
    scan_len = max(1, len(data[:262144]))
    strings_density = round((str_count / (scan_len / 1024.0)), 3)
    has_flag_like = bool(FLAG_LIKE_RE.search(joined))

    traits: Dict[str, Any] = {
        "entropy_text": entropy(data),
        "strings_suspected_base64": False,
        "macro": False,
        "packed_suspect": False,
        "strings_count": str_count,
        "strings_density": strings_density,
        "has_flag_like": has_flag_like,
    }

    # PDF
    if head.startswith(b"%PDF-"):
        fam = "pdf"

    # PE (Windows)
    elif head.startswith(b"MZ"):
        fam = "pe-native"
        os_name = "windows"
        # Kiểm tra 'PE\0\0' + kiến trúc
        try:
            pe_off = struct.unpack("<I", head[0x3C:0x40])[0]
            if pe_off < len(head) - 4 and head[pe_off:pe_off + 4] == b"PE\x00\x00":
                machine = struct.unpack("<H", head[pe_off + 4:pe_off + 6])[0]
                if machine == 0x014c:
                    arch = "x86"
                elif machine == 0x8664:
                    arch = "x64"
        except Exception:
            pass
        # .NET hint
        if ("mscoree.dll" in joined) or ("BSJB" in joined):
            fam = "pe-dotnet"

    # ELF (Linux)
    elif head.startswith(b"\x7fELF"):
        fam = "elf"
        os_name = "linux"
        if len(head) > 5:
            arch = "x64" if head[4] == 2 else "x86"

    # Office OLE
    elif head.startswith(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"):
        fam = "office"

    # ZIP-based: APK/JAR/OOXML
    elif head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        try:
            with zipfile.ZipFile(path, "r") as z:
                names = set(z.namelist())
                if "AndroidManifest.xml" in names:
                    fam = "apk"; os_name = "android"
                elif any(n.endswith(".class") for n in names) and any(n.startswith("META-INF/") for n in names):
                    fam = "jar"
                elif any(n.startswith(p) for p in ("word/", "xl/", "ppt/")):
                    fam = "office"
                    traits["macro"] = any("vbaProject.bin" in n for n in names)
        except Exception:
            pass

    # LNK
    elif head.startswith(b"\x4C\x00\x00\x00"):
        fam = "lnk"; os_name = "windows"

    # Script (đuôi file hoặc shebang)
    else:
        ext = os.path.splitext(path)[1].lower()
        if ext in {".ps1", ".vbs", ".js", ".hta", ".wsf", ".bat", ".cmd"}:
            fam = "script"; os_name = "windows"
        elif head.startswith(b"#!"):
            fam = "script"
        if head.startswith(b"\xff\xfe"):
            traits["suspected_encoding"] = "utf-16le"

    # Nghi encoding base64
    if re.search(r"^[A-Za-z0-9+/=]{16,}$", joined.replace("\n", "")):
        traits["strings_suspected_base64"] = True

    # Nghi packer (thô) cho PE/ELF: entropy cao
    traits["packed_suspect"] = bool(traits["entropy_text"] > 7.2 and fam in {"pe-native", "elf"})

    return Profile(
        sha256=sha,
        size=size,
        family=fam,
        os=os_name,
        arch=arch,
        traits=traits,
        path=os.path.abspath(path),
    )

# ----------------------------- Default Rules (OS-aware + scoring) ------------
DEFAULT_RULES: List[Dict[str, Any]] = [
    # .NET: luôn ưu tiên dnSpy/ILSpy hơn strings
    {
        "name": "PE .NET",
        "priority": 95,
        "when": {"family": ["pe-dotnet"]},
        "best": {
            "win":   [{"tool": "dnSpyEx"}, {"tool": "ILSpy"}],
            "linux": [{"tool": "ILSpy (linux)"}, {"tool": "Ghidra"}],
            "mac":   [{"tool": "ILSpy (mac)"}, {"tool": "Ghidra"}],
        },
        "other": {"win": [{"tool": "Ghidra"}]},
        "score_hint": {"base": 80}
    },
    # PE native: header/sections/imports
    {
        "name": "PE native",
        "priority": 90,
        "when": {"family": ["pe-native"]},
        "best": {
            "win":   [{"tool": "PE-bear"}, {"tool": "Detect It Easy"}],
            "linux": [{"tool": "Detect It Easy"}, {"tool": "lief/readpe"}],
            "mac":   [{"tool": "Detect It Easy"}, {"tool": "lief/readpe"}],
        },
        "other": {
            "win":   [{"tool": "strings.exe", "cmd": 'strings.exe -nobanner "{path}"'}],
            "linux": [{"tool": "strings", "cmd": 'strings -a "{path}"'}],
            "mac":   [{"tool": "strings", "cmd": 'strings -a "{path}"'}],
        },
        "score_hint": {"base": 70, "packed_bonus": +10}
    },
    # ELF baseline: r2/readelf/Ghidra
    {
        "name": "ELF baseline",
        "priority": 85,
        "when": {"family": ["elf"]},
        "best": {
            "win":   [{"tool": "radare2", "cmd": 'r2 -AAA "{path}"'}, {"tool": "Ghidra"}],
            "linux": [{"tool": "readelf/objdump", "cmd": 'readelf -s "{path}"'}, {"tool": "Ghidra"}],
            "mac":   [{"tool": "otool + nm", "cmd": 'otool -L "{path}"'}, {"tool": "Ghidra"}],
        },
        "other": {
            "win":   [{"tool": "strings.exe", "cmd": 'strings.exe -nobanner "{path}"'}],
            "linux": [{"tool": "strings", "cmd": 'strings -a "{path}"'}],
            "mac":   [{"tool": "strings", "cmd": 'strings -a "{path}"'}],
        },
        "score_hint": {"base": 70, "strings_penalty": -20}
    },
    # ELF warm-up via strings (flag-like hoặc file nhỏ + rất nhiều chuỗi)
    {
        "name": "ELF warm-up (strings)",
        "priority": 84,
        "when": {"family": ["elf"], "traits": {"__elf_strings_warmup__": True}},
        "best": {
            "win":   [{"tool": "strings.exe", "cmd": 'strings.exe -nobanner "{path}"'},
                      {"tool": "FLOSS.exe", "cmd": 'floss.exe "{path}"'}],
            "linux": [{"tool": "strings", "cmd": 'strings -a "{path}"'},
                      {"tool": "FLOSS", "cmd": 'floss "{path}"'}],
            "mac":   [{"tool": "strings", "cmd": 'strings -a "{path}"'},
                      {"tool": "FLOSS", "cmd": 'floss "{path}"'}],
        },
        "other": {},
        "score_hint": {"base": 85}
    },
    # Script: base64/xor → decode
    {
        "name": "Script + base64/xor",
        "priority": 92,
        "when": {"family": ["script"], "traits": {"strings_suspected_base64": True}},
        "best": {
            "win":   [{"tool": "Python (decode)", "cmd": 'python decode.py "{path}"'},
                      {"tool": "CyberChef (local)"}],
            "linux": [{"tool": "Python (decode)", "cmd": 'python3 decode.py "{path}"'},
                      {"tool": "CyberChef (local)"}],
            "mac":   [{"tool": "Python (decode)", "cmd": 'python3 decode.py "{path}"'},
                      {"tool": "CyberChef (local)"}],
        },
        "other": {"win": [{"tool": "strings.exe", "cmd": 'strings.exe -nobanner "{path}"'}]},
        "score_hint": {"base": 80}
    },
    # Script generic
    {
        "name": "Script generic",
        "priority": 80,
        "when": {"family": ["script"]},
        "best": {
            "win":   [{"tool": "PSDecode/PowerShell-Decoder"},
                      {"tool": "strings.exe", "cmd": 'strings.exe -nobanner "{path}"'}],
            "linux": [{"tool": "strings", "cmd": 'strings -a "{path}"'},
                      {"tool": "FLOSS", "cmd": 'floss "{path}"'}],
            "mac":   [{"tool": "strings", "cmd": 'strings -a "{path}"'},
                      {"tool": "FLOSS", "cmd": 'floss "{path}"'}],
        },
        "other": {},
        "score_hint": {"base": 60}
    },
    # Office/PDF/APK/JAR (rút gọn tiêu biểu)
    {
        "name": "Office (macro?)",
        "priority": 85,
        "when": {"family": ["office"]},
        "best": {"win": [{"tool": "olevba", "cmd": 'olevba -c "{path}"'},
                         {"tool": "oleid",  "cmd": 'oleid "{path}"'}]},
        "other": {"win": [{"tool": "strings.exe", "cmd": 'strings.exe -nobanner "{path}"'}]},
        "score_hint": {"base": 70}
    },
    {
        "name": "PDF",
        "priority": 85,
        "when": {"family": ["pdf"]},
        "best": {"win": [{"tool": "pdfid/pdf-parser", "cmd": 'pdfid "{path}" && pdf-parser -a "{path}"'},
                         {"tool": "qpdf",             "cmd": 'qpdf --qdf --object-streams=disable "{path}" out.pdf'}]},
        "other": {"win": [{"tool": "strings.exe", "cmd": 'strings.exe -nobanner "{path}"'}]},
        "score_hint": {"base": 70}
    },
    {
        "name": "APK",
        "priority": 85,
        "when": {"family": ["apk"]},
        "best": {"win": [{"tool": "apktool", "cmd": 'apktool d "{path}"'},
                         {"tool": "jadx-gui"}]},
        "other": {},
        "score_hint": {"base": 70}
    },
    {
        "name": "JAR/Java",
        "priority": 80,
        "when": {"family": ["jar"]},
        "best": {"win": [{"tool": "CFR",   "cmd": 'java -jar cfr.jar "{path}" --outputdir out_cfr'},
                         {"tool": "jd-gui"}]},
        "other": {"win": [{"tool": "strings.exe", "cmd": 'strings.exe -nobanner "{path}"'}]},
        "score_hint": {"base": 65}
    },
    # Fallback warm-up
    {
        "name": "Warm-up (strings)",
        "priority": 60,
        "when": {"family": ["unknown"]},
        "best": {"win": [{"tool": "strings.exe", "cmd": 'strings.exe -nobanner "{path}"'},
                         {"tool": "FLOSS.exe",   "cmd": 'floss.exe "{path}"'}]},
        "other": {},
        "score_hint": {"base": 50}
    },
]

# ----------------------------- Env helpers -----------------------------------
def normalize_env(name: Optional[str]) -> str:
    if not name or name == "auto":
        sysname = platform.system().lower()
        if sysname.startswith("win"):   return "win"
        if sysname.startswith("linux"): return "linux"
        if sysname in {"darwin", "mac"}: return "mac"
        return "win"
    name = name.lower()
    if name.startswith("win"): return "win"
    if name.startswith("lin"): return "linux"
    if name in {"mac", "darwin", "osx"}: return "mac"
    return "win"

def _format_and_note(entry: Dict[str, Any], path: str) -> Dict[str, Any]:
    out = dict(entry) if entry else {}
    if out.get("cmd"):
        out["cmd"] = out["cmd"].format(path=path)
        first = out["cmd"].strip().split()[0].strip('"')
        bin_hint = os.path.basename(first)
    else:
        bin_hint = out.get("tool")
    if bin_hint and shutil.which(str(bin_hint)) is None:
        out.setdefault("note", f"{bin_hint} chưa thấy trong PATH – cài đặt hoặc dùng GUI tương đương.")
    return out

def pick_list(node: Any, env_key: str, path: str) -> List[Dict[str, Any]]:
    if not node: return []
    # node có thể là map theo OS → list
    if isinstance(node, dict) and env_key in node and isinstance(node[env_key], list):
        return [_format_and_note(x, path) for x in node[env_key]]
    # hoặc list phẳng
    if isinstance(node, list):
        return [_format_and_note(x, path) for x in node]
    # hoặc dict phẳng
    if isinstance(node, dict) and ("tool" in node or "cmd" in node):
        return [_format_and_note(node, path)]
    return []

# ----------------------------- Rules load/match -------------------------------
def load_rules(external_yaml: Optional[str]) -> List[Dict[str, Any]]:
    if external_yaml and os.path.exists(external_yaml) and yaml is not None:
        try:
            with open(external_yaml, "r", encoding="utf-8") as f:
                doc = yaml.safe_load(f)
            rules = doc.get("rules") if isinstance(doc, dict) else doc
            if isinstance(rules, list):
                return sorted(rules, key=lambda r: r.get("priority", 0), reverse=True)
        except Exception:
            pass
    return sorted(DEFAULT_RULES, key=lambda r: r.get("priority", 0), reverse=True)

def rule_applicable(profile: Profile, rule: Dict[str, Any]) -> bool:
    cond = rule.get("when", {})
    fam_any = cond.get("family")
    if fam_any and profile.family not in fam_any:
        return False
    traits_need = cond.get("traits", {})
    for k, v in traits_need.items():
        if k == "__elf_strings_warmup__":
            if not profile.traits.get("__elf_strings_warmup__", False): return False
        else:
            if profile.traits.get(k) != v: return False
    return True

# ----------------------------- Family gating ---------------------------------
def set_family_specific_flags(profile: Profile) -> None:
    """Đặt cờ trợ giúp matching trước khi scoring (vd: ELF warm-up)."""
    t = profile.traits; fam = profile.family
    ent = float(t.get("entropy_text", 0)); dens = float(t.get("strings_density", 0))
    has_flag = bool(t.get("has_flag_like", False)); size = profile.size

    # ELF warm-up: khi rõ ràng chuỗi/flag & file nhỏ
    t["__elf_strings_warmup__"] = bool(
        fam == "elf" and (
            has_flag or
            (size <= 32 * 1024 and dens > 8.0 and ent < 6.0)
        )
    )

# ----------------------------- Scoring engine --------------------------------
def score_rule(profile: Profile, rule: Dict[str, Any]) -> float:
    """Tính điểm cho rule đã 'applicable' dựa trên family/traits + YARA tags."""
    t = profile.traits; fam = profile.family
    ent = float(t.get("entropy_text", 0)); dens = float(t.get("strings_density", 0))
    has_flag = bool(t.get("has_flag_like", False)); packed = bool(t.get("packed_suspect", False))

    hint = rule.get("score_hint", {}) or {}
    score = float(hint.get("base", 50))

    # Điều chỉnh chung
    if packed and "packed_bonus" in hint: score += float(hint["packed_bonus"])
    if fam == "elf" and "strings_penalty" in hint: score += float(hint["strings_penalty"])

    # Một ít nhạy theo chuỗi
    score += min(dens, 5.0) * 0.5
    if has_flag: score += 3.0
    if ent > 7.2 and fam in {"pe-native", "elf"}: score += 2.0

    # Ưu tiên nhẹ theo tag YARA (nếu có)
    ymatches = profile.traits.get("yara_matches") or []
    tags = set()
    for m in ymatches:
        for tg in (m.get("tags") or []):
            tags.add(tg.lower())

    if "dotnet" in tags and rule.get("name") == "PE .NET":
        score += 8.0
    if "elf_warmup" in tags and rule.get("name") == "ELF warm-up (strings)":
        score += 6.0
    if "packed" in tags and rule.get("name") == "PE native":
        score += 5.0
    if "pdf" in tags and rule.get("name") == "PDF":
        score += 4.0
    if "macro" in tags and rule.get("name") == "Office (macro?)":
        score += 4.0

    return score

def suggest(profile: Profile, rules: List[Dict[str, Any]], env_key: str) -> Dict[str, Any]:
    set_family_specific_flags(profile)

    applicable = []
    for r in rules:
        if rule_applicable(profile, r):
            applicable.append((score_rule(profile, r), r))
    if not applicable:
        # fallback: strings/FLOSS
        best = pick_list({"win":[{"tool":"strings.exe","cmd":'strings.exe -nobanner "{path}"'},
                                 {"tool":"FLOSS.exe","cmd":'floss.exe "{path}"'}],
                          "linux":[{"tool":"strings","cmd":'strings -a "{path}"'},
                                   {"tool":"FLOSS","cmd":'floss "{path}"'}],
                          "mac":[{"tool":"strings","cmd":'strings -a "{path}"'},
                                 {"tool":"FLOSS","cmd":'floss "{path}"'}]},
                         env_key, profile.path)
        return {"rule":"fallback","why":"No rule matched; thử strings/FLOSS.","top":best[:2],"other":{}}

    applicable.sort(key=lambda x: x[0], reverse=True)
    _, best_rule = applicable[0]

    best_list  = pick_list(best_rule.get("best"),  env_key, profile.path)
    other_list = pick_list(best_rule.get("other"), env_key, profile.path)

    top2 = best_list[:2]
    other = other_list[0] if other_list else {}

    return {"rule": best_rule.get("name",""),
            "why":  best_rule.get("name",""),
            "top":  top2,
            "other": other}

# ----------------------------- CLI -------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="Static-only triage suggester (env-aware + scoring + YARA)")
    ap.add_argument("sample", help="Đường dẫn file mẫu")
    ap.add_argument("--rules", default=None, help="Nạp rules YAML ngoài (tuỳ chọn)")
    ap.add_argument("--json",  action="store_true", help="Xuất JSON")
    ap.add_argument("--env",   default="auto", help="Môi trường: auto|windows|linux|mac")
    ap.add_argument("--yara",  default=None, help="Đường dẫn file rules YARA (.yar/.yara)")
    args = ap.parse_args()

    if not os.path.exists(args.sample):
        print(f"[!] File not found: {args.sample}")
        sys.exit(2)

    env_key = normalize_env(args.env)
    profile = detect_family(args.sample)

    # YARA (tuỳ chọn)
    if args.yara:
        yr = run_yara_scan(args.yara, args.sample)
        if yr.get("ok"):
            profile.traits["yara_matches"] = yr["matches"]
            profile.traits["yara_hit"] = bool(yr["matches"])
        else:
            profile.traits["yara_error"] = yr.get("error", "unknown")

    rules = load_rules(args.rules)
    rec = suggest(profile, rules, env_key)

    out = {"profile": profile.to_dict(), "suggestion": rec, "environment": env_key}

    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        p = out["profile"]
        print("=== Profile ===")
        print(f"path     : {p['path']}")
        print(f"sha256   : {p['sha256']}")
        print(f"size     : {p['size']} bytes")
        print(f"family   : {p['family']}")
        print(f"os/arch  : {p.get('os')}/{p.get('arch')}")
        print(f"entropy  : {p['traits'].get('entropy_text')}")
        print(f"strings  : count={p['traits'].get('strings_count')} density={p['traits'].get('strings_density')} flag_like={p['traits'].get('has_flag_like')}")
        if p["family"] == "office":
            print(f"macro    : {bool(p['traits'].get('macro'))}")
        if p["family"] == "script":
            print(f"encoding : {p['traits'].get('suspected_encoding', 'n/a')}")
        ym = p["traits"].get("yara_matches")
        ye = p["traits"].get("yara_error")
        if ym is not None:
            print(f"yara     : {len(ym)} match(es)")
        if ye:
            print(f"yara     : ERROR {ye}")
        print()
        print("=== Suggestion ===")
        print(f"env      : {out['environment']}")
        print(f"rule     : {rec['rule']}")
        tops = rec["top"]
        if tops:
            print("Top (2) :")
            for i, t in enumerate(tops, 1):
                line = f"  {i}. {t.get('tool')}"
                if t.get("cmd"):  line += f" | {t['cmd']}"
                if t.get("note"): line += f"  [{t['note']}]"
                print(line)
        else:
            print("Top (2) : (không có)")
        other = rec.get("other") or {}
        if other:
            line = f"Other   : {other.get('tool')}"
            if other.get("cmd"):  line += f" | {other['cmd']}"
            if other.get("note"): line += f"  [{other['note']}]"
            print(line)
        else:
            print("Other   : (không có)")

if __name__ == "__main__":
    main()

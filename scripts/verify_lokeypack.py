#!/usr/bin/env python3
"""
Structural integrity & vocabulary regression verifier for compiled `.lokeypack` binaries.
Uses only Python 3 standard library.
"""

from __future__ import annotations

import argparse
import hashlib
import math
import struct
import sys
from pathlib import Path

REQUIRED_ENGLISH_TOKENS = [
    "app", "api", "aws", "bug", "cli", "cpu", "css", "dns", "gcp", "git",
    "gpu", "ide", "ios", "jsx", "jwt", "llm", "mac", "mcp", "npm", "pdf",
    "ppt", "pro", "sdk", "sql", "ssh", "tsx", "url", "usb", "vim", "vip",
    "vpn", "vue", "web", "xml", "zip",
    "java", "react", "flutter", "spring", "redis", "mysql", "docker",
    "iphone", "google", "rime", "lokey",
]

REQUIRED_CHINESE_WORDS: list[tuple[str, tuple[str, ...], int]] = [
    ("北京", ("bei", "jing"), -2600),
    ("上海", ("shang", "hai"), -2600),
    ("是的", ("shi", "de"), -2800),
    ("这个", ("zhe", "ge"), -2200),
    ("怎么办", ("zen", "me", "ban"), -2600),
    ("余额宝", ("yu", "e", "bao"), -3000),
    ("花呗", ("hua", "bei"), -3000),
    ("云闪付", ("yun", "shan", "fu"), -3100),
    ("支付宝", ("zhi", "fu", "bao"), -2800),
    ("微信支付", ("wei", "xin", "zhi", "fu"), -3000),
    ("小红书", ("xiao", "hong", "shu"), -3000),
    ("拼多多", ("pin", "duo", "duo"), -3000),
    ("瑞幸咖啡", ("rui", "xing", "ka", "fei"), -3200),
    ("饿了么", ("e", "le", "me"), -3000),
    ("微软双拼", ("wei", "ruan", "shuang", "pin"), -3200),
    ("小鹤双拼", ("xiao", "he", "shuang", "pin"), -3200),
    ("自然码", ("zi", "ran", "ma"), -3200),
    ("攻略", ("gong", "lve"), -3300),
    ("虐待", ("nve", "dai"), -3500),
]


def read_pool_str(buf: memoryview, pool_off: int, pool_size: int, s_off: int, s_len: int) -> str:
    if s_off < 0 or s_len <= 0 or s_off + s_len > pool_size:
        raise ValueError(f"Invalid string pool slice offset={s_off} len={s_len} pool_size={pool_size}")
    raw = bytes(buf[pool_off + s_off : pool_off + s_off + s_len])
    return raw.decode("utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify compiled .lokeypack binary integrity and vocabulary.")
    parser.add_argument("pack", type=Path, help="Path to compiled .lokeypack file")
    parser.add_argument(
        "--sha256-file",
        type=Path,
        default=None,
        help="Optional .sha256 checksum file to verify against (defaults to <pack>.sha256 if present)",
    )
    args = parser.parse_args()

    pack_path: Path = args.pack
    if not pack_path.is_file():
        print(f"ERROR: Pack file not found: {pack_path}", file=sys.stderr)
        return 1

    data = pack_path.read_bytes()
    mv = memoryview(data)
    total_len = len(data)
    if total_len < 72 + 25376 + 48 or total_len % 8 != 0:
        print(f"ERROR: Invalid pack byte length {total_len}", file=sys.stderr)
        return 1

    sha_file = args.sha256_file
    if sha_file is None:
        candidate = Path(str(pack_path) + ".sha256")
        if candidate.is_file():
            sha_file = candidate
    actual_sha = hashlib.sha256(data).hexdigest()
    if sha_file is not None:
        expected_sha = sha_file.read_text(encoding="utf-8").strip().split()[0]
        if actual_sha != expected_sha:
            print(f"ERROR: SHA-256 mismatch: expected {expected_sha}, got {actual_sha}", file=sys.stderr)
            return 1

    # 1. Verify LKLF v2 72-byte header
    hdr = struct.unpack_from("<18I", mv, 0)
    (
        magic,
        version,
        syl_count,
        syl_off,
        node_count,
        node_off,
        edge_count,
        edge_off,
        word_count,
        word_off,
        jp_count,
        jp_off,
        en_count,
        en_off,
        pool_size,
        pool_off,
        assoc_count,
        assoc_off,
    ) = hdr

    if magic != 0x464C4B4C or version != 2:
        print(f"ERROR: Invalid LKLF header magic={hex(magic)} version={version}", file=sys.stderr)
        return 1
    if syl_count < 400 or word_count < 400_000 or en_count < 15_000 or assoc_count < 100_000:
        print(
            f"ERROR: Unexpectedly low counts: syllables={syl_count}, words={word_count}, "
            f"english={en_count}, assoc={assoc_count}",
            file=sys.stderr,
        )
        return 1

    # 2. Verify LNLM v2 trailer & LKEX v1 container
    footer_off = total_len - 16
    lnlm_magic, lnlm_ver, lnlm_off, lnlm_sz = struct.unpack_from("<4I", mv, footer_off)
    if lnlm_magic != 0x4D4C4E4C or lnlm_ver != 2:
        print(f"ERROR: Invalid LNLM footer magic={hex(lnlm_magic)} ver={lnlm_ver}", file=sys.stderr)
        return 1
    if lnlm_off < pool_off + pool_size or lnlm_sz < 25376 or lnlm_off + lnlm_sz > footer_off - 32:
        print(f"ERROR: Invalid LNLM bounds off={lnlm_off} sz={lnlm_sz}", file=sys.stderr)
        return 1

    _, _, _, _, _, _, _, mlp_off = struct.unpack_from("<8I", mv, lnlm_off)
    mlp_floats = struct.unpack_from("<6336f", mv, mlp_off)
    if not all(math.isfinite(v) and abs(v) <= 1.0e5 for v in mlp_floats):
        print("ERROR: Non-finite or out-of-range float detected in LNLM MLP", file=sys.stderr)
        return 1

    lkex_off = footer_off - 32
    lkex_magic, lkex_ver, bwd_off, bwd_len, lntr_off, lntr_len, sem64_off, sem64_len = struct.unpack_from(
        "<4s7I", mv, lkex_off
    )
    if lkex_magic != b"LKEX" or lkex_ver != 1:
        print(f"ERROR: Missing or invalid LKEX v1 header ({lkex_magic!r}, v={lkex_ver})", file=sys.stderr)
        return 1
    end_of_lnlm = lnlm_off + lnlm_sz
    for name, c_off, c_len, exp_magic in [
        ("LNBR", bwd_off, bwd_len, b"LNBR"),
        ("LNTR", lntr_off, lntr_len, b"LNTR"),
        ("LNS6", sem64_off, sem64_len, b"LNS6"),
    ]:
        if c_len == 0 or c_off < end_of_lnlm or c_off + c_len > lkex_off:
            print(f"ERROR: Invalid {name} slice off={c_off} len={c_len}", file=sys.stderr)
            return 1
        if bytes(mv[c_off : c_off + 4]) != exp_magic:
            print(f"ERROR: {name} magic mismatch: {bytes(mv[c_off : c_off + 4])!r}", file=sys.stderr)
            return 1

    # 3. Parse syllable table (1-based)
    syl_to_id: dict[str, int] = {}
    for sid in range(1, syl_count + 1):
        raw8, _, slen, _, _ = struct.unpack_from("<8sBBHI", mv, syl_off + sid * 16)
        s = bytes(raw8[:slen]).decode("ascii")
        syl_to_id[s] = sid

    # 4. Helper to query Trie words at a syllable tuple
    def lookup_trie_words(syls: tuple[str, ...]) -> dict[str, int]:
        node_idx = 0
        for s in syls:
            sid = syl_to_id.get(s)
            if sid is None:
                return {}
            first_edge, e_cnt, _, _, _, _ = struct.unpack_from("<IHHIhH", mv, node_off + node_idx * 16)
            lo, hi = 0, e_cnt - 1
            next_node = None
            while lo <= hi:
                mid = (lo + hi) >> 1
                e_sid, _, _, target_idx = struct.unpack_from("<HBBI", mv, edge_off + (first_edge + mid) * 8)
                if e_sid == sid:
                    next_node = target_idx
                    break
                if e_sid < sid:
                    lo = mid + 1
                else:
                    hi = mid - 1
            if next_node is None:
                return {}
            node_idx = next_node
        _, _, w_cnt, first_word, _, _ = struct.unpack_from("<IHHIhH", mv, node_off + node_idx * 16)
        out: dict[str, int] = {}
        for i in range(w_cnt):
            s_off, s_len, score_q8 = struct.unpack_from("<IHh", mv, word_off + (first_word + i) * 8)
            w_txt = read_pool_str(mv, pool_off, pool_size, s_off, s_len)
            out[w_txt] = score_q8
        return out

    # 5. Helper to binary-search sorted English table
    def lookup_english(lower_key: str) -> tuple[str, int] | None:
        lo, hi = 0, en_count - 1
        while lo <= hi:
            mid = (lo + hi) >> 1
            l_off, d_off, l_len, d_len, score_q8, _ = struct.unpack_from("<IIHHhH", mv, en_off + mid * 16)
            k_str = read_pool_str(mv, pool_off, pool_size, l_off, l_len)
            if k_str == lower_key:
                d_str = read_pool_str(mv, pool_off, pool_size, d_off, d_len)
                return (d_str, score_q8)
            if k_str < lower_key:
                lo = mid + 1
            else:
                hi = mid - 1
        return None

    for tok in REQUIRED_ENGLISH_TOKENS:
        hit = lookup_english(tok)
        if hit is None:
            print(f"ERROR: Missing required English token '{tok}'", file=sys.stderr)
            return 1
        if hit[1] < -1900:
            print(f"ERROR: English token '{tok}' has weak score {hit[1]} (display='{hit[0]}')", file=sys.stderr)
            return 1

    for w_txt, syls, min_q8 in REQUIRED_CHINESE_WORDS:
        words_at = lookup_trie_words(syls)
        if w_txt not in words_at:
            print(f"ERROR: Missing required Chinese word '{w_txt}' under {syls}", file=sys.stderr)
            return 1
        if words_at[w_txt] < min_q8:
            print(
                f"ERROR: Chinese word '{w_txt}' under {syls} has weak score {words_at[w_txt]} < {min_q8}",
                file=sys.stderr,
            )
            return 1

    # Verify T9 ambiguity sensitive-word demotion (`ji+nv`)
    jinv_words = lookup_trie_words(("ji", "nv"))
    if "妓女" in jinv_words:
        v_score = jinv_words["妓女"]
        if v_score > -3400:
            print(f"ERROR: Sensitive word under ('ji', 'nv') not demoted (score={v_score})", file=sys.stderr)
            return 1
        for benign in ("继女", "寄女"):
            if benign in jinv_words and jinv_words[benign] <= v_score:
                print(
                    f"ERROR: Benign word '{benign}' ({jinv_words[benign]}) did not outrank demoted term ({v_score})",
                    file=sys.stderr,
                )
                return 1

    print(
        f"VERIFY OK: {pack_path.name} ({total_len:,} bytes, sha256={actual_sha[:16]}..., "
        f"cn={word_count:,}, jp={jp_count:,}, en={en_count:,}, assoc={assoc_count:,})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

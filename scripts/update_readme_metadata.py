#!/usr/bin/env python3
"""
Synchronizes release version, upstream commit/date, entry counts, byte size, and SHA-256
in README.md from a compiled build manifest JSON.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description="Update README.md metadata from manifest JSON.")
    parser.add_argument("--manifest", type=Path, required=True, help="Path to manifest JSON emitted by build_lokeypack.py")
    parser.add_argument("--version", type=str, required=True, help="Release tag (e.g. v0.9.7)")
    parser.add_argument("--readme", type=Path, default=Path("README.md"), help="Path to README.md")
    parser.add_argument(
        "--notices",
        type=Path,
        default=Path("THIRD_PARTY_NOTICES.md"),
        help="Optional path to THIRD_PARTY_NOTICES.md",
    )
    args = parser.parse_args()

    meta = json.loads(args.manifest.read_text(encoding="utf-8"))
    version = args.version if args.version.startswith("v") else f"v{args.version}"
    commit_sha: str = meta["upstream_commit"]
    commit_date: str = meta["upstream_date"]
    cn_words: int = meta["chinese_words"]
    jp_entries: int = meta["jianpin_entries"]
    en_entries: int = meta["english_entries"]
    assoc_entries: int = meta["association_entries"]
    binary_bytes: int = meta["binary_bytes"]
    binary_mb_str = f"{binary_bytes / (1024 * 1024):.2f}"
    cn_wan_str = f"{cn_words / 10000:.1f}"
    cn_comma = f"{cn_words:,}"
    cn_url = cn_comma.replace(",", "%2C")
    sha256: str = meta["sha256"]

    text = args.readme.read_text(encoding="utf-8")

    # Hero & badges
    text = re.sub(
        r"的 \d+\.\d+ 万词白霜外部词库包",
        f"的 {cn_wan_str} 万词白霜外部词库包",
        text,
    )
    text = re.sub(
        r"只读 <code>mmap</code> 零内存拷贝热挂载（<code>[\d.]+ MB</code> 单文件）",
        f"只读 <code>mmap</code> 零内存拷贝热挂载（<code>{binary_mb_str} MB</code> 单文件）",
        text,
    )
    text = re.sub(
        r"Entries-[\d%C]+%20CN%20%7C%20[\d.]+%20MB-6366F1",
        f"Entries-{cn_url}%20CN%20%7C%20{binary_mb_str}%20MB-6366F1",
        text,
    )

    # Pinned upstream commit + date (ZH & EN)
    text = re.sub(
        r"固定基线提交 `[0-9a-f]{40}`（`\d{4}-\d{2}-\d{2}`）",
        f"固定基线提交 `{commit_sha}`（`{commit_date}`）",
        text,
    )
    text = re.sub(
        r"\(pinned at commit `[0-9a-f]{40}`, `\d{4}-\d{2}-\d{2}`\)",
        f"(pinned at commit `{commit_sha}`, `{commit_date}`)",
        text,
    )
    text = re.sub(
        r"# 1\. 拉取固定基线提交的 gaboolic/rime-frost（默认 commit: [0-9a-f]{40}）",
        f"# 1. 拉取固定基线提交的 gaboolic/rime-frost（默认 commit: {commit_sha}）",
        text,
    )

    # Entry counts & MB in ZH & EN bullets
    text = re.sub(
        r"\*\*[\d.]+ MB 单文件零内存拷贝挂载（`LKLF-v2` \+ `mmap`）\*\*：无需将词典解压或读入堆内存，直接以只读内存映射（`NSData\(options: \[\.mappedIfSafe\]\)`）热挂载 `[\d,]+` 条中文词条、`[\d,]+` 条简拼索引与 `[\d,]+` 条英文/中英混输词条",
        f"**{binary_mb_str} MB 单文件零内存拷贝挂载（`LKLF-v2` + `mmap`）**：无需将词典解压或读入堆内存，直接以只读内存映射（`NSData(options: [.mappedIfSafe])`）热挂载 `{cn_comma}` 条中文词条、`{jp_entries:,}` 条简拼索引与 `{en_entries:,}` 条英文/中英混输词条",
        text,
    )
    text = re.sub(
        r"`[\d,]+` 条上下文搭配与排序边",
        f"`{assoc_entries:,}` 条上下文搭配与排序边",
        text,
    )
    text = re.sub(
        r"\*\*[\d.]+ MB Single-File Zero-Copy `mmap` \(`LKLF-v2`\)\*\*: Mounts `[\d,]+` Chinese words, `[\d,]+` Jianpin entries, and `[\d,]+` English/CN-EN mixed entries",
        f"**{binary_mb_str} MB Single-File Zero-Copy `mmap` (`LKLF-v2`)**: Mounts `{cn_comma}` Chinese words, `{jp_entries:,}` Jianpin entries, and `{en_entries:,}` English/CN-EN mixed entries",
        text,
    )
    text = re.sub(
        r"`[\d,]+` contextual association/ranking edges",
        f"`{assoc_entries:,}` contextual association/ranking edges",
        text,
    )

    # Specs block (ZH & EN)
    text = re.sub(
        r"- \*\*当前发布版本\*\*：`v[\d.]+`",
        f"- **当前发布版本**：`{version}`",
        text,
    )
    text = re.sub(
        r"- \*\*文件大小\*\*：`[\d,]+` 字节（`[\d.]+ MB`）",
        f"- **文件大小**：`{binary_bytes:,}` 字节（`{binary_mb_str} MB`）",
        text,
    )
    text = re.sub(
        r"- \*\*Release\*\*: `v[\d.]+`",
        f"- **Release**: `{version}`",
        text,
    )
    text = re.sub(
        r"- \*\*Size\*\*: `[\d,]+` bytes \(`[\d.]+ MB`\)",
        f"- **Size**: `{binary_bytes:,}` bytes (`{binary_mb_str} MB`)",
        text,
    )
    text = re.sub(
        r"- \*\*SHA-256\*\*：`[0-9a-f]{64}`",
        f"- **SHA-256**：`{sha256}`",
        text,
    )
    text = re.sub(
        r"- \*\*SHA-256\*\*: `[0-9a-f]{64}`",
        f"- **SHA-256**: `{sha256}`",
        text,
    )

    args.readme.write_text(text, encoding="utf-8")

    if args.notices.is_file():
        notices_text = args.notices.read_text(encoding="utf-8")
        notices_text = re.sub(
            r"- \*\*Pinned Baseline Commit\*\*: `[0-9a-f]{40}` \(`\d{4}-\d{2}-\d{2}`\)",
            f"- **Pinned Baseline Commit**: `{commit_sha}` (`{commit_date}`)",
            notices_text,
        )
        args.notices.write_text(notices_text, encoding="utf-8")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""OTP Guard 扩展发布打包脚本（纯 Python 标准库）。

仅按白名单收集运行时文件（manifest.json、icons/、popup/、src/），
生成可复现的 POSIX 路径 ZIP 压缩包至 dist/，并执行内容与隐私脱敏校验。
"""

from __future__ import annotations

import json
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST_DIR = ROOT / "dist"
ALLOWLIST_FILES = ("manifest.json",)
ALLOWLIST_DIRS = ("icons", "popup", "src")
FORBIDDEN_PREFIXES = ("tests/", "scripts/", ".git/", ".github/", "dist/", "node_modules/")
FORBIDDEN_FILES = {"test-fixture.html"}
SKIP_NAMES = {"__pycache__", ".DS_Store", "Thumbs.db", "desktop.ini"}
TEXT_SUFFIXES = {".js", ".mjs", ".json", ".html", ".css", ".md", ".txt"}
SENSITIVE_PATTERNS = (
    re.compile(r"[A-Za-z]:\\Users\\", re.IGNORECASE),
    re.compile(r"[A-Za-z]:/Users/", re.IGNORECASE),
    re.compile(r"AIza[0-9A-Za-z_-]{12,}"),
    re.compile(r"sk-[0-9A-Za-z_-]{16,}"),
    re.compile(r"ghp_[0-9A-Za-z]{20,}"),
)
# 固定时间戳保证不同机器打包输出确定性一致
FIXED_ZIP_DATE = (2026, 1, 1, 0, 0, 0)


def collect_release_files(root: Path) -> list[tuple[Path, str]]:
    """按严格白名单收集扩展运行时文件并返回 (绝对路径, POSIX 相对路径) 列表。"""
    entries: list[tuple[Path, str]] = []

    for rel in ALLOWLIST_FILES:
        fp = root / rel
        if not fp.is_file():
            raise FileNotFoundError(f"缺少必需文件: {rel}")
        entries.append((fp, rel))

    for dir_name in ALLOWLIST_DIRS:
        base = root / dir_name
        if not base.is_dir():
            raise FileNotFoundError(f"缺少必需目录: {dir_name}/")
        for fp in sorted(base.rglob("*")):
            if not fp.is_file():
                continue
            if any(part in SKIP_NAMES for part in fp.relative_to(root).parts):
                continue
            arcname = fp.relative_to(root).as_posix()
            entries.append((fp, arcname))

    entries.sort(key=lambda item: item[1])
    return entries


def build_zip(entries: list[tuple[Path, str]], out_path: Path) -> None:
    """使用确定性顺序与 POSIX 路径分隔符写入发布 ZIP。"""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fp, arcname in entries:
            data = fp.read_bytes()
            info = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, data)


def verify_zip(zip_path: Path) -> list[str]:
    """读回校验 ZIP 包结构、禁用目录/文件以及文本敏感信息泄露。"""
    with zipfile.ZipFile(zip_path, mode="r") as zf:
        names = zf.namelist()
        if "manifest.json" not in names:
            raise AssertionError("校验失败：ZIP 根目录缺少 manifest.json")

        for name in names:
            if "\\" in name:
                raise AssertionError(f"校验失败：存在非 POSIX 路径分隔符 {name}")
            if name.startswith(FORBIDDEN_PREFIXES) or name in FORBIDDEN_FILES:
                raise AssertionError(f"校验失败：混入非发布文件 {name}")

            suffix = Path(name).suffix.lower()
            if suffix in TEXT_SUFFIXES:
                text = zf.read(name).decode("utf-8", errors="strict")
                for pattern in SENSITIVE_PATTERNS:
                    if pattern.search(text):
                        raise AssertionError(f"校验失败：{name} 命中敏感模式 {pattern.pattern}")

        return names


def main() -> int:
    manifest = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
    version = manifest["version"]
    out_zip = DIST_DIR / f"otp-guard-v{version}.zip"

    entries = collect_release_files(ROOT)
    build_zip(entries, out_zip)
    packed_names = verify_zip(out_zip)

    print(f"PASS: 已生成 {out_zip} ({out_zip.stat().st_size} bytes, 共 {len(packed_names)} 个文件)")
    for name in packed_names:
        print(f"  - {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

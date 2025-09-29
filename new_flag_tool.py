#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""交互式工具：批量扫描《空之轨迹FC》存档并修改特定标志位。"""
import json
import struct
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional, Tuple

try:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:  # pragma: no cover
    pass

try:
    import zstandard as zstd
except ImportError:  # pragma: no cover
    print("缺少依赖：请先运行 pip install zstandard。")
    sys.exit(1)

ZSTD_MAGIC = b"\x28\xB5\x2F\xFD"
TARGET_ON = {0x0006EE: 0xFF, 0x0006EC: 0xFF}
TARGET_OFF = {offset: 0x00 for offset in TARGET_ON}

CRC_TABLE = [
    0x00000000, 0x77073096, 0xEE0E612C, 0x990951BA, 0x076DC419, 0x706AF48F, 0xE963A535, 0x9E6495A3,
    0x0EDB8832, 0x79DCB8A4, 0xE0D5E91E, 0x97D2D988, 0x09B64C2B, 0x7EB17CBD, 0xE7B82D07, 0x90BF1D91,
    0x1DB71064, 0x6AB020F2, 0xF3B97148, 0x84BE41DE, 0x1ADAD47D, 0x6DDDE4EB, 0xF4D4B551, 0x83D385C7,
    0x136C9856, 0x646BA8C0, 0xFD62F97A, 0x8A65C9EC, 0x14015C4F, 0x63066CD9, 0xFA0F3D63, 0x8D080DF5,
    0x3B6E20C8, 0x4C69105E, 0xD56041E4, 0xA2677172, 0x3C03E4D1, 0x4B04D447, 0xD20D85FD, 0xA50AB56B,
    0x35B5A8FA, 0x42B2986C, 0xDBBBC9D6, 0xACBCF940, 0x32D86CE3, 0x45DF5C75, 0xDCD60DCF, 0xABD13D59,
    0x26D930AC, 0x51DE003A, 0xC8D75180, 0xBFD06116, 0x21B4F4B5, 0x56B3C423, 0xCFBA9599, 0xB8BDA50F,
    0x2802B89E, 0x5F058808, 0xC60CD9B2, 0xB10BE924, 0x2F6F7C87, 0x58684C11, 0xC1611DAB, 0xB6662D3D,
    0x76DC4190, 0x01DB7106, 0x98D220BC, 0xEFD5102A, 0x71B18589, 0x06B6B51F, 0x9FBFE4A5, 0xE8B8D433,
    0x7807C9A2, 0x0F00F934, 0x9609A88E, 0xE10E9818, 0x7F6A0DBB, 0x086D3D2D, 0x91646C97, 0xE6635C01,
    0x6B6B51F4, 0x1C6C6162, 0x856530D8, 0xF262004E, 0x6C0695ED, 0x1B01A57B, 0x8208F4C1, 0xF50FC457,
    0x65B0D9C6, 0x12B7E950, 0x8BBEB8EA, 0xFCB9887C, 0x62DD1DDF, 0x15DA2D49, 0x8CD37CF3, 0xFBD44C65,
    0x4DB26158, 0x3AB551CE, 0xA3BC0074, 0xD4BB30E2, 0x4ADFA541, 0x3DD895D7, 0xA4D1C46D, 0xD3D6F4FB,
    0x4369E96A, 0x346ED9FC, 0xAD678846, 0xDA60B8D0, 0x44042D73, 0x33031DE5, 0xAA0A4C5F, 0xDD0D7CC9,
    0x5005713C, 0x270241AA, 0xBE0B1010, 0xC90C2086, 0x5768B525, 0x206F85B3, 0xB966D409, 0xCE61E49F,
    0x5EDEF90E, 0x29D9C998, 0xB0D09822, 0xC7D7A8B4, 0x59B33D17, 0x2EB40D81, 0xB7BD5C3B, 0xC0BA6CAD,
    0xEDB88320, 0x9ABFB3B6, 0x03B6E20C, 0x74B1D29A, 0xEAD54739, 0x9DD277AF, 0x04DB2615, 0x73DC1683,
    0xE3630B12, 0x94643B84, 0x0D6D6A3E, 0x7A6A5AA8, 0xE40ECF0B, 0x9309FF9D, 0x0A00AE27, 0x7D079EB1,
    0xF00F9344, 0x8708A3D2, 0x1E01F268, 0x6906C2FE, 0xF762575D, 0x806567CB, 0x196C3671, 0x6E6B06E7,
    0xFED41B76, 0x89D32BE0, 0x10DA7A5A, 0x67DD4ACC, 0xF9B9DF6F, 0x8EBEEFF9, 0x17B7BE43, 0x60B08ED5,
    0xD6D6A3E8, 0xA1D1937E, 0x38D8C2C4, 0x4FDFF252, 0xD1BB67F1, 0xA6BC5767, 0x3FB506DD, 0x48B2364B,
    0xD80D2BDA, 0xAF0A1B4C, 0x36034AF6, 0x41047A60, 0xDF60EFC3, 0xA867DF55, 0x316E8EEF, 0x4669BE79,
    0xCB61B38C, 0xBC66831A, 0x256FD2A0, 0x5268E236, 0xCC0C7795, 0xBB0B4703, 0x220216B9, 0x5505262F,
    0xC5BA3BBE, 0xB2BD0B28, 0x2BB45A92, 0x5CB36A04, 0xC2D7FFA7, 0xB5D0CF31, 0x2CD99E8B, 0x5BDEAE1D,
    0x9B64C2B0, 0xEC63F226, 0x756AA39C, 0x026D930A, 0x9C0906A9, 0xEB0E363F, 0x72076785, 0x05005713,
    0x95BF4A82, 0xE2B87A14, 0x7BB12BAE, 0x0CB61B38, 0x92D28E9B, 0xE5D5BE0D, 0x7CDCEFB7, 0x0BDBDF21,
    0x86D3D2D4, 0xF1D4E242, 0x68DDB3F8, 0x1FDA836E, 0x81BE16CD, 0xF6B9265B, 0x6FB077E1, 0x18B74777,
    0x88085AE6, 0xFF0F6A70, 0x66063BCA, 0x11010B5C, 0x8F659EFF, 0xF862AE69, 0x616BFFD3, 0x166CCF45,
    0xA00AE278, 0xD70DD2EE, 0x4E048354, 0x3903B3C2, 0xA7672661, 0xD06016F7, 0x4969474D, 0x3E6E77DB,
    0xAED16A4A, 0xD9D65ADC, 0x40DF0B66, 0x37D83BF0, 0xA9BCAE53, 0xDEBB9EC5, 0x47B2CF7F, 0x30B5FFE9,
    0xBDBDF21C, 0xCABAC28A, 0x53B39330, 0x24B4A3A6, 0xBAD03605, 0xCDD70693, 0x54DE5729, 0x23D967BF,
    0xB3667A2E, 0xC4614AB8, 0x5D681B02, 0x2A6F2B94, 0xB40BBE37, 0xC30C8EA1, 0x5A05DF1B, 0x2D02EF8D,
]


@dataclass
class SaveEntry:
    index: int
    detail_path: Path
    user_dat_path: Path
    title: str
    subtitle: str
    timestamp: Optional[str]
    root: Path
    folder_name: str


def falcom_big_crc(buf: bytes, base: int = 0, init: int = 0x1F3FFC) -> int:
    remaining = len(buf) - (base + 12)
    rounds = 0 if remaining <= 0 else min(((remaining + 3) // 4), 0x7CFFF)

    crc = init & 0xFFFFFFFF
    cursor = base + 0x0D

    for _ in range(rounds):
        byte = buf[cursor - 1]
        crc = ((crc >> 8) ^ CRC_TABLE[(crc ^ byte) & 0xFF]) & 0xFFFFFFFF

        cursor += 4

        byte = buf[cursor - 4]
        crc = ((crc >> 8) ^ CRC_TABLE[(crc ^ byte) & 0xFF]) & 0xFFFFFFFF

        byte = buf[cursor - 3]
        crc = ((crc >> 8) ^ CRC_TABLE[(crc ^ byte) & 0xFF]) & 0xFFFFFFFF

        byte = buf[cursor - 2]
        crc = ((crc >> 8) ^ CRC_TABLE[(crc ^ byte) & 0xFF]) & 0xFFFFFFFF

    return crc


def maybe_decompress(raw: bytes) -> Tuple[bytes, bool]:
    if raw[:4] == ZSTD_MAGIC:
        dec = zstd.ZstdDecompressor().decompress(raw)
        return dec, True
    return raw, False


def recompress(data: bytes, was_compressed: bool) -> bytes:
    if not was_compressed:
        return data
    return zstd.ZstdCompressor(level=3).compress(data)


def find_savedata_roots() -> list[Path]:
    roots: list[Path] = []
    users_dir = Path("C:/Users")
    if not users_dir.exists():
        return roots
    for user_dir in users_dir.iterdir():
        if not user_dir.is_dir():
            continue
        candidate = user_dir / "Saved Games" / "CLE" / "Sora_no_Kiseki_the_1st" / "savedata"
        if candidate.exists():
            roots.append(candidate)
    return roots


def load_detail(detail_path: Path) -> Tuple[str, str, Optional[str]]:
    try:
        data = json.loads(detail_path.read_text(encoding="utf-8"))
    except Exception:
        return "(无法读取)", "", None

    title = str(data.get("title", ""))
    subtitle = str(data.get("subtitle", ""))
    stamp = data.get("Time")

    if isinstance(stamp, dict):
        try:
            dt = datetime(
                int(stamp.get("year", 0)),
                int(stamp.get("month", 1)),
                int(stamp.get("day", 1)),
                int(stamp.get("hour", 0)),
                int(stamp.get("minute", 0)),
                int(stamp.get("second", 0)),
            )
            timestamp = dt.strftime("%Y-%m-%d %H:%M:%S")
        except Exception:
            timestamp = None
    else:
        timestamp = None

    return title, subtitle, timestamp


def gather_saves() -> list[SaveEntry]:
    entries: list[SaveEntry] = []
    idx = 1
    for root in find_savedata_roots():
        for detail_path in sorted(root.glob("*/detail.json")):
            user_dat = detail_path.with_name("user.dat")
            if not user_dat.exists():
                continue
            title, subtitle, timestamp = load_detail(detail_path)
            entries.append(
                SaveEntry(
                    index=idx,
                    detail_path=detail_path,
                    user_dat_path=user_dat,
                    title=title,
                    subtitle=subtitle,
                    timestamp=timestamp,
                    root=root,
                    folder_name=detail_path.parent.name,
                )
            )
            idx += 1
    return entries


def format_entry(entry: SaveEntry) -> str:
    ts = entry.timestamp or "时间未知"
    subtitle = f" - {entry.subtitle}" if entry.subtitle else ""
    return (
        f"[{entry.index:03}] {entry.folder_name} | {entry.title}{subtitle} | "
        f"{ts} | {entry.root}"
    )


def ensure_capacity(buf: bytearray) -> None:
    limit = max(TARGET_ON)
    if len(buf) <= limit:
        raise ValueError(
            f"数据长度不足：需要至少 {limit + 1} 字节，实际 {len(buf)} 字节。"
        )


def patch_user_dat(user_dat: Path, enable: bool) -> None:
    raw = user_dat.read_bytes()
    dec, was_compressed = maybe_decompress(raw)
    buf = bytearray(dec)
    ensure_capacity(buf)

    targets = TARGET_ON if enable else TARGET_OFF
    for offset, value in targets.items():
        buf[offset] = value

    crc = falcom_big_crc(buf, base=0)
    struct.pack_into("<I", buf, 8, crc)

    user_dat.write_bytes(recompress(bytes(buf), was_compressed))


def prompt_choice(entries: list[SaveEntry]) -> Optional[SaveEntry]:
    if not entries:
        print("未找到任何存档。请确认游戏已创建至少一个存档。")
        return None

    print("发现以下存档：")
    for entry in entries:
        print(format_entry(entry))
    print("请输入编号继续，直接回车退出。")

    while True:
        try:
            raw = input("编号：").strip()
        except EOFError:
            return None
        if not raw:
            return None
        if not raw.isdigit():
            print("请输入数字编号。")
            continue
        selection = int(raw)
        match = next((entry for entry in entries if entry.index == selection), None)
        if match:
            return match
        print("未找到对应编号，请重新输入。")


def prompt_action() -> Optional[bool]:
    print("请选择操作：1) 应用约书亚和艾丝蒂尔女仆装  2) 卸下女仆装（在传话给女王任务中必须关闭，否则任务无法继续进行）  其它键：取消")
    try:
        raw = input("操作：").strip()
    except EOFError:
        return None
    if raw == "1":
        return True
    if raw == "2":
        return False
    return None


def main() -> None:
    entries = gather_saves()
    selection = prompt_choice(entries)
    if not selection:
        print("已取消。")
        return

    action = prompt_action()
    if action is None:
        print("已取消。")
        return

    try:
        patch_user_dat(selection.user_dat_path, enable=action)
    except Exception as err:  # pragma: no cover
        print(f"修改失败：{err}")
        return

    state = "FF" if action else "00"
    print(f"完成：已将 0x6EE 与 0x6EC 写入 {state}，并自动重算 CRC。")


if __name__ == "__main__":
    main()

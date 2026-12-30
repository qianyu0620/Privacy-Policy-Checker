# -*- coding: utf-8 -*-
"""Validation helpers for finding screenshots embedded as data URLs."""
import base64
import binascii
import io
import re
import struct
from typing import Iterable, Mapping

MAX_IMAGES_PER_FIELD = 4
MAX_IMAGE_BYTES = 512 * 1024
MAX_TOTAL_BYTES = 3 * 1024 * 1024
MAX_PIXELS = 20_000_000
_DATA_URL_RE = re.compile(r"^data:(image/(?:png|jpeg|jpg));base64,([A-Za-z0-9+/=\s]+)$", re.I)


def decode_image(value: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError("图片必须是 data URL 字符串")
    m = _DATA_URL_RE.match(value.strip())
    if not m:
        raise ValueError("图片必须是 PNG/JPEG data URL")
    try:
        b64 = re.sub(r"\s+", "", m.group(2))
        raw = base64.b64decode(b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("图片 base64 无效") from exc
    if not raw or len(raw) > MAX_IMAGE_BYTES:
        raise ValueError("单张图片不得超过 512KiB")
    # Verify actual image signature and dimensions when Pillow is available.
    try:
        from PIL import Image
        with Image.open(io.BytesIO(raw)) as im:
            if im.format not in ("PNG", "JPEG"):
                raise ValueError("图片格式必须为 PNG/JPEG")
            if im.width <= 0 or im.height <= 0 or im.width * im.height > MAX_PIXELS:
                raise ValueError("图片像素数量过大")
            im.load()
    except ImportError:
        if raw.startswith(b"\x89PNG\r\n\x1a\n"):
            if len(raw) < 24:
                raise ValueError("图片内容无效")
            w, h = struct.unpack(">II", raw[16:24])
            if w <= 0 or h <= 0 or w * h > MAX_PIXELS:
                raise ValueError("图片像素数量过大")
        elif raw.startswith(b"\xff\xd8\xff"):
            pos = 2
            dims = None
            while pos + 4 <= len(raw):
                if raw[pos] != 0xFF:
                    break
                while pos < len(raw) and raw[pos] == 0xFF:
                    pos += 1
                if pos >= len(raw):
                    break
                marker = raw[pos]
                pos += 1
                if marker in (0xD8, 0xD9) or (0xD0 <= marker <= 0xD7):
                    continue
                if pos + 2 > len(raw):
                    break
                seg_len = struct.unpack(">H", raw[pos:pos + 2])[0]
                if seg_len < 2 or pos + seg_len > len(raw):
                    break
                if marker in (0xC0, 0xC1, 0xC2) and seg_len >= 7:
                    h, w = struct.unpack(">HH", raw[pos + 3:pos + 7])
                    dims = (w, h)
                    break
                pos += seg_len
            if dims is None:
                raise ValueError("图片内容无效")
            if dims[0] <= 0 or dims[1] <= 0 or dims[0] * dims[1] > MAX_PIXELS:
                raise ValueError("图片像素数量过大")
        else:
            raise ValueError("图片格式必须为 PNG/JPEG")
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("图片内容无效") from exc
    return raw


def validate_images(rows: Iterable[Mapping]) -> None:
    """Validate processImages/adviceImages for rows or persisted override values."""
    total = 0
    for row in rows or []:
        if not isinstance(row, Mapping):
            continue
        for field in ("processImages", "adviceImages"):
            raw_images = row.get(field)
            if raw_images is not None and not isinstance(raw_images, list):
                raise ValueError(f"{field} 必须是数组")
            images = raw_images or []
            if len(images) > MAX_IMAGES_PER_FIELD:
                raise ValueError(f"{field} 每项最多 4 张图片")
            for value in images:
                total += len(decode_image(value))
                if total > MAX_TOTAL_BYTES:
                    raise ValueError("图片总解码大小不得超过 3MiB")

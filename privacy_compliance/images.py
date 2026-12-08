# -*- coding: utf-8 -*-
"""Validation helpers for finding screenshots embedded as data URLs."""
import base64
import binascii
import io
import re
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
        raw = base64.b64decode(m.group(2), validate=True)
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
            if im.width * im.height > MAX_PIXELS:
                raise ValueError("图片像素数量过大")
            im.verify()
    except ImportError:
        if not (raw.startswith(b"\x89PNG\r\n\x1a\n") or raw.startswith(b"\xff\xd8\xff")):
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
            images = row.get(field) or []
            if not isinstance(images, list):
                raise ValueError(f"{field} 必须是数组")
            if len(images) > MAX_IMAGES_PER_FIELD:
                raise ValueError(f"{field} 每项最多 4 张图片")
            for value in images:
                total += len(decode_image(value))
                if total > MAX_TOTAL_BYTES:
                    raise ValueError("图片总解码大小不得超过 3MiB")

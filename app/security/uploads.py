import os
import tempfile

from fastapi import UploadFile

from app.core.config import settings
from app.core.errors import AppError


async def save_apk_temp(file: UploadFile) -> str:
    """Stream upload to a private temp file with a size cap and ZIP-signature check. Caller must delete."""
    name = (file.filename or "").lower()
    if not name.endswith(".apk"):
        raise AppError("invalid_file", "Only .apk files are accepted.", 400)
    limit = settings.max_apk_mb * 1024 * 1024
    fd, path = tempfile.mkstemp(suffix=".apk")
    os.chmod(path, 0o600)
    size, first = 0, b""
    try:
        with os.fdopen(fd, "wb") as out:
            while chunk := await file.read(1024 * 1024):
                if not first:
                    first = chunk[:4]
                size += len(chunk)
                if size > limit:
                    raise AppError("file_too_large", f"File exceeds {settings.max_apk_mb} MB.", 413)
                out.write(chunk)
        if first != b"PK\x03\x04":
            raise AppError("invalid_file", "File is not a valid APK (ZIP) archive.", 400)
        return path
    except Exception:
        if os.path.exists(path):
            os.remove(path)
        raise

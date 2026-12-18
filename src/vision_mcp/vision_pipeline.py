from __future__ import annotations
import hashlib
from pathlib import Path
from typing import Any
import cv2

def sanitize_ocr_text(raw_text: str, max_len: int = 120) -> str:
    stripped = "".join(ch for ch in raw_text if ch.isprintable())
    return stripped[:max_len]

def extract_keyframes_metadata(clip_path: Path, stride_sec: float = 2.0, max_frames: int = 8) -> list[dict[str, Any]]:
    cap = cv2.VideoCapture(str(clip_path))
    if not cap.isOpened():
        raise ValueError(f"Unable to open video clip: {clip_path}")
    try:
        fps = cap.get(cv2.CAP_PROP_FPS) or 30.0
        step = max(1, int(round(fps * stride_sec)))
        frames: list[dict[str, Any]] = []
        frame_idx = 0
        while len(frames) < max_frames:
            ok, frame = cap.read()
            if not ok:
                break
            if frame_idx % step == 0:
                encoded_ok, buf = cv2.imencode(".jpg", frame, [int(cv2.IMWRITE_JPEG_QUALITY), 85])
                if not encoded_ok:
                    raise ValueError(f"Failed to encode frame {frame_idx}")
                frames.append({
                    "frame_index": frame_idx,
                    "frame_ts_ms": int((frame_idx / fps) * 1000),
                    "frame_sha256": hashlib.sha256(buf.tobytes()).hexdigest(),
                    "width": int(frame.shape[1]),
                    "height": int(frame.shape[0]),
                    "untrusted_ocr_hint": sanitize_ocr_text(""),
                })
            frame_idx += 1
        return frames
    finally:
        cap.release()

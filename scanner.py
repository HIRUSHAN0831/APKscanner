import argparse
import ctypes
import io
import os
import sys
import zipfile
from pathlib import Path

import joblib
import numpy as np
import sklearn
from PIL import Image

BASE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
MODEL = BASE_DIR / "random_forest_model.joblib"
MAX_BYTES = 128 * 1024 ** 2

BANNER = r"""
    _    ____  _  __
   / \  |  _ \| |/ /___  ___ __ _ _ __  _ __   ___ _ __
  / _ \ | |_) | ' // __|/ __/ _` | '_ \| '_ \ / _ \ '__|
 / ___ \|  __/| . \\__ \ (_| (_| | | | | | | |  __/ |
/_/   \_\_|   |_|\_\___/\___\__,_|_| |_|_| |_|\___|_|
"""


def _supports_ansi():
    if os.environ.get("NO_COLOR") is not None or not sys.stdout.isatty():
        return False
    if os.name != "nt":
        return True
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        enable_vt = 0x0004  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
        if not (mode.value & enable_vt):
            if not kernel32.SetConsoleMode(handle, mode.value | enable_vt):
                return False
        return True
    except Exception:
        return False


def format_size(num_bytes):
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 ** 2:
        return f"{num_bytes / 1024:.2f} KiB ({num_bytes:,} B)"
    return f"{num_bytes / (1024 ** 2):.2f} MiB ({num_bytes:,} B)"


def print_report(apk_name, size_bytes, feature_count, prediction, saved_image=None):
    use_color = _supports_ansi()
    cyan_bright = "\x1b[1;36m" if use_color else ""
    cyan = "\x1b[36m" if use_color else ""
    dim = "\x1b[90m" if use_color else ""
    red_bright = "\x1b[1;31m" if use_color else ""
    green_bright = "\x1b[1;32m" if use_color else ""
    reset = "\x1b[0m" if use_color else ""

    result_label = "POTENTIAL MALWARE" if prediction == 1 else "LIKELY BENIGN"
    result_color = red_bright if prediction == 1 else green_bright

    print(f"{cyan_bright}{BANNER}{reset}")
    print(f"{dim}                 powered by Hirushan31.dev{reset}")
    print(f"{cyan}{'=' * 60}{reset}")
    print(f"  File       : {apk_name}")
    print(f"  Size       : {format_size(size_bytes)}")
    print(f"  Image      : 128 x 128 | Features: {feature_count}")
    if saved_image:
        print(f"  Saved PNG  : {saved_image}")
    print(f"  Result     : {result_color}{result_label}{reset}")
    print(f"{cyan}{'=' * 60}{reset}")
    print(f"{dim}Screening only. A benign prediction does not prove safety.{reset}")

def byte_image(raw):
    data = np.frombuffer(raw, dtype=np.uint8)
    rows = np.empty((128, 128), dtype=np.uint8)
    for i, part in enumerate(np.array_split(data, 128)):
        counts = np.bincount(part >> 1, minlength=128)
        level = np.sqrt(np.minimum(1.0, 16.0 * counts / part.size))
        rows[i] = np.rint(255 * level).astype(np.uint8)
    return rows

def features(pictures):
    blocks = pictures.astype(np.float32).reshape(-1, 8, 16, 8, 16) / 255
    return np.column_stack([
        stat(axis=(2, 4)).reshape(len(blocks), -1)
        for stat in (blocks.mean, blocks.std)
    ])

def main():
    parser = argparse.ArgumentParser(description="Static Android APK malware screening")
    parser.add_argument("apk", type=Path, help="Path to an authorized APK")
    parser.add_argument("--image", type=Path, help="Optional new grayscale PNG path")
    args = parser.parse_args()

    try:
        if not args.apk.is_file():
            raise ValueError("APK file not found")
        with args.apk.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        if not 128 <= len(raw) <= MAX_BYTES:
            raise ValueError("Supported file size is 128 bytes to 128 MiB")
        if raw[:4] != b"PK\x03\x04":
            raise ValueError("Unsupported APK header")
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            archive.getinfo("AndroidManifest.xml")

        if sklearn.__version__ != "1.6.1":
            raise ValueError("Install the package versions in requirements.txt")
        if not MODEL.is_file():
            raise ValueError("Missing random_forest_model.joblib")

        # Only load the trusted model produced by your notebook.
        model = joblib.load(MODEL)
        image = byte_image(raw)
        x = features(image[np.newaxis, :, :])
        prediction = int(model.predict(x)[0])
        if prediction not in (0, 1):
            raise ValueError("Unexpected model class")

        if args.image:
            if args.image.suffix.lower() != ".png" or args.image.exists():
                raise ValueError("Use a new .png path for the image")
            with args.image.open("xb") as output:
                Image.fromarray(image).save(output, format="PNG")

        print_report(
            apk_name=args.apk.name,
            size_bytes=len(raw),
            feature_count=x.shape[1],
            prediction=prediction,
            saved_image=args.image,
        )
        return prediction

    except Exception as error:
        print("Scan failed:", error, file=sys.stderr)
        return 2

if __name__ == "__main__":
    sys.exit(main())

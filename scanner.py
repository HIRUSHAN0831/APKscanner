import argparse
import ctypes
import io
import os
import re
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
MAX_MANIFEST_BYTES = 4 * 1024 ** 2

BANNER = r"""
    _    ____  _  __
   / \  |  _ \| |/ /___  ___ __ _ _ __  _ __   ___ _ __
  / _ \ | |_) | ' // __|/ __/ _` | '_ \| '_ \ / _ \ '__|
 / ___ \|  __/| . \\__ \ (_| (_| | | | | | | |  __/ |
/_/   \_\_|   |_|\_\___/\___\__,_|_| |_|_| |_|\___|_|
"""

CATEGORY_DESCRIPTIONS = {
    "Benign": "Normal, non-malicious application.",
    "SMS2": "Misuses text messages.",
    "Banking": "Steals banking information.",
    "Adware": "Displays unwanted advertisements.",
    "Riskware": "Creates security risks.",
}

CATEGORY_INDICATORS = {
    "SMS2": [
        ("android.permission.SEND_SMS", "SEND_SMS"),
        ("android.permission.RECEIVE_SMS", "RECEIVE_SMS"),
        ("android.permission.READ_SMS", "READ_SMS"),
        ("android.permission.WRITE_SMS", "WRITE_SMS"),
        ("android.permission.RECEIVE_WAP_PUSH", "RECEIVE_WAP_PUSH"),
        ("android.permission.RECEIVE_MMS", "RECEIVE_MMS"),
    ],
    "Banking": [
        ("android.permission.BIND_ACCESSIBILITY_SERVICE", "BIND_ACCESSIBILITY_SERVICE"),
        ("android.accessibilityservice.AccessibilityService", "AccessibilityService"),
        ("android.permission.SYSTEM_ALERT_WINDOW", "SYSTEM_ALERT_WINDOW"),
        ("android.permission.PACKAGE_USAGE_STATS", "PACKAGE_USAGE_STATS"),
        ("android.permission.GET_TASKS", "GET_TASKS"),
        ("android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS", "IGNORE_BATTERY_OPT"),
        ("android.permission.READ_CALL_LOG", "READ_CALL_LOG"),
        ("android.permission.CALL_PHONE", "CALL_PHONE"),
    ],
    "Adware": [
        ("com.google.android.gms.ads", "Google Ads SDK"),
        ("com.startapp.", "StartApp SDK"),
        ("com.airpush.", "Airpush SDK"),
        ("com.inmobi.", "InMobi SDK"),
        ("com.applovin.", "AppLovin SDK"),
        ("com.ironsource.", "ironSource SDK"),
        ("com.chartboost.", "Chartboost SDK"),
        ("com.tapjoy.", "Tapjoy SDK"),
        ("com.unity3d.ads", "Unity Ads SDK"),
        ("com.vungle.", "Vungle SDK"),
        ("com.facebook.ads", "Facebook Ads SDK"),
        ("com.adcolony.", "AdColony SDK"),
        ("com.mopub.", "MoPub SDK"),
        ("leadbolt", "Leadbolt SDK"),
        ("adactivity", "AdActivity"),
    ],
    "Riskware": [
        ("android.permission.BIND_DEVICE_ADMIN", "BIND_DEVICE_ADMIN"),
        ("android.app.action.DEVICE_ADMIN_ENABLED", "DEVICE_ADMIN"),
        ("android.permission.REQUEST_INSTALL_PACKAGES", "REQUEST_INSTALL_PACKAGES"),
        ("android.permission.INSTALL_PACKAGES", "INSTALL_PACKAGES"),
        ("android.permission.DELETE_PACKAGES", "DELETE_PACKAGES"),
        ("android.permission.WRITE_SETTINGS", "WRITE_SETTINGS"),
        ("android.permission.MANAGE_EXTERNAL_STORAGE", "MANAGE_EXTERNAL_STORAGE"),
        ("android.permission.READ_PHONE_STATE", "READ_PHONE_STATE"),
        ("android.permission.ACCESS_FINE_LOCATION", "ACCESS_FINE_LOCATION"),
        ("android.permission.RECORD_AUDIO", "RECORD_AUDIO"),
        ("android.permission.CAMERA", "CAMERA"),
        ("android.permission.READ_CONTACTS", "READ_CONTACTS"),
        ("android.permission.RECEIVE_BOOT_COMPLETED", "RECEIVE_BOOT_COMPLETED"),
    ],
}


def _safe_text(value):
    return "".join(ch if ch.isprintable() else "?" for ch in str(value))


def _extract_manifest_strings(manifest_bytes):
    ascii_parts = [m.decode("ascii", errors="ignore") for m in re.findall(rb"[\x20-\x7e]{4,}", manifest_bytes)]
    utf16_parts = [m.decode("utf-16le", errors="ignore") for m in re.findall(rb"(?:[\x20-\x7e]\x00){4,}", manifest_bytes)]
    return "\n".join(ascii_parts + utf16_parts).lower()


def analyze_apk_hints(archive):
    with archive.open("AndroidManifest.xml") as mf:
        manifest_bytes = mf.read(MAX_MANIFEST_BYTES)
    haystack = _extract_manifest_strings(manifest_bytes)
    entry_names = "\n".join(archive.namelist()[:2000]).lower()
    combined = f"{haystack}\n{entry_names}"

    matches = []
    for category, patterns in CATEGORY_INDICATORS.items():
        found = []
        for token, label in patterns:
            if token.lower() in combined and label not in found:
                found.append(label)
        if found:
            matches.append((category, found))

    # Rank higher-specificity malware families ahead of generic Riskware on ties
    priority = {"Banking": 0, "SMS2": 1, "Adware": 2, "Riskware": 3}
    matches.sort(key=lambda item: (-len(item[1]), priority.get(item[0], 99)))
    return matches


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


def print_report(apk_name, size_bytes, feature_count, prediction, confidence=None, hints=None, saved_image=None):
    use_color = _supports_ansi()
    cyan_bright = "\x1b[1;36m" if use_color else ""
    cyan = "\x1b[36m" if use_color else ""
    dim = "\x1b[90m" if use_color else ""
    red_bright = "\x1b[1;31m" if use_color else ""
    green_bright = "\x1b[1;32m" if use_color else ""
    yellow_bright = "\x1b[1;33m" if use_color else ""
    reset = "\x1b[0m" if use_color else ""

    result_label = "POTENTIAL MALWARE" if prediction == 1 else "LIKELY BENIGN"
    result_color = red_bright if prediction == 1 else green_bright
    conf_text = f" ({confidence:.1f}% confidence)" if confidence is not None else ""

    print(f"{cyan_bright}{BANNER}{reset}")
    print(f"{dim}                 hirushanrajapaksha.dev{reset}")
    print(f"{cyan}{'=' * 60}{reset}")
    print(f"  File       : {_safe_text(apk_name)}")
    print(f"  Size       : {format_size(size_bytes)}")
    print(f"  Image      : 128 x 128 | Features: {feature_count}")
    if saved_image:
        print(f"  Saved PNG  : {_safe_text(saved_image)}")
    print(f"  Result     : {result_color}{result_label}{reset}{conf_text}")

    if prediction == 0:
        print(f"  About      : Benign - {CATEGORY_DESCRIPTIONS['Benign']}")
    elif hints:
        top_category, top_labels = hints[0]
        print(f"  Likely Type: {yellow_bright}{top_category}{reset} - {CATEGORY_DESCRIPTIONS[top_category]}")
        shown_labels = ", ".join(top_labels[:5])
        print(f"  Indicators : {shown_labels}")
        for other_cat, other_labels in hints[1:3]:
            preview = ", ".join(other_labels[:3])
            print(f"  Other Hint : {other_cat} - {CATEGORY_DESCRIPTIONS[other_cat]} ({preview})")
    else:
        print("  About      : Suspicious APK (may be Riskware, SMS2, Banking, or Adware).")
        print("  Likely Type: Unknown (no clear manifest permission/SDK indicators found)")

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
            hints = analyze_apk_hints(archive)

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

        confidence = None
        if hasattr(model, "predict_proba"):
            probs = model.predict_proba(x)[0]
            classes = list(getattr(model, "classes_", [0, 1]))
            if prediction in classes:
                confidence = float(probs[classes.index(prediction)]) * 100.0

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
            confidence=confidence,
            hints=hints,
            saved_image=args.image,
        )
        return prediction

    except Exception as error:
        print("Scan failed:", error, file=sys.stderr)
        return 2

if __name__ == "__main__":
    sys.exit(main())

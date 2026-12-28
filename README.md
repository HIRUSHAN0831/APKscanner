# APKScanner

Static Android APK malware screening command-line tool powered by a pre-trained **Random Forest** classifier.

> **Disclaimer:** APKScanner is intended for static screening only. A `LIKELY BENIGN` prediction does **not** guarantee that an APK is safe. Only scan files you are authorized to analyze.

---

## Features

- **Fast static screening** — inspects raw APK bytes without executing or decompiling the app.
- **Input validation** — verifies file size (128 bytes to 128 MiB), ZIP header (`PK\x03\x04`), and presence of `AndroidManifest.xml`.
- **Byte-image visualization** — converts APK bytes into a `128 × 128` grayscale byte-distribution image, with optional PNG export (`--image`).
- **Standalone Windows executable & installer** — packaged via PyInstaller and Inno Setup with automatic user `PATH` registration.
- **Script-friendly exit codes** — returns distinct exit codes for benign, potential malware, and error conditions.

---

## How It Works

1. **Validation**: Ensures the target is a valid APK archive within `128 B – 128 MiB` containing `AndroidManifest.xml`.
2. **Byte-to-Image Mapping**: Splits the raw byte stream into 128 chunks and builds a `128 × 128` grayscale intensity matrix from byte-bin counts.
3. **Feature Extraction**: Divides the `128 × 128` image into an `8 × 8` grid of `16 × 16` blocks and computes the mean and standard deviation per block (`128` features total).
4. **Classification**: Evaluates the feature vector with `random_forest_model.joblib` (`scikit-learn==1.6.1`) to predict `LIKELY BENIGN` or `POTENTIAL MALWARE`.

---

## Usage

### Option 1: Windows Installer (Recommended)

1. Download and run `APKScannerSetup.exe` from the [Releases](https://github.com/HIRUSHAN0831/APKscanner/releases) page (installs to `%LOCALAPPDATA%\Programs\APKScanner` and adds `apkscan` to your user `PATH`).
2. Open a new terminal and run:

```powershell
apkscan path\to\app.apk
```

To also save the generated `128 × 128` grayscale byte-distribution image as a new PNG file:

```powershell
apkscan path\to\app.apk --image output.png
```

### Option 2: Run from Source (Python)

```powershell
git clone https://github.com/HIRUSHAN0831/APKscanner.git
cd APKscanner

python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

python scanner.py path\to\app.apk
```

On Windows, you can also invoke the bundled wrapper script:

```powershell
.\apkscan.cmd path\to\app.apk
```

---

## Sample Output

```text
    _    ____  _  __
   / \  |  _ \| |/ /___  ___ __ _ _ __  _ __   ___ _ __
  / _ \ | |_) | ' // __|/ __/ _` | '_ \| '_ \ / _ \ '__|
 / ___ \|  __/| . \\__ \ (_| (_| | | | | | | |  __/ |
/_/   \_\_|   |_|\_\___/\___\__,_|_| |_|_| |_|\___|_|

                 hirushanrajapaksha.dev
============================================================
  File       : sample.apk
  Size       : 2.45 MiB (2,569,011 B)
  Image      : 128 x 128 | Features: 128
  Result     : LIKELY BENIGN (91.4% confidence)
  About      : Benign - Normal, non-malicious application.
============================================================
Screening only. A benign prediction does not prove safety.
```

---

## Exit Codes

| Code | Meaning |
| ---: | --- |
| `0` | `LIKELY BENIGN` |
| `1` | `POTENTIAL MALWARE` |
| `2` | Scan failed (invalid file, missing model, or runtime error) |

---

## Building from Source (Windows)

### 1. Build Standalone Executable (PyInstaller)

```powershell
pip install pyinstaller
python -m PyInstaller --clean --noconfirm apkscan.spec
```

This outputs `dist\apkscan\apkscan.exe` with `random_forest_model.joblib` bundled.

### 2. Build Windows Installer (Inno Setup)

With [Inno Setup](https://jrsoftware.org/isinfo.php) installed:

```powershell
& "C:\Program Files\Inno Setup 7\ISCC.exe" "[Setup].txtAPKScannerSetup.iss"
```

This generates `release\APKScannerSetup.exe`.

---

## Project Structure

```text
APKScanner/
├── scanner.py                     # Main CLI scanner & feature extraction
├── random_forest_model.joblib     # Pre-trained Random Forest model (scikit-learn 1.6.1)
├── requirements.txt               # Python dependencies
├── apkscan.cmd                    # Windows batch launcher for local .venv
├── apkscan.spec                   # PyInstaller build specification
├── [Setup].txtAPKScannerSetup.iss # Inno Setup installer script
└── README.md
```

---

## Requirements

- Python 3.10+ (tested on Python 3.13)
- `scikit-learn==1.6.1` *(exact version required to load `random_forest_model.joblib`)*
- `numpy`, `scipy`, `joblib`, `Pillow`

---

## Author

**hirushanrajapaksha.dev** — [hirushanrajapaksha.dev](https://github.com/HIRUSHAN0831)

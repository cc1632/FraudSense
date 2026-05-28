

from __future__ import annotations

import argparse
import io
import json
import os
import re
import subprocess
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

@dataclass
class IconExtractionResult:
    

    apk_path: str
    app_name: str
    package_name: str
    icon_path: str
    icon_source: str
    success: bool
    message: str = ""

def _safe_name(name: str, fallback: str) -> str:
    
    raw = (name or "").strip()
    if not raw:
        raw = fallback
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", raw)
    safe = safe.strip("._-")
    return safe or fallback

def _list_apks(input_dir: str) -> List[str]:
    
    apks: List[str] = []
    for root, _dirs, files in os.walk(input_dir):
        for fn in files:
            if fn.lower().endswith(".apk"):
                apks.append(os.path.join(root, fn))
    apks.sort()
    return apks

def _get_basic_info(apk_path: str) -> Dict[str, str]:
    
    info = {"app_name": "", "package_name": ""}

    try:
        try:
            from androguard.core.apk import APK
        except ImportError:
            from androguard.core.bytecodes.apk import APK  

        apk = APK(apk_path)
        info["app_name"] = apk.get_app_name() or ""
        info["package_name"] = apk.get_package() or ""
        if info["app_name"] and info["package_name"]:
            return info
    except Exception:
        pass

    try:
        r = subprocess.run(
            ["aapt", "dump", "badging", apk_path],
            capture_output=True,
            text=True,
            timeout=20,
        )
        out = r.stdout or ""
        pkg_m = re.search(r"package:\s+name='([^']+)'", out)
        app_m = re.search(r"application-label:'([^']+)'", out)
        if pkg_m:
            info["package_name"] = pkg_m.group(1)
        if app_m:
            info["app_name"] = app_m.group(1)
    except Exception:
        pass

    return info

def _get_icon_hint(apk_path: str) -> Optional[str]:
    
    try:
        r = subprocess.run(
            ["aapt", "dump", "badging", apk_path],
            capture_output=True,
            text=True,
            timeout=20,
        )
        out = r.stdout or ""
        m = re.search(r"application:.*?icon='([^']+)'", out)
        if m:
            return m.group(1)
    except Exception:
        pass

    try:
        try:
            from androguard.core.apk import APK
        except ImportError:
            from androguard.core.bytecodes.apk import APK  

        apk = APK(apk_path)
        icon = apk.get_app_icon()
        if isinstance(icon, str) and icon:
            return icon
    except Exception:
        pass

    return None

def _choose_icon_by_heuristic(zf: zipfile.ZipFile) -> Optional[str]:
    
    candidates: List[tuple[int, int, int, str]] = []

    for fi in zf.filelist:
        name = fi.filename.lower()
        if not name.startswith("res/"):
            continue
        if not name.endswith((".png", ".jpg", ".jpeg", ".webp")):
            continue
        if not (8 * 1024 <= fi.file_size <= 300 * 1024):
            continue

        pri = 0
        if "ic_launcher" in name or "launcher" in name:
            pri = 5
        elif "app_icon" in name or "icon" in name or "logo" in name:
            pri = 3
        else:
            continue

        try:
            from PIL import Image

            data = zf.read(fi.filename)
            img = Image.open(io.BytesIO(data))
            w, h = img.size
            if h <= 0:
                continue
            ratio = w / h
            if not (0.75 <= ratio <= 1.25):
                continue

            density = 0
            if "xxxhdpi" in name:
                density = 4
            elif "xxhdpi" in name:
                density = 3
            elif "xhdpi" in name:
                density = 2
            elif "hdpi" in name:
                density = 1

            candidates.append((pri, density, w, fi.filename))
        except Exception:
            continue

    if not candidates:
        return None

    candidates.sort(reverse=True)
    return candidates[0][3]

def _find_icon_entry(apk_path: str) -> Optional[str]:
    
    hint = _get_icon_hint(apk_path)

    with zipfile.ZipFile(apk_path, "r") as zf:
        namelist = set(zf.namelist())

        if hint:
            paths = [hint]
            if not hint.startswith("res/"):
                paths.append(f"res/{hint}")
            if hint.startswith("res/"):
                paths.append(hint.replace("res/", "", 1))

            for p in paths:
                if p in namelist:
                    return p

            base = Path(hint).stem
            exts = (".png", ".jpg", ".jpeg", ".webp")
            derived: List[tuple[int, str]] = []
            for n in namelist:
                lower = n.lower()
                if base and base in Path(lower).stem and lower.endswith(exts):
                    density = 0
                    if "xxxhdpi" in lower:
                        density = 4
                    elif "xxhdpi" in lower:
                        density = 3
                    elif "xhdpi" in lower:
                        density = 2
                    elif "hdpi" in lower:
                        density = 1
                    derived.append((density, n))
            if derived:
                derived.sort(reverse=True)
                return derived[0][1]

        return _choose_icon_by_heuristic(zf)

def extract_icon_from_apk(apk_path: str, output_dir: str) -> IconExtractionResult:
    
    apk_stem = Path(apk_path).stem
    info = _get_basic_info(apk_path)
    app_name = info.get("app_name") or apk_stem
    package_name = info.get("package_name") or "unknown.package"

    try:
        icon_hint = _get_icon_hint(apk_path)
        if icon_hint and icon_hint.lower().endswith(".xml"):
            return IconExtractionResult(
                apk_path=apk_path,
                app_name=app_name,
                package_name=package_name,
                icon_path="",
                icon_source=icon_hint,
                success=False,
                message="icon hidden (xml resource); possible obfuscation or high-security app",
            )

        icon_entry = _find_icon_entry(apk_path)
        if not icon_entry:
            return IconExtractionResult(
                apk_path=apk_path,
                app_name=app_name,
                package_name=package_name,
                icon_path="",
                icon_source="",
                success=False,
                message="icon not found",
            )

        os.makedirs(output_dir, exist_ok=True)

        app_safe = _safe_name(app_name, apk_stem)
        pkg_safe = _safe_name(package_name, "pkg")
        ext = Path(icon_entry).suffix.lower() or ".png"
        save_name = f"{app_safe}__{pkg_safe}{ext}"
        save_path = os.path.join(output_dir, save_name)

        with zipfile.ZipFile(apk_path, "r") as zf:
            data = zf.read(icon_entry)

        with open(save_path, "wb") as f:
            f.write(data)

        return IconExtractionResult(
            apk_path=apk_path,
            app_name=app_name,
            package_name=package_name,
            icon_path=save_path,
            icon_source=icon_entry,
            success=True,
            message="ok",
        )
    except Exception as exc:
        return IconExtractionResult(
            apk_path=apk_path,
            app_name=app_name,
            package_name=package_name,
            icon_path="",
            icon_source="",
            success=False,
            message=str(exc),
        )

def extract_icons_from_directory(input_dir: str, output_dir: str) -> List[IconExtractionResult]:
    
    apks = _list_apks(input_dir)
    results: List[IconExtractionResult] = []
    for apk in apks:
        results.append(extract_icon_from_apk(apk, output_dir))
    return results

def _save_mapping(results: List[IconExtractionResult], output_dir: str) -> str:
    
    mapping = []
    for r in results:
        mapping.append(
            {
                "apk_path": r.apk_path,
                "app_name": r.app_name,
                "package_name": r.package_name,
                "icon_path": r.icon_path,
                "icon_source": r.icon_source,
                "success": r.success,
                "message": r.message,
            }
        )

    os.makedirs(output_dir, exist_ok=True)
    path = os.path.join(output_dir, "icon_mapping.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(mapping, f, ensure_ascii=False, indent=2)
    return path

def main() -> int:
    
    parser = argparse.ArgumentParser(description="Batch extract APK icons from a directory.")
    parser.add_argument("--input-dir", required=True, help="Directory containing APK files.")
    parser.add_argument("--output-dir", required=True, help="Directory to store extracted icons.")
    args = parser.parse_args()

    results = extract_icons_from_directory(args.input_dir, args.output_dir)
    mapping_path = _save_mapping(results, args.output_dir)

    total = len(results)
    ok = sum(1 for r in results if r.success)
    fail = total - ok

    print(f"[IconExtractor] total={total}, success={ok}, failed={fail}")
    print(f"[IconExtractor] mapping={mapping_path}")
    return 0 if fail == 0 else 1

if __name__ == "__main__":
    raise SystemExit(main())

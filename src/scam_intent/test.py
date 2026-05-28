

import os, sys, re, json, shutil, struct, subprocess, tempfile, zipfile
from pathlib import Path
from xml.etree import ElementTree as ET
from collections import defaultdict
from io import BytesIO

try:
    from androguard.core.apk import APK as _APK
    HAS_ANDROGUARD = True
except ImportError:
    try:
        from androguard.core.bytecodes.apk import APK as _APK
        HAS_ANDROGUARD = True
    except ImportError:
        HAS_ANDROGUARD = False

try:
    from PIL import Image, ImageDraw
    HAS_PIL = True
except ImportError:
    HAS_PIL = False

ANDROID_NS = "http://schemas.android.com/apk/res/android"

DENSITY_MAP = {
    "ldpi": 120, "mdpi": 160, "tvdpi": 213, "hdpi": 240,
    "xhdpi": 320, "xxhdpi": 480, "xxxhdpi": 640,
    "anydpi": 0,   
    "nodpi": 1,
}

ICON_KEYWORDS = [
    "ic_launcher", "ic_launcher_round", "ic_launcher_foreground",
    "ic_launcher_background", "app_icon", "ic_logo", "launcher_icon",
]

SPLASH_KEYWORDS = [
    "splash", "launch", "brand", "welcome", "start_bg",
    "splash_screen", "bg_splash", "img_splash", "logo_splash",
]

MIN_SPLASH_BYTES = 100 * 1024
MAX_FALLBACK_UI_BYTES = 2 * 1024 * 1024
MIN_RECT_RATIO = 1.35

def density_of(path: str) -> int:
    
    p = path.lower()
    for key, val in sorted(DENSITY_MAP.items(), key=lambda x: -x[1]):
        if key in p:
            return val
    return 0

def find_tool(name: str) -> str | None:
    
    found = shutil.which(name)
    if found:
        return found
    for env in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        sdk = os.environ.get(env, "")
        if not sdk:
            continue
        bt = os.path.join(sdk, "build-tools")
        if os.path.isdir(bt):
            for ver in sorted(os.listdir(bt), reverse=True):
                p = os.path.join(bt, ver, name)
                for ext in ("", ".exe", ".bat"):
                    if os.path.isfile(p + ext):
                        return p + ext
    return None

def image_pixels(path: str) -> int:
    
    if not HAS_PIL or not os.path.isfile(path):
        return 0
    try:
        with Image.open(path) as img:
            return img.width * img.height
    except Exception:
        return 0

def image_size_tuple(path: str) -> tuple:
    if not HAS_PIL or not os.path.isfile(path):
        return (0, 0)
    try:
        with Image.open(path) as img:
            return (img.width, img.height)
    except Exception:
        return (0, 0)

def file_size(path: str) -> int:
    if not os.path.isfile(path):
        return 0
    try:
        return os.path.getsize(path)
    except Exception:
        return 0

def rect_ratio(w: int, h: int) -> float:
    if w <= 0 or h <= 0:
        return 0.0
    return max(w, h) / max(1, min(w, h))

def image_is_colorful_bytes(data: bytes) -> bool:
    
    if not HAS_PIL or not data:
        return False
    try:
        with Image.open(BytesIO(data)) as img:
            rgb = img.convert("RGB")
            rgb.thumbnail((128, 128), Image.LANCZOS)
            extrema = rgb.getextrema()  
            spread = max((mx - mn) for mn, mx in extrema)
            if spread < 10:
                return False
            colors = rgb.getcolors(maxcolors=128 * 128)
            if colors is not None and len(colors) <= 8:
                return False
            return True
    except Exception:
        return False

def safe_filename(s: str) -> str:
    return re.sub(r'[^\w\-.]', '_', s)

def composite_adaptive_icon(fg_path: str, bg_path: str, out_path: str, size=1024):
    
    if not HAS_PIL:
        return False
    try:
        canvas_size = size  
        layer_size = int(canvas_size * 108 / 72)  
        offset = (canvas_size - layer_size) // 2

        canvas = Image.new("RGBA", (canvas_size, canvas_size), (0, 0, 0, 0))

        if bg_path and os.path.isfile(bg_path):
            bg = Image.open(bg_path).convert("RGBA").resize(
                (layer_size, layer_size), Image.LANCZOS)
            canvas.paste(bg, (offset, offset), bg)

        if fg_path and os.path.isfile(fg_path):
            fg = Image.open(fg_path).convert("RGBA").resize(
                (layer_size, layer_size), Image.LANCZOS)
            canvas.paste(fg, (offset, offset), fg)

        mask = Image.new("L", (canvas_size, canvas_size), 0)
        draw = ImageDraw.Draw(mask)
        draw.ellipse((0, 0, canvas_size, canvas_size), fill=255)
        canvas.putalpha(mask)

        canvas.save(out_path, "PNG")
        return True
    except Exception as e:
        print(f"    [WARN] adaptive icon 合成失败: {e}")
        return False

class APKExtractor:
    SKIP_APKTOOL = False

    def __init__(self, apk_path: str, output_root: str):
        self.apk_path = apk_path
        self.apk_name = Path(apk_path).stem
        self.out = os.path.join(output_root, safe_filename(self.apk_name))
        os.makedirs(self.out, exist_ok=True)

        self.info = dict(
            apk=apk_path, package="", app_name="", version="",
            launch_activity="",
            icons=[],          
            best_icon="",
            adaptive_icon_composite="",
            launch_images=[],  
            best_launch_image="",
        )

    def run(self) -> dict:
        info_path = os.path.join(self.out, "info.json")
        if os.path.exists(info_path):
            try:
                with open(info_path, "r", encoding="utf-8") as f:
                    cached = json.load(f)
                if isinstance(cached, dict) and ("best_icon" in cached or "best_launch_image" in cached):
                    self.info = cached
                    print(f"  ️ 复用已提取: {os.path.basename(self.apk_path)}")
                    return self.info
            except Exception:
                pass  

        print(f"\n{'━'*60}")
        print(f"   {os.path.basename(self.apk_path)}")
        print(f"{'━'*60}")

        self._step1_androguard()
        self._step2_aapt()
        self._step3_zip_icons()
        self._step4_adaptive_icon()
        self._step5_launch_screen()
        self._step6_zip_splash()
        self._pick_best()
        self._save()
        return self.info

    def _step1_androguard(self):
        if self.info.get("package") and self.info.get("app_name"):
            print(f"   跳过androguard (基本信息已预填: {self.info['app_name']})")
            return
        if not HAS_ANDROGUARD:
            return
        try:
            apk = _APK(self.apk_path)
            self.info["package"] = apk.get_package() or ""
            self.info["app_name"] = apk.get_app_name() or ""
            self.info["version"] = apk.get_androidversion_name() or ""

            main = apk.get_main_activity()
            if main:
                self.info["launch_activity"] = main

            for dpi in (640, 480, 320, 240, 160, 120):
                try:
                    icon_name = apk.get_app_icon(max_dpi=dpi)
                    if not icon_name:
                        continue
                    data = apk.get_file(icon_name)
                    if not data:
                        continue
                    ext = os.path.splitext(icon_name)[1] or ".png"
                    if ext.lower() == ".xml":
                        continue  
                    fname = f"ag_icon_{dpi}{ext}"
                    fpath = os.path.join(self.out, fname)
                    with open(fpath, "wb") as f:
                        f.write(data)
                    w, h = image_size_tuple(fpath)
                    self.info["icons"].append(dict(
                        path=fpath, source="androguard", density=dpi,
                        w=w, h=h, original=icon_name,
                    ))
                except Exception:
                    pass
            print(f"   androguard: 提取 {len(self.info['icons'])} 个图标")
        except Exception as e:
            print(f"  ️  androguard 失败: {e}")

    def _step2_aapt(self):
        aapt = find_tool("aapt2") or find_tool("aapt")
        if not aapt:
            return
        try:
            out = subprocess.run(
                [aapt, "dump", "badging", self.apk_path],
                capture_output=True, text=True, timeout=30,
            ).stdout

            if not self.info["package"]:
                m = re.search(r"package: name='([^']+)'", out)
                if m: self.info["package"] = m.group(1)

            if not self.info["app_name"]:
                m = re.search(r"application-label(?:-\w+)?:'([^']+)'", out)
                if m: self.info["app_name"] = m.group(1)

            if not self.info["launch_activity"]:
                m = re.search(r"launchable-activity: name='([^']+)'", out)
                if m: self.info["launch_activity"] = m.group(1)

            for m in re.finditer(r"application-icon-(\d+):'([^']+)'", out):
                dpi, internal = int(m.group(1)), m.group(2)
                self._zip_extract(internal, f"aapt_{dpi}", dpi, "aapt")
            print(f"   aapt: 基本信息已补充")
        except Exception as e:
            print(f"  ️  aapt 失败: {e}")

    def _step3_zip_icons(self):
        count = 0
        try:
            with zipfile.ZipFile(self.apk_path) as zf:
                for entry in zf.namelist():
                    low = entry.lower()
                    if not low.endswith((".png", ".webp", ".jpg", ".jpeg")):
                        continue
                    if not any(kw in low for kw in ICON_KEYWORDS):
                        continue
                    if any(i.get("original") == entry for i in self.info["icons"]):
                        continue
                    dpi = density_of(entry)
                    self._zip_extract(entry, f"zip_{safe_filename(entry)}",
                                      dpi, "zip_scan")
                    count += 1
        except Exception as e:
            print(f"  ️  ZIP 扫描失败: {e}")
        if count:
            print(f"   ZIP 扫描: 额外发现 {count} 个图标文件")

    def _step4_adaptive_icon(self):
        
        fg_best, bg_best = None, None
        fg_rank, bg_rank = -1, -1

        try:
            with zipfile.ZipFile(self.apk_path) as zf:
                adaptive_xmls = [n for n in zf.namelist()
                                 if "anydpi" in n.lower()
                                 and "ic_launcher" in n.lower()
                                 and n.lower().endswith(".xml")
                                 and "round" not in n.lower()]

                if not adaptive_xmls:
                    return

                for entry in zf.namelist():
                    low = entry.lower()
                    if not low.endswith((".png", ".webp")):
                        continue
                    rank = density_of(entry)
                    if "ic_launcher_foreground" in low:
                        if rank > fg_rank:
                            fg_rank = rank
                            fg_best = entry
                    elif "ic_launcher_background" in low:
                        if rank > bg_rank:
                            bg_rank = rank
                            bg_best = entry

                if not fg_best:
                    return

                fg_path = os.path.join(self.out, "adaptive_fg.png")
                bg_path = os.path.join(self.out, "adaptive_bg.png") if bg_best else None
                with open(fg_path, "wb") as f:
                    f.write(zf.read(fg_best))
                if bg_best:
                    with open(bg_path, "wb") as f:
                        f.write(zf.read(bg_best))

                fg_w, fg_h = image_size_tuple(fg_path)
                bg_w, bg_h = image_size_tuple(bg_path) if bg_path else (0, 0)
                source_layer = max(min(fg_w, fg_h), min(bg_w, bg_h), 0)
                source_canvas = int(source_layer * 72 / 108) if source_layer else 0

                existing_canvas = 0
                for ic in self.info["icons"]:
                    existing_canvas = max(existing_canvas,
                                          min(ic.get("w", 0), ic.get("h", 0)))

                target_canvas = 0
                if source_canvas and existing_canvas:
                    target_canvas = min(source_canvas, existing_canvas)
                else:
                    target_canvas = source_canvas or existing_canvas

                if target_canvas <= 0:
                    return

                comp_path = os.path.join(self.out, "adaptive_composite.png")
                if composite_adaptive_icon(fg_path, bg_path, comp_path,
                                           size=target_canvas):
                    self.info["adaptive_icon_composite"] = comp_path
                    w, h = image_size_tuple(comp_path)
                    adaptive_density = max(fg_rank, bg_rank, 0)
                    self.info["icons"].append(dict(
                        path=comp_path, source="adaptive_composite",
                        density=adaptive_density, w=w, h=h, original="composite",
                    ))
                    print(f"   Adaptive Icon 合成: {w}x{h}")

        except Exception as e:
            print(f"  ️  Adaptive icon 处理失败: {e}")

    def _step5_launch_screen(self):
        if self.SKIP_APKTOOL:
            return
        apktool = find_tool("apktool")
        if not apktool:
            print("  ️  apktool 未找到，跳过启动页深度分析")
            return

        tmpdir = tempfile.mkdtemp(prefix="apkx_")
        try:
            print("   apktool 反编译中...")
            r = subprocess.run(
                [apktool, "d", "-f", "-s", "-o", tmpdir, self.apk_path],
                capture_output=True, text=True, timeout=180,
            )
            if r.returncode != 0:
                r = subprocess.run(
                    [apktool, "d", "-f", "-o", tmpdir, self.apk_path],
                    capture_output=True, text=True, timeout=180,
                )
            if r.returncode != 0:
                print(f"  ️  apktool 反编译失败")
                return

            manifest = os.path.join(tmpdir, "AndroidManifest.xml")
            if not os.path.isfile(manifest):
                return

            tree = ET.parse(manifest)
            root = tree.getroot()

            launcher = self._find_launcher(root)
            if launcher:
                self.info["launch_activity"] = launcher
            print(f"   Launcher: {launcher or '未找到'}")

            res_dir = os.path.join(tmpdir, "res")

            if launcher:
                self._extract_theme_bg(root, launcher, res_dir)

            if launcher:
                self._extract_layout_images(launcher, res_dir)

            self._scan_splash_theme_items(res_dir)

            self._scan_splash_drawables(res_dir)

        except Exception as e:
            print(f"  ️  启动页分析异常: {e}")
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def _find_launcher(self, manifest_root) -> str | None:
        
        ns = ANDROID_NS
        for tag in ("activity", "activity-alias"):
            for act in manifest_root.iter(tag):
                for intf in act.iter("intent-filter"):
                    actions = {a.get(f"{{{ns}}}name") for a in intf.iter("action")}
                    cats = {c.get(f"{{{ns}}}name") for c in intf.iter("category")}
                    if ("android.intent.action.MAIN" in actions
                            and "android.intent.category.LAUNCHER" in cats):
                        if tag == "activity-alias":
                            return act.get(f"{{{ns}}}targetActivity")
                        return act.get(f"{{{ns}}}name")
        return None

    def _extract_theme_bg(self, manifest_root, launcher: str, res_dir: str):
        
        ns = ANDROID_NS
        theme_ref = None

        for act in manifest_root.iter("activity"):
            if act.get(f"{{{ns}}}name") == launcher:
                theme_ref = act.get(f"{{{ns}}}theme")
                break
        if not theme_ref:
            for app in manifest_root.iter("application"):
                theme_ref = app.get(f"{{{ns}}}theme")
                break
        if not theme_ref:
            return

        theme_name = theme_ref.replace("@style/", "")
        print(f"   Theme: {theme_ref}")

        bg_ref = self._resolve_theme_attr(res_dir, theme_name, [
            "android:windowBackground",
            "windowBackground",
            "android:windowSplashScreenAnimatedIcon",
            "windowSplashScreenAnimatedIcon",
            "android:windowSplashScreenBrandingImage",
            "postSplashScreenTheme",
        ])

        if bg_ref:
            print(f"  ️  windowBackground → {bg_ref}")
            self._resolve_resource(bg_ref, res_dir, "theme_bg")

    def _resolve_theme_attr(self, res_dir, style_name, attr_names,
                            depth=0) -> str | None:
        
        if depth > 10:
            return None
        values_dirs = sorted(
            [os.path.join(res_dir, d) for d in os.listdir(res_dir)
             if d.startswith("values") and os.path.isdir(os.path.join(res_dir, d))],
            reverse=True,
        ) if os.path.isdir(res_dir) else []

        for vdir in values_dirs:
            for fname in sorted(os.listdir(vdir)):
                if not fname.endswith(".xml"):
                    continue
                fpath = os.path.join(vdir, fname)
                try:
                    tree = ET.parse(fpath)
                except Exception:
                    continue
                for style in tree.iter("style"):
                    sn = style.get("name", "")
                    if sn != style_name and not style_name.endswith("." + sn):
                        if sn != style_name.split(".")[-1]:
                            continue
                    for item in style.iter("item"):
                        iname = item.get("name", "")
                        if iname in attr_names:
                            val = (item.text or "").strip()
                            if val and val.startswith("@"):
                                return val
                            if val and val.startswith("#"):
                                return None  
                    parent = style.get("parent", "")
                    if parent:
                        parent = parent.replace("@style/", "")
                        result = self._resolve_theme_attr(
                            res_dir, parent, attr_names, depth + 1)
                        if result:
                            return result
        return None

    def _resolve_resource(self, ref: str, res_dir: str, prefix: str,
                          depth=0):
        
        if depth > 5 or not ref or not ref.startswith("@"):
            return
        parts = ref[1:].split("/", 1)
        if len(parts) != 2:
            return
        res_type, res_name = parts

        best_file, best_rank = None, -1

        if not os.path.isdir(res_dir):
            return

        for d in os.listdir(res_dir):
            if not d.startswith(res_type):
                continue
            dp = os.path.join(res_dir, d)
            if not os.path.isdir(dp):
                continue
            for f in os.listdir(dp):
                if os.path.splitext(f)[0] == res_name:
                    fpath = os.path.join(dp, f)
                    rank = density_of(d)
                    if f.lower().endswith((".png", ".webp", ".jpg", ".jpeg")):
                        px = image_pixels(fpath)
                        rank = max(rank, px // 1000)
                    if rank > best_rank:
                        best_rank = rank
                        best_file = fpath

        if not best_file:
            return

        ext = os.path.splitext(best_file)[1]
        out_path = os.path.join(self.out, f"{prefix}{ext}")
        shutil.copy2(best_file, out_path)

        if ext == ".xml":
            print(f"   {prefix}: drawable XML → 递归解析")
            try:
                tree = ET.parse(best_file)
                idx = 0
                for elem in tree.iter():
                    for attr in ("drawable", "src", "background",
                                 f"{{{ANDROID_NS}}}drawable",
                                 f"{{{ANDROID_NS}}}src"):
                        v = elem.get(attr)
                        if v and v.startswith("@") and "color" not in v:
                            self._resolve_resource(
                                v, res_dir, f"{prefix}_L{idx}", depth + 1)
                            idx += 1
                    v = elem.get(f"{{{ANDROID_NS}}}src")
                    if v and v.startswith("@"):
                        self._resolve_resource(
                            v, res_dir, f"{prefix}_B{idx}", depth + 1)
                        idx += 1
            except Exception:
                pass
        else:
            w, h = image_size_tuple(out_path)
            self.info["launch_images"].append(dict(
                path=out_path, source=prefix, w=w, h=h,
                original=ref,
            ))
            print(f"   启动页资源: {ref} → {w}x{h}")

    def _extract_layout_images(self, launcher: str, res_dir: str):
        
        short = launcher.split(".")[-1]
        snake = re.sub(r"(?<!^)(?=[A-Z])", "_", short).lower()

        candidates = [
            f"activity_{snake}", snake, snake.replace("_activity", ""),
            "activity_splash", "splash_screen", "activity_launch",
            "launch_screen", "activity_welcome", "activity_main",
            "fragment_splash", "content_splash",
        ]

        if not os.path.isdir(res_dir):
            return

        layout_dirs = sorted(
            [os.path.join(res_dir, d) for d in os.listdir(res_dir)
             if d.startswith("layout") and os.path.isdir(os.path.join(res_dir, d))],
        )

        found = False
        for ld in layout_dirs:
            for cand in candidates:
                lf = os.path.join(ld, f"{cand}.xml")
                if os.path.isfile(lf):
                    print(f"   Layout: {cand}.xml")
                    self._parse_layout_for_images(lf, res_dir)
                    found = True
                    break
            if found:
                break

    def _parse_layout_for_images(self, layout_path: str, res_dir: str):
        
        try:
            tree = ET.parse(layout_path)
        except Exception:
            return

        ns = ANDROID_NS
        idx = 0
        for elem in tree.iter():
            attrs_to_check = [
                f"{{{ns}}}src", f"{{{ns}}}srcCompat", f"{{{ns}}}background",
                f"{{{ns}}}foreground", f"{{{ns}}}drawableTop",
                f"{{{ns}}}drawableBottom", f"{{{ns}}}drawableLeft",
                f"{{{ns}}}drawableRight",
                "src", "srcCompat", "background", "foreground",
            ]
            for attr in attrs_to_check:
                v = elem.get(attr)
                if v and v.startswith("@") and "color" not in v and "style" not in v:
                    self._resolve_resource(v, res_dir, f"layout_{idx}")
                    idx += 1

    def _scan_splash_theme_items(self, res_dir):
        
        if not os.path.isdir(res_dir):
            return
        for d in os.listdir(res_dir):
            if not d.startswith("values"):
                continue
            dp = os.path.join(res_dir, d)
            if not os.path.isdir(dp):
                continue
            for f in os.listdir(dp):
                if not f.endswith(".xml"):
                    continue
                fpath = os.path.join(dp, f)
                try:
                    tree = ET.parse(fpath)
                except Exception:
                    continue
                for style in tree.iter("style"):
                    sname = (style.get("name") or "").lower()
                    if not any(kw in sname for kw in ["splash", "launch", "brand"]):
                        continue
                    for item in style.iter("item"):
                        val = (item.text or "").strip()
                        if val.startswith("@") and "color" not in val:
                            self._resolve_resource(
                                val, res_dir,
                                f"splash_theme_{safe_filename(item.get('name',''))}",
                            )

    def _scan_splash_drawables(self, res_dir):
        
        if not os.path.isdir(res_dir):
            return
        for d in os.listdir(res_dir):
            dp = os.path.join(res_dir, d)
            if not os.path.isdir(dp):
                continue
            for f in os.listdir(dp):
                low = f.lower()
                if not low.endswith((".png", ".webp", ".jpg", ".jpeg")):
                    continue
                if not any(kw in low for kw in SPLASH_KEYWORDS):
                    continue
                if any(kw in low for kw in ICON_KEYWORDS):
                    continue
                src = os.path.join(dp, f)
                out = os.path.join(self.out, f"splash_{d}_{f}")
                shutil.copy2(src, out)
                w, h = image_size_tuple(out)
                self.info["launch_images"].append(dict(
                    path=out, source="drawable_scan", w=w, h=h,
                    original=f"{d}/{f}",
                ))

    def _step6_zip_splash(self):
        try:
            with zipfile.ZipFile(self.apk_path) as zf:
                for entry in zf.namelist():
                    low = entry.lower()
                    if not low.endswith((".png", ".webp", ".jpg", ".jpeg")):
                        continue
                    if not any(kw in low for kw in SPLASH_KEYWORDS):
                        continue
                    if any(kw in low for kw in ICON_KEYWORDS):
                        continue
                    if any(li.get("original") == entry
                           for li in self.info["launch_images"]):
                        continue
                    fname = f"zipsplash_{safe_filename(entry)}"
                    out = os.path.join(self.out, fname)
                    with open(out, "wb") as f:
                        f.write(zf.read(entry))
                    w, h = image_size_tuple(out)
                    self.info["launch_images"].append(dict(
                        path=out, source="zip_splash", w=w, h=h,
                        original=entry,
                    ))
        except Exception:
            pass

    def _step7_fallback_ui_images(self):
        
        if not HAS_PIL:
            return

        candidates = []
        try:
            with zipfile.ZipFile(self.apk_path) as zf:
                for entry in zf.namelist():
                    low = entry.lower()
                    if not low.endswith((".png", ".webp", ".jpg", ".jpeg")):
                        continue
                    if any(kw in low for kw in ICON_KEYWORDS):
                        continue
                    if any(li.get("original") == entry for li in self.info["launch_images"]):
                        continue

                    data = zf.read(entry)
                    size = len(data)
                    if size < MIN_SPLASH_BYTES or size > MAX_FALLBACK_UI_BYTES:
                        continue

                    try:
                        with Image.open(BytesIO(data)) as img:
                            w, h = img.size
                    except Exception:
                        continue

                    if h <= w:
                        continue
                    if rect_ratio(w, h) < MIN_RECT_RATIO:
                        continue
                    if not image_is_colorful_bytes(data):
                        continue

                    candidates.append((size, w * h, entry, data, w, h))

            if not candidates:
                return

            candidates.sort(reverse=True)
            picked = candidates[:3]
            for idx, (size, _, entry, data, w, h) in enumerate(picked, 1):
                ext = os.path.splitext(entry)[1] or ".png"
                out = os.path.join(self.out,
                                   f"fallback_ui_{idx}_{safe_filename(Path(entry).stem)}{ext}")
                with open(out, "wb") as f:
                    f.write(data)

                self.info["launch_images"].append(dict(
                    path=out, source="ui_fallback", w=w, h=h,
                    original=entry,
                ))
                print(f"   UI 兜底图: {entry} → {w}x{h}, {size // 1024}KB")
        except Exception:
            pass

    def _is_valid_launch(self, item: dict, strict_size: bool = True) -> bool:
        w, h = item.get("w", 0), item.get("h", 0)
        if w <= 0 or h <= 0:
            return False
        if h <= w:
            return False
        if rect_ratio(w, h) < MIN_RECT_RATIO:
            return False
        if strict_size and file_size(item.get("path", "")) < MIN_SPLASH_BYTES:
            return False
        return True

    def _zip_extract(self, internal: str, prefix: str, dpi: int,
                     source: str):
        try:
            with zipfile.ZipFile(self.apk_path) as zf:
                if internal not in zf.namelist():
                    return
                data = zf.read(internal)
                ext = os.path.splitext(internal)[1] or ".png"
                if ext.lower() == ".xml":
                    return
                out = os.path.join(self.out, f"{prefix}{ext}")
                with open(out, "wb") as f:
                    f.write(data)
                w, h = image_size_tuple(out)
                self.info["icons"].append(dict(
                    path=out, source=source, density=dpi,
                    w=w, h=h, original=internal,
                ))
        except Exception:
            pass

    def _pick_best(self):
        icons = self.info["icons"]
        if icons:
            seen = set()
            unique = []
            for ic in icons:
                key = (ic.get("w", 0), ic.get("h", 0),
                       os.path.getsize(ic["path"]) if os.path.isfile(ic["path"]) else 0)
                if key not in seen:
                    seen.add(key)
                    unique.append(ic)
            self.info["icons"] = unique

            ag_icons = [
                ic for ic in unique
                if ic.get("source") == "androguard"
                and os.path.basename(ic.get("path", "")).startswith("ag_icon_")
            ]
            if ag_icons:
                best = max(ag_icons, key=lambda x: (
                    x.get("w", 0) * x.get("h", 0),
                    x.get("density", 0),
                    file_size(x.get("path", "")),
                ))
                out = os.path.join(self.out, "BEST_ICON" + os.path.splitext(best["path"])[1])
                shutil.copy2(best["path"], out)
                self.info["best_icon"] = out
                print(f"\n   最佳图标: {best.get('w')}x{best.get('h')} "
                      f"({best['source']}) → {out}")
            else:
                launcher_res = [
                    ic for ic in unique
                    if str(ic.get("original", "")).startswith("res/")
                    and any(kw in str(ic.get("original", "")).lower() for kw in ICON_KEYWORDS)
                    and "foreground" not in str(ic.get("original", "")).lower()
                    and "background" not in str(ic.get("original", "")).lower()
                ]
                if not launcher_res:
                    launcher_res = [
                        ic for ic in unique
                        if str(ic.get("original", "")).startswith("res/")
                        and any(kw in str(ic.get("original", "")).lower() for kw in ICON_KEYWORDS)
                    ]

                max_native_area = max(
                    (ic.get("w", 0) * ic.get("h", 0)
                     for ic in unique if ic.get("source") != "adaptive_composite"),
                    default=0,
                )
                icon_pool = launcher_res or unique
                if max_native_area > 0:
                    limited = [ic for ic in icon_pool
                               if ic.get("w", 0) * ic.get("h", 0) <= max_native_area]
                    if limited:
                        icon_pool = limited

                best = max(icon_pool, key=lambda x: (
                    x.get("w", 0) * x.get("h", 0),
                    x.get("density", 0),
                    file_size(x.get("path", "")),
                ))
                out = os.path.join(self.out, "BEST_ICON" + os.path.splitext(best["path"])[1])
                shutil.copy2(best["path"], out)
                self.info["best_icon"] = out
                print(f"\n   最佳图标: {best.get('w')}x{best.get('h')} "
                      f"({best['source']}) → {out}")

        launches = [li for li in self.info["launch_images"] if li.get("w", 0) > 0]
        qualified = [li for li in launches if self._is_valid_launch(li, strict_size=True)]

        if not qualified:
            self._step7_fallback_ui_images()
            launches = [li for li in self.info["launch_images"] if li.get("w", 0) > 0]
            qualified = [li for li in launches if self._is_valid_launch(li, strict_size=True)]

        if qualified:
            best = max(qualified, key=lambda x: (
                x.get("w", 0) * x.get("h", 0),
                file_size(x.get("path", "")),
            ))
            out = os.path.join(self.out,
                               "BEST_LAUNCH" + os.path.splitext(best["path"])[1])
            shutil.copy2(best["path"], out)
            self.info["best_launch_image"] = out
            print(f"   最佳启动图: {best.get('w')}x{best.get('h')} "
                  f"({best['source']}) → {out}")
        elif launches:
            print("  ℹ️  检测到启动页候选，但均未满足竖屏/长宽比/体积(>=100KB)要求")
        else:
            print(f"  ℹ️  未检测到启动页图片资源")

    def _save(self):
        info_path = os.path.join(self.out, "info.json")
        with open(info_path, "w", encoding="utf-8") as f:
            json.dump(self.info, f, indent=2, ensure_ascii=False)
        print(f"   元数据 → {info_path}")

def main():
    if len(sys.argv) < 2:
        print("用法: python apk_extractor.py <APK文件夹> [输出目录]")
        sys.exit(1)

    apk_dir = sys.argv[1]
    output_dir = sys.argv[2] if len(sys.argv) > 2 else os.path.join(apk_dir, "_extracted")

    if not os.path.isdir(apk_dir):
        print(f"错误: {apk_dir} 不是有效目录"); sys.exit(1)

    os.makedirs(output_dir, exist_ok=True)

    apks = sorted(Path(apk_dir).glob("*.apk"))
    if not apks:
        print("未找到任何 .apk 文件"); sys.exit(1)

    print("┌─ 环境检测 ────────────────────────────────────┐")
    print(f"│  androguard : {'' if HAS_ANDROGUARD else ' pip install androguard':<36s} │")
    print(f"│  Pillow     : {'' if HAS_PIL else ' pip install Pillow':<36s} │")
    aapt = find_tool("aapt2") or find_tool("aapt")
    print(f"│  aapt       : {'' if aapt else ' (可选)':<36s} │")
    apktool = find_tool("apktool")
    print(f"│  apktool    : {'' if apktool else ' 启动页分析需要':<36s} │")
    print(f"│  APK 数量   : {len(apks):<36d} │")
    print(f"│  输出目录   : {output_dir:<36s} │")
    print("└───────────────────────────────────────────────┘")

    results = []
    for apk_path in apks:
        ext = APKExtractor(str(apk_path), output_dir)
        results.append(ext.run())

    print(f"\n{'═'*60}")
    print("   汇总报告")
    print(f"{'═'*60}")
    for r in results:
        name = os.path.basename(r["apk"])
        pkg = r["package"] or "?"
        ver = r.get("version", "?")
        ic = len(r["icons"])
        lc = len(r["launch_images"])
        bi = "" if r["best_icon"] else ""
        bl = "" if r["best_launch_image"] else ""
        print(f"\n  {name}")
        print(f"    包名: {pkg}  版本: {ver}")
        print(f"    Launcher: {r['launch_activity'] or '未知'}")
        print(f"    图标: {ic} 个 {bi}  |  启动图: {lc} 个 {bl}")
        if r["best_icon"]:
            w, h = image_size_tuple(r["best_icon"])
            print(f"    最佳图标: {w}x{h}  → {r['best_icon']}")
        if r["best_launch_image"]:
            w, h = image_size_tuple(r["best_launch_image"])
            print(f"    最佳启动图: {w}x{h}  → {r['best_launch_image']}")

    summary_path = os.path.join(output_dir, "summary.json")
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)
    print(f"\n   完整报告: {summary_path}")

if __name__ == "__main__":
    main()
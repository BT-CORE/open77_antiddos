#!/usr/bin/env python3
"""Assemble the two deliverables from src/: debian/ (python files) and windows/ (built .exe).

Usage: python build.py            (needs PyInstaller importable by this interpreter)
       python build.py --skip-exe (refresh debian/ only)
"""

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
DEBIAN_MODULES = ["antiflood.py", "config.py", "tracker.py", "banbook.py", "guard.py", "banner.py", "logo_art.py", "version.py", "targets.py", "geofilter.py",
                  "net_linux.py", "firewall_linux.py"]
EXE_NAME = "open77-ddos"


def version_resource(version: str) -> str:
    """PyInstaller version-file text, so the exe properties show the release number."""
    numbers = (version.split(".") + ["0", "0", "0", "0"])[:4]
    tuple_text = ", ".join(numbers)
    fields = {"CompanyName": "RS77", "FileDescription": "RS77 Anti-DDoS", "FileVersion": version,
              "InternalName": EXE_NAME, "OriginalFilename": f"{EXE_NAME}.exe",
              "ProductName": "RS77 Anti-DDoS", "ProductVersion": version}
    strings = ", ".join(f"StringStruct('{key}', '{value}')" for key, value in fields.items())
    return (f"VSVersionInfo(ffi=FixedFileInfo(filevers=({tuple_text}), prodvers=({tuple_text}), mask=0x3f, "
            f"flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)), "
            f"kids=[StringFileInfo([StringTable('040904B0', [{strings}])]), "
            f"VarFileInfo([VarStruct('Translation', [1033, 1200])])])" + chr(10))


def build_debian() -> None:
    target = ROOT / "debian"
    target.mkdir(exist_ok=True)
    for name in DEBIAN_MODULES:
        # Linux files must use LF line endings whatever the checkout settings are.
        (target / name).write_bytes((SRC / name).read_bytes().replace(b"\r\n", b"\n"))
    print(f"debian/: {len(DEBIAN_MODULES)} modules refreshed")


def copy_ip_ranges() -> None:
    """Mirror ip/ into debian/ip and windows/ip (the exe reads the folder next to it)."""
    source = ROOT / "ip"
    pattern = re.compile(r"[a-z]{2}\.json")
    files = [path for path in source.iterdir() if pattern.fullmatch(path.name)]
    if not files:
        raise ValueError("ip/ must contain country JSON files")
    if (source / "README.md").exists():
        files.append(source / "README.md")
    if any(path.is_symlink() or not path.is_file() for path in files):
        raise ValueError("ip/ must contain regular country JSON files")
    names = {path.name for path in files}
    for platform in ("debian", "windows"):
        target = ROOT / platform / "ip"
        if target.is_symlink():
            raise ValueError(f"refusing linked country directory {target}")
        target.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=target) as staging:
            for name in sorted(names):
                temporary = Path(staging) / name
                shutil.copyfile(source / name, temporary)
                temporary.replace(target / name)
        for stale in target.iterdir():
            if pattern.fullmatch(stale.name) and stale.name not in names and (stale.is_file() or stale.is_symlink()):
                stale.unlink()
    print(f"ip/: {len(names)} files mirrored into debian/ip and windows/ip")


def build_windows() -> None:
    target = ROOT / "windows"
    target.mkdir(exist_ok=True)
    sys.path.insert(0, str(SRC))
    from version import __version__
    with tempfile.TemporaryDirectory() as work:
        version_file = Path(work) / "version_info.txt"
        version_file.write_text(version_resource(__version__), encoding="utf-8")
        subprocess.run([
            sys.executable, "-m", "PyInstaller", "--onefile", "--uac-admin", "--clean",
            "--name", EXE_NAME, "--paths", str(SRC), "--version-file", str(version_file),
            "--distpath", str(Path(work) / "dist"), "--workpath", str(Path(work) / "build"),
            "--specpath", work, str(SRC / "antiflood.py"),
        ], check=True)
        shutil.copyfile(Path(work) / "dist" / f"{EXE_NAME}.exe", target / f"{EXE_NAME}.exe")
    print(f"windows/{EXE_NAME}.exe v{__version__} built")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--skip-exe", action="store_true")
    options = parser.parse_args()
    build_debian()
    copy_ip_ranges()
    if not options.skip_exe:
        build_windows()

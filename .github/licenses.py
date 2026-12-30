"""Prints the licence texts of all that is in our programs. Give it the output of cargo metadata."""
import html, json, re, subprocess, sys
from pathlib import Path


def show(title, text=""):
    print(f"{'=' * 80}\n{title}\n\n{text}")


for package in json.load(sys.stdin)["packages"]:
    if package["source"]:  # not our own
        show(f"{package['name']} {package['version']}: {package['license'] or 'see below'}\n{package['repository'] or ''}")
        folder = Path(package["manifest_path"]).parent
        names = ("LICENSE", "LICENCE", "COPYING", "COPYRIGHT", "NOTICE", "UNLICENSE")
        files = [f for f in sorted(folder.rglob("*")) if f.is_file() and f.name.upper().startswith(names)]
        for file in files:
            print(file.read_text(errors="replace"))
        if not files:
            print("The package brings no licence text. By", ", ".join(package["authors"]) or "its contributors")

# Cargo knows nothing about these two, which Rust brings along.
rust = Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip())
page = (rust / "share/doc/rust/COPYRIGHT-library.html").read_text()
text = html.unescape(re.sub(r"<[^>]*>", "", page.split("<body>")[1]))
show("The Rust standard library", re.sub(r"\n\s*\n", "\n\n", text))
show("musl, the C library in the programs for Linux", Path(__file__).with_name("musl-COPYRIGHT").read_text())

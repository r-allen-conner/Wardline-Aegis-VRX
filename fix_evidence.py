#!/usr/bin/env python3
import shutil
from pathlib import Path

def main():
    main_py = Path("app/main.py")
    if not main_py.exists():
        print("ERROR: Could not find app/main.py")
        print("Make sure you run this from the project root folder.")
        return
    backup = main_py.with_suffix(".py.bak")
    shutil.copy2(main_py, backup)
    print(f"Backup created: {backup}")
    text = main_py.read_text(encoding="utf-8")
    old = """<input name="cve_id" value="{cve_id}" placeholder="CVE-YYYY-NNNN" required>"""
    new = """<input name="cve_id" placeholder="CVE-YYYY-NNNN" required>"""
    if old not in text:
        print("WARNING: Could not find the exact broken line. No changes made.")
        return
    main_py.write_text(text.replace(old, new, 1), encoding="utf-8")
    print("SUCCESS: Fixed the /evidence page.")
    print("Refresh the page in your browser.")

if __name__ == "__main__":
    main()

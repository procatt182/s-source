from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
OUT_DIR = ROOT / "generated"
OUT = OUT_DIR / "collector.cpp"
ORDER = sorted(p.name for p in SRC.glob("*.cpp"))

prefix = """// generated/collector.cpp - generated single-file mirror of src\\*.cpp
// Regenerate with: python tools\\make_monolithic.py
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "../src/collector.hpp"
#include <vss.h>
#include <vswriter.h>
#include <vsbackup.h>
#include <cwctype>

namespace fs = std::filesystem;
using Bytes = std::vector<unsigned char>;

"""

parts = [prefix]
for name in ORDER:
    text = (SRC / name).read_text(encoding="utf-8-sig")
    lines = [line for line in text.splitlines() if line.strip() != '#include "collector.hpp"']
    parts.append("\n// ---------- src\\" + name + " ----------\n")
    parts.append("\n".join(lines).rstrip() + "\n\n")

OUT_DIR.mkdir(exist_ok=True)
OUT.write_text("".join(parts), encoding="utf-8", newline="\r\n")
print(f"wrote {OUT}")

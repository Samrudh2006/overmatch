#!/bin/sh
# Rebuild the Windows PE half of the benign corpus used by measure.py.
# The ELF and Python-source halves come from the machine's own /usr tree.
set -e
OUT="${1:-/tmp/pew}"
mkdir -p "$OUT"
python3 -m pip download --quiet --only-binary :all: --no-deps --platform win_amd64 \
  --python-version 3.11 pywin32 pyinstaller cryptography pillow numpy lxml cffi -d "$OUT"
cd "$OUT"
for w in *.whl; do
  d="x_${w%.whl}"
  [ -d "$d" ] || unzip -q "$w" -d "$d"
done
echo "PE files: $(find . -type f \( -iname '*.exe' -o -iname '*.dll' -o -iname '*.pyd' \) | wc -l)"

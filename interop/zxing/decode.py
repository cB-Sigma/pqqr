"""Decode QR codes with zxing-cpp, an independent QR implementation, and
print each one's text on a line: the check that pqqr's QR codes scan.

usage: python3 decode.py IMAGE...
"""
import sys

import zxingcpp
from PIL import Image

for path in sys.argv[1:]:
    found = zxingcpp.read_barcodes(Image.open(path), formats=zxingcpp.BarcodeFormat.QRCode)
    if len(found) != 1:
        sys.exit(f"{path}: {len(found)} QR codes found")
    print(found[0].text)

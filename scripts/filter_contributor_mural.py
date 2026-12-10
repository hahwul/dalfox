"""Restore the published mural from stdin when the new SVG only moved subpixels."""

import sys
import xml.etree.ElementTree as ET
from decimal import Decimal, InvalidOperation
from pathlib import Path


SVG = "{http://www.w3.org/2000/svg}"
GEOMETRY_ATTRIBUTES = {
    f"{SVG}polygon": {"points"},
    f"{SVG}image": {"x", "y", "width", "height"},
}


def subpixel_change(before, after):
    try:
        old = [Decimal(value) for value in before.replace(",", " ").split()]
        new = [Decimal(value) for value in after.replace(",", " ").split()]
        return bool(old) and len(old) == len(new) and all(
            abs(a - b) < 1 for a, b in zip(old, new)
        )
    except InvalidOperation:
        return False


def equivalent(before, after):
    if (
        before.tag != after.tag
        or before.text != after.text
        or before.tail != after.tail
        or len(before) != len(after)
        or before.attrib.keys() != after.attrib.keys()
    ):
        return False

    geometry = GEOMETRY_ATTRIBUTES.get(before.tag, ())
    for name, old_value in before.attrib.items():
        new_value = after.attrib[name]
        if old_value != new_value and (
            name not in geometry or not subpixel_change(old_value, new_value)
        ):
            return False

    return all(equivalent(old, new) for old, new in zip(before, after))


def main():
    mural = Path(sys.argv[1])
    published = sys.stdin.buffer.read()
    generated = mural.read_bytes()
    if published != generated and equivalent(
        ET.fromstring(published), ET.fromstring(generated)
    ):
        mural.write_bytes(published)
        print("Kept the published mural after subpixel geometry changes.")


if __name__ == "__main__":
    main()

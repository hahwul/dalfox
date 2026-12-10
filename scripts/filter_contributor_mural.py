"""Restore the published mural from stdin when the new SVG only moved subpixels."""

import re
import sys
import xml.etree.ElementTree as ET
from decimal import Decimal, DecimalException
from pathlib import Path


SVG = "{http://www.w3.org/2000/svg}"
GEOMETRY_ATTRIBUTES = {
    f"{SVG}polygon": {"points"},
    f"{SVG}image": {"x", "y", "width", "height"},
}
SVG_NUMBER = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")
POINT_SEPARATOR = re.compile(r"[ \t\r\n]*,[ \t\r\n]*|[ \t\r\n]+")


class MuralTreeBuilder(ET.TreeBuilder):
    # ElementTree omits these from its tree, but either can affect rendering.
    has_document_directives = False

    def pi(self, target, text):
        self.has_document_directives = True

    def doctype(self, name, public_id, system_id):
        self.has_document_directives = True


def parse_mural(contents):
    builder = MuralTreeBuilder()
    root = ET.fromstring(contents, parser=ET.XMLParser(target=builder))
    return root, builder.has_document_directives


def coordinates(attribute, value):
    value = value.strip(" \t\r\n")
    values = POINT_SEPARATOR.split(value) if attribute == "points" else [value]
    if (attribute == "points" and len(values) % 2) or not all(
        SVG_NUMBER.fullmatch(number) for number in values
    ):
        return []
    numbers = [Decimal(number) for number in values]
    if attribute in {"width", "height"} and numbers[0] < 0:
        return []
    return numbers


def subpixel_change(attribute, before, after):
    try:
        old = coordinates(attribute, before)
        new = coordinates(attribute, after)
        return bool(old) and len(old) == len(new) and all(
            abs(a - b) < 1 for a, b in zip(old, new)
        )
    except DecimalException:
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
            name not in geometry or not subpixel_change(name, old_value, new_value)
        ):
            return False

    return all(equivalent(old, new) for old, new in zip(before, after))


def main():
    mural = Path(sys.argv[1])
    published = sys.stdin.buffer.read()
    generated = mural.read_bytes()
    if published == generated:
        return

    new_root, new_directives = parse_mural(generated)
    try:
        old_root, old_directives = parse_mural(published)
    except ET.ParseError:
        print("Kept the generated mural because the published mural could not be parsed.")
        return

    if (
        not old_directives
        and not new_directives
        and new_root.tag == f"{SVG}svg"
        and equivalent(old_root, new_root)
    ):
        mural.write_bytes(published)
        print("Kept the published mural after subpixel geometry changes.")


if __name__ == "__main__":
    main()

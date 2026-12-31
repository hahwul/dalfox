"""Restore the published SVG when only subpixel geometry or avatar noise changed."""

import base64
import re
import sys
import xml.etree.ElementTree as ET
from decimal import Decimal, DecimalException
from functools import reduce
from io import BytesIO
from pathlib import Path

from PIL import Image, ImageChops


SVG = "{http://www.w3.org/2000/svg}"
PNG_PREFIX = "data:image/png;base64,"
MAX_CHANNEL_DELTA = 2
MAX_CHANGED_FRACTION = Decimal("0.005")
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


def read_avatar(uri):
    data = base64.b64decode(uri.removeprefix(PNG_PREFIX), validate=True)
    with Image.open(BytesIO(data), formats=["PNG"]) as image:
        # Limit decoding to static avatars. A first frame cannot represent an APNG.
        if image.is_animated or image.width * image.height > 1024**2:
            return None
        return image.convert("RGBA")


def avatar_noise(before, after):
    if not before.startswith(PNG_PREFIX) or not after.startswith(PNG_PREFIX):
        return False
    try:
        old = read_avatar(before)
        new = read_avatar(after)
    except (OSError, ValueError, SyntaxError, Image.DecompressionBombError):
        return False
    if old is None or new is None or old.size != new.size or old.info != new.info:
        return False

    # Count each pixel once, using its largest absolute delta across RGBA.
    delta = ImageChops.difference(old, new)
    max_delta = reduce(ImageChops.lighter, delta.split())
    if max_delta.getextrema()[1] > MAX_CHANNEL_DELTA:
        return False
    pixels = old.width * old.height
    changed = pixels - max_delta.histogram()[0]
    return changed <= pixels * MAX_CHANGED_FRACTION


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
        if old_value == new_value:
            continue
        if name in geometry and subpixel_change(name, old_value, new_value):
            continue
        if (
            before.tag == f"{SVG}image"
            and name == "href"
            and avatar_noise(old_value, new_value)
        ):
            continue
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
        print("Kept the published mural after minor geometry or avatar changes.")


if __name__ == "__main__":
    main()

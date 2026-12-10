"""Exercise the contributor mural filter through its workflow entry point."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "filter_contributor_mural.py"
PUBLISHED = b"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">
  <style>.label {fill: blue}</style>
  <polygon points="0,0 10,10 20,0"/>
  <image x="10" y="10" width="20" height="20" href="avatar.png"/>
  <text>Ada</text>
</svg>
"""


class MuralFilterTests(unittest.TestCase):
    def run_filter(self, published, generated):
        with tempfile.TemporaryDirectory() as directory:
            mural = Path(directory) / "CONTRIBUTORS.svg"
            mural.write_bytes(generated)
            result = subprocess.run(
                [sys.executable, str(SCRIPT), str(mural)],
                input=published,
                capture_output=True,
                check=False,
            )
            return result, mural.read_bytes()

    def assert_output(self, published, generated, expected):
        result, contents = self.run_filter(published, generated)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(contents, expected)

    def assert_retained(self, old, new):
        generated = PUBLISHED.replace(old, new)
        self.assertNotEqual(generated, PUBLISHED)
        self.assert_output(PUBLISHED, generated, generated)

    def test_unchanged_svg(self):
        self.assert_output(PUBLISHED, PUBLISHED, PUBLISHED)

    def test_subpixel_polygon_movement(self):
        generated = PUBLISHED.replace(b"10,10", b"10.99,9.01")
        self.assert_output(PUBLISHED, generated, PUBLISHED)

    def test_polygon_accepts_svg_number_forms_and_separators(self):
        generated = PUBLISHED.replace(b"0,0 10,10", b"+.5 ,0  1e1  ,  10.")
        self.assert_output(PUBLISHED, generated, PUBLISHED)

    def test_subpixel_image_geometry(self):
        generated = PUBLISHED.replace(
            b'x="10" y="10" width="20" height="20"',
            b'x="10.99" y="9.01" width="20.5" height="19.5"',
        )
        self.assert_output(PUBLISHED, generated, PUBLISHED)

    def test_exactly_one_unit_is_retained(self):
        self.assert_retained(b'x="10"', b'x="11"')

    def test_more_than_one_unit_is_retained(self):
        self.assert_retained(b"10,10", b"10,8.99")

    def test_polygon_coordinate_count_change_is_retained(self):
        self.assert_retained(b"20,0", b"20,0 30,0")

    def test_repeated_commas_are_retained(self):
        self.assert_retained(b"10,10", b"10,,10")

    def test_trailing_comma_is_retained(self):
        self.assert_retained(b"20,0", b"20,0,")

    def test_underscore_in_coordinate_is_retained(self):
        self.assert_retained(b"10,10", b"1_0,10")

    def test_non_ascii_digits_are_retained(self):
        self.assert_retained(b'x="10"', 'x="١٠"'.encode())

    def test_non_finite_coordinate_is_retained(self):
        self.assert_retained(b'x="10"', b'x="NaN"')

    def test_image_units_are_retained(self):
        self.assert_retained(b'width="20"', b'width="20%"')

    def test_negative_image_dimension_is_retained(self):
        published = PUBLISHED.replace(b'width="20"', b'width=".5"')
        generated = published.replace(b'width=".5"', b'width="-.1"')
        self.assert_output(published, generated, generated)

    def test_avatar_change_is_retained_alongside_subpixel_movement(self):
        generated = PUBLISHED.replace(b"avatar.png", b"new-avatar.png").replace(
            b'x="10"', b'x="10.5"'
        )
        self.assert_output(PUBLISHED, generated, generated)

    def test_viewbox_change_is_retained(self):
        self.assert_retained(b"0 0 100 100", b"0 0 100 99.5")

    def test_label_change_is_retained(self):
        self.assert_retained(b">Ada<", b">Grace<")

    def test_stylesheet_processing_instruction_is_retained(self):
        generated = b'<?xml-stylesheet type="text/css" href="theme.css"?>\n' + PUBLISHED
        self.assert_output(PUBLISHED, generated, generated)

    def test_removed_stylesheet_processing_instruction_is_retained(self):
        published = b'<?xml-stylesheet type="text/css" href="theme.css"?>\n' + PUBLISHED
        self.assert_output(published, PUBLISHED, PUBLISHED)

    def test_document_type_change_is_retained(self):
        generated = b'<!DOCTYPE svg SYSTEM "mural.dtd">\n' + PUBLISHED
        self.assert_output(PUBLISHED, generated, generated)

    def test_malformed_published_file_can_be_replaced(self):
        self.assert_output(b"<svg>", PUBLISHED, PUBLISHED)

    def test_malformed_generated_file_fails_without_restoring(self):
        generated = b"<svg>"
        result, contents = self.run_filter(PUBLISHED, generated)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(contents, generated)


if __name__ == "__main__":
    unittest.main()

"""Exercise the contributor mural filter through its workflow entry point."""

import base64
import subprocess
import sys
import tempfile
import unittest
from io import BytesIO
from pathlib import Path

from PIL import Image


SCRIPT = Path(__file__).resolve().parents[1] / "filter_contributor_mural.py"
PUBLISHED = b"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">
  <style>.label {fill: blue}</style>
  <polygon points="0,0 10,10 20,0"/>
  <image x="10" y="10" width="20" height="20" href="avatar.png"/>
  <text>Ada</text>
</svg>
"""


def avatar_mural(changed=0, pixel=(102, 101, 100, 253), size=(20, 20), **options):
    image = Image.new("RGBA", size, (100, 100, 100, 255))
    for i in range(changed):
        image.putpixel((i % image.width, i // image.width), pixel)
    png = BytesIO()
    image.save(png, format="PNG", **options)
    uri = b"data:image/png;base64," + base64.b64encode(png.getvalue())
    return PUBLISHED.replace(b"avatar.png", uri)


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

    def test_sparse_avatar_noise_like_pr_1993(self):
        published = avatar_mural(size=(300, 300))
        generated = avatar_mural(changed=152, size=(300, 300))
        self.assert_output(published, generated, published)

    def test_noise_at_both_limits_with_subpixel_movement(self):
        published = avatar_mural()
        # Two pixels out of 400, counted once even when multiple channels differ.
        generated = avatar_mural(changed=2).replace(b'x="10"', b'x="10.5"')
        self.assert_output(published, generated, published)

    def test_more_than_half_a_percent_changed_is_retained(self):
        generated = avatar_mural(changed=3, pixel=(101, 100, 100, 255))
        self.assert_output(avatar_mural(), generated, generated)

    def test_single_large_color_or_alpha_change_is_retained(self):
        for pixel in [(97, 100, 100, 255), (100, 100, 100, 252)]:
            with self.subTest(pixel=pixel):
                generated = avatar_mural(changed=1, pixel=pixel)
                self.assert_output(avatar_mural(), generated, generated)

    def test_avatar_resize_is_retained(self):
        generated = avatar_mural(size=(40, 10))
        self.assert_output(avatar_mural(), generated, generated)

    def test_avatar_pixel_limit_accepts_exact_limit(self):
        published = avatar_mural(size=(1024, 1024))
        generated = avatar_mural(changed=1, size=(1024, 1024))
        self.assert_output(published, generated, published)

    def test_avatar_pixel_limit_keeps_above_limit(self):
        published = avatar_mural(size=(1025, 1024))
        generated = avatar_mural(changed=1, size=(1025, 1024))
        self.assert_output(published, generated, generated)

    def test_animated_avatar_is_retained(self):
        second_frame = Image.new("RGBA", (20, 20), "blue")
        generated = avatar_mural(save_all=True, append_images=[second_frame])
        self.assert_output(avatar_mural(), generated, generated)

    def test_png_metadata_change_is_retained(self):
        generated = avatar_mural(dpi=(96, 96))
        self.assert_output(avatar_mural(), generated, generated)

    def test_different_compression_with_identical_pixels(self):
        published = avatar_mural()
        generated = avatar_mural(compress_level=0)
        self.assertNotEqual(published, generated)
        self.assert_output(published, generated, published)

    def test_label_change_with_avatar_noise_is_retained(self):
        generated = avatar_mural(changed=1).replace(b">Ada<", b">Grace<")
        self.assert_output(avatar_mural(), generated, generated)

    def test_invalid_png_is_retained(self):
        for payload in (b"!!!", base64.b64encode(b"not a png")):
            with self.subTest(payload=payload):
                uri = b"data:image/png;base64," + payload
                generated = PUBLISHED.replace(b"avatar.png", uri)
                self.assert_output(avatar_mural(), generated, generated)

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

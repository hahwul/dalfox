+++
title = "Brand Kit"
description = "Dalfox logo files, brand palette, typography, and usage guidance."
weight = 5
toc = true
+++

Dalfox pairs a fox-and-crescent mark with deep navy, moonlit indigo, and warm fox accents. This page documents the artwork and design tokens used by the project site.

## The mark

Use the full wordmark in documents and presentations. For avatars, favicons and other small or square spaces, choose the standalone mark that contrasts with the background.

<div class="brand-marks">
  <figure>
    <a href="../../images/logo.svg"><img src="../../images/logo.svg" alt="Dalfox wordmark for light backgrounds" width="106"></a>
    <figcaption>
      <strong>Wordmark</strong>
      <span>Light background</span>
      <span class="brand-downloads">
        <a href="../../images/logo.svg" download aria-label="Download Dalfox wordmark for light backgrounds (SVG)">SVG</a>
        <a href="../../images/logo.png" download aria-label="Download Dalfox wordmark for light backgrounds (PNG)">PNG</a>
        <a href="../../images/logo.webp" download aria-label="Download Dalfox wordmark for light backgrounds (WebP)">WebP</a>
      </span>
    </figcaption>
  </figure>
  <figure class="brand-dark">
    <a href="../../images/logo-dark.svg"><img src="../../images/logo-dark.svg" alt="Dalfox wordmark for dark backgrounds" width="106"></a>
    <figcaption>
      <strong>Wordmark</strong>
      <span>Dark background</span>
      <span class="brand-downloads">
        <a href="../../images/logo-dark.svg" download aria-label="Download Dalfox wordmark for dark backgrounds (SVG)">SVG</a>
      </span>
    </figcaption>
  </figure>
  <figure>
    <a href="../../images/logo_solo.svg"><img src="../../images/logo_solo.svg" alt="Dalfox standalone mark for light backgrounds" width="76"></a>
    <figcaption>
      <strong>Standalone mark</strong>
      <span>Light background</span>
      <span class="brand-downloads">
        <a href="../../images/logo_solo.svg" download aria-label="Download Dalfox standalone mark for light backgrounds (SVG)">SVG</a>
        <a href="../../images/logo_solo.png" download aria-label="Download Dalfox standalone mark for light backgrounds (PNG)">PNG</a>
        <a href="../../images/logo_solo.webp" download aria-label="Download Dalfox standalone mark for light backgrounds (WebP)">WebP</a>
      </span>
    </figcaption>
  </figure>
  <figure class="brand-dark">
    <a href="../../images/logo_solo-dark.svg"><img src="../../images/logo_solo-dark.svg" alt="Dalfox standalone mark for dark backgrounds" width="76"></a>
    <figcaption>
      <strong>Standalone mark</strong>
      <span>Dark background</span>
      <span class="brand-downloads">
        <a href="../../images/logo_solo-dark.svg" download aria-label="Download Dalfox standalone mark for dark backgrounds (SVG)">SVG</a>
      </span>
    </figcaption>
  </figure>
</div>

The standalone raster files are 512 × 512. The full wordmark raster files are 1920 × 902. Keep the artwork uncropped and preserve its proportions. When the wordmark is too small to read, use the standalone mark.

## Colours

The logo uses brand navy and white. The site adds moonlit indigo and fox-coloured accents, with separate dark and light theme values.

<ul class="brand-palette">
  <li style="--swatch: #30365E"><strong>Brand navy</strong><code>#30365E</code><span>Mark and primary accent on light surfaces</span></li>
  <li style="--swatch: #8F99EF"><strong>Moonlight</strong><code>#8F99EF</code><span>Primary accent on dark surfaces</span></li>
  <li style="--swatch: #B1B8F5"><strong>Moonlight highlight</strong><code>#B1B8F5</code><span>Emphasis and active details on dark surfaces</span></li>
  <li style="--swatch: #D99A63"><strong>Fox ember</strong><code>#D99A63</code><span>Fox artwork and warm accent on dark surfaces</span></li>
  <li style="--swatch: #B8743F"><strong>Paper ember</strong><code>#B8743F</code><span>Fox artwork and warm accent on light surfaces</span></li>
  <li style="--swatch: #0B0D16"><strong>Night</strong><code>#0B0D16</code><span>Documentation site's dark canvas</span></li>
  <li style="--swatch: #F4F1EA"><strong>Paper</strong><code>#F4F1EA</code><span>Documentation site's light canvas</span></li>
</ul>

The site palette lives in `docs/static/css/style.css`; the logo files live in `docs/static/images/`.

## Typography

- **Inter** for documentation and interface text.
- **JetBrains Mono** for commands, code, and compact technical labels.

## Using the marks

Use the supplied files when referring to Dalfox or showing an integration with it. Do not redraw, recolour, distort, or crop the mark, and do not imply that Dalfox endorses a product or service. The repository is MIT-licensed; it does not publish a separate license for the logo artwork. Contact the maintainers if you need guidance for another use.

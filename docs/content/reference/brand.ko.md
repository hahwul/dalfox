+++
title = "브랜드 키트"
description = "Dalfox 로고 파일, 색상 팔레트, 서체와 사용 지침입니다."
weight = 5
toc = true
+++

Dalfox는 여우와 초승달을 결합한 심볼에 짙은 네이비, 달빛을 닮은 인디고, 따뜻한 여우빛 색상을 사용합니다. 이 페이지에는 프로젝트 사이트에서 사용하는 그래픽과 디자인 토큰을 정리했습니다.

## 심볼과 로고

문서와 발표 자료에는 워드마크를 사용하세요. 아바타와 파비콘처럼 작거나 정사각형인 공간에는 배경과 대비되는 단독 심볼을 사용하세요.

<div class="brand-marks">
  <figure>
    <a href="../../../images/logo.svg"><img src="../../../images/logo.svg" alt="밝은 배경용 Dalfox 워드마크" width="106"></a>
    <figcaption>
      <strong>워드마크</strong>
      <span>밝은 배경</span>
      <span class="brand-downloads">
        <a href="../../../images/logo.svg" download aria-label="밝은 배경용 Dalfox 워드마크 SVG 다운로드">SVG</a>
        <a href="../../../images/logo.png" download aria-label="밝은 배경용 Dalfox 워드마크 PNG 다운로드">PNG</a>
        <a href="../../../images/logo.webp" download aria-label="밝은 배경용 Dalfox 워드마크 WebP 다운로드">WebP</a>
      </span>
    </figcaption>
  </figure>
  <figure class="brand-dark">
    <a href="../../../images/logo-dark.svg"><img src="../../../images/logo-dark.svg" alt="어두운 배경용 Dalfox 워드마크" width="106"></a>
    <figcaption>
      <strong>워드마크</strong>
      <span>어두운 배경</span>
      <span class="brand-downloads">
        <a href="../../../images/logo-dark.svg" download aria-label="어두운 배경용 Dalfox 워드마크 SVG 다운로드">SVG</a>
      </span>
    </figcaption>
  </figure>
  <figure>
    <a href="../../../images/logo_solo.svg"><img src="../../../images/logo_solo.svg" alt="밝은 배경용 Dalfox 단독 심볼" width="76"></a>
    <figcaption>
      <strong>단독 심볼</strong>
      <span>밝은 배경</span>
      <span class="brand-downloads">
        <a href="../../../images/logo_solo.svg" download aria-label="밝은 배경용 Dalfox 단독 심볼 SVG 다운로드">SVG</a>
        <a href="../../../images/logo_solo.png" download aria-label="밝은 배경용 Dalfox 단독 심볼 PNG 다운로드">PNG</a>
        <a href="../../../images/logo_solo.webp" download aria-label="밝은 배경용 Dalfox 단독 심볼 WebP 다운로드">WebP</a>
      </span>
    </figcaption>
  </figure>
  <figure class="brand-dark">
    <a href="../../../images/logo_solo-dark.svg"><img src="../../../images/logo_solo-dark.svg" alt="어두운 배경용 Dalfox 단독 심볼" width="76"></a>
    <figcaption>
      <strong>단독 심볼</strong>
      <span>어두운 배경</span>
      <span class="brand-downloads">
        <a href="../../../images/logo_solo-dark.svg" download aria-label="어두운 배경용 Dalfox 단독 심볼 SVG 다운로드">SVG</a>
      </span>
    </figcaption>
  </figure>
</div>

단독 심볼 래스터 파일은 512 × 512, 워드마크 래스터 파일은 1920 × 902입니다. 로고를 자르지 말고 비율을 유지하세요. 워드마크를 알아보기 어려울 만큼 작게 써야 한다면 단독 심볼을 사용하세요.

## 색상

로고는 브랜드 네이비와 흰색을 사용합니다. 문서 사이트는 여기에 달빛 인디고와 여우빛 강조색을 더하며, 어두운 테마와 밝은 테마에서 각각 다른 값을 씁니다.

<ul class="brand-palette">
  <li style="--swatch: #30365E"><strong>브랜드 네이비</strong><code>#30365E</code><span>심볼, 밝은 표면의 기본 강조색</span></li>
  <li style="--swatch: #8F99EF"><strong>달빛</strong><code>#8F99EF</code><span>어두운 표면의 기본 강조색</span></li>
  <li style="--swatch: #B1B8F5"><strong>달빛 하이라이트</strong><code>#B1B8F5</code><span>어두운 표면의 강조·활성 상태</span></li>
  <li style="--swatch: #D99A63"><strong>여우빛 주황</strong><code>#D99A63</code><span>여우 그래픽, 어두운 표면의 따뜻한 강조색</span></li>
  <li style="--swatch: #B8743F"><strong>종이빛 주황</strong><code>#B8743F</code><span>여우 그래픽, 밝은 표면의 따뜻한 강조색</span></li>
  <li style="--swatch: #0B0D16"><strong>밤</strong><code>#0B0D16</code><span>문서 사이트의 어두운 배경</span></li>
  <li style="--swatch: #F4F1EA"><strong>종이</strong><code>#F4F1EA</code><span>문서 사이트의 밝은 배경</span></li>
</ul>

문서 사이트 색상은 `docs/static/css/style.css`에, 로고 파일은 `docs/static/images/`에 있습니다.

## 서체

- 문서와 인터페이스에는 **Inter**를 사용합니다.
- 명령어, 코드, 짧은 기술 라벨에는 **JetBrains Mono**를 사용합니다.

## 로고 사용

Dalfox를 소개하거나 Dalfox와의 연동을 표시할 때 제공된 파일을 사용하세요. 심볼을 다시 그리거나 색을 바꾸고, 비율을 변형하거나 자르지 마세요. Dalfox가 제품이나 서비스를 보증하는 듯한 인상을 주어서도 안 됩니다. 저장소는 MIT 라이선스를 사용하지만 로고 그래픽에 대한 별도 라이선스는 공개되어 있지 않습니다. 다른 용도가 필요하면 관리자에게 문의하세요.

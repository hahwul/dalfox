+++
title = "탐지 모델"
description = "Dalfox 결과의 신뢰도, 탐지 방식, 심각도, 증거 등급, DOM 검증, AST 기반 XSS 결과를 이해합니다."
weight = 7
toc = true
+++

Dalfox의 모든 탐지 결과는 서로 다른 세 질문에 답합니다. 이 셋을 하나의 척도로 읽는 것이 출력을 오해하는 가장 큰 원인이라, 질문마다 필드를 따로 둡니다.

| 축 | 필드 | 답하는 질문 |
|------|-------|----------|
| **신뢰도** | `type`: `V` / `R` | 이것을 취약점이라고 말할 수 있나? |
| **방식** | `detection_method` | 어떻게 찾았나? |
| **영향도** | `severity` | 악용되면 얼마나 나쁜가? |

지금 서로 독립적으로 움직이는 것은 앞의 둘뿐입니다. XSS 탐지 결과에서
`severity`는 티어를 다시 말한 값이라(`V` → `High`, `A` → `Medium`,
`R` → `Info`), 여기에 필터나 정렬을 걸어도 `type` 이상의 정보는 얻을 수
없습니다. 실제 정보를 담는 건 라이브러리 권고에서 값을 가져오는 `I`뿐입니다.
severity가 스스로 영향도를 판정하기 전까지는 표시용으로만 보세요.

`[A]`는 이 분리보다 먼저 생겼습니다. `type` 필드에 있으면서 *방식* 질문에 답하기 때문에, 코드를 포함해 누구도 이것이 신뢰도 척도에서 어디에 속하는지 말할 수 없었습니다. 아래 [전환](#전환) 절에 따라 흡수될 예정입니다.

이 페이지는 그 구분이 출력만 봐서는 드러나지 않아서 만들었습니다. [이슈 #1238](https://github.com/hahwul/dalfox/issues/1238)에서 [@OSTARA711](https://github.com/OSTARA711)과 함께 정리한 내용이 바탕입니다.

## 신뢰도: `type`의 의미

| 태그 | 이름 | 의미 |
|-----|------|-------|
| `V` | **Vulnerable(취약)** | Dalfox가 이 입력이 악용 가능하다고 판단합니다. 조치하세요. |
| `R` | **Reflected(반사됨)** | 페이로드가 응답에 돌아왔지만 실행 가능한 위치인지는 확인되지 않았습니다. 신호로 보고 직접 확인하세요. |
| `A` | AST 탐지 | 과도기용 방식 라벨입니다. [전환](#전환) 참고. |
| `I` | 정보성 | XSS 주장이 아닙니다 (예: 알려진 취약 JS 라이브러리, CWE-1104). |

`--only-poc`로 필터링합니다 (예: `--only-poc v`, `--only-poc v,a`, `--only-poc i`).

### `V`가 뜻하지 않는 것

`V`는 브라우저에서 페이로드가 실행됐다는 뜻이 아닙니다. Dalfox는 브라우저를 구동하지 않고 CDP도 쓰지 않습니다. 페이지를 렌더링하거나 `alert()`가 뜨는 것을 관찰하지도 않습니다. 요청 기반 방식에서 `V`는 페이로드가 *실제 HTTP 응답으로 파싱한 DOM 트리*에서 발견됐다는 뜻입니다. 정적 분석이지만 `R`의 단순 문자열 매칭보다 강한 증거입니다.

Dalfox가 실제 실행을 관측하는 방식은 대역외 콜백(`--blind-oob`를 쓴 blind XSS) 하나뿐입니다. 주입한 `<script src=…>`가 콜백을 보내오면, 무언가가 그 페이로드를 불러와 가져간 것입니다. 대부분은 피해자의 브라우저지만, 연관된 DNS나 HTTP 상호작용이면 무엇이든 인정되므로 URL을 따라가는 서버 측 fetcher도 콜백을 일으킵니다. 경험적 증거이고 Dalfox가 만드는 증거 중 가장 강하지만, Dalfox가 제어하지 않는 클라이언트에서 옵니다. 일반 `-b` 콜백 URL은 호출이 여러분의 리스너로 가므로 Dalfox는 탐지 결과를 기록하지 않습니다.

## 방식: `detection_method`의 의미

| 값 | 무엇을 읽는가 | 페이로드 전송? |
|-------|-------|------------------|
| `reflection` | 응답 본문에서 페이로드 바이트 | 예 |
| `dom-verification` | HTML로 파싱한 응답에서 실행 가능한 위치 | 예 |
| `ast` | 응답에 담긴 JavaScript에서 소스→싱크 흐름 | 흐름을 찾는 데는 보내지 않음. 프로브 응답에서 찾은 흐름은 재확인 요청 1건을 보냄 |
| `oob` | 페이로드를 불러온 쪽이 보낸 대역외 콜백(DNS 또는 HTTP) | 예 |
| `library` | `<script>` 태그에서 알려진 취약 버전 | 아니오 |

AST 탐지 결과를 고를 때는 `type == "A"`가 아니라 `detection_method == "ast"`를 쓰세요. 방식 필드는 안정적이고, 티어는 그렇지 않습니다.

### 실제로 나오는 조합

티어와 방식은 따로 정해지므로 `V`가 곧 `dom-verification`을 뜻하지 않습니다.
기본 `legacy` 모델에서 Dalfox가 내보내는 탐지 결과는 다음 중 하나입니다.

| `type` | `detection_method` | `confidence` | `severity` | 산출 경로 |
|--------|--------------------|--------------|------------|-------------|
| `V` | `dom-verification` | `high` 또는 `low` | High | 전용 DOM 검증 요청 |
| `V` | `reflection` | `high` 또는 `low` | High | 반사 단계에서, 반사 응답 자체가 *이미* 실행 가능한 위치로 파싱되는 경우 |
| `V` | `oob` | `high` | High | 대역외 콜백 |
| `V` | `ast` | `high` 또는 `low` | High | 레거시 AST 승격 두 곳. [전환](#전환) 절이 다루는 바로 그 불일치 |
| `A` | `ast` | `high` 또는 `low` | Medium | 그 외 모든 소스→싱크 흐름 |
| `R` | `reflection` | `low` | Info | 실행 가능 위치가 확인되지 않은 반사. `--hpp`의 중복 파라미터 반사(`inject_type: inHTML-HPP`) 포함 |
| `I` | `library` | *(없음)* | Medium / High | `--detect-outdated-libs` |

사람들이 의아해하는 건 `V` + `reflection` 행입니다. `reflection`은 증거가 얼마나
약한지가 아니라 *어느 요청에서 증거가 나왔는지*를 가리킵니다. 이 행도
`dom-verification` 행과 똑같은 DOM을 파싱했습니다. 다만 요청을 하나 더 보내는 대신
이미 받아 둔 응답을 썼을 뿐입니다.

### `dom-verification`의 증거

페이로드가 실행 가능한 위치에 도달했음을 증명하는 경로는 다섯 가지입니다.

- CSS 셀렉터로 매칭된 Dalfox 마커
- 위험한 속성에 들어간 실행 가능 스킴(`javascript:`, `data:text/html`, `vbscript:`)
- 핸들러(또는 `<script>` 본문)가 싱크를 호출하는 주입된 엘리먼트
- AST 범위가 페이로드를 포함하는 `<script>` 내부 싱크 호출
- 페이로드가 자신을 둘러싼 JS 문자열을 끝내 버린 인라인 핸들러 브레이크아웃

어느 경로로 증명됐는지는 `evidence` 필드에 나옵니다.

### 응답 content type이 허용하는 것

증거는 브라우저가 그 응답에 쓸 파서에서 성립해야 합니다. 그래서 어떤 검사가 성공할 수 있는지는 응답의 `Content-Type`이 정합니다.

| 응답 타입 | 읽는 방식 |
|---------------|----------------|
| `text/html`, 또는 쓸 만한 `Content-Type`이 없고 본문이 HTML처럼 시작하는 경우 | HTML로 파싱 |
| `application/xhtml+xml`, `image/svg+xml`, 그 밖의 XML(`text/xml`, `application/xml`, `*+xml`) | XML로 파싱. 활성 네임스페이스(XHTML, SVG)에 있는 마크업만 인정 |
| JavaScript(`application/javascript`, `text/javascript` 등) | 스크립트로 읽음. JSONP 콜백 같은 JS 컨텍스트 페이로드만 `V`가 되며, 본문 속 HTML 마크업은 절대 `V`가 되지 않음 |
| `application/json`, `*+json`, `text/csv`, 명시된 `text/plain`, 바이너리 미디어 | 마크업 문서가 아님. 반사를 버리며 `R`도 남기지 않음 |

`text/plain`은 `X-Content-Type-Options: nosniff` 유무와 상관없이 무해로 취급합니다. 브라우저는 명시된 `text/plain`을 HTML로 스니핑하지 않기 때문입니다. 대상 페이지에 대한 AST 패스도 같은 규칙을 따라, 그 페이지가 활성 마크업 문서일 때만 실행됩니다. 표의 마지막 행에는 예외가 하나 있습니다. 리다이렉트의 `Location` 헤더에 페이로드가 반사되면 본문 타입과 상관없이 `R`을 기록합니다.

### `ast`와 DOM-XSS의 천장

AST 패스는 응답에 담긴 JavaScript를 파싱해, 위험한 소스(`location.hash`, `location.search`, `document.referrer`, `postMessage` 등)에서 온 데이터가 새니타이저를 거치지 않고 위험한 싱크(`innerHTML`, `document.write`, `eval` 등)에 도달하는지 추적합니다. 각 `<script>` 블록을 한 번 읽고 발견한 흐름을 모두 보고하므로, 명령줄에 넘기지 않은 입력도 결과에 나올 수 있습니다. 서버로 전송되지 않는 URL 프래그먼트도 마찬가지입니다. 랜딩 페이지에 대한 패스는 `-p`로 좁혀지지 않습니다. `-p`는 어떤 파라미터를 *요청*할지 정하는 옵션이고, 그 패스는 이미 받아 둔 응답을 읽기 때문입니다.

서버가 파라미터 값을 써 넣은 문자열도 소스로 봅니다. `var q = "\u003cimg …"; el.innerHTML = q`에서 이스케이프는 값이 문자열 밖으로 나오지 못하게 막지만, 싱크에는 요소가 그대로 전달됩니다. 이런 결과의 소스는 `markup:<reflected string>`으로 표시합니다.

클라이언트의 JavaScript는 HTTP 응답이 도착한 뒤에도 DOM을 바꿀 수 있습니다. 따라서 서버 응답에 입력값이 없어도 AST 분석으로 데이터 흐름을 파악할 수 있습니다. 신뢰도 모델에서는 신뢰도가 높은 AST 결과를 `V`, 낮은 결과를 `R`로 표시합니다. 어느 쪽이든 이 표시만으로는 브라우저가 실제로 무엇을 렌더링했는지 알 수 없습니다.

결과를 검토할 때는 근거에 나온 입력 출처와 사용 지점, `confidence_reason`을 함께 읽고 해당 위치에 텍스트, HTML, URL 중 무엇이 필요한지 확인하세요. 일반 텍스트 레이블에는 요소의 `textContent`를 사용하세요. 회귀 테스트에서는 `<b>sample</b>`를 입력해 문자열이 그대로 표시되고 하위 요소가 생기지 않는지 확인할 수 있습니다. HTML 서식이 필요하면 지속적으로 관리되는 HTML 정화 라이브러리를 사용하세요. 링크에는 URL을 파싱한 뒤 애플리케이션에서 허용한 스킴과 목적지인지 검사하세요.

Dalfox는 모든 AST 탐지 결과에 완성된 POC URL을 출력합니다. 랜딩 페이지에서 나온 탐지 결과 중 URL에 담을 수 없는 소스(`window.name`, `document.referrer`, 쿠키, `postMessage` 등)에는 `[manual POC: …]` 재현 힌트를 붙입니다.

다른 값도 URL에 있어야 실행되는 흐름이 많습니다. `if (params.get('preview') === '1')`, `if (location.hash.startsWith('#msg='))` 같은 경우입니다. POC URL에는 이 값도 넣고, `confidence_reason`에 적습니다(`the page tests the URL for preview=1`). 쿠키나 로그인 상태처럼 URL이 아닌 조건은 표시하지 않습니다.

| 플래그 | 효과 |
|------|--------|
| `--skip-ast-analysis` | 소스→싱크 분석을 끕니다 |
| `--analyze-external-js` | 동일 출처 `<script src>` 번들과 `<link rel="modulepreload">` 청크도 가져와 분석합니다 |

`--skip-mining-dom`은 이 패스에 영향을 주지 않습니다. 이 플래그는 페이지에서 파라미터 *이름*을 수집하는 작업만 끕니다. `<input>` 요소의 `id`/`name` 속성과 스크립트가 참조하는 쿼리 키가 대상입니다. [파라미터와 탐색](../parameters/)을 참고하세요.

### 공격자가 주소를 정하는 요청

`fetch('/api/items/' + id)`는 `id`가 가리키는 곳으로 요청합니다. `../../`를 넣으면 같은 사이트의 다른 엔드포인트로 바뀝니다. 페이지가 응답을 HTML로 쓰면, 공격자가 넣은 텍스트를 돌려주는 엔드포인트(업로드 파일, 저장한 프로필, 오픈 리다이렉트) 하나로 스크립트를 실행할 수 있습니다. 이를 클라이언트 측 경로 조작(CSPT)이라고 합니다. Dalfox는 응답이 싱크로 들어가는지 추적하고, 주소를 정한 파라미터를 보고합니다.

| 입력이 정하는 부분 | POC 값 | `confidence` |
|------|--------|--------|
| URL 전체: `fetch(url)` | `data:,<img src=x onerror=…>` | `high`. `connect-src`가 요청을 제한하면 `low` |
| 경로 일부: `fetch('/api/items/' + id)`, `import('/js/' + id)`. 또는 자기 호스트인지 페이지가 확인하는 URL(`url.startsWith('/api/')`, `url.origin === location.origin`) | `../../../../dlx…?` | `low`. 이용할 엔드포인트를 직접 찾아야 합니다 |

두 번째 POC는 네트워크 패널을 켜고 여세요. `/dlx…` 요청이 보이면 경로가 바뀐 것입니다. `fetch`, `XMLHttpRequest`, `axios`, `$http`, `ky`와 jQuery의 `$.get`, `$.post`, `$.ajax`, `$.getJSON`, `.load()`를 읽습니다. `?` 뒤에 들어가거나 `encodeURIComponent()`를 거친 값은 요청을 옮길 수 없으므로 응답만 소스로 표시합니다.

## `confidence`: 주장의 근거 등급

모든 XSS 탐지 결과에는 `high` 또는 `low`인 `confidence`와, 판단 신호를 나열한 `confidence_reason`이 붙습니다. 요청 기반 방식은 증거를 그대로 따르고, AST 탐지 결과는 흐름의 형태로 등급을 매깁니다.

반사·DOM 검증은 근거가 나온 응답의 CSP 헤더를 함께 봅니다. 인라인 스크립트를 막는 강제 정책 아래의 인라인 핸들러·`<script>` 본문·`javascript:` URL은 `low`이며 이유는 `CSP does not permit inline script`입니다. 알려진 CSP 우회 후보는 `high`를 유지합니다. 정책이 없거나 report-only인 경우 기존 등급을 유지합니다. 저장형 XSS는 조회 응답의 CSP 헤더 정책을 씁니다. 기본 티어 모델에서는 등급만 바뀝니다.

요청 헤더나 쿠키로 주입한 반사형 탐지 결과는 `low`입니다. `Referer`와 `User-Agent`도 포함하며, 링크나 폼으로 페이로드를 전달할 수 없기 때문입니다. 판단 근거에는 주입 위치를 적고 기존 low 등급의 이유도 유지합니다. 저장형 XSS(`--sxss`), blind/OOB, AST, 정보성 탐지 결과에는 이 규칙을 적용하지 않습니다. 기본 `legacy` 모델에서는 타입, 심각도, 주입 유형을 유지합니다.

`high`가 되려면 다음을 모두 만족해야 합니다.

- **링크만으로 공격자가 도달할 수 있는 소스.** `location.*`, `document.URL`, `URLSearchParams`는 페이로드를 URL에 직접 싣습니다. 원래라면 공격자가 제어하는 구동 페이지가 필요한 소스(`window.name`, `document.referrer`, `postMessage`, 스토리지, `history.state`)는 `low`입니다. 다만 페이지가 그 소스를 쿼리 파라미터에서 스스로 채워 넣으면 링크만으로도 구동되므로 `high`가 되고, 근거에 `non-URL source seeded from a query parameter by the page`가 붙습니다.
- **페이지 CSP가 실행을 허용하는 페이로드.** 인라인 스크립트가 허용되거나, 싱크가 스크립트를 직접 실행해서(`eval`, `Function`, `document.write`, `<script>` 텍스트) 인라인 핸들러 권한에 의존하지 않는 경우입니다. report-only CSP는 아무것도 강제하지 않으므로 등급을 낮추지 않습니다.
- **Trusted Types에 가로막히지 않음.** `require-trusted-types-for 'script'`와 TrustedHTML 계열 싱크가 함께 있으면 `low`입니다.

새니타이저는 등급 신호가 아닙니다. 이미 *필터*로 작동하기 때문입니다. 분석기가 새니타이저를 taint를 지우는 요소로 처리하므로, 탐지 결과가 나왔다면 경로에 알려진 새니타이저가 없었다는 뜻입니다. 새니타이저는 이름으로 인식합니다(`DOMPurify.sanitize`, `escapeHtml` 등). 페이지가 그런 이름의 함수를 직접 정의했고, `function escapeHtml(s) { return s }`처럼 인자를 그대로 돌려준다는 것이 분석기에 보이면 그 이름은 새니타이저로 보지 않습니다.

`confidence_reason`은 두 방향을 섞지 않습니다. `high`면 판단을 뒷받침한 신호를, `low`면 가로막은 신호만 나열하므로 성립했던 신호는 보이지 않습니다. 정보용으로만 붙는 근거가 하나 있습니다. `flow sits inside a conditional branch`는 흐름이 조건 분기 안에 있다는 기록으로, `high` 등급에만 나타나며 그 자체로 등급을 바꾸지 않습니다.

### 등급이 보이는 곳과 등급을 읽는 동작

`json`, `jsonl`, `toml`, `markdown`, `sarif`는 `confidence`를
`confidence_reason`과 함께 담고, `plain`은 등급만 `Confidence:` 줄로
보여 줍니다. 등급에 반응하는 동작은 네 가지입니다.

- `--min-confidence high`는 `low` 탐지 결과(모든 `R`, 그리고 Dalfox가
  확신할 수 없는 AST 흐름, 헤더·쿠키 반사나 CSP에 차단된 인라인 페이로드처럼
  `low` 등급인 `V` 결과)를 가장 먼저 걸러 냅니다. 모든 형식의 출력,
  `--stream-findings`, `target_summary`의 대상별 개수, `--baseline`, `--limit`
  (스캔 중 조기 종료와 표시 개수 모두), 종료 코드가 모두 걸러진 뒤의 집합을
  봅니다. `I`는 XSS 주장이 아니라 등급이 없으므로 항상 남습니다. 기본값 `low`는
  아무것도 거르지 않습니다. 옵션을 주면 `meta.min_confidence`가
  `{level, dropped}`를 보고합니다. `dropped`는 대상별이 아니라 스캔 전체의
  수라서, 0이 아니면 `clean`인 대상 중 일부가 걸러졌을 수 있다는 것만 알려
  줍니다. 설정 파일, REST
  API, MCP에서는 같은 옵션을 `min_confidence`로 씁니다.
- AST 중복 제거는 type과 severity가 같을 때 등급으로 순위를 가립니다(`high` 우선).
- 종료 코드도 위 필터를 따릅니다. `low` 탐지 결과만 있던 실행은
  `--min-confidence high`에서 `0`으로 끝납니다.
- `--fail-on high`는 종료 코드만 거릅니다. 결과는 모두 리포트에 남고,
  `high` 등급 결과가 있을 때만 `1`로 끝납니다. `I`는 실행을 실패시키지
  않습니다. 옵션을 주면 `meta.fail_on`이 `{level, matched}`를 보고합니다.
  설정 파일에서는 `fail_on`이며, REST API와 MCP에는 종료 코드가 없어 CLI 전용입니다.

`--only-poc`와 `--limit-result-type`은 선택한 티어 모델로 고르고(`confidence`에서 `a`는 AST 탐지 방법 선택), SARIF
`level`도 여전히 severity를 따릅니다(등급은 `properties`에 있습니다).

## 전환

기본 티어 모델은 `legacy`입니다. `--tier-model confidence`(설정·REST·MCP: `tier_model`)를 켜면 중복 제거와 출력 필터 전에 high→`V`/`High`, low→`R`/`Info`로 매핑합니다. `detection_method`와 정보용 탐지 결과는 유지합니다. SARIF level은 기존 serializer가 새 severity를 따라 정합니다.

1. **현재:** `type`은 그대로이고, `detection_method`와 `confidence`를 쓸 수 있습니다. 선택자로서의 `type == "A"`는 권장하지 않으니 `detection_method == "ast"`를 쓰세요.
2. **현재 사용 가능:** CLI·REST·MCP에서 `--tier-model confidence`를 옵트인으로 제공합니다.
3. **그 다음:** 그것이 기본값이 되고, `--tier-model legacy`가 탈출구로 남습니다. `A`는 사라집니다. `high` 등급인 AST 탐지 결과는 `V`, 나머지는 `R`로 갑니다. 원래 `R`이 맡던 자리입니다. `R`의 이름도 이때 함께 바뀝니다. 그때부터는 반사 말고 다른 탐지 결과도 담게 되기 때문입니다.

`confidence` 모델에서 `--only-poc a`와 `--limit-result-type a`는 매핑된 V/R 모두에서 `detection_method == "ast"`를 고릅니다. `v`는 high 탐지 결과를 고르며 스캔 중 제한과 표시 제한이 같은 기준을 씁니다. `legacy`의 기존 티어 선택은 유지합니다.

`legacy`에서는 `type`과 `confidence`가 어긋날 수 있습니다. `type=V, confidence=low`인 탐지 결과가 그런 예입니다. 레거시 경로 두 곳이 근거가 부족한데도 AST 탐지 결과를 `V`로 승격시키기 때문입니다. 등급은 Dalfox가 실제로 주장할 수 있는 것을, 티어는 지금까지 출력해 온 것을 보고합니다. 이 불일치는 버그가 아니라 미리보기 신호입니다.

티어가 등급에서 파생되기 시작하면 티어를 읽는 모든 것이 함께 바뀝니다. 같은 `--only-poc v`가 다른 집합을 고르고, 종료 코드도 다른 집합에서 뒤집히며, 중복 제거의 우선순위도 달라집니다. 모두 의도된 결과입니다.

## 여러 방식이 섞인 출력 읽기

```
INF found reflected 0 params
WRN XSS found 0 XSS (+3 A)
[POC][A][GET][DOM-XSS] https://target.app/?q=%3Cimg%20src%3Dx%20onerror%3D…
  ├── Issue: DOM-based XSS via URLSearchParams.get(q) to innerHTML (needs runtime confirmation)
  ├── Payload: q=<img src=x onerror=alert(1) class=dlx1944740c>
  └── Confidence: high
```

- `found reflected 0 params`: reflection 방식이 서버 측 반사를 찾지 못했다는 뜻입니다. 정적 사이트라면 당연한 결과입니다.
- `XSS found 0 XSS`: 대표 숫자는 `V`만 셉니다. `(+3 A)`가 아래에 출력될 나머지 티어를 알려 줍니다.
- `[A]` 블록은 위 두 줄과 상관없이 ast 방식에서 나옵니다.

DOM-XSS 대상에서 요약 줄만 읽으면 리포트의 탐지 결과를 전부 놓칩니다.

### 티어 합계가 발견 수와 다른 이유

출력 전에 후처리가 두 번 돌기 때문에, 티어별 개수는 스캔 중 기록된 탐지 결과 수와
같지 않습니다.

- **중복 `R` 정리.** 같은 대상에서 같은 `(param, location, inject_type)`에 `V`가 있으면
  `R`은 제거됩니다. 둘 다 남기면 같은 입력이 서로 다른 강도로 두 번 나열되기
  때문입니다. `V`와 `A`는 제거되지 않습니다.
- **AST 중복 제거.** 같은 소스→싱크 흐름을 프리플라이트, 프로브, 반사 루프가
  각각 찾을 수 있습니다. 지문당 하나만 남으며, 기준은 `type`, `severity`,
  `confidence` 순입니다. type이 먼저이므로 `low` 등급인 `V`가 `high`인
  `A`보다 앞섭니다. 단, `--min-confidence high`가 중복 제거 전에 그 `V`를
  걸러 냈다면 `A`가 남습니다.

`--stream-findings`는 스캔 루프의 탐지 결과를 기록되는 즉시 출력합니다. `R` 정리와,
AST 중복을 가장 강한 것 하나로 줄이는 과정보다 *먼저*입니다. 그래서 스트림에 보였던 `R`이 최종 리포트에는 없을 수 있습니다. 랜딩 페이지
AST 패스, 오래된 라이브러리, OOB 콜백에서 나온 결과는 최종 리포트에만 나옵니다.
둘이 다르면 최종 리포트를 믿으세요.

### 티어 선택: `--only-poc`와 `--limit-result-type`

둘 다 티어로 고르지만 하는 일이 다릅니다. `--only-poc`는 쉼표 목록(`v,r,a,i`)을, `--limit-result-type`은 `all`(기본값), `v`, `r`, `a`, `i` 중 하나를 받습니다.

| 플래그 | 효과 |
|------|--------|
| `--only-poc` | **출력을 필터링합니다.** 다른 티어는 버려집니다 |
| `--limit-result-type` | **`--limit` 카운트 대상만 정합니다.** 다른 티어도 그대로 보고되며, 한도만 소모하지 않습니다 |

`--limit 2 --limit-result-type v`는 "`V` 두 개가 쌓일 때까지 스캔하고, 그 과정에서
찾은 것은 전부 보여 줘"라는 뜻입니다. 나머지를 숨기려면 `--only-poc v`를
함께 주세요. `--only-poc`를 주면 `--limit`은 보여 줄 티어만 셉니다. 리포트에서
숨겨지는 결과 때문에 스캔이 멈추지는 않습니다.

### 종료 코드

`0`은 탐지 결과 없음, `1`은 티어와 상관없이 탐지 결과가 하나라도 있음을 뜻합니다(`--min-confidence`, `--only-poc`, `--baseline`
필터, 위 정리를 적용한 뒤 기준). `2`는 하드 에러(잘못된 입력, 모든 대상 도달 불가,
`--output` 기록 실패)이며, 탐지 결과 없이 정상적으로 끝나지 못한 실행도 포함합니다.
기본값 `--on-session-loss abort`에서 세션이 끊긴 경우, 스캔 워커가 크래시한 경우,
심각한 전송 손실이 여기에 해당합니다. `R` 하나나 `--detect-outdated-libs`가 만든 `I` 하나도
`V`와 똑같이 `1`을 냅니다. Dalfox가 악용 가능하다고 판단한 것에만 CI를 실패시키려면
`--only-poc v`를, 나머지는 보고하면서 `high` 등급 주장에만 실패시키려면 `--fail-on high`를 쓰세요.
전체 규칙은 [종료 코드](../output/#종료-코드)에 있습니다.

## 목적별 플래그 선택

| 목적 | 플래그 |
|------|-------|
| Dalfox가 악용 가능하다고 판단한 것만 보기 | `--only-poc v` |
| 운영 중인 대상에서 정적 분석 노이즈 억제 | `--skip-ast-analysis` |
| 이름 수집만 끄고 DOM-XSS 탐지는 유지 | `--skip-mining-dom` |
| 파라미터 하나만 테스트하되 모든 DOM 싱크는 확인 | `-p q` (`[A]`는 `-p` 범위를 따르지 않습니다) |
| 대량의 AST 탐지 결과 트리아지 | `-f json`으로 받아 `confidence`로 정렬한 뒤 `confidence_reason` 읽기 |
| 악용 가능 판단에만 CI 실패시키기 | `--only-poc v` (그렇지 않으면 어떤 티어든 `1`) |
| Dalfox가 확신할 수 없는 결과 제외 | `--min-confidence high` (`I`는 유지) |
| `high` 주장에만 CI 실패, 나머지는 리포트에 유지 | `--fail-on high` |

CSP 등급 규칙은 기존 스크립트 안의 JS 주입을 인라인 삽입으로 낮추지 않습니다. 위치 순서를 검증하지 못하는 CSP meta와 아직 해석하지 못하는 `script-src-attr`/`script-src-elem` 세부 정책은 보수적으로 high를 유지합니다.

주입한 script의 nonce가 CSP와 일치하면 high를 유지합니다. 아직 확인하지 못하는 script hash 및 `unsafe-hashes` 권한도 보수적으로 high로 둡니다.

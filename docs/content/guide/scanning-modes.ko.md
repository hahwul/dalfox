+++
title = "스캔 모드"
description = "URL, 파일, 파이프라인, raw HTTP, HAR, OpenAPI·Postman 명세, 저장형·블라인드 XSS, REST, MCP 중 Dalfox 스캔 모드를 선택합니다."
weight = 1
toc = true
+++

Dalfox는 여러 형태의 대상을 받아들입니다. 모든 모드는 동일한 탐색, 페이로드, 검증 엔진을 공유하며, URL을 입력하는 방식과 결과가 어디로 가는지만 다릅니다.

Dalfox에서 실제 작업을 하는 서브커맨드는 다섯 개입니다: `scan`(스캐너), `analyze`(로컬 파일의 DOM XSS 분석), `server`(장시간 유지되는 REST API), `payload`(페이로드 유틸리티), `mcp`(Model Context Protocol stdio 서버). 여기에 셸 자동완성 스크립트를 출력하는 `completion`이 있습니다. 아래의 URL, File, Pipe, Raw HTTP, HAR, OpenAPI / Postman 모드는 `scan`이 `--input-type`으로 읽는 입력 형태이고, 저장형 XSS와 Blind XSS는 `scan`의 플래그입니다. 어느 것도 별도 서브커맨드가 아닙니다.

> 팬아웃 입력 형태(`file`, `pipe`, `raw-http`, `har`, `openapi`, `postman`)는 `scan` 전용입니다. 각각 하나의 입력을 여러 대상으로 확장합니다. `server`와 `mcp`는 호출 한 번에 대상 하나를 받습니다. URL 하나와 명시적인 메서드, 헤더, 쿠키, 본문(HAR 항목 하나에 담기는 정보)입니다. 그쪽에서 캡처한 세션을 재생하려면 요청마다 한 번씩 호출하세요.

## Auto (기본값)

Dalfox에 URL을 넘기면 나머지는 알아서 판단합니다.

```bash
dalfox 'https://target.app/search?q=test'
```

이 형태는 `scan` 서브커맨드를 `--input-type auto`로 실행합니다. 인자마다, 그리고 파이프로 들어온 `stdin`도 각각 따로 판별합니다:

| 입력 | 판별 기준 | 읽는 방식 |
|------|-----------|-----------|
| 그 이름의 파일이 없음 | | URL 또는 `METHOD URL [BODY]` |
| Raw HTTP 요청 | 첫 줄이 `METHOD target HTTP/x.y` | [Raw HTTP 모드](#raw-http-모드) |
| HAR | `log`와 그 안의 `entries`가 있는 JSON 객체 | [HAR 모드](#har-모드) |
| OpenAPI / Swagger | 최상위에 `openapi` 또는 `swagger`가 있는 JSON이나 YAML | [OpenAPI / Postman 모드](#openapi-postman-모드) |
| Postman 컬렉션 | `info`와 `item`이 있는 JSON 객체 | [OpenAPI / Postman 모드](#openapi-postman-모드) |
| 그 밖의 텍스트 | | [대상 목록](#file-모드) |

파일 이름이 아니라 내용만 보므로 종류가 다른 입력을 섞어도 됩니다:

```bash
dalfox scan https://target.app/?q=1 capture.har openapi.yaml urls.txt
cat request.txt | dalfox scan
```

판별한 문서는 `stderr`에 한 줄씩 알려 줍니다. 타입을 직접 정하려면 `--input-type`을 넘기세요. `file`과 `pipe`는 입력을 어디서 읽을지만 정하며, 내용은 똑같이 판별합니다.

호스트와 이름이 같은 파일(`./example.com`)이 있으면 `dalfox scan example.com`은 호스트를 스캔합니다. 단, 파일에 요청이 들어 있으면 파일을 읽습니다. 어느 쪽을 골랐는지는 경고로 알려 주며, `-i file`과 `-i url`로 직접 고를 수 있습니다. 스킴이 없는 대상은 `http://`로 스캔하고, 포트가 443이면 `https://`로 스캔합니다.

서브커맨드를 생략한 형태는 대상과 전역 플래그(`--config`, `--debug`, `--no-color`, `-S`)만 받습니다. 스캔 플래그를 쓰려면 서브커맨드를 명시해야 합니다. `dalfox https://target.app -p q`가 아니라 `dalfox scan https://target.app -p q`입니다.

## URL 모드

URL 파싱을 강제합니다(거의 필요하지 않지만 스크립트에서 유용합니다):

```bash
dalfox scan --input-type url https://target.app
```

## File 모드

URL 목록을 한 줄에 하나씩 스캔합니다:

```bash
# urls.txt
# https://target.app/search?q=1
# https://target.app/profile?id=2
dalfox scan urls.txt
# 또는 명시적으로:
dalfox scan --input-type file urls.txt
```

주석(`#`)과 빈 줄은 무시됩니다. 각 URL은 전체 파이프라인을 거칩니다.

스캔할 수 없는 줄은 경고와 함께 건너뛰므로, 5만 줄짜리 목록에 이상한 줄 하나가 섞여 있어도 실행이 멈추지 않습니다. `mailto:`, `javascript:`, `tel:` 링크, `ftp://` URL, 호스트가 없는 경로(`/search?q=1`), 와일드카드(`*.target.app`), 잘린 조각처럼 `gau` / `katana` / `waybackurls` 덤프에 흔히 섞이는 것들이 여기에 해당합니다. 건너뛴 개수는 `meta.targets_unparsable`에 담기므로, 일부를 버린 목록이 전체 커버리지처럼 읽히는 일은 없습니다. 목록의 줄이 *하나도* 파싱되지 않으면 오류로 실패합니다.

파일로 지정했는데 실제로는 없는 경로(`dalfox scan ./urls.txt`, `-i har capture.har`)는 "파일 없음"(`FILE_READ_ERROR`)으로 보고됩니다. Dalfox는 이런 경로를 호스트명으로 재해석하지 않습니다.

## Pipe 모드

`stdin`에서 읽습니다. 정찰 도구를 체이닝할 때 흔히 쓰이는 방식입니다:

```bash
cat urls.txt | dalfox scan
waybackurls example.com | gf xss | dalfox scan
hakrawler -url https://target.app | dalfox scan
```

Dalfox는 입력을 버퍼링하고 중복을 제거한 뒤 모든 줄을 대상으로 스캔합니다.

### 명령줄 대상과 함께 파이프하기

대상을 인자로 주면서 동시에 파이프로도 넘기면 두 목록이 병합됩니다:

```bash
cat urls.txt | dalfox scan https://target.app/one
# [info] Merged 12 target(s) from stdin and 1 target(s) from arguments
```

이 경우 명령줄 대상만으로도 이미 스캔이 가능하므로, Dalfox는 `stdin`의 첫 바이트를 약 500ms만 기다립니다. 래퍼나 CI 잡, 잡 러너가 열어둔 채 아무것도 쓰지 않는 파이프는 실행을 막지 않고 경고와 함께 건너뜁니다. 일단 스트림이 데이터를 보내기 시작하면 끝까지 읽으므로, 길거나 천천히 쓰이는 목록이 잘리는 일은 없습니다.

이 동작을 조정하려면 `DALFOX_STDIN_WAIT_MS`로 대기 시간을 늘리거나 `0`으로 병합을 끌 수 있습니다([환경 변수](../../reference/environment/) 참고). `stdin`이 곧 입력이며 얼마가 걸리든 기다려야 한다면 `--input-type pipe`를 사용하세요.

셸 반복문 안에서는 반복문이 읽는 목록이 곧 `stdin`이라, 첫 스캔이 남은 목록까지 가져갑니다. `< /dev/null`로 막으세요:

```bash
while read -r f; do dalfox scan "$f" < /dev/null; done < requests.txt
```

### 거의 같은 URL 묶기

기본값(`--dedup-urls exact`)에서 Dalfox는 완전히 같은 대상만 버립니다. 쿼리 값까지 포함한 전체 URL, 메서드, 요청 본문이 모두 일치해야 합니다. 그런데 `gau` / `katana` / `waybackurls` 결과는 그런 모양이 아닙니다. 보통은 엔드포인트 몇 개에 값만 수천 개가 붙어 있고, 결국 `?id=1` … `?id=9999`가 주입 지점 하나를 9999번 풀스캔하게 됩니다.

`--dedup-urls signature`는 이것을 하나로 묶습니다. 키는 메서드, 스킴, 호스트, 포트, 경로, 그리고 *정렬된 파라미터 이름 집합*입니다. 쿼리와 본문 파라미터(폼 필드, 중첩된 것을 포함한 JSON 키, multipart 필드. JSON 목록의 길이는 상관없음)를 똑같이 취급합니다. 값은 키에서 제외되므로 값만 다른 URL 무리는 대상 하나로 묶입니다. 무엇을 버렸는지는 로그로 남고, 그 개수는 스캔 메타데이터(`dedup_mode`, `targets_deduplicated`)에도 실리므로 축소된 실행이 목록 전체를 커버한 것처럼 보이지 않습니다.

대표로 남는 것은 목록에서 가장 먼저 나온 URL입니다. 단, 값이 비어 있는 앞쪽 URL보다 모든 파라미터에 값이 채워진 뒤쪽 URL이 우선합니다. 정찰 결과에는 `?id=42`보다 `?id=`가 먼저 오는 경우가 많은데, 값이 빈 URL은 404가 되기 쉬워서 그것이 대표가 되면 무리 전체를 깨끗한 것으로 잘못 보고하게 되기 때문입니다. 스코프 필터(`--include-url`, `--exclude-url`, `--out-of-scope`)는 중복 제거보다 *먼저* 적용되므로, 필터가 항상 먼저 구성원을 걸러낼 기회를 갖습니다.

```bash
gau target.app | dalfox scan --dedup-urls signature
# INF dedup (signature): 8214 duplicate target(s) collapsed, 37 remaining — dropped e.g. …
```

가장 큰 이득은 커버리지입니다. `--max-targets-per-host`는 호스트당 대상을 기본 100개로 제한하는데, 수집 도구의 덤프는 정렬된 상태로 나오기 때문에 한 엔드포인트에서 수집된 수천 개의 값이 연속으로 붙어 있고, 다른 엔드포인트에 닿기도 전에 예산을 다 써 버립니다. 5200개 URL 목록(`/html?q=N` 5000개 뒤에 서로 다른 `/users/N` 200개)으로 측정한 결과입니다:

| 모드 | 대상 100개 예산을 쓴 곳 |
|------|--------------------------|
| `exact` (기본값) | `/html` 변형 100개. `/users/N` 200개는 아예 스캔되지 않음 |
| `signature` | `/html` 1개 + 서로 다른 `/users/N` 99개 |

잘림 자체는 어느 쪽이든 보고됩니다(`TRUNCATED_PER_HOST_CAP`). 다만 예산을 *서로 다른* 엔드포인트에 쓰는 것은 `signature`뿐입니다. 둘 다 원한다면 `--max-targets-per-host`도 함께 올리세요.

언제 안전할까요? 입력이 어디로 흘러가는지를 파라미터 *이름*이 결정하는 경우, 즉 대부분의 경우입니다. 반대로 값이 코드 경로를 고르는 경우에는 **안전하지 않습니다.** 같은 경로에서 다른 핸들러로 분기하는 `action=` / `mode=` / `template=` 같은 판별자, 라우팅 토큰, 렌더링 템플릿을 바꾸는 로케일 값이 그렇습니다. 이런 곳에서는 한 분기만 스캔하고 전체를 보고하게 되므로, `signature`는 옵트인으로 남겨 두었습니다.

모든 줄을 입력 그대로 스캔해야 하는 드문 경우에는 `--dedup-urls off`로 중복 제거를 완전히 끌 수 있습니다. 다만 대상별 리포팅은 URL·메서드·요청 본문을 키로 삼으므로, 똑같은 줄이 여러 번 나와도 `target_summary` 항목은 하나로 합쳐집니다.

### 리다이렉트하는 대상

서버가 같은 페이지의 다른 주소로 리다이렉트할 때가 있습니다. `/search`에서 `/search/`로, `http:`에서 `https:`로, `example.com`에서 `www.example.com`으로, `/`에서 `/en/`으로 보내는 식입니다. 이때 Dalfox는 `-F` 없이도 옮겨 간 주소의 페이지를 스캔합니다. 새 주소가 원래 파라미터를 값과 상관없이 받고, 같은 사이트이며(`www.` 차이와 HTTPS 전환은 같은 사이트로 봅니다), `--include-url`, `--exclude-url`, `--out-of-scope` 범위 안에 있을 때만 따라갑니다. 다른 값도 같은 곳으로 가는지는 무해한 값으로 요청을 한 번 보내 확인합니다. 리다이렉트가 이어지면 모두 조건에 맞을 때 네 번까지 따라가고, 쿠키를 돌려받을 때까지 자기 자신으로 리다이렉트하는 페이지에는 그 쿠키를 실어 보냅니다.

로그인 페이지, 열기만 해도 동작하는 페이지(`/logout`, `/delete`), 다른 사이트로 보내는 리다이렉트는 따라가지 않습니다. 그 주소는 로그 한 줄과 [JSON 출력의 `redirect`](../output/)에 나오므로, 테스트하려던 페이지라면 그 주소를 직접 스캔하세요. `POST` 대상은 메서드와 본문을 유지해야 하므로 끝의 슬래시, 스킴, `www.`만 바뀐 경우에만 따라갑니다.

## 중단된 스캔 이어하기

Ctrl-C는 스캔을 깔끔하게 멈추고 그때까지 찾은 것도 정상적으로 출력합니다. 하지만 그것만으로는 부분 리포트 하나가 남을 뿐입니다. 어떤 대상까지 끝났는지가 어디에도 기록되지 않으므로, 5만 URL 목록을 80%에서 멈췄다면 다시 돌릴 때 그 80%를 처음부터 훑습니다. 크래시, 끊어진 SSH 세션, 공용 서버의 OOM도 마찬가지입니다.

`--state-file`은 옵트인입니다(지정하지 않으면 아무것도 기록하지 않습니다). 각 대상이 종료 상태에 도달할 때마다 기록해 두고, 다음 실행에서 끝난 것들을 건너뜁니다:

```bash
dalfox scan --input-type file urls.txt --state-file scan.state
# ^C
# [!] Ctrl-C received — stopping in-flight tasks (press again to force exit)

dalfox scan --input-type file urls.txt --state-file scan.state
# INF resume: 6042 target(s) already completed per scan.state, 1958 left to scan
```

**건너뛰는 것은 완료된 대상뿐입니다.** 어디까지 검사됐는지 알 수 없는 것은 전부 다시 스캔합니다. 결과가 나온 대상은 리포트가 기록된 뒤에야 `completed`로 남습니다(그 전까지 결과는 메모리에만 있습니다). 따라서 강제 종료, OOM, `--output` 쓰기 실패가 생겨도 결과를 잃은 채 건너뛰는 일은 없고 그 대상은 다시 스캔됩니다. 결과가 없는 대상은 끝나는 즉시 기록되며, `--stream-findings` 사용 시에는 모두 즉시 기록됩니다:

| 기록된 상태 | 언제 | 다음 실행 |
|------------|------|----------|
| `completed` | 세션이 살아 있는 상태로 끝까지 스캔됐고, 결과(있다면)가 리포트에 기록됨 | 건너뜀 |
| `cancelled` | Ctrl-C, `--scan-timeout` 만료, `--limit` 도달로 인한 중단, 스캔 도중 세션 끊김, 심각한 전송 손실(`meta.incomplete`) | 재시도 |
| `error` | 프리플라이트에서 제외됨(도달 불가, content-type 불일치, `--max-targets-per-host` 상한), 또는 스캔 워커 크래시 | 재시도 |

대상의 이어하기 식별자는 URL, 메서드, 그리고 요청에 실리는 데이터(본문, 헤더, 쿠키, user-agent)의 해시입니다. raw HTTP·HAR 입력에 캡처된 값뿐 아니라 `-H`, `--cookies`, `--user-agent`로 준 값도 포함되므로, 캡처가 바뀌면 다시 스캔합니다. **실행 전체에 적용되는 자격증명 값은 제외됩니다**: `--cookies`와 `--cookie-from-raw`의 모든 쿠키 값, 그리고 `-H`로 준 `Authorization`, `Proxy-Authorization`, `Cookie`, `X-Api-Key` / `*-Api-Key`, `X-Auth-Token` / `*-Token`, `X-CSRF-Token` / `X-XSRF-Token`, `*-Session-Id` / `X-Session-Token`, `X-Access-Key`, `X-JWT-Assertion`의 값입니다. 이 플래그들은 모든 대상에 적용되고 다시 로그인할 때 갱신하는 값이므로, 세션을 교체해도 다시 스캔하지 않고 이어서 진행합니다. 헤더나 쿠키를 추가·삭제하면 여전히 다시 스캔합니다. 반면 raw HTTP·HAR 캡처 **안에** 들어 있는 자격증명은 식별자에 포함됩니다. `Authorization`만 다른 두 캡처(테넌트 A와 B)는 서로 다른 요청이므로 따로 기록됩니다. 같은 플래그로 다른 *계정*을 넘겨도 이어서 진행되므로, 계정마다 별도의 `--state-file`을 쓰세요. 파일에는 해시만 저장되고 값 자체는 기록되지 않습니다. 같은 플래그로 실행하면 식별자도 같으므로, 하나의 state 파일로 `--input-type file` 한 번짜리 실행뿐 아니라 URL 하나씩 도는 셸 루프도 그대로 커버할 수 있습니다.

**설정이 바뀌면 처음부터 다시 시작합니다.** 파일 헤더에는 스캔에 영향을 주는 설정의 해시가 들어 있습니다. 해시가 맞지 않으면 기록된 대상들은 이번 실행과 다른 설정에서 검사된 것이므로, Dalfox는 기존 파일을 `scan.state.bak`으로 옮기고 새 파일로 시작한 뒤 전체를 다시 스캔합니다. 백업이 이미 있으면 `scan.state.bak.1`, `scan.state.bak.2`처럼 사용 가능한 다음 이름에 저장합니다.

```
Warning: scan configuration changed since 'scan.state' was written (recorded a5f8…, now 6447…) — starting fresh (previous state kept at 'scan.state.bak')
```

덮어쓰지 않고 옮겨 두는 이유는, 그 파일이 실제로 수행한 작업의 기록이기 때문입니다. 초기화 때문에 완료 기록 4만 건이 사라지는 쪽이 중복 스캔보다 훨씬 나쁩니다. 어떤 경우에도 기존 파일을 그 자리에서 덮어쓰거나 지우지 않습니다. 그 경로에 있는 파일이 Dalfox state 파일이 *아니면*(예: 대상 목록 파일을 오타로 지정한 경우) 아예 사용을 거부합니다.

출력·속도 관련 플래그는 일부러 이 해시에서 뺐습니다. `--format`, `--output`, `--poc-type`, `--include-request` / `--include-response` / `--include-all`, `--silence`, `--no-color`, `--stream-findings`, `--baseline` / `--baseline-mode`, `--fail-on`, `--timeout`, `--scan-timeout`, `--delay`, `--rate-limit`, `--retries`, `--retry-delay`, `--workers`, `--max-concurrent-targets`, 그리고 대상 목록과 `--input-type` 자체입니다. 중단된 스캔을 이어가면서 타임아웃을 늘리거나 속도를 낮추는 것은 자연스러운 대응이고, 이미 완료된 대상이 무엇으로 검사됐는지는 그것들로 바뀌지 않기 때문입니다. 반대로 페이로드·탐색·커버리지·인증을 바꾸는 것은 파일을 무효화합니다. `--deep-scan`, `--encoders`, `--custom-payload`, 마이닝/탐색 토글, WAF 옵션, `--limit`(그리고 어떤 탐지 결과가 거기에 집계되는지 정하는 `--limit-result-type`, `--only-poc`, `--min-confidence`), `--headers` / `--cookies`의 헤더·쿠키 *이름*(과 자격증명이 아닌 헤더 값) 등이 여기에 해당합니다. 실행 전체에 적용되는 자격증명 값과 `--cookie-from-raw` 경로는 위에서 설명한 대로 해시에 들어가지 않습니다.

해시에는 Dalfox의 메이저 버전과 그 밖의 모든 스캔 옵션도 들어갑니다. 따라서 스캔 플래그가 추가된 버전으로 업그레이드하면 모든 state 파일이 한 번 처음부터 시작합니다. 조용히 건너뛰는 쪽이 아니라 중복 스캔 쪽으로 기우는 설계입니다.

파일은 append-only JSONL입니다. 헤더 한 줄 뒤에 대상당 한 줄이 붙습니다. 강제 종료로 잘릴 수 있는 것은 마지막 줄 하나뿐이고, 그 줄은 읽을 때 건너뛰되 앞의 온전한 기록은 모두 그대로 유효합니다. 지난 실행과 결과가 같은 대상은 다시 기록하지 않으므로, 계속 죽어 있는 호스트 때문에 파일이 실행마다 커지지 않습니다.

리포트를 저장할 때 이어하기 기록을 보존하려면 `--state-file`과 `--output`에 각각 다른 파일을 지정하세요.

`--dry-run`과 `--only-discovery`는 파일을 **읽기 전용**으로 엽니다. 계획에는 이어하기가 반영되지만 공격 페이로드를 보내지도, 무엇을 완료하지도 않으므로 파일을 만들거나 덧붙이거나 옮기지 않습니다. `--dry-run`으로 `--deep-scan` 비용을 가늠해 보다가 진행 상황을 날릴 일이 없습니다. 이 필터가 적용되는 모든 출력(스캔, dry-run, only-discovery, Markdown)에는 state 파일 경로와 건너뛴 대상 수가 담긴 `resumed` 블록이 들어갑니다. 이어서 돌린 실행의 짧은 리포트를 입력 목록 전체에 대한 커버리지로 오해할 일이 없도록 하기 위해서입니다.

CLI 전용입니다. `dalfox server`와 MCP는 잡 단위로 각자의 수명 주기를 가지며, 이전 프로세스의 작업을 이어받지 않습니다.

## Raw HTTP 모드

Burp, Caido, ZAP에서 캡처한 요청을 파일로 저장한 뒤 Dalfox에 넘겨줍니다:

```bash
dalfox scan --input-type raw-http request.txt
```

`dalfox scan request.txt`나 `cat request.txt | dalfox scan`으로 넘겨도 판별합니다. 이 파일은 표준 raw HTTP 요청(메서드 + 경로 + 헤더 + 빈 줄 + 본문) 하나입니다. 여러 개가 들어 있으면 첫 요청만 스캔하고 경고를 냅니다. Dalfox는 헤더, 쿠키, 본문 파라미터를 보존합니다. 꼭 필요한 헤더만 버리는데, URL에서 가져오는 `Host`, 주입할 본문마다 다시 계산하는 `Content-Length` / `Transfer-Encoding`, hop-by-hop 헤더와 `Accept-Encoding`, 그리고 HTTP/1.1 클라이언트가 보낼 수 없는 줄입니다. copy-as-cURL이나 HTTP/2 캡처에 흔히 섞이는 HTTP/2 가상 헤더(`:authority`, `:scheme`)는 호스트와 스킴을 정하는 데만 쓰고 전송하지 않습니다.

요청 라인에 경로만 있으면(`GET /search HTTP/1.1`) HTTP와 HTTPS 중 무엇으로 보낸 요청인지 알 수 없으므로, Dalfox는 캡처 내용에서 스킴을 정합니다. `:scheme` 가상 헤더가 가장 우선하고, 그다음 다른 HTTP/2 흔적(`HTTP/2` / `HTTP/3` 요청 라인이나 `:authority` 가상 헤더)이 있으면 HTTPS, 그다음 `Host`가 `:443`으로 끝나면 HTTPS이며, 그 밖에는 `http://`로 스캔합니다. 요청 라인에 절대 URL(`GET https://app/search HTTP/1.1`)이 있으면 그대로 사용합니다.

실시간 프록시 워크플로, 그중에서도 Caido Active Workflows는 [Caido 연동 가이드](../../integrations/caido/)를 참고하세요. 정확한 셸 패턴, If/Else 노드에서의 Caido 불리언 함정, 결과를 자동으로 Findings로 전환하는 방법을 다룹니다.

## HAR 모드

[HAR](http://www.softwareishard.com/blog/har-12-spec/)(HTTP Archive) 익스포트는 브라우저 DevTools와 가로채기 프록시(Burp, Caido, ZAP, Charles, mitmproxy)가 만들어 내는 JSON 캡처입니다. 파일을 통째로 넘겨주면 그 안의 모든 요청을 각각의 URL, 메서드, 헤더, 쿠키, 본문을 보존한 채로 스캔합니다:

```bash
# 파일 내용으로 자동 판별:
dalfox scan capture.har
# 또는 명시적으로:
dalfox scan --input-type har capture.har
# 또는 다른 도구에서 파이프로:
mitmdump -nr flows -w /dev/stdout --set hardump=- | dalfox scan -i har
```

HAR을 단순 URL 목록으로 바꾸면 메서드, 헤더, 쿠키, 본문이 사라집니다. HAR 모드는 캡처된 각 요청의 형태를 그대로 유지하므로, JSON 본문을 가진 POST나 인증된 세션도 캡처한 그대로 재생됩니다. 각 `log.entries[].request`는 하나의 대상이 되며, 다른 모든 모드와 동일한 스코프 필터를 거칩니다. 중복은 URL + 메서드 + 본문으로 판단하므로, 같은 URL에 본문만 다른 POST 두 개는 둘 다 스캔하고, 헤더나 쿠키만 다른 항목(갱신된 세션, 바뀐 `Referer`)은 합쳐집니다. 모든 항목을 남기려면 `--dedup-urls off`를 쓰세요. `http(s)`가 아닌 항목(`data:`, `blob:`, WebSocket, 브라우저 확장 URL)은 자동으로 건너뜁니다.

CLI 요청 플래그는 HAR, raw HTTP, OpenAPI, Postman 모두에서 그 위에 그대로 적용됩니다. `-X`, `-d`, `--user-agent`는 캡처된 각 요청의 메서드, 본문, User-Agent를 대체하고, `-H`와 `--cookies`는 요청에 추가됩니다(예: `-H "Authorization: Bearer …"`는 모든 항목에 붙습니다). `-H`로 준 헤더는 가져온 요청의 같은 이름 헤더(대소문자 무시)를 모두 대체하고, `--cookies`로 준 쿠키는 같은 이름의 가져온 쿠키를 대체합니다. 그래서 오래된 캡처 세션이나 명세의 자리표시자 값이 여러분의 값보다 앞서 전송되지 않습니다. 이름이 다른 것은 그대로 유지됩니다. `-H 'Cookie: …'`는 캡처된 쿠키(와 `--cookies`로 준 쿠키)를 통째로 대체합니다. 쿠키를 하나씩 더하거나 바꾸려면 `--cookies`를 쓰세요. 이 플래그들이 없으면 각 요청은 캡처된 형태를 그대로 유지합니다. `--include-url`, `--exclude-url`, `--out-of-scope`는 대상 집합을 좁힙니다.

## OpenAPI / Postman 모드

API 중심 애플리케이션은 보통 모든 엔드포인트, 메서드, 파라미터, 본문을 이미 나열한 명세를 함께 제공합니다. 트래픽을 먼저 녹화하지 말고 그 명세를 Dalfox에 바로 넘기세요:

```bash
# OpenAPI 3.x(JSON 또는 YAML), 또는 Swagger 2.0
dalfox scan openapi.yaml
# Postman Collection v2.1 익스포트
dalfox scan api.postman_collection.json
# 또는 명시적으로:
dalfox scan -i openapi openapi.yaml
dalfox scan -i postman api.postman_collection.json
# 명세를 다른 배포 환경으로 향하게 하기
dalfox scan -i openapi openapi.yaml --base-url https://staging.example.com
```

둘 다 파일이든 파이프든 내용으로 판별합니다(`cat openapi.json | dalfox scan`).

**OpenAPI.** `get`, `post`, `put`, `patch`, `query` 오퍼레이션이 각각 대상 하나가 됩니다. `delete`, `head`, `options` 오퍼레이션은 스캔하지 않습니다. 자리표시자 ID로 DELETE에 탐색, 마이닝, 페이로드를 보내면 데이터가 지워질 수 있고, HEAD / OPTIONS 응답에는 반사될 본문이 없기 때문입니다. 건너뛴 개수는 stderr 경고로 알려 주며, Postman 요청에도 같은 규칙이 적용됩니다. 각 대상은 다음과 같이 만들어집니다:

- **URL**: 서버 URL(`servers[0]`, 오퍼레이션과 path item의 `servers`가 루트보다 우선)의 `{variables}`를 각 `default`로 바꾼 뒤 경로를 붙입니다. 경로 파라미터는 `example`, `examples`, 스키마의 `default` / `enum` / `example` 순서로 채우고, 없으면 타입별 자리표시자(숫자는 `1`, 문자열은 `test`, UUID / 날짜 형식은 고정값)를 씁니다. 값은 퍼센트 인코딩하며, 서버 오리진을 벗어나는 경로는 건너뜁니다.
- **쿼리, 헤더, 쿠키 파라미터**: 같은 값 규칙으로 요청에 붙입니다. 이름이 `Accept`, `Content-Type`, `Authorization`인 헤더 파라미터는 OpenAPI 명세대로 무시하므로, 자격 증명은 `-H` / `--cookies`로 넘기세요.
- **본문**: 오퍼레이션이 받는 형식 중 JSON, 폼(`application/x-www-form-urlencoded`), 멀티파트(`multipart/form-data`), XML 순서로 첫 번째를 고르고, 미디어 타입의 `example`을 쓰거나 스키마에서 샘플을 만듭니다(`allOf`는 병합, `oneOf` / `anyOf`는 첫 분기, `readOnly` 속성은 제외). 그다음 탐색이 `-d`일 때와 똑같이 주입 지점을 찾습니다. JSON 키, 폼 필드, XML 요소 텍스트, GraphQL 변수가 대상입니다. 멀티파트 필드는 멀티파트 필드로 마이닝하고 테스트합니다.
- **`$ref`**: 로컬 참조(`#/components/...`)만 따라갑니다. 원격 `$ref`는 절대 가져오지 않고 자리표시자로 바꿉니다. 참조 순환과 지나치게 깊거나 넓은 스키마는 잘라 내므로, 악의적인 명세로 메모리를 고갈시킬 수 없습니다.
- **Swagger 2.0**: `schemes` / `host` / `basePath`로 서버를, `in: body` 파라미터로 JSON 본문을, `in: formData` 파라미터로 폼 본문을 만듭니다(오퍼레이션의 `consumes`가 멀티파트이거나 `file` 필드가 있으면 멀티파트).

`--base-url`은 서버 형태와 관계없이 한 가지 규칙을 따릅니다. 스킴, 호스트, 포트는 `--base-url`에서 가져오고, 그 경로는 접두어가 됩니다. 명세 서버의 경로(또는 Swagger `basePath`)는 그 뒤에 붙고, 서버 자체의 스킴과 호스트는 버립니다. 따라서 `--base-url https://staging.example.com`을 주면 `servers: [{url: /api/v3}]`와 `servers: [{url: https://prod.example.com/api/v3}]` 모두 `https://staging.example.com/api/v3/...`를 스캔합니다. 스킴 상대 서버(`//prod.example.com/v1`)도 지정한 호스트를 벗어나게 할 수 없고, 버려지는 호스트에 있는 서버 변수에는 기본값이 없어도 됩니다. `--base-url` 없이 서버가 상대 경로나 스킴 상대 경로이거나, 선언되지 않은 서버 변수가 있거나, `servers`가 아예 없으면 해당 오퍼레이션은 `--base-url`을 넘기라는 안내와 함께 건너뜁니다.

**Postman.** 폴더를 포함해 컬렉션의 모든 요청이 각각 대상 하나가 됩니다. `{{variables}}`는 컬렉션의 `variable` 목록에서 가져오며 중첩 참조도 풀립니다. 환경(environment) 파일은 읽지 않습니다. 호스트가 아직 풀리지 않은 `{{variable}}`이거나 빈 값으로 익스포트된 변수인 요청은 경고와 함께 건너뛰므로, `--base-url`로 오리진을 지정하세요(모든 요청의 오리진을 대체하고 각 요청의 경로는 유지합니다). 그 밖의 위치(경로, 쿼리, 헤더, 본문)에 남은 미해결 변수는 자리표시자 값이 됩니다. 어차피 스캔이 주입하는 자리이기 때문입니다. `:name` 경로 변수는 요청의 `url.variable`에서 채웁니다. `raw`가 없는 `url` 객체는 `protocol` / `host` / `port` / `path` / `query` 항목으로 URL을 다시 만듭니다(비활성화된 쿼리 항목은 제외). 본문 모드는 `raw`(그대로 전송하며, 요청에 `Content-Type`이 없으면 raw 언어에서 정함), `urlencoded`(폼), `formdata`(멀티파트, 파일 파트의 로컬 경로는 읽지 않음), `graphql`(JSON `{query, variables}` 본문)로 대응합니다. `auth`는 컬렉션, 폴더, 요청 어느 수준에서도 적용하지 않으니 `-H`로 넘기세요.

**관용성.** 잘못된 오퍼레이션이나 요청 하나(풀리지 않은 호스트, `http(s)`가 아닌 서버, 쓸 수 없는 본문)는 실행을 멈추지 않고 건너뜁니다. 건너뛴 개수와 몇 가지 예시가 stderr 경고로 출력됩니다. 문서가 명세가 아니거나 스캔할 수 있는 항목이 하나도 없을 때만 `PARSE_ERROR`로 실패합니다. 파일은 다른 입력과 같은 크기 상한으로 읽습니다(`INPUT_TOO_LARGE`).

확장된 대상은 HAR 가져오기와 같은 파이프라인을 거칩니다. CLI 요청 플래그가 그 위에 적용되고(위 참고), 중복은 URL + 메서드 + 본문이 같으면 합쳐지며, 건너뛴 오퍼레이션은 `meta.targets_unparsable`에 집계되고, `--include-url` / `--exclude-url` / `--out-of-scope`가 집합을 좁히고, `--state-file`은 각 대상의 메서드, 본문, 헤더, 쿠키를 지문으로 기록합니다.

## 저장형 XSS 모드 (SXSS)

전형적인 "폼 A에 주입하면 페이지 B에 페이로드가 나타난다" 패턴을 테스트합니다:

```bash
dalfox scan https://target.app/post-comment \
  --sxss \
  --sxss-url https://target.app/comments
```

Dalfox는 첫 번째 URL에 주입한 다음, 두 번째 URL을 가져와 페이로드가 도달했는지 확인합니다. `--sxss-url`이 없으면 페이지를 직접 찾습니다. 파라미터마다 숫자를 하나씩 제출하고, 그 숫자가 나타날 때까지 폼에서부터 링크를 따라갑니다. 저장형 싱크는 즉시 응답에 값을 되돌려주지 않으므로, `--sxss`는 발견한 폼의 필드와, `-p`를 지정하지 않았다면 요청의 쿼리·`-d` 본문 파라미터까지 탐색 중 반사되지 않더라도 테스트합니다. 전체 흐름은 [저장형 XSS 가이드](../stored-xss/)를 참고하세요.

## Blind XSS

나중에, 보이지 않는 곳(관리자 패널, 고객 지원 대시보드)에서 실행되는 페이로드라면 콜백 페이로드를 주입하세요:

```bash
# 직접 운영하는 리스너: 호출은 그쪽으로 가고, Dalfox는 아무것도 기록하지 않습니다
dalfox scan 'https://target.app/?q=1' -b https://your-callback.example

# Dalfox가 관리하는 interactsh 세션: 콜백이 탐지 결과로 돌아옵니다
dalfox scan 'https://target.app/?q=1' --blind-oob
```

`--blind-oob`는 interactsh 서버(공개 메시, 또는 `--blind-oob=oast.fun`처럼 지정한 서버)에 등록하고, 페이로드마다 콜백 호스트를 새로 발급하며, 스캔이 끝난 뒤에도 `--blind-oob-wait`초(기본값 `30`) 동안 폴링을 계속합니다. 도착한 콜백은 `detection_method: oob`인 `V` 탐지 결과가 됩니다. Blind 페이로드는 저장되는 공격 트래픽이므로 `--dry-run`, `--only-discovery`, `--skip-xss-scanning`에서는 보내지 않으며, 스캔하지 않는 대상(연결 불가, content-type 불일치, `--max-targets-per-host` 초과)에도 보내지 않습니다. 템플릿과 커스텀 페이로드는 [페이로드와 인코딩](../payloads/#blind-xss)에서 다룹니다.

## 세션 모니터링

정적 자격증명(`--cookies`, `-H 'Cookie: …'`, `-H 'Authorization: …'`, `--cookie-from-raw`, 또는 캡처된 raw HTTP / HAR 요청 안의 값)은 모든 요청에 그대로 붙을 뿐 유효성을 다시 확인하지 않습니다. 긴 스캔 도중 한 시간쯤 지나 세션이 만료되면 이후 모든 요청은 로그인 페이지를 받고, 아무것도 반사되지 않으며, Dalfox는 빈 리포트와 함께 `0`으로 종료합니다. 진짜로 안전한 대상과 구분할 수 없습니다.

세션 모니터링은 이런 상황을 잡아냅니다. 프리플라이트 단계에서 인증된 랜딩 응답의 지문(상태 코드, 리다이렉트 후 최종 도착지, 로그인 폼이 이미 있었는지)을 잡아 둡니다. 프리플라이트가 이미 가져온 본문을 다시 쓰므로 **추가 요청이 없습니다**. 이후 각 대상의 주입 단계가 끝난 직후에 다시 프로브하고, 기준 지문이 30초 이상 지났다면 디스패치 경계에서도 한 번 더 프로브해 비교합니다. (짧거나 단일 대상 실행에서는 사후 프로브만 발생합니다. 방금 잡은 기준을 다시 확인해 봐야 알 수 있는 것이 없기 때문입니다.)

```bash
# 별도 설정이 필요 없습니다. 자격증명이 있으면 자동으로 켜집니다.
dalfox scan 'https://app.example.com/dashboard?q=1' --cookies "sid=$SESSION"
```

다음 중 하나라도 감지되면 세션이 끊어진 것으로 보고합니다:

| 신호 | 예시 |
|--------|---------|
| 상태 코드가 `401` / `403`으로 바뀜 | 앱이 쿠키를 거부하기 시작 |
| 요청이 로그인 형태의 URL로 도착 | `302 → /users/sign_in` |
| 기준에는 없던 비밀번호 입력 필드가 등장 | 앱이 로그인 화면을 인라인으로 렌더링 |

`403`은 오리진이나 WAF가 스캐너를 차단하기 시작했을 때도 반환됩니다. 그 대상에서 이미 WAF가 탐지됐다면 `403` 신호는 무시합니다. 만료된 세션보다 차단이 더 그럴듯한 설명이고, 이를 로그아웃으로 판단하면 WAF 규칙 하나 때문에 호스트 전체를 중단하게 되기 때문입니다. WAF 뒤에 있는 오리진에서 `403`을 만료 신호로 쓰려면 `--session-check`를 사용하세요.

### 정확하게 지정하기

휴리스틱은 일부러 좁게 잡았습니다. 기본 동작이 중단(abort)이라 오탐 하나가 스캔 전체를 날리기 때문입니다. 인증된 응답이 어떤 모습인지 정확히 안다면 `--session-check`로 지정하세요. 그러면 Dalfox는 휴리스틱 대신 그 값을 씁니다:

```bash
dalfox scan 'https://app.example.com/dashboard?q=1' \
  --cookies "sid=$SESSION" \
  --session-check 'Signed in as' \
  --session-check-url https://app.example.com/api/me
```

예외는 하나입니다. 프로브 응답이 불완전하게 돌아와서(`206`이거나 본문이 잘림) 기준 응답에서 마커가 있던 위치까지 닿지 못했다면, 마커가 없다는 사실만으로는 아무것도 증명할 수 없으므로 휴리스틱으로 판단합니다.

스캔 대상이 무겁거나, 페이지네이션이 있거나, 그 자체로 공개 페이지라면 `--session-check-url`로 가벼운 인증 엔드포인트를 따로 지정하세요. 이 경우 기준 지문도 그 엔드포인트에서 잡습니다(플래그를 지정했을 때만, 대상당 프리플라이트 요청 1건 추가). 덕분에 `/auth/session`처럼 로그인 형태의 프로브 경로도 스캔 대상이 아니라 자기 자신의 인증된 응답과 비교됩니다.

### 세션이 끊어졌을 때

`--on-session-loss abort`(기본값)는 그 대상을 중단하고 같은 호스트의 남은 대상도 건너뜁니다. 로그인 페이지를 상대로 요청 예산을 계속 쓰는 것은 아무 이득이 없기 때문입니다. `--on-session-loss continue`는 휴리스틱이 오탐하는 대상을 위해 스캔을 계속합니다.

어느 쪽이든 실행 결과에 이 사실이 드러납니다:

- **stderr**에 `SESSION LOST` 한 줄. 구조화된 stdout은 그대로 파싱 가능
- 그 대상은 `incomplete`(또는 `skipped`) 상태에 `error_code: SESSION_LOST`, 그리고 어떤 신호가 감지됐는지 `error_message`에 기록
- [스캔 메타데이터 엔벨로프](../output/#스캔-메타데이터-엔벨로프)의 `meta.incomplete: true`
- 탐지 결과가 없는 실행이면 `abort`에서 종료 코드 `2`. 따라서 로그아웃된 상태에서 `dalfox scan … && echo "no XSS found"`가 그 줄을 출력할 수 없습니다. 탐지 결과가 *있었다면* 여전히 `1`로 종료합니다. 발견된 취약점은 실제로 있는 것이고, 불완전하다는 사실은 `meta.incomplete`가 알려 주기 때문입니다. `continue`는 종료 코드를 바꾸지 않습니다

Dalfox는 **프리플라이트** 단계의 두 경우도 표시합니다. 응답이 이미 미인증으로 보이는 경우, 그리고 `--session-check` 마커가 기준 응답과 한 번도 맞지 않은 경우(오타이거나 다른 페이지에 있는 마커)입니다. 두 경우 모두 로그만 남기지 않고 `SESSION_LOST`로 보고합니다. 그런 기준에서는 이후 어떤 프로브도 *변화*를 감지할 수 없어서, 만료된 자격증명이 아무 경고 없이 완전히 "깨끗한" 실행을 만들어 내기 때문입니다. 대상 스캔 자체는 그대로 진행되며, 이 표시와 종료 코드가 결과를 정직하게 만듭니다.

"이미 미인증으로 보인다"는 것은 로그인 페이지 그 자체, 즉 `401`이나 페이지에 직접 렌더링된 비밀번호 입력란, `/login`, `/signin`, `/users/sign_in`으로의 리다이렉트를 뜻합니다. 인증 관련*처럼 보이는* 경로로 리다이렉트되는 것만으로는 부족합니다. 인증된 홈을 `/auth/home`이나 `/sso/dashboard`에서 서빙하는 앱이 많고, 그걸 끊어진 세션으로 판정하면 멀쩡한 세션의 스캔을 실패시키게 됩니다. 이 경우 Dalfox는 `SESSION?` 참고 메시지만 출력합니다. 화면에는 보이지만 `SESSION_LOST` 항목도, `meta.incomplete`도, 종료 코드 변화도 없습니다. 앱이 여기 해당하는데도 검사를 정확히 하고 싶다면 `--session-check`를 쓰세요.

요청에 쿠키도, `Cookie` / `Authorization` 헤더도 없고 `--session-check` 계열 플래그도 지정하지 않으면 모니터링은 꺼져 있으며 비용도 들지 않습니다. Dalfox가 대신 로그인해 주지는 않습니다. 이 기능은 세션이 끊어졌는지 감지만 합니다.

`dalfox server`와 MCP 잡도 같은 감지 규칙을 쓰며, 잡의 기준 응답과 스캔이 끝난 뒤 한 번 확인합니다. 세션이 끊어졌다면 잡은 `SESSION_LOST:` 메시지와 함께 `error`로 끝납니다. 잡에는 `--session-check`에 해당하는 옵션이 없으므로 휴리스틱만 사용합니다.

## 저장한 리포트 재검사

취약점을 고친 뒤 `--retest`를 쓰면 리포트에 있던 항목만 다시 스캔하고, 항목마다 아직 남아 있는지 알려줍니다.

```bash
dalfox scan https://target.app --include-request -f json -o report.json
# ... 수정 배포 ...
dalfox scan --retest report.json

# [RETEST] report.json: 1 found, 1 not found, 1 not tested
#   ├── found      [V] GET https://target.app/search q (Query)
#   ├── not found  [V] POST https://target.app/contact message (Body)
#   └── not tested [V] GET https://target.app/account name (Query): the page answered 302
```

대상과 파라미터는 리포트에서 가져오므로 대상이나 `-p`를 함께 줄 수 없습니다. 저장된 페이로드 하나가 아니라 전체 페이로드로 검사합니다. 문자열 하나만 막은 필터는 수정이 아니기 때문입니다. Dalfox v3가 만든 JSON, JSONL 리포트면 모두 쓸 수 있습니다. `--custom-payload`나 `--user-agent`처럼 그 결과를 찾는 데 필요했던 다른 옵션은 리포트에 없으므로 다시 지정하세요. `-o`에 재검사할 리포트 자체를 지정할 수는 없습니다.

`not found`는 요청을 끝까지 검사했는데 다시 나오지 않았다는 뜻입니다. 그렇지 못한 경우는 모두 `not tested`이고 이유가 함께 나옵니다.

- 페이지가 로그인을 요구하거나, 다른 곳으로 리다이렉트하거나, 오류로 응답했습니다. 리포트에는 로그인해서 스캔했다는 사실만 있고 로그인 정보는 없으므로 `--cookies`나 `-H`를 다시 주세요.
- 스캔할 때 `X-Tenant` 같은 다른 헤더를 추가했습니다. 리포트에 이름이 있으니 `-H`로 다시 주세요.
- 스캔할 때 보낸 요청 본문이 리포트에 없습니다. `-d`를 추가하거나, 리포트를 `--include-request`로 저장하세요.
- 폼이 페이지에서 사라졌습니다.
- 저장형 XSS인데 `--sxss`를 주지 않았거나, 블라인드 XSS 콜백으로 찾은 결과입니다.
- 대상에 접속하지 못했거나 스캔이 중간에 끝났습니다.

종료 코드는 하나라도 남아 있으면 `1`, 모두 검사했고 다시 나온 것이 없으면 `0`, 검사하지 못한 항목이 있으면 `2`입니다. JSON, JSONL, SARIF, TOML에는 항목별 결과가 `meta.retest`에 들어갑니다. CLI 전용이며 `dalfox server`와 MCP에는 없습니다.

## 오프라인 파일

`dalfox analyze`는 빌드 디렉터리나 저장해 둔 응답처럼 이미 가지고 있는 JavaScript와 HTML에서 DOM XSS를 찾습니다. 요청은 보내지 않습니다:

```bash
dalfox analyze dist/ --url https://target.app/
```

DOM XSS만 다룹니다. 반사형과 저장형 XSS는 서버의 응답이 있어야 확인할 수 있습니다. 플래그와 한계는 [`dalfox analyze`](../../reference/cli/)를 참고하세요.

## 서버 모드

Dalfox를 장시간 유지되는 HTTP 서비스로 실행합니다. REST로 스캔을 제출하고, 결과를 폴링하고, 실행 중인 작업을 취소합니다:

```bash
dalfox server --port 6664 --api-key "$DALFOX_API_KEY"
```

엔드포인트와 요청 형태는 [REST API 서버](../../integrations/server/)를 참고하세요.

## MCP 모드

Dalfox를 [Model Context Protocol](https://modelcontextprotocol.io) 서버로 노출하여 AI 에이전트와 IDE(예: Claude)가 스캔을 구동할 수 있게 합니다:

```bash
dalfox mcp
```

도구(`scan_with_dalfox`, `get_results_dalfox`, `list_scans_dalfox`, `cancel_scan_dalfox`, `delete_scan_dalfox`, `preflight_dalfox`)는 [MCP 서버](../../integrations/mcp/)에 설명되어 있습니다.

## Payload 모드 (유틸리티)

스캔 모드는 아니지만 곁에 두면 유용합니다. 스캔을 실행하지 않고 페이로드를 출력하거나 가져옵니다.

```bash
dalfox payload event-handlers    # DOM 이벤트 핸들러 목록
dalfox payload useful-tags       # 유용한 HTML 태그 목록
dalfox payload portswigger       # PortSwigger XSS 치트시트 가져오기
dalfox payload payloadbox        # PayloadBox XSS 목록 가져오기
dalfox payload uri-scheme        # javascript:/data: 페이로드 출력
```

## 모드 선택하기

| 원하는 작업 | 사용할 모드 |
|--------------|-----|
| URL 하나 테스트 | Auto / URL |
| 크롤러가 만든 목록 스캔 | File이나 Pipe |
| 특정 요청 재생 | Raw HTTP |
| 캡처한 세션 전체 재생(프록시/DevTools 익스포트) | HAR |
| API 명세가 설명하는 모든 엔드포인트 스캔 | OpenAPI / Postman |
| 다른 페이지에 기록하는 폼 테스트 | SXSS |
| 나중에 보이지 않는 곳에서 실행되는 페이로드 잡기 | Blind (`-b` / `--blind-oob`) |
| 요청 없이 JavaScript나 HTML 파일 확인 | `dalfox analyze` |
| 리포트의 탐지 결과가 고쳐졌는지 확인 | `--retest` |
| 대시보드나 CI에서 여러 스캔 실행 | Server |
| AI 에이전트가 스캔을 구동하게 하기 | MCP |
| 공격 없이 Dalfox가 보낼 것만 확인 | Payload 유틸리티(페이로드 목록)나 `--dry-run`(대상별 계획과 요청 수 추정) |

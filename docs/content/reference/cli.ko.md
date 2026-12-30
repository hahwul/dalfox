+++
title = "CLI 레퍼런스"
description = "scan, analyze, server, payload, MCP, completion, 숨겨진 호환 명령과 모든 플래그를 다루는 Dalfox CLI 레퍼런스입니다."
weight = 1
toc = true
+++

Dalfox에는 서브커맨드 여섯 개와 기본 제공 `help`가 있습니다. 대상만 넘기면 `scan`이 실행됩니다. 이 축약형은 대상과 아래 전역 플래그만 받으므로, 그 밖의 스캔 플래그를 쓰려면 서브커맨드를 적어야 합니다. `dalfox scan <TARGET> --workers 20`은 동작하지만 `dalfox <TARGET> --workers 20`은 예상하지 못한 인자로 거부됩니다. 대상을 파이프로 그냥 `dalfox`에 넘기는 것도 됩니다.

```
dalfox [SUBCOMMAND] [TARGET] [FLAGS]
```

| 서브커맨드 | 용도 |
|------------|---------|
| `scan` | 대상에서 XSS를 스캔합니다 (생략 시 기본값) |
| `analyze` | 요청 없이 JavaScript와 HTML 파일에서 DOM XSS를 찾습니다 |
| `server` | REST API 서버를 실행합니다 |
| `payload` | 내장/원격 페이로드를 나열하거나 가져옵니다 |
| `mcp` | Model Context Protocol stdio 서버를 실행합니다 |
| `completion` | 셸 자동완성 스크립트를 생성합니다 |
| `help` | 서브커맨드별 도움말을 출력합니다 |

## 전역 플래그

| 플래그 | 설명 |
|------|-------------|
| `--config <FILE>` | 설정 파일 경로(TOML이나 JSON). 기본 검색 경로를 덮어씁니다. |
| `--strict-config` | 명시한 설정 파일을 읽고 검증한 뒤 명령을 실행합니다. |
| `--json-diagnostics` | 인자, 설정, 스캔 입력 진단을 JSON Lines로 stderr에 출력합니다. |
| `--debug` | 디버그 로깅을 활성화합니다. |
| `--no-color` | ANSI 색상을 비활성화합니다 (`NO_COLOR`도 따릅니다). |
| `-S`, `--silence` | PoC 출력을 제외한 모든 로그를 STDOUT에서 숨깁니다. |
| `-h`, `--help` | 도움말을 출력합니다. |
| `-V`, `--version` | 버전을 출력합니다. |

`--config`, `--debug`, `--no-color`, `--silence`는 서브커맨드 앞뒤 어디에 써도 됩니다(`dalfox --config ./dalfox.toml scan …`과 `dalfox scan … --config ./dalfox.toml`은 같습니다).

`--strict-config`에는 `--config <FILE>`이 필요합니다. 파일이 없거나 읽을 수 없는 경우, 파싱 실패, 알 수 없는 키, 설정 파일 검증에서 거부된 값은 명령 실행이나 파일 생성 전에 종료 코드 `2`를 반환합니다. 각 명령의 입력 검증은 CLI 옵션을 반영한 뒤 적용됩니다.

인자 파싱 오류에도 적용하려면 `--json-diagnostics`를 첫 번째 인자로 전달하세요. 구조화 진단에는 `level`, `code`, `message` 필드가 있습니다. 주요 코드는 `CLI_ARGUMENT_ERROR`, `CONFIG_LOAD_FAILED`, `CONFIG_CREATED`, `CONFIG_UNKNOWN_KEY`, `CONFIG_INVALID_VALUE`입니다. 다른 실행 로그도 stderr에 기록될 수 있으므로 한 줄씩 읽으세요. stdout은 별도의 보고서 형식으로 제어합니다. 결과를 판정할 때는 종료 코드와 보고서 메타데이터도 함께 확인하세요.

종료 코드:

| 코드 | 의미 |
|------|---------|
| `0` | 성공, 탐지 결과 없음 |
| `1` | 성공, 탐지 결과 보고됨(티어 무관). `V`가 있을 때만 `1`로 끝내려면 `--only-poc v`를, 나머지는 그대로 보고하면서 신뢰도 high인 결과가 있을 때만 `1`로 끝내려면 `--fail-on high`를 추가하세요 |
| `2` | 입력 / 설정 / 런타임 오류 |

탐지 결과 없이 깨끗하게 끝나지 못한 실행(모든 대상이 건너뛰어짐, 세션 유실, 스캔 워커 크래시, 대량의 요청 유실)도 `2`입니다. 전체 규칙은 [종료 코드](../../guide/output/#종료-코드)를 참고하세요. `server`와 `mcp`는 시작하지 못하면(예: 포트가 이미 사용 중) `2`로 종료합니다. `payload`는 알 수 없는 선택자를 받으면 `2`로 종료합니다.

---

## `dalfox scan`

대상에서 XSS를 스캔합니다. 서브커맨드를 생략해도 스캔이 실행되지만, 이때는 대상과 전역 플래그만 받습니다(위 참고).

```bash
dalfox scan [TARGETS]... [FLAGS]
```

### 입력

| 플래그 | 기본값 | 설명 |
|------|---------|-------------|
| `-i`, `--input-type` | `auto` | `auto`(입력마다 내용으로 판별), `url`, `file`, `pipe`, `raw-http`, `har`, `openapi`(OpenAPI 3.x / Swagger 2.0, JSON 또는 YAML), `postman`(Postman Collection v2.1) |
| `--base-url` |  | `openapi` / `postman` 전용: 모든 요청의 스킴, 호스트, 포트를 정하고 경로 접두어가 됩니다. 명세 서버의 경로(상대든 절대든 `/api/v3` 부분)나 Postman 요청마다의 경로가 그 뒤에 붙습니다. 절대 `http(s)` URL이어야 합니다 |
| `--dedup-urls` | `exact` | 대상 중복 제거: `exact`(URL+메서드+요청 내용이 완전히 같은 것만 제거), `signature`(파라미터 *값*만 다른 URL도 하나로 병합), `off`(입력의 모든 줄을 그대로 스캔) |
| `--state-file` |  | 끝난 대상을 파일에 기록해 두고 같은 스캔을 다시 돌릴 때 건너뜁니다. 중단된 대량 스캔을 처음부터가 아니라 이어서 진행합니다. raw HTTP/HAR 요청 데이터는 지문으로 기록되므로 바뀐 캡처는 다시 스캔합니다. `-H` / `--cookies` / `--cookie-from-raw`로 준 자격 증명 값은 식별자에서 제외되므로 세션을 갱신해도 이어서 진행합니다. 캡처 안의 자격 증명은 그대로 포함됩니다 |
| `--retest` |  | Dalfox JSON/JSONL 리포트에 있던 항목만 다시 스캔하고 아직 남아 있는지 알려줍니다. 다른 대상이나 `-i`, `-p`, `-X`, `--baseline`, `--inject-marker`와 함께 쓸 수 없습니다. [저장한 리포트 재검사](../../guide/scanning-modes/#저장한-리포트-재검사) 참고 |

무엇을 건너뛰고 무엇을 다시 시도하는지는 [중단된 스캔 이어하기](../../guide/scanning-modes/#중단된-스캔-이어하기)를 참고하세요.

### 출력

| 플래그 | 기본값 | 설명 |
|------|---------|-------------|
| `-f`, `--format` | `plain` | `plain`, `json`, `jsonl`, `markdown`, `sarif`, `toml` |
| `-o`, `--output` |  | 출력을 파일에 씁니다 |
| `--include-request` | false | 출력에 HTTP 요청을 포함합니다 |
| `--include-response` | false | 출력에 응답 본문을 포함합니다 |
| `--include-all` | false | 두 include 플래그의 축약형 |
| `--no-color` | false | ANSI 색상을 비활성화합니다 |
| `-S`, `--silence` | false | STDOUT에 탐지 결과만 출력합니다 |
| `--dry-run` | false | 페이로드를 보내지 않고 탐색 및 계획만 수행합니다 (`-f sarif`, `toml`은 `INVALID_INPUT_TYPE`으로 `2`를 반환하며, `markdown`은 plain 보고서를 출력합니다) |
| `--stream-findings` | false | 스캔 종료 요약 이후가 아니라 각 탐지 결과가 검증되는 즉시 출력합니다 (plain 형식만; `--output`, `--limit`, `--only-poc`, `--baseline` 사용 시 자동 비활성화) |
| `--poc-type` | `plain` | `plain`, `curl`, `httpie`, `html`, `http-request` |
| `--limit` |  | 표시되는 전체 결과 수를 제한합니다 (`1` 이상이어야 하며, 제한하지 않으려면 생략) |
| `--limit-result-type` | `all` | `--limit`에 집계되는 유형: `all`, `v`, `r`, `a`, `i` (대소문자 무관) |
| `--only-poc` |  | 쉼표로 구분된 필터: `v`(취약), `r`(반사됨), `a`(AST), `i`(정보성), 대소문자 무관 |
| `--baseline` |  | 이전 Dalfox JSON/JSONL 리포트와 비교해 그 이후 새로 생긴 건만 보고합니다. 평범한 `-f json -o` 리포트가 그대로 베이스라인입니다 |
| `--baseline-mode` | `filter` | `filter`는 알려진 건을 제거하고(카운트와 종료 코드가 신규 기준), `annotate`는 유지한 채 각각에 `new`를 표시합니다 |
| `--min-confidence` | `low` | `high`는 `low` 등급 탐지 결과(모든 `R`, Dalfox가 확신할 수 없는 AST 흐름, 헤더·쿠키 반사나 CSP에 차단된 인라인 페이로드처럼 `low` 등급인 `V` 결과)를 출력, `target_summary` 개수, `--baseline`, 종료 코드보다 먼저 제거합니다. `I`는 등급이 없으므로 유지됩니다. `low`는 모두 유지합니다 |
| `--tier-model` | `legacy` | `confidence`는 high를 `V`/`High`, low를 `R`/`Info`로 매핑합니다. AST는 `detection_method`에 남으며 `--only-poc a`와 `--limit-result-type a`는 AST 전체를 고릅니다. 설정·REST·MCP: `tier_model` |
| `--fail-on` | `any` | `high`는 보고된 결과 중 `high` 등급이 있을 때만 `1`로 끝냅니다. `high`가 아닌 결과(`R`, `I`, `low` 등급의 `V`나 AST 흐름)는 리포트에 남지만 실행을 실패시키지 않습니다. 종료 코드만 바꾸며 `--only-poc`, `--baseline`, `--min-confidence` 다음에 적용됩니다 |

지문 규칙과 CI 레시피는 [베이스라인](../../guide/output/#베이스라인-새로-생긴-것만-보고하기)을 참고하세요.

### 대상 형태 지정

| 플래그 | 기본값 | 설명 |
|------|---------|-------------|
| `-p`, `--param` |  | 분석할 파라미터; `name:location` 형식 지원 (위치: `query`, `body`, `json`, `multipart`, `cookie`, `header`, `graphql`, `xml`, `path`, `fragment`. `path`와 `fragment`는 이미 발견된 파라미터를 필터링하는 용도로만 동작) |
| `-d`, `--data` |  | 요청 본문 |
| `-H`, `--headers` |  | 추가 HTTP 헤더 (반복 지정 가능) |
| `--cookies` |  | 쿠키 (반복 지정 가능) |
| `-X`, `--method` | `GET` | HTTP 메서드 재정의 (`GET`, `POST`, `PUT`, `DELETE`, `HEAD`, `OPTIONS`, `PATCH`, `QUERY` / RFC 10008) |
| `--user-agent` |  | 사용자 지정 User-Agent |
| `--cookie-from-raw` |  | raw HTTP 요청 파일에서 쿠키를 불러옵니다. `--cookies`나 가져온 요청에 같은 이름의 쿠키가 있으면 이 값으로 대체합니다. 파일을 읽을 수 없거나 `Cookie:` 헤더가 없으면 종료 코드 `2`로 중단합니다. 그대로 진행하면 로그아웃 상태로 스캔해 `0 XSS`를 보고하기 때문입니다 |

### 세션

인증 세션이 스캔 도중 만료되어 이후 모든 요청이 로그인 페이지를 받고도 "취약점 0건"으로
정상 종료되는 조용한 실패를 막습니다. [세션 모니터링](../../guide/scanning-modes/#세션-모니터링)을 참고하세요.

자격증명이 있으면(`--cookies`, `--cookie-from-raw`, 또는 `Cookie` / `Authorization` 헤더)
자동으로 켜지고, `--session-check` 계열 플래그를 직접 지정해도 켜집니다. 그 외에는 꺼져 있으며
추가 요청도 발생하지 않습니다.

| 플래그 | 기본값 | 설명 |
|------|---------|-------------|
| `--session-check` |  | 인증된 응답 본문에 계속 매칭되어야 하는 정규식. 지정하면 이 값이 기준이 되며 내장 휴리스틱은 사용하지 않습니다 |
| `--session-check-url` |  | 세션 재검증 시 스캔 대상 대신 이 URL(절대 `http(s)://`)을 조회합니다 (예: 가벼운 `/api/me` 엔드포인트) |
| `--on-session-loss` | `abort` | `abort`는 해당 대상을 중단하고 같은 호스트의 나머지 대상도 건너뛰며, 탐지 결과가 없으면 `2`로 종료합니다. `continue`는 스캔을 계속하고 종료 코드를 바꾸지 않습니다. 어느 쪽이든 대상은 `clean`이 아니라 `incomplete` / `SESSION_LOST`로 보고됩니다 |

### 스코프

| 플래그 | 기본값 | 설명 |
|------|---------|-------------|
| `--include-url` |  | 이 정규식에 매칭되는 URL만 스캔합니다(부분 매칭). 패턴을 더 주려면 플래그를 반복하며, URL은 그중 하나 이상에 매칭되어야 합니다. 페이지에서 찾은 폼 action(디스커버리와 블라인드 XSS 폼 주입)과 Dalfox가 읽는 스크립트 파일에도 적용됩니다. 잘못된 정규식은 시작 시 오류입니다 |
| `--exclude-url` |  | 이 정규식에 매칭되는 URL을 건너뜁니다(부분 매칭). 패턴을 더 주려면 플래그를 반복합니다. 페이지에서 찾은 폼 action(디스커버리와 블라인드 XSS 폼 주입)과 Dalfox가 읽는 스크립트 파일, `--sxss`의 업로드 파일 URL에도 적용되므로, `--exclude-url /unsubscribe`이면 그 폼을 건드리지 않습니다. `-F`로 따라간 리디렉션에는 적용되지 않습니다. 잘못된 정규식은 시작 시 오류입니다 |
| `--ignore-param` |  | 건너뛸 파라미터 이름(정확히 일치). 이름을 더 주려면 플래그를 반복합니다 |
| `--out-of-scope` |  | 호스트가 이 패턴에 맞는 대상을 건너뜁니다. `*.example.com`은 `example.com`과 모든 하위 도메인에 맞고, 그 밖의 위치에 있는 `*`는 임의의 문자열에 맞으며(`127.0.0.*`, `*.example.*`), `*`가 없는 값은 호스트와 정확히 같아야 합니다(대소문자 무관). 패턴을 더 주려면 플래그를 반복합니다: `--out-of-scope '*.gov' --out-of-scope cdn.example.com`. 쉼표는 구분자가 아닙니다 |
| `--out-of-scope-file` |  | 스코프 외 패턴을 한 줄에 하나씩 적은 파일(빈 줄과 `#` 줄은 무시). 매칭 방식은 `--out-of-scope`와 같습니다. 읽을 수 없는 경로는 치명적 오류(`FILE_READ_ERROR`)입니다. 제외 목록 없이 계속 진행하면 목록에 적힌 호스트를 전부 공격하게 되기 때문입니다 |

### 탐색

| 플래그 | 기본값 | 설명 |
|------|---------|-------------|
| `--only-discovery` | false | 탐색 후 중지하고 XSS 페이로드를 보내지 않습니다 (`--dry-run`과 같이 `-f sarif`, `toml`은 지원하지 않음) |
| `--skip-discovery` | false | 모든 탐색을 건너뜁니다 |
| `--skip-reflection-header` | false | 헤더 기반 반사 검사를 건너뜁니다 |
| `--skip-reflection-cookie` | false | 쿠키 기반 반사 검사를 건너뜁니다 |
| `--skip-reflection-path` | false | 경로 기반 반사 검사를 건너뜁니다 |

### 마이닝

| 플래그 | 기본값 | 설명 |
|------|---------|-------------|
| `-W`, `--mining-dict-word` |  | 파라미터 워드리스트 파일 |
| `--remote-wordlists` |  | 원격 소스(쉼표로 구분): `burp`, `assetnote` |
| `--skip-mining` | false | 모든 마이닝을 건너뜁니다 |
| `--skip-mining-dict` | false | 사전 마이닝을 건너뜁니다 |
| `--skip-mining-dom` | false | `<input>`의 `id`/`name` 속성과, 페이지 스크립트(`--analyze-external-js`를 켜면 번들도)가 참조하는 쿼리 키에서 파라미터 이름을 수집하지 않습니다. DOM-XSS 탐지는 꺼지지 않으니, 그쪽은 `--skip-ast-analysis`를 쓰세요 |

### 네트워크

| 플래그 | 기본값 | 설명 |
|------|---------|-------------|
| `--timeout` | `10` | 요청당 타임아웃(초), `1`–`3600` (네트워크 한정; 전체 스캔 시간을 제한하지 않음) |
| `--scan-timeout` | `0` | 페이로드 주입(스캔) 단계의 대상별 실제 경과 시간 하드 상한(초, 최대 `86400`). 넘기면 그 대상을 중단합니다. 반쯤 멈춘 엔드포인트 때문에 여러 단계가 매번 `--timeout`만큼 기다릴 때 유용합니다. 이 단계보다 먼저 도는 프리플라이트와 파라미터 분석(탐색과 마이닝)은 포함되지 않습니다. `0`이면 끕니다 |
| `--delay` | `0` | 요청 간 지연(ms), 워커별; 최대 `60000` |
| `-r`, `--rate-limit` | `0` | 모든 워커와 대상이 함께 쓰는 전역 요청 속도 상한(초당 요청 수, `0` = 무제한, 최대 `100000`). `--delay`는 워커 하나의 요청 간격만 벌리지만, 이 플래그는 `workers × concurrent targets`에서 한꺼번에 나가는 전체 요청량을 묶으므로 공유 IP나 엣지 WAF 임계값에 더 잘 맞습니다. 별칭: `--rl` |
| `--retries` | `0` | HTTP 5xx 및 일시적 전송 오류(타임아웃, 연결 재설정) 시 실패한 요청을 이 횟수만큼 재시도합니다 (`0` = 끔, 최대 `100`). HTTP 429는 이 값과 무관하게 항상 재시도합니다. |
| `--retry-delay` | `1000` | `--retries` 시도 사이의 지수 백오프 기본 지연(ms) (시도마다 두 배로 증가, 내부적으로 상한 적용; 최대 `60000`). 429에서는 서버의 `Retry-After` 헤더가 우선합니다. |
| `--proxy` |  | 프록시 URL. 허용하는 스킴은 `http`, `https`, `socks4`, `socks4a`, `socks5`, `socks5h`입니다. 그 밖의 스킴(예: `ftp://`)은 프록시 없이 직접 스캔하게 되므로 시작할 때 거부합니다. `socks4`와 `socks5`는 대상 호스트 이름을 내 컴퓨터에서 조회합니다. Tor처럼 프록시가 조회해야 하면 `socks4a`나 `socks5h`를 씁니다 |
| `--insecure` | `true` | TLS/SSL 인증서 검증을 건너뜁니다 (자체 서명, 만료, 호스트명 불일치 인증서 허용). 스캐너 사용을 위해 기본적으로 켜져 있으며, 인증서 검증을 강제하려면 `--insecure=false`를 전달합니다. 스캔 대상과 `--blind-oob=`로 직접 지정한 OAST 서버에 적용되며, 공개 interactsh 메시는 항상 검증합니다. |
| `-F`, `--follow-redirects` | false | 3xx 응답을 따라갑니다. 이 플래그가 없으면 [주소가 옮겨진 대상](../../guide/scanning-modes/#리다이렉트하는-대상)만 따라갑니다 |
| `--ignore-return` |  | 무시할 HTTP 상태 코드 (쉼표로 구분, 예: `302,403,404`) |

### 엔진

| 플래그 | 기본값 | 설명 |
|------|---------|-------------|
| `--workers` | `50` | 대상별 동시 워커 수 (`1`–`500`) |
| `--max-concurrent-targets` | `50` | 전역 동시 대상 수 (`1` 이상) |
| `--max-targets-per-host` | `100` | 호스트별 상한 (`1` 이상) |

### XSS 스캐닝

| 플래그 | 기본값 | 설명 |
|------|---------|-------------|
| `-e`, `--encoders` | `url,html` | 쉼표로 구분된 인코더: `none`, `url`, `2url`, `3url`, `4url`, `html`, `htmlpad`, `base64`, `unicode`, `zwsp` |
| `--remote-payloads` |  | 원격 페이로드 소스(쉼표로 구분): `portswigger`, `payloadbox` |
| `--custom-blind-xss-payload` |  | 블라인드 페이로드 템플릿 파일(한 줄에 템플릿 하나). 각 줄에는 `{callback}`이 있어야 하며, 이 자리에 `-b` URL이나 OOB 콜백 URL이 들어갑니다. `{callback}`이 없는 줄은 경고와 함께 건너뛰고, 쓸 수 있는 줄이 하나도 없으면 내장 템플릿을 대신 보냅니다. `-b`나 `--blind-oob`와 함께일 때만 사용됩니다 |
| `-b`, `--blind` |  | 블라인드 XSS 콜백 URL |
| `--blind-oob[=servers]` |  | interactsh로 OOB/OAST 블라인드 XSS를 활성화합니다; 선택적으로 쉼표로 구분된 서버 도메인 (기본값: 공용 메시). `=` 형식이 필요합니다: `--blind-oob=oast.fun,oast.me` |
| `--blind-oob-secret` |  | 자체 호스팅 interactsh 서버용 인증 토큰 (register/poll/deregister 시 `Authorization`으로 전송) |
| `--blind-oob-wait` | `30` | 모든 페이로드 전송 후 OOB 콜백을 계속 폴링할 시간(초) (`0` = 스캔 종료 후 추가 대기 없음) |
| `--custom-payload` |  | 사용자 지정 페이로드 파일(한 줄에 하나, 빈 줄과 `#` 줄은 무시). `--only-custom-payload`가 없으면 내장 페이로드에 추가됩니다 |
| `--only-custom-payload` | false | 사용자 지정 페이로드만 사용합니다. `--custom-payload`가 필요합니다 (없으면 종료 코드 `2`) |
| `--custom-alert-value` | `1` | 컨텍스트에 맞춘 반사 페이로드의 `alert()`/`prompt()`/`confirm()` 안에 들어가는 값 (DOM 검증용·폴백 페이로드는 `1` 유지) |
| `--custom-alert-type` | `none` | `none` 또는 `str` |
| `--inject-marker` |  | 이 토큰을 페이로드로 치환합니다 (예: `FUZZ`) |
| `--skip-xss-scanning` | false | 페이로드 주입을 건너뜁니다 |
| `--deep-scan` | false | 첫 탐지 결과 이후에도 계속 테스트합니다 |
| `--sxss` | false | Stored XSS 모드를 활성화합니다. `--sxss-url`이 없으면 저장된 값이 표시되는 페이지를 찾습니다 |
| `--sxss-url` |  | SXSS용 조회 URL (절대 `http(s)://`); `--sxss`와 함께일 때만 사용됨. 여러 번 지정하면 여러 페이지를 조회합니다. 지정하면 페이지 탐색을 하지 않으며, 폼이 있던 페이지는 그대로 조회합니다 |
| `--sxss-method` | `GET` | 조회 메서드 |
| `--sxss-retries` | `3` | 저장된 출력을 가져올 때 조회 URL에 대한 재시도 횟수 (최대 `20`; 재시도마다 500 ms × 시도 횟수만큼 대기, 최대 5초) |
| `--max-payloads-per-param` | `0` | 파라미터별로 테스트하는 기본 페이로드 수 제한 (`0`은 `--deep-scan`이 없으면 세트당 3000개의 내장 안전 상한을 적용). WAF 우회 변형과 일부 공용 페이로드는 상한 적용 뒤에 추가되므로 실제 개수는 더 많을 수 있습니다 |
| `--skip-ast-analysis` | false | AST DOM-XSS 분석(`[A]` 결과를 만드는 source→sink 패스)을 건너뜁니다. 반사된 값이 페이지 스크립트(인라인, 파일)에서 어떻게 쓰이는지도 확인하지 않습니다. `--skip-mining-dom`으로는 꺼지지 않습니다 |
| `--analyze-external-js` | false | 동일 출처의 `<script src>` 번들과 `<link rel="modulepreload">` 청크를 가져와 AST DOM-XSS 분석을 수행합니다 (프리플라이트에서 대상별 1회; 최대 16개 파일, `<script src>` 우선 처리, URL마다 1회, 파일당 4 MiB; `--include-url`/`--exclude-url` 적용). 파라미터마다 `src` URL에 해당 파라미터가 포함된 스크립트(512 KiB 이하)도 최대 4개 가져와, 그 안의 `document.currentScript.src`를 source로 사용합니다. 번들이 참조하는 쿼리 키도 DOM 마이닝에 사용합니다 (최대 64개, 추가 fetch 없음). 이 플래그가 없으면 반사된 값을 어떻게 쓰는지 볼 때만 스크립트 파일을 읽습니다. [페이로드](../../guide/payloads/)를 참고하세요 |
| `--hpp` | false | HTTP 파라미터 오염(HPP) |
| `--detect-outdated-libs` | false | 오래되었거나 알려진 취약점이 있는 JS 라이브러리도 보고합니다 (정보성, CWE-1104; 추가 요청 0회) |

### WAF

| 플래그 | 기본값 | 설명 |
|------|---------|-------------|
| `--waf-bypass` | `auto` | `auto`는 탐지된 WAF가 무언가를 차단하면 그 WAF에 맞는 우회 변형과 추가 인코더를 적용합니다. `off`는 WAF를 탐지해 보고만 하고 페이로드는 바꾸지 않습니다. `force`도 받지만 현재는 `auto`와 똑같이 동작하므로, WAF를 지정하려면 `--force-waf`를 쓰세요 |
| `--skip-waf-probe` | false | 자극 프로브를 건너뜁니다(프리플라이트 응답의 헤더와 본문에 대한 패시브 탐지는 그대로 실행) |
| `--force-waf` |  | 탐지 결과 대신 대상을 이 WAF로 간주합니다. `auto`와 `force`에서 동작하며, `off`에서는 WAF를 보고만 하고 우회는 적용하지 않습니다. 이름: `cloudflare`, `aws`, `akamai`, `imperva`, `modsecurity`, `owasp-crs`, `sucuri`, `f5`, `barracuda`, `fortiweb`, `azure`, `cloudarmor`, `fastly`, `wordfence`, `citrix`, `wallarm`, `naxsi`, `safeline`, `ddos-guard`, `reblaze` (대소문자 무관; `cf`, `modsec`, `incapsula`, `netscaler`, `chaitin` 같은 별칭도 허용) |
| `--waf-evasion` | false | 적응형 회피: 요청 간 무작위 지터(WAF 탐지 여부와 무관하게 적용), 차단된 응답이 몰릴 때 점증하는 쿨다운, 파라미터별 페이로드를 하나씩 순차 전송. 이 플래그가 없어도 WAF별 페이싱 힌트는 우회가 켜지면 자동으로 적용됩니다. `--rate-limit`와 함께 쓰면 좋습니다. [WAF 우회](../../guide/waf-bypass/#회피-스로틀) 참고. |
| `--waf-min-confidence` | `0.3` | 이 신뢰도 미만의 핑거프린트를 제거합니다 (0.0–1.0). 기본값 `0.3`은 `Server: Google Frontend`(0.15) 같은 약한 매칭을 억제합니다. 약한 신호를 유지하려면 더 낮게 설정하고, `1.0`은 완전한 신뢰도를 가진 핑거프린트만 유지합니다. |

---

## `dalfox server`

REST API 서버를 시작합니다.

```bash
dalfox server [FLAGS]
```

| 플래그 | 기본값 | 설명 |
|------|---------|-------------|
| `-p`, `--port` | `6664` | 수신 포트 |
| `-H`, `--host` | `127.0.0.1` | 바인딩 주소 |
| `--api-key` |  | 모든 요청이 `X-API-KEY` 또는 `Authorization: Bearer`로 보내야 하는 키 (또는 `DALFOX_API_KEY`; 둘 다 있으면 플래그가 우선). 빈 값 `--api-key ""`는 인증을 끕니다 |
| `--log-file` |  | 일반 텍스트 로그 파일 (Unix에서는 `0600` 권한으로 생성; 기존 파일을 그룹/기타 사용자가 읽을 수 있으면 서버가 시작 시 경고) |
| `--allowed-origins` |  | CORS 오리진(쉼표로 구분). 정확한 오리진, `regex:<pattern>`, `*`를 쓸 수 있습니다. 패턴은 포트를 포함한 오리진 전체와 맞아야 합니다. `*`는 모든 오리진을 허용하고 교차 사이트 요청 검사도 끕니다 |
| `--jsonp` | false | 응답을 JSONP로 감쌉니다 |
| `--callback-param-name` | `callback` | JSONP 콜백 파라미터 |
| `--cors-allow-methods` | `GET,POST,OPTIONS,PUT,PATCH,DELETE` | CORS 메서드 |
| `--cors-allow-headers` | `Content-Type,X-API-KEY,Authorization` | CORS 헤더 |
| `--rate-limit` |  | 스캔마다 적용되는 서버 전역 아웃바운드 요청 속도 상한 (초당 요청 수, 지정하지 않거나 `0`이면 무제한). 제출된 스캔은 더 낮게 요청할 수는 있어도 이 값을 넘을 수는 없습니다 |
| `--scan-timeout` |  | 스캔마다 적용되는 서버 전역 전체 실행 시간 상한(초, 지정하지 않거나 `0`이면 무제한). 제출된 스캔은 더 짧게 요청할 수는 있어도 이 값을 넘을 수는 없습니다 |
| `--max-concurrent-scans` | `100` | 동시(큐 대기 + 실행 중) 스캔 수 제한. 초과하면 새 제출은 `503`을 받습니다 (`0` = 무제한) |
| `--allowed-hosts` |  | 요청 `Host` 헤더에서 추가로 허용할 호스트명(쉼표로 구분). 바인딩 호스트, `localhost`, IP 리터럴은 기본 허용입니다. 리버스 프록시가 공개 호스트명을 전달할 때 필요합니다 |
| `--max-retained-scans` | `1000` | 메모리에 보관하는 *종료된* 스캔 수 상한. 초과하면 가장 오래된 것부터 제거됩니다 (`0` = 무제한). 큐에 있거나 실행 중인 스캔은 제거되지 않습니다 |
| `--retention-secs` | `3600` | 종료된 스캔을 조회할 수 있는 기간(초). 지나면 최대 1분에 한 번 정리됩니다 (`0` = TTL 없음; `--max-retained-scans`는 그대로 적용) |
| `--max-body-bytes` | `1048576` | `POST /scan` 및 `/preflight`가 허용하는 최대 요청 본문 크기(바이트). 초과 시 핸들러가 파싱하기 전에 `413`으로 거부 |

엔드포인트는 [REST API 서버](../../integrations/server/)를 참고하세요.

---

## `dalfox analyze`

디스크에 있는 JavaScript와 HTML 파일에서 DOM XSS를 찾습니다. `scan`이 페이지에 쓰는 분석기를 그대로 쓰며, 요청은 보내지 않습니다.

```bash
dalfox analyze [PATH]... [FLAGS]
```

```bash
dalfox analyze dist/                                  # 디렉터리 아래의 모든 스크립트와 페이지
dalfox analyze app.js --url https://target.app/list   # 스크립트를 불러오는 페이지 주소로 PoC 링크 생성
curl -s https://target.app/app.js | dalfox analyze    # stdin은 -로도 지정 가능
dalfox analyze src/ -f sarif -o dalfox.sarif          # 코드 스캐닝용 파일/줄 위치
```

디렉터리에서는 `.js`, `.mjs`, `.cjs`, `.html`, `.htm`, `.xhtml`, `.svg` 파일을 찾습니다. 숨김 디렉터리와 `node_modules`는 제외하고, 심볼릭 링크로 연결된 디렉터리에는 들어가지 않습니다. 직접 지정한 파일은 확장자와 관계없이 읽습니다.

| 플래그 | 기본값 | 설명 |
|------|---------|-------------|
| `--url <URL>` | 파일의 `file://` URL | 이 스크립트를 실행하는 페이지. PoC 링크를 이 주소로 만듭니다 |
| `-f`, `--format` | `plain` | `plain`, `json`, `jsonl`, `markdown`, `sarif`, `toml` |
| `-o`, `--output` |  | 출력을 파일에 기록합니다 |
| `--min-confidence` | `low` | 이 신뢰도보다 낮은 결과를 제외합니다 |
| `--tier-model` | `legacy` | `legacy` 또는 `confidence` |
| `--baseline`, `--baseline-mode` |  | `scan`과 같은 방식으로 이전 리포트와 비교합니다 |
| `--fail-on` | `any` | 종료 코드 `1`로 끝낼 결과의 기준 |

이 옵션들은 설정 파일의 `[scan]` 섹션에서도 읽습니다. 그 섹션의 다른 키는 적용되지 않습니다.

- 모든 결과는 `A` 타입이고, `evidence`는 `경로:줄:열`로 시작합니다. 페이지 안에 있는 스크립트도 파일 기준의 줄과 열로 표시합니다.
- 페이지의 `<meta>` CSP는 스캔과 마찬가지로 신뢰도를 낮춥니다. 응답 헤더로 보내는 CSP는 파일에 없으므로 반영되지 않습니다.
- 페이지가 링크만 한 스크립트는 가져오지 않습니다. 그 파일도 함께 지정하세요. 파일은 하나씩 따로 분석하므로 여러 파일에 걸친 흐름은 찾지 못합니다.
- 4 MiB를 넘거나 파싱되지 않는 스크립트는 분석하지 않습니다. 리포트에는 `skipped`로, 페이지의 일부라면 `incomplete`로 표시됩니다. 따라가야 할 단계가 너무 많은 스크립트는 일부만 분석하고 `incomplete`로 표시합니다.

종료 코드는 `scan`과 같습니다. 직접 지정한 파일을 끝까지 분석하지 못했는데 다른 결과도 없으면 `2`로 끝납니다. 디렉터리에서 찾은 파일이면 리포트에만 남고 종료 코드는 바뀌지 않습니다. 단, 분석한 파일이 하나도 없으면 `2`입니다.

---

## `dalfox payload`

페이로드 컬렉션을 나열하거나 가져옵니다.

```bash
dalfox payload [SELECTOR] [--json]
```

선택한 페이로드를 한 줄에 하나씩이 아니라 JSON 배열로 출력하려면 `--json`을 쓰세요. 선택자 없이 실행하면 요약(사용 예시와 선택자별 개수)을 출력하며, `--json`을 주면 JSON으로 출력합니다. 알 수 없는 선택자는 가장 가까운 이름을 제안하고 종료 코드 `2`로 끝납니다.

선택자:

| 선택자 | 출력 내용 |
|----------|----------------|
| `javascript` | JS 문자열 / 스크립트 컨텍스트에서 쓰이는 표준 JavaScript 실행 페이로드(`alert(1)`, 백틱 및 키워드 분할 변형 등) |
| `event-handlers` | DOM 이벤트 핸들러 속성 이름 |
| `useful-tags` | 유용한 HTML 태그 |
| `uri-scheme` | `javascript:`/`data:` URL 페이로드 |
| `special-chars` | 컨텍스트 프로빙용 특수 문자(및 인코딩된 변형) |
| `functions` | 필터를 우회하는 변형이 포함된 확인 가능한 싱크(`alert`, `prompt`, ...) |
| `awesome-alert` | 스크린샷용으로 다듬어진 alert PoC(`alert(document.domain)`, ...) |
| `dom-clobbering` | DOM 클로버링 벡터 |
| `mxss` | Mutation-XSS / 새니타이저 우회 페이로드 |
| `blind` | Blind-XSS 스켈레톤(`{}` = OOB 콜백 URL) |
| `portswigger` | 원격: PortSwigger XSS 치트시트 |
| `payloadbox` | 원격: PayloadBox XSS 목록 |
| `all` | 위의 모든 로컬 선택자를 한 번에, 각 그룹 앞에 `# name` 헤더를 붙여 출력 (네트워크 요청 없음) |

---

## `dalfox mcp`

MCP stdio 서버를 실행합니다.

```bash
dalfox mcp
```

전역 플래그 외에는 플래그가 없습니다. 도구 정의는 [MCP 서버](../../integrations/mcp/)를 참고하세요.

---

## `dalfox completion`

셸 자동완성 스크립트를 생성해 stdout으로 출력합니다.

```bash
dalfox completion <SHELL>
```

지원하는 셸: `bash`, `zsh`, `fish`, `powershell`, `elvish`.

```bash
# bash
dalfox completion bash > /etc/bash_completion.d/dalfox

# zsh
dalfox completion zsh > "${fpath[1]}/_dalfox"

# fish
dalfox completion fish > ~/.config/fish/completions/dalfox.fish
```

stdout에는 스크립트만 출력되므로 그대로 파일로 리다이렉트하면 됩니다. 아래의 숨김 명령은 생성된 스크립트에 포함되지 않습니다.

---

## 숨김 명령

`--help`와 자동완성 스크립트에는 나오지 않는 명령입니다.

| 명령 | 같은 동작 |
|------|-----------|
| `dalfox url <URL> [FLAGS]` (또는 `-u <URL>`) | `dalfox scan -i url <URL> [FLAGS]` |
| `dalfox file <FILE> [FLAGS]` | `dalfox scan -i file <FILE> [FLAGS]` |
| `dalfox pipe [FLAGS]` | `dalfox scan -i pipe [FLAGS]` (stdin에서 대상 읽기) |
| `dalfox man` | roff 형식 man 페이지를 stdout으로 출력 (패키징용) |

`url`, `file`, `pipe`는 v2 시절 스크립트를 위해 남아 있으며 `dalfox scan` 플래그를 모두 받습니다. 내용은 `scan`과 똑같이 판별하므로 `dalfox pipe`로도 stdin에서 HAR을 읽습니다. 새로 작성하는 스크립트에서는 `dalfox scan`을 쓰세요.

---

## 함께 보기

- [설정 파일 레퍼런스](../config/)
- [환경 변수](../environment/)

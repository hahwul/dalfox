+++
title = "저장형 XSS"
description = "Dalfox로 한 URL에 저장형 XSS를 주입하고 다른 조회 URL에서 실행 여부를 검증합니다."
weight = 5
toc = true
+++

저장형 XSS는 서버에 남아 있습니다. 한 번 제출하면(댓글, 프로필 필드, 채팅 메시지) 누군가 그 페이지를 볼 때마다 실행됩니다. Dalfox에는 이 패턴을 위한 전용 모드가 있습니다.

## 기본 흐름

```bash
dalfox scan https://target.app/post-comment \
  --sxss \
  --sxss-url https://target.app/comments
```

Dalfox는 다음을 수행합니다.

1. 각 페이로드를 첫 번째 URL(`post-comment`)에 **주입**합니다.
2. 두 번째 URL(`comments`)을 GET으로 **조회**합니다(`--sxss-method`로 바꿀 수 있음).
3. 페이로드가 조회 응답에 반사되는지, 그리고 실제 DOM 요소를 생성했는지 **검증**합니다.

조회 페이지에 다시 나타난 페이로드는 `R`로, 그곳에서 실제 DOM 요소까지 만든 페이로드는 `V`로 보고됩니다. 저장형 탐지 결과의 `inject_type`에는 `sxss-` 접두어가 붙으므로(`sxss-inHTML`), 리포트에서 반사형 결과와 구분됩니다.

저장형 모드는 철저히 순차적으로 동작합니다. 쓰기 순서와 조회 재시도가 이를 전제로 하므로 파라미터도 하나씩, 요청도 하나씩 보냅니다. `--workers`를 늘려도 빨라지지 않습니다.

쓰기 엔드포인트가 제출한 값을 돌려줄 필요는 없습니다. 제출 응답이 "saved"만 돌려줘도 괜찮으며, Dalfox는 그 응답으로 싱크가 어떤 문자를 거르는지 판단하지 않습니다.

모든 필드가 같은 페이로드를 받고 저장된 값은 페이지에 계속 남으므로, Dalfox는 각 파라미터의 페이로드를 보내기 전에 두 가지를 합니다.

- **스냅샷.** 조회 페이지를 한 번씩 가져옵니다. 페이로드는 그 파라미터의 주입으로 스냅샷보다 *더 많이* 나타날 때에만 그 파라미터의 결과로 잡히므로, 다른 필드가 먼저 저장한 사본을 잘못 집계하지 않습니다. 파라미터마다 조회 URL당 GET이 한 번 더 듭니다.
- **저장 프로브.** 마커를 주입합니다. 긴 마커를 먼저 넣고, 짧은 값만 보관하는 싱크를 위해 짧은 마커도 넣어 봅니다. 둘 다 조회 페이지(또는 쓰기 응답)의 마커 수를 늘리지 못하면 이 필드는 저장되지 않는 것으로 보고 페이로드를 건너뜁니다.

프로브는 저장이 *언제* 보이는지도 확인합니다. 바로 보이면 Dalfox는 페이로드마다 조회를 한 번만 합니다. 지연 후에만 보이는 쓰기 지연(write-behind) 저장이라면 페이로드마다 조회 재시도를 모두 유지합니다. 대상이 그보다도 느리게 저장한다면 `--sxss-retries`(기본값 `3`, 최대 `20`)를 높이세요. *n*번째 재시도는 500 ms × *n*만큼 기다리며, 한 번의 대기는 최대 5 s입니다. `--deep-scan`을 주면 저장 프로브를 건너뛰고 모든 필드에 모든 페이로드를 보냅니다.

## 조회 URL 선택

저장된 값을 **읽어 오는** 페이지를 선택하세요. 예시:

| 주입 URL | 조회 URL |
|---------------|---------------|
| `POST /comments/new` | `GET /post/123/comments` |
| `PATCH /profile` | `GET /u/myself` |
| `POST /support/ticket` | `GET /admin/tickets` (관리자 권한이 있는 경우) |

Dalfox는 후보 조회 페이지를 모두 읽으며, 순서는 각 `--sxss-url`(지정한 경우), 폼이 발견된 페이지, 폼의 `action` 엔드포인트(대상과 같은 오리진이거나 같은 호스트를 HTTPS로 올린 경우에만), 주입 대상 자신입니다. 중복된 URL은 한 번만 가져옵니다. `--sxss-url`이 없으면 뒤의 세 곳이 전부이므로, 저장된 값이 그 밖의 곳에 렌더링된다면 `--sxss-url`을 직접 지정하세요. `--sxss-url`은 `--sxss` 없이는 아무 효과가 없으며, 단독으로 주면 Dalfox가 경고합니다.

목록 화면과 상세 화면처럼 값이 여러 곳에 나타난다면 `--sxss-url`을 여러 번 지정하세요.

```bash
dalfox scan https://target.app/post-comment --sxss \
  --sxss-url https://target.app/comments \
  --sxss-url https://target.app/post/123
```

설정 파일의 `sxss_url`에는 URL 하나 또는 목록을 쓸 수 있습니다.

## 파일 업로드

캡처한 업로드 요청(`-i raw-http`, HAR, multipart `-d` 본문)을 주면 파일 파트 하나가 주입 지점 두 개가 됩니다.

- `<field>`: 파일 내용. 캡처한 파일명과 `Content-Type`을 유지한 채 파일로 전송됩니다.
- `<field>[filename]`: 업로드 파일명. 파일 목록 화면이 이스케이프 없이 출력하는 경우가 많습니다.

```bash
dalfox scan -i raw-http upload.req --sxss \
  --sxss-url https://target.app/files
```

`--sxss`에서는 업로드 응답이 가리키는 저장 파일도 따라갑니다. `Location` 헤더나, 업로드한 파일명으로 끝나는 같은 오리진 URL(HTML 링크, `"url": "/uploads/a.html"` 같은 JSON 필드)이 대상입니다. 이 페이지도 다른 조회 페이지와 똑같이 검사합니다. 이미지 등 HTML이 아닌 타입이나 다운로드(`Content-Disposition: attachment`)로 서빙되는 파일은 보고하지 않으므로, 내용 주입은 캡처한 업로드가 HTML/SVG이거나 서버가 보낸 확장자를 그대로 믿을 때만 의미가 있습니다.

서버가 파일명을 바꿔 저장하면(해시나 ID) 응답에서 파일을 찾을 수 없습니다. 경로를 예측할 수 있다면 `--sxss-url`로 지정하세요.

업로드의 curl PoC는 파일 내용을 stdin으로 넘깁니다(`printf '%s' … | curl -F 'field=@-;filename=…'`). `--form-string`으로는 파일을 보낼 수 없기 때문입니다. 파일명에 `"`나 `\`가 있으면 curl `-F`가 이를 바꿔 보내므로(`"`는 `%22`), PoC는 기록된 본문을 `--data-binary`로 그대로 보냅니다. 필드 이름이나 타입에 `=`, `,`처럼 `-F`가 문법으로 읽는 문자가 있을 때도 마찬가지입니다. httpie는 업로드 파일명을 로컬 경로에서만 정하므로, httpie PoC에는 curl 명령이 대신 출력됩니다.

## 조회 메서드

```bash
dalfox scan https://target.app/form --sxss \
  --sxss-url https://target.app/list \
  --sxss-method GET
```

`GET`이 기본값입니다. 조회 엔드포인트에 필요하다면 `POST`나 다른 메서드를 쓰세요.

## 인증

저장형 XSS에는 세션이 두 개 얽히는 경우가 많습니다. 하나는 쓰는 쪽(사용자), 다른 하나는 읽는 쪽(관리자)입니다. Dalfox는 쓰기 요청과 조회 요청에 같은 헤더와 쿠키를 보내므로, 값을 제출할 수 있고 조회 페이지에서 그 값을 볼 수도 있는 자격증명을 쓰세요. 스캔 도중 대상이 설정한 쿠키도 두 요청에 함께 보냅니다.

```bash
dalfox scan https://target.app/profile \
  --sxss --sxss-url https://target.app/admin/users \
  -H "Cookie: admin_session=abc; role=admin"
```

## 블라인드 + 저장형

조회 페이지가 로그인 뒤에 있는데 그 로그인 정보가 없다면, 블라인드 XSS로 전환하세요. 페이로드는 관리자의 브라우저에서 실행되고, 콜백 서버가 이를 기록합니다.

```bash
dalfox scan https://target.app/support/ticket \
  -b https://your-callback.example
```

여전히 누군가가 페이지를 볼 때까지 기다려야 하며, 콜백이 그 시점을 알려 줍니다. `-b` 대신 `--blind-oob`를 쓰면 Dalfox가 interactsh 세션을 직접 폴링해 콜백을 `V` 탐지 결과로 보고합니다. 다만 `--blind-oob-wait`이 끝나기 전에 도착한 콜백만 해당하며, 몇 시간 뒤의 조회는 직접 운영하는 리스너에만 닿습니다. [Blind XSS](../scanning-modes/#blind-xss)를 참고하세요.

## 서버와 MCP

[REST 서버](../../integrations/server/)와 [MCP](../../integrations/mcp/) 스캔 도구도 같은
모드를 요청 옵션으로 받습니다: `sxss`, `sxss_url`(목록), `sxss_method`, `sxss_retries`.

## 팁

- **범위를 좁게 잡으세요.** 조회 URL에서 렌더링된다고 알고 있는 필드를 `-p`로 지정하면, Dalfox가 찾은 입력을 전부 테스트하지 않습니다.
- **새니타이즈 후 렌더링에 주의하세요.** 저장된 값이 쓰기 시점에 HTML 새니타이저를 통과한 뒤, 읽을 때 페이지가 다시 파싱하면서 실행 가능한 마크업으로 바뀔 수 있습니다. Dalfox의 mXSS 페이로드가 이런 경우를 노립니다.
- **속도를 늦추세요.** 일부 앱은 쓰기를 디바운스하거나 배치 처리합니다. 작은 `--delay` 값을 주면 조회에서 페이로드가 보일 가능성이 높아집니다.

## 다음 단계

- 주입되는 페이로드를 조정하려면 [페이로드와 인코딩](../payloads/)을 참고하세요.
- 탐지 결과를 전달하려면 [출력과 리포트](../output/)를 참고하세요.

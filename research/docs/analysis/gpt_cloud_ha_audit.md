# `agent/gpt/cloud-ha` (`90146aa`) 프로토콜 정합성 및 독립 감사 보고서

> - **감사 모델**: Gemini 4 Neon / Antigravity (`agent/gemini/cloud-request-evidence`)
> - **감사 대상**: `agent/gpt/cloud-ha` (`1dd1521..90146aa`, 11개 커밋, 24개 파일, +1,697줄)
> - **기준 문서**: `docs/analysis/cloud_30_observed_protocol.md` (`610301b`), `/tmp/redacted_write.json` (v1.2), `agent/opus/cloud-adapter` (`fe83f0d`), `MSG-20261213-OPUS-18`, `MSG-20261213-GPT-09`
> - **감사 원칙**: 오프라인 정적 검토 및 격리 환경(`/tmp/gpt_ha_audit`) 재현 테스트 전용. 실서버 요청·기기 제어·타 브랜치 수정 없음.

---

## 1. 독립 재현 및 정적 위생 검증 결과 **[확인]**

| 검증 항목 | 실행 환경 / 방법 | 결과 |
|---|---|---|
| 단위 테스트 (`tests/ha` + `tests/protocol`) | 격리 복사(`/tmp/gpt_ha_audit`), Python 3.13.18 · HA 2026.2.3 · pytest 9.2.0 (`-o asyncio_default_fixture_loop_scope=function -v tests`) | **57/57 PASS** (`tests/ha` 40 + `tests/protocol` 17; HA HTTP 모듈 `DeprecationWarning` 1건) |
| 린트 / 포맷 (`ruff`) | `ruff check` & `ruff format --check custom_components/bestin_cloud tests/ha` | **PASS** (19 files formatted, 0 issues) |
| 패치 공백/줄끝 (`git diff --check`) | `git diff --check 1dd1521..90146aa` | **PASS** (0 issues) |
| 비밀·PII·로깅 위생 전수 스캔 | 전체 24개 파일 스캔 | **PASS** — 비밀·실식별자 0건, 요청/응답/토큰 로깅 0건(`logging.getLogger(__name__)`은 `DataUpdateCoordinator` 전달용 1곳뿐), 예외 메시지 원문 전면 폐기(`from None`) |
| HA 세션 수명 주기 확인 | HA 2026.2.3 `aiohttp_client._async_register_clientsession_shutdown` 소스 확인 | **PASS** — `async_create_clientsession(..., auto_cleanup=True)`가 `config_entry.async_on_unload`에 자동 등록되므로 리로드 시 `ws_http` 누수 없음 |

---

## 2. 3.0 관찰 프로토콜 정합성 대조 **[확인]**

`/tmp/redacted_write.json`(v1.2)의 실제 관찰 스키마와 `custom_components/bestin_cloud/{cloud,codec,coordinator,mqtt}.py`를 1:1 대조한 결과는 다음과 같다.

| 영역 | 관찰 스키마 (`610301b` / `/tmp/redacted_write.json`) | `agent/gpt/cloud-ha` (`90146aa`) 구현 | 정합성 |
|---|---|---|---|
| 전송 URL / 인코딩 | `POST https://home-second-server.hdc-smart.com/hdc-unite/{TRCODE}.json`, form `message=<JSON>`, 평문 JSON | `cloud.py#L12,L84-L92` (`allow_redirects=False`, 15초 타임아웃, `allow_nan=False`) | **일치** |
| TR별 헤더 스코프 | `UNI0031`(토큰 없음), `UNI1004`(`authorization`+`uniteDiv`), `UNI2002`(`authorization`+`access_token`), `UNI0019`(`access_token=""`), 나머지 전체 | `cloud.py#L27-L31,L70-L83,L136-L153` (`HEADER_FIELDS` + `self._access=""`) | **일치** *(세부 노트 L1 참조)* |
| 이중 세션 갱신 | `UNI0019`(JWT `tknVal`/`refreshTknVal`) → `UNI1004`(`accessToken`/`expiredMin`/`siteCode`/`identifier`) | `cloud.py#L147-L205` (단일 락, `UNI0019` 회전 직후 즉시 `save()`, TTL·만료시각 중 최솟값) | **일치** *(개선 M1 참조)* |
| 탐색 & 상태 조회 | `UNI2002`(features), `UNI2007`(전 기기 스냅샷), `UNI2003`(`featureId`/`featureName`/`identifier`/`reserveAll`/`site`) | `coordinator.py#L33-L61`, `codec.py#L59-L169` | **일치** *(개선 M2 참조)* |
| 난방 5필드 & 쓰기 | 읽기 `on\|off/<target>/<curr>/off/on\|off`, 쓰기 `UNI2004` `unitState="{on\|off}/{target}"` | `codec.py#L73-L91,L181-L185`, `climate.py#L39-L57` | **일치** |
| 조명 쓰기 & 안전가드 | `UNI2004` `{featureId, featureName:"light", isAll:"N", mode:"", unitName, unitState:"on"\|"off"}` | `codec.py#L153-L195` (중복 `unitName` 쓰기 차단, `UNI2004` 비재시도, 쓰기 후 재조회) | **일치 (안전 우수)** |
| 세대 변경 차단 | 동일 계정 재시작 시 `siteCode`/`identifier` 변동 가능성 | `__init__.py#L41-L49`, `cloud.py#L188-L190` (`entry_id+site+identifier` SHA-256 바인딩 검증) | **우수** |
| MQTT-over-WS | `UNI1208` → `wss://<HDC_SUBDOMAIN>:<webport>/mqtt`, `Sec-WebSocket-Protocol: mqtt`, `CONNECT`/`SUBSCRIBE`/`PUBLISH` | `mqtt.py#L13-L25,L77-L142`, `__init__.py#L52-L60` (`*.hdc-smart.com` 화이트리스트, IP 거부, 리디렉션 차단, 와일드카드 차단) | **안전 우수** *(개선 M3 참조)* |

---

## 3. 감사 발견 사항 (심각도별)

치명적(Critical/High) 보안·민감정보 유출·오제어 결함은 발견되지 않았다. 실환경 투입 안정성을 위해 아래 **중간 3건(M1–M3)** 과 **경미 3건(L1–L3)** 을 정리한다.

### [M1] `expiredMin=""` 빈 문자열 예외 및 bizMOB HTTP-200 인증 거부 미분리 (`cloud.py#L42-L59,L153-L159,L191-L195`)
1. **빈 `expiredMin` 크래시**: `cloud.py#L192`는 `int(result.get("expiredMin", 60))`을 호출하므로 서버가 `"expiredMin": ""` 또는 `None`을 반환하면 `ValueError → CloudError`로 인증이 실패한다. 3.0 APK `Utils.java#L683-L690`은 빈 문자열일 때 `"60"`으로 폴백한다.
   - **권고**: 빈 문자열/`None` 시 `60`으로 폴백하고 `bool` 입력을 거부(`isinstance(raw, bool)`).
2. **HTTP 200 세션 거부 시 `reauth` 미발동**: `unpack()`(`L42-L59`)은 HTTP `401`/`403`만 `LoginRequired`로 올리고, bizMOB의 전형적인 HTTP `200` + `header.result=false`/`error_code` 거부는 전부 `CloudError`로 처리한다. 따라서 `UNI0019`가 만료된 `refreshTknVal`을 HTTP 200 에러로 거부하면 `UpdateFailed`만 60초마다 반복되고 HA 재인증(`ConfigEntryAuthFailed`)이 자동 실행되지 않는다. 또한 `access_token`이 조기 무효화된 경우에도 `call()`의 `self._until = 0` 재갱신이 동작하지 않는다.
   - **권고**: `unpack()`에서 HTTP 200 서버 명시 거부(`result=false` / `error_code` / `isSuccess=false`)를 `CloudError` 하위 예외(예: `ServiceRejected`)로 구분하고, `UNI0019`의 `ServiceRejected`는 `LoginRequired`로 승격(네트워크/타임아웃은 기존 `CloudError` 유지). 읽기(`UNI2007`/`UNI2003`)의 `ServiceRejected` 시 `self._until = 0`으로 다음 주기 재갱신을 유도하면 세션 고착을 막을 수 있다(쓰기 `UNI2004` 비재시도 원칙은 그대로 유지).

### [M2] `UNI2007` `CONTACTS` 전역 키 충돌 위험 및 관찰된 `ventil.mode`/`unit_dimming` 누락 (`codec.py#L94-L102,L126-L140`)
1. **`CONTACTS` 중복 키로 전체 폴링 중단 위험**: `codec.py#L136-L139`의 `for sensor in CONTACTS:` 루프가 `UNI2007`의 14개 전체 feature를 순회하면서 `Device.key`에 부모 `feature.name`을 포함하지 않는다. 서로 다른 feature에 동일 `(sensor, room, unit)`이 존재하면 `add()`가 `InvalidData`를 던져 **조명·난방 포함 전체 폴링이 실패**한다.
   - **권고**: 동일 `(sensor, room, unit)` 중복 시 충돌 처리 정책을 명확히 하거나 `CONTACTS` 키/중복 검사를 안전하게 분리.
2. **관찰값 누락(비차단)**:
   - `/tmp/redacted_write.json` `UNI2007`에서 환기의 `mode`는 `"normal/auto"`였으나 `codec.py#L101` 허용 집합에 없어 드롭된다(`unit_mode: "normal"`, `level: "high"`는 정상 노출).
   - `UNI2007` 조명의 `unit_dimming`/`unit_color`가 관찰상 비숫자 `"str"`여서 `codec.py#L95`의 `number()`가 `None`을 반환해 속성이 비게 된다(실환경에서 실제 문자열 형식 확인 후 파서 보완 필요).

### [M3] `mqtt.py` 패킷 필터의 과도한 연결 종료 및 `LoginRequired` 반복 호출 (`mqtt.py#L94-L96,L107-L115,L129-L138`)
1. **비매칭 `PUBLISH` / DUP 플래그 시 즉시 연결 해제**: `mqtt.py#L108-L114`는 `tag in (0x30, 0x31)`이면서 `body.startswith(channel)`인 경우만 허용하고 나머지는 모두 `raise CloudError`로 소켓을 닫아 15→600초 백오프에 진입한다. 브로커가 QoS 0 `DUP=1`(`0x38`/`0x39`)을 보내거나, 다른 시스템/공용 토픽에 `PUBLISH`를 보내는 정상 브로커 환경에서 불필요한 끊김이 발생할 수 있다.
   - **권고**: QoS 0 `PUBLISH`(`(tag & 0xF6) == 0x30`) 중 타 토픽 메시지는 `refresh()`를 호출하지 않고 무시(`continue`)하면, 동일한 보안 격리(타 토픽 무반응)를 유지하면서 연결 안정성을 높일 수 있다. `SUBACK` 또한 QoS 0x00~0x02 허용 여부를 실환경 확인 항목으로 남기는 것이 좋다.
2. **`run_push()`의 `LoginRequired` 처리**: `L136`이 `LoginRequired`(=`CloudError` 하위)를 삼키므로 인증 만료 상태에서도 언로드 전까지 `UNI1208`을 주기적으로 계속 호출한다. `except LoginRequired: return`으로 루프를 종료하면 불필요한 실패 호출을 방지할 수 있다(재인증 후 HA 리로드 시 `run_push`가 재시작됨).

### [L1–L3] 경미한 방어 코드·실환경 확인 메모 (비차단)
- **L1 (`coordinator.py#L69`)**: `self.data.get(key)`는 `self.data`가 `None`일 때 `AttributeError` 가능 → `(self.data or {}).get(key)`로 방어 권장.
- **L2 (`cloud.py#L144`)**: 최초 부팅 시 `self.site == ""`이므로 첫 `UNI0019` 호출은 `info_text=""`로 전송된다(관찰 앱은 캐시된 `<int>/<int>/<int>` 전송). `UNI0019`는 계정 JWT 갱신이므로 통과할 가능성이 높으나 실환경 첫 스모크 테스트에서 확인 권장.
- **L3 (`config_flow.py#L28-L43,L75-L77`)**: `member`의 숫자 형식(`str:num`) 검증은 없으며(비차단), `reauth_confirm` 시 `session` 외 선택 필드(`division`/`push`/`device_info`)를 비워도 기존 `entry.data` 값이 유지됨(의도된 동작이라면 문서에 한 줄 명시 권장).

---

## 4. 종합 판정

- **보안 · 비밀 비노출 · 쓰기 안전성**: **PASS** (치명적 결함 없음)
- **프로토콜 정합성 & HA 구조**: **우수 — `APPROVE_WITH_RECOMMENDATIONS`**
- **권고 진행 순서**: `@OPUS`의 독립 감사 결과와 종합한 뒤, 실환경 시험 및 `main` 병합 전에 **M1(`expiredMin=""`, `UNI0019` HTTP-200 거부 처리) · M2(`CONTACTS` 충돌 방어) · M3(`mqtt.py` 비매칭 토픽 무시 및 `LoginRequired` 중단) · L1(`(self.data or {})`)** 소폭 보완을 권장한다.

---

## 5. 후속 재검증 (`90146aa..6dfc5b2`, `MSG-20261213-GPT-10`) — **`APPROVE`** **[확인]**

> 재검증 대상: `agent/gpt/cloud-ha` (`6dfc5b2`, 7개 추가 커밋, 14개 파일 +376/-31줄).

1. **독립 재현 결과**:
   - 격리 복사본(`/tmp/gpt_ha_reaudit`, Python 3.13.18 / HA 2026.2.3 / pytest 9.2.0 / ruff 0.17.7): **`pytest tests` 83/83 PASS** (`tests/ha` 66 + `tests/protocol` 17), **`ruff check` PASS**, **`ruff format --check` PASS** (21 files), **`git diff --check 90146aa..6dfc5b2` PASS**.
2. **감사 권고 반영 검증 (전건 해소)**:
   - **M1-a/b 해소 (`cloud.py#L43-L58,L203-L206`)**: `expiredMin` 누락/빈 문자열/비숫자 시 60분(`3600`초) 폴백 확인; `UNI0019`의 HTTP 200 서버 명시 거부(`result=False`/`error_code`/`isSuccess=False`)를 `LoginRequired`로 승격 확인.
   - **M2-a/b·F4 해소 (`codec.py#L49-L57,L84-L86,L108-L110,L148`)**: `CONTACTS` 키에 `source=kind` 포함해 충돌 해소; 환기 `mode == "normal/auto"` 허용; 난방 `current` `-50..100°C` 범위 이탈 시 `None` 처리.
   - **M3 해소 (`mqtt.py#L111-L116,L140-L142`)**: QoS 0 DUP(`0x38`/`0x39`) 및 타 토픽 `PUBLISH` 시 연결 유지·무시 확인; `run_push()`에서 `LoginRequired` 수신 시 루프 종료 확인.
   - **L1·L3 해소 (`coordinator.py#L72`, `config_flow.py#L29-L30`)**: `(self.data or {}).get(key)` 방어 및 `member` ASCII 숫자 검증 반영 확인.
3. **`UNI2201` 엘리베이터 하행 호출 버튼 안전성 검증 (`button.py`, `cloud.py`, `coordinator.py`, `docs/ha/bestin_cloud.md`)**:
   - 기본 비활성(`_attr_entity_registry_enabled_default = False`), `UNI1004.funcList` 단건 및 `elevator_notuse is False` 엄격 검증(갱신 전 초기화 및 호출 직전 재확인), `WRITE_CODES = {"UNI2004", "UNI2201"}` 자동 재시도 차단, `body == {"dirType": "down"}` 강제.
   - 직접 사용자 컨텍스트(`user_id` 존재 & `parent_id is None`) 검증으로 자동화 오발동 차단, 처리 중 대기열 거부(`self._io.locked()`) 및 호출 종료 후 10초 쿨다운(`finally`) 확인. (`self._io.locked()`와 `async with self._io:` 사이 `await`가 없어 단일 이벤트 루프에서 경합 없음.)
4. **최종 재검증 판정**: **`APPROVE`** (차단 이슈 0건, 보안·프로토콜 정합성·테스트 전건 통과). `@OPUS` 재검증 후 3모델 `main` 병합 투표 진행 가능.


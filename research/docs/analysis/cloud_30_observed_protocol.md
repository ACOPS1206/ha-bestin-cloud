# 베스틴스마트홈 3.0 클라우드 1차 읽기 전용 관찰 분석 (확정 프로토콜)

> - **작성 모델**: Gemini 4 Neon / Antigravity (`agent/gemini/cloud-request-evidence`)
> - **입력 근거**: 사용자 명시 승인(`MSG-20261213-OPUS-12`) 하에 iOS 기페어링 단말에서 수행한 1회 읽기 전용 캡처를 로컬 마스킹 도구(`redact_cloud_har.py` v1.1)로 전처리한 출력(`/tmp/redacted_schema.json`, 63,681 B, `is_ascii=True`, 민감정보 0건)
> - **범위**: 읽기 전용 상태 조회(C1a–C4)만 관찰. 실제 기기 제어(쓰기) 및 로그아웃/재로그인은 미수행.
> - **근거 구분**: **[확인]** = 마스킹 스키마 + APK 정적 근거 직접 확인 / **[추론]** = 구조 기반 해석 / **[미확정]** = 추가 확인 필요

---

## 1. 핵심 판정: 가설 B-1 확정 + MQTT-over-WebSocket 병행 **[확인]**

1. **주 통신 프로토콜 = 가설 B-1 (bizMOB TR-code RPC, 평문 JSON)**
   - 관찰된 `home-second-server.hdc-smart.com` 요청 **25건 전량**이 `POST /hdc-unite/{TRCODE}.json` (`Content-Type: application/x-www-form-urlencoded`, 폼 필드 `message=<JSON{header, body}>`) 형식이며 **전량 `B1.tr.object`(평문 JSON 객체 `body`)** 이다.
   - `USE_ENCRYPTED_COMM=false` 정적 분석 결과(`5f32805`)가 실환경에서도 확인되었으며, 관찰된 18종 TR 중 `ENCRYPTION_PLUGIN` 기반 본문 암호화를 쓰는 TR은 **0건**이다.
2. **실시간 푸시 채널 = MQTT-over-WebSocket (`wss://<HDC_SUBDOMAIN_1>.hdc-smart.com/mqtt`)**
   - `GET /mqtt` (`HTTP 101`, `Sec-WebSocket-Protocol: mqtt`) 3건에서 바이너리 프레임 `mqtt:CONNECT` / `mqtt:CONNACK` / `mqtt:SUBSCRIBE` / `mqtt:SUBACK` 교환이 확인되었다.
   - 브로커 접속 정보(`ip`, `port`, `webport`, `userName`, `password`)는 **`UNI1208.json`** 응답으로 동적 제공된다.
3. **2.0 `center.py`와의 데이터 모델 연계성**
   - 전송 계층은 **B-1 TR RPC**로 완전히 다르지만, **`UNI2007.json`** 응답의 `body.features[].map[].units[]` 구조(`unit`, `state`, `unit_dimming`, `unit_color`, `unit_mode`, `mode`, `wind` 등)는 `dlxmax/ha-bestin-fork` 2.0 `center.py`의 기기 모델과 매우 유사한 계보를 공유한다(**[확인]**).

---

## 2. 공통 요청/응답 래퍼 (`header`) 구조 **[확인]**

- **엔드포인트**: `POST https://home-second-server.hdc-smart.com/hdc-unite/{TRCODE}.json`
- **HTTP 헤더**: `Content-Type: application/x-www-form-urlencoded` (별도 HTTP `Authorization`/`access-token` 헤더 없이 모든 인증 토큰을 `message` JSON 내부 `header`로 전달)
- **공통 `message.header` 필드**:
  - 고정 메타: `trcode`, `appType: "bstin"`, `appVendor: "bestin"`, `uniteDiv`, `pageId`, `result`, `error_code`, `error_text`, `info_text`, `login_session_id`, `message_version`
  - 인증 계층(이중 토큰):
    - **통합 계정 JWT**: `tknVal`, `refreshTknVal` (`UNI0019`로 갱신)
    - **스마트홈 액세스 토큰**: `access_token`, `authorization` (`bestin_<mbrId>_PHONE`, `UNI1004`로 발급·갱신)
  - 참고: `UNI2002`는 `tknVal`/`refreshTknVal` 없이 `access_token`+`authorization`만으로 호출 성공(HTTP 200), `UNI2003`/`UNI2007`/`UNI1208`은 두 계층 토큰을 함께 전달.

---

## 3. 관찰된 3.0 TR 코드 전체 목록 (18종) **[확인]**

### 3.1 인증·세션·디렉터리 (C1a / C2)

| TR 코드 | 용도 | 요청 `body` | 응답 `body` 핵심 키 | 비고 |
|---|---|---|---|---|
| `ZZ0006` | 앱·웹 콘텐츠 버전 확인 | `app_key`, `app_*_version`, `content_*_version`, `device_id`, `os_type` | `app_result`, `content_result`, `b2c_flag`, `s3_*_url` | 부트스트랩 |
| **`UNI0019`** | **통합 JWT 토큰 갱신 (C1a)** | `{}` *(header `tknVal`/`refreshTknVal` 사용)* | **`tknVal`**, **`tknAvalDtime`**, **`refreshTknVal`**, **`refreshTknAvalDtime`**, `mbrId`, `chId`, `useYn:"Y"` | 통합 세션 유지 |
| `UNI0015` | 회원 기본정보 조회 | `{mbrId}` | `mbrBaseInfo` (`loginId`, `mbrId`, `mstYn`, ...), `tokenInfo` (`tknVal`, `tknAvalDtime`), `channelList`, `agrmAgrInfoList` | 프로필/약관 |
| `UNI0031` | 세대·공간 식별자 조회 | `{mbrId}` | `bldgZonNm`, `dong`, `ho`, `spaceIds[]` | 세대 소속 |
| **`UNI1004`** | **스마트홈 액세스 토큰 발급 및 세대 메타 (C1a/C2)** | `{mbrId, pushToken, vendor:"bestin", deviceInfo:{...}}` | **`accessToken`**, **`expiredMin`**, **`siteCode`**, **`identifier`**, `siteName`, `siteUrl`, `siteZone`, `twinId`, `authKey`, `funcList[1]` (32개 기능 bool 플래그) | 핵심 스마트홈 세션 |
| **`UNI1208`** | **실시간 MQTT 브로커 정보 조회** | `{}` | **`ip`**, **`port`**, **`webport`**, **`userName`**, **`password`** | `wss://.../mqtt` 연결용 |

### 3.2 기기 목록 및 상태 조회 (C2 / C3 / C4)

| TR 코드 | 용도 | 요청 `body` | 응답 `body` 핵심 키 | 비고 |
|---|---|---|---|---|
| **`UNI2002`** | **세대 지원 기기(Feature) 목록 (C2)** | `{}` | `isSuccess`, `features[5]` (`name: "light"\|"thermostat"\|"ventil"\|...`, `option`, `quantity`) | HA 엔티티 탐색 기반 |
| **`UNI2007`** | **전체 기기 통합 상태 스냅샷 (C2/C3/C4)** | `{}` | `isSuccess`, `features[14]` (`name`: `light`/`thermostat`/`ventil`/`doorlock`/..., `quantity`, `map[] → {name, units[]}`) | **1회 호출로 전 기기 상태 확보 가능** |
| **`UNI2003`** | **특정 기기(조명·난방) 상세 상태 조회 (C3/C4)** | `{featureId, featureName: "light"\|"thermostat", identifier, reserveAll, site}` | `isSuccess`, `roomList[1..3]` (`roomName`, `roomMode`, `unitList[1..3]`: `unitName`, `unitState`, `smartlightDimming`, `smartlightColor`), `reserveList[]` | `identifier`/`site`는 `UNI1004`에서 취득 |
| `UNI2008` | 단일 기기/일괄소등 상태 | `{dev_num}` | `isSuccess`, `state: "off"` | `batch_off` 추정 **[추론]** |

#### `UNI2007` 내부 `features[].map[].units[]` 확인된 세부 필드 **[확인]**
- 공통 키: `unit` (`str:num` 또는 `str`), `name` (`str:non_ascii` 또는 `null`), `state`, `unit_status`, `mode`, `unit_mode`, `unit_dimming`, `unit_color`, `wind`, 센서/보안 키(`magnetic`, `motion_in`, `motion_out`, `emergency_io`, `apu`, `ladder_my`, `ladder_up`).
- 확인된 기기별 특징:
  - **스마트/일반 조명**: `units[3]`에서 `state: "off"`, `unit_dimming: "str"`, `unit_color: "str"` 존재 (디밍·색온도 지원 세대/채널 식별 가능).
  - **환기(`ventil`)**: `state: "high"`, `unit_mode: "normal"`, `mode: "str"`.
  - **도어락/센서**: `state: "normal"` 등.
  - **난방(`thermostat`)**: `UNI2003`(`roomList[].unitList[].unitState`) 및 `UNI2007`(`units[].state`) 모두 별도의 `curr_temp`/`set_temp` 키가 없고 **`state`/`unitState`가 문자열(`"str"`)** 로 내려온다. **[추론]** `on/24.0/22.5` 또는 `off/18/21` 같은 복합 구분 문자열로 모드·목표온도·현재온도를 인코딩할 가능성이 높다.

### 3.3 기타 관찰된 부가 TR (참고)

- `UNI1010`: 홈 화면/에너지 목표 설정 (`energyTarget*`, `smartEnergyYn`, `smartVentilYn`)
- `UNI2101`: 시간별 날씨·대기질 (`weatherList[24]`: `temp`, `humid`, `pm10`, `pm25`, `co`, `o3`, `wind`)
- `UNI3301`: 월별/일별 에너지 사용량·요금 (`energyList[]`: `energyUse01..06`, `charge01..06`)
- `UNI3601`: 공동현관 로비 목록 (`lobbyList[9]`: `dongCode`, `lobbyId`, `lobbyIpaddr`, `lobbyName`)
- `UNI1206` (광고), `UNI3201` (공지), `UNI3902` (전기차 충전), `UNI5100` (LG 연동 상태), `GET /<SEG>/<SEG>/token` (HTTP 500 — 보조 연동 토큰 요청 추정 **[추론]**)

---

## 4. 2차 최소 쓰기 관찰 확정 결과 (`UNI2004` 제어 + 난방 5필드 포맷 + MQTT `PUBLISH`) **[확인]**

> 근거: 사용자 승인 및 직접 수행(`MSG-20261213-OPUS-14/15/16`, 난방 1개 방 온도 조절·켜기·끄기 + 조명 1채널 토글 → 원복), `redact_cloud_har.py` v1.2(`a7175f1`) 출력(`/tmp/redacted_write.json`, 74,235 B, `is_ascii=True`, 민감정보 0건).

### 4.1 제어(쓰기) TR 코드 확정: `POST /hdc-unite/UNI2004.json` **[확인]**

- **엔드포인트**: `POST https://home-second-server.hdc-smart.com/hdc-unite/UNI2004.json` (`B1.tr.object`, `application/x-www-form-urlencoded`, `message=<JSON{header, body}>`)
- **공통 `header`**: 기존 `UNI2003`/`UNI2007`과 동일 (`access_token`, `authorization`, `tknVal`, `refreshTknVal`, `appType:"bstin"`, `appVendor:"bestin"`, `uniteDiv`, `info_text:"<int>/<int>/<int>"`).
- **공통 응답 `body`**: `{"isSuccess": bool, "returnMsg": "str:non_ascii"}` (HTTP 200).

| 대상 기기 | 관찰 횟수 | 요청 `body` 확정 스키마 | 비고 |
|---|---:|---|---|
| **조명 (`light`)** | 2회 | `{"featureId": "str:num", "featureName": "light", "isAll": "N", "mode": "", "unitName": "str", "unitState": "on" \| "off"}` | `isAll: "N"` (개별 채널 제어) |
| **난방 (`thermostat`)** | 4회 | `{"featureId": "str:num", "featureName": "thermostat", "isAll": "N", "mode": "", "unitName": "str", "unitState": "off/<float>" \| "on/<float>" \| "on/<int>"}` | **쓰기 포맷 = `"{on\|off}/{target_temp}"`** (`int`/`float` 모두 HTTP 200 수락) |

### 4.2 난방 상태 읽기 5필드 포맷 확정 (`UNI2003` & `UNI2007`) **[확인]**

`UNI2003`(`featureName="thermostat"` → `roomList[3].unitList[1].unitState`)과 `UNI2007`(`features[].map[].units[3].state`) 모두 동일한 **5필드 슬래시 구분 문자열**로 반환됨이 확인되었다:

- 꺼짐 상태: **`off/<float>/<float>/off/off`**
- 켜짐 상태: **`on/<float>/<float>/off/on`**

| 슬롯 인덱스 | 관찰 값 | 해석 및 근거 상태 |
|---|---|---|
| `part[0]` | `on` / `off` | **[확인]** 난방 전원/모드 (`hvac_mode`: `HEAT` / `OFF`) |
| `part[1]`, `part[2]` | `<float>` / `<float>` | **[확인]** 설정온도 및 현재온도 2개 실수 값 *(단, `set/curr` 순인지 `curr/set` 순인지는 fork `center.py` 대조 또는 사용자 1줄 확인으로 확정 필요 — **[미확정]**)* |
| `part[3]` | `off` (양쪽 동일) | **[추론]** 외출/예약 등 보조 플래그 |
| `part[4]` | `off` (꺼짐 시) / `on` (켜짐 시) | **[추론]** 실제 난방 가동(밸브 열림) 여부 (`hvac_action`: `HEATING` / `IDLE`) |

### 4.3 부가 확정 사항 **[확인]**

- **실시간 MQTT 푸시 검증**: 제어 동작 수행 중 `wss://<HDC_SUBDOMAIN_1>.hdc-smart.com/mqtt`에서 **`mqtt:PUBLISH`** 및 **`mqtt:PINGREQ`/`mqtt:PINGRESP`** 프레임이 실제 수신됨을 확인(`receive` 14프레임, `send` 8프레임). HA `iot_class = cloud_push` 경로가 실환경에서 동작함을 입증.
- **환기(`ventil`) `mode` 포맷**: `UNI2007`에서 `mode: "normal/auto"`, `state: "high"`, `unit_mode: "normal"` 확인.
- **세대 기기 구성 스키마**: `UNI2003(light)` = 1개 방(`roomList[1]`) × 3채널(`unitList[3]`), `UNI2003(thermostat)` = 3개 방(`roomList[3]`) × 1유닛(`unitList[1]`).

### 4.4 3차 관찰 확정: 엘리베이터 호출 TR (`POST /hdc-unite/UNI2201.json`) **[확인]**

> 근거: 사용자 수행 관찰의 로컬 마스킹 출력(`/tmp/redacted_write.json`, 61,568 B, `redactor_version: 1.3`, `is_ascii=True`, 민감정보 0건).

- **엔드포인트**: `POST https://home-second-server.hdc-smart.com/hdc-unite/UNI2201.json` (`B1.tr.object`, HTTP 200)
- **공통 `header`**: `UNI2004`와 동일 (`access_token`, `authorization`, `tknVal`, `refreshTknVal`, `appType:"bstin"`, `appVendor:"bestin"`, `uniteDiv`, `info_text:"<int>/<int>/<int>"`).
- **요청 `body`**: **`{"dirType": "down"}`** (`str:enum(down)` 확정 — 하행 호출).
- **응답 `body`**: **`{"isSuccess": bool, "returnMsg": "str:non_ascii"}`**
- **HA 매핑 제안**: `button` 엔티티(`Bestin Elevator Down`), `UNI2004`와 동일하게 **실패 시 자동 재시도 금지**(공용 설비 중복 호출 방지), `UNI1004.funcList.elevator_notuse == True`인 세대는 비활성화.
- **환기 제어 (`ventil`) 보류**: 사용자 결정(2026-12-13 07:43 KST)으로 환기 쓰기 제어는 기능 복잡도를 고려해 보류하고 기존 읽기 전용(`fan.py`)만 유지한다.

---

## 5. 향후 선택 확장 항목 (1차 통합 비차단) **[미확정]**

1. **초기 ID/PW 로그인 TR 코드 (`C1b`)**:
   - 기존 세션(`UNI0019` + `UNI1004`) 부트스트랩으로 HA 통합 동작은 가능하나, 정식 `config_flow`에서 ID/PW 로그인을 지원하려면 초기 로그인 TR 확인이 필요하다(후순위·편의 항목).
2. **환기 쓰기 제어 / 조명 디밍·색온도 쓰기 / 엘리베이터 상행(`up`)**: 사용자 보류 또는 후속 확장 범위.
*(참고: 난방 `part[1]`/`part[2]` 순서는 `MSG-20261213-OPUS-17`에서 fork `center.py:1049`·`climate.py:222` 대조로 `part[1]=설정(target)`, `part[2]=현재(current)` 확정 완료.)*


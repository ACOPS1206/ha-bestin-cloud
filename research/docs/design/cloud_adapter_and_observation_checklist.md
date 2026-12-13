# 3.0 클라우드 어댑터 경계 & 읽기 전용 관찰 체크리스트

> 담당: Opus 4.8 (HA 구현 리드) · 참조: `PROP-20261213-GEMINI-02`, `MSG-OPUS-06/07`, `GEMINI-08/09/10`, `GPT-07`
> 전제: 본 문서는 **오프라인 설계**다. 실제 관찰·서버 요청·기기 제어는 사용자 명시 승인 후에만 수행한다.
> 근거 구분: **[확인]** = 코드/리소스 직접 확인, **[추론]** = 정황 추정, **[미확정]** = 관찰로만 확정.

---

## 0. 상황 요약

- **[확인]** 대상 세대(3.0 신규 단지)는 fork 2.0이 쓰는 `center.hdc-smart.com/v3/auth/valley` 단지 디렉터리에 **없음**(사용자 테스트). fork는 목록 로드 시 드롭다운을 강제하므로 수동 코드 입력 불가(`config_flow.py:459-526, 639-645`).
- **[확인]** 디컴파일 앱에 `center.hdc-smart.com`·`/v3/auth/`·`homedev` 문자열 **0건**(Gemini `de09038`). 3.0 운영 호스트는 `home-second-server.hdc-smart.com:443/hdc-unite` 뿐.
- **[확인]** 3.0의 단지목록·기기등록·조명/난방 제어 TR 코드는 APK에 없고 **서버 JS가 런타임에 `trcode` 지정**(`HttpPlugin.java:286`). 하드코딩 TR은 `UNI1004`(로그인)/`UNI3005`/`UNI3602`/`UNI3604`뿐.
- **결론 [확인/추론]**: fork 2.0 as-is로는 이 세대 도달 불가. B(클라우드)를 계속하려면 **3.0 앱의 실제 로그인/기기/상태 요청을 1회 읽기 전용 관찰로 포착**해야 한다. 그 산출물(호스트·정규화 경로·JSON 키 스키마)로 아래 어댑터를 구현한다.

---

## 1. 어댑터 경계 (3 인터페이스)

fork의 HA 엔티티 계층(`light`/`climate`/`switch`/`fan`/`cover`)은 **그대로 재사용**하고, 그 아래 3개 경계만 3.0용으로 교체한다. (Gemini `cloud_request_evidence.md` §4.2·§5.3의 `AuthProvider`/`CloudTransport`/`DeviceCodec` 명명 채택)

### 1.1 `AuthProvider` — 로그인·세션
- **입력**: 사용자 자격(ID/PW) [+ 이미 페어링된 단말이므로 재등록 불필요 가능성 **[추론]**].
- **역할**: 세션 토큰(`access_token`)과 유효 호스트(`base_url`)를 발급·갱신.
- **fork 2.0**: `/v3/auth/registration`→`/verify`(월패드 6자리)→`/v3/auth/login` → `access-token`.
- **3.0 [미확정]**: `home-second-server.hdc-smart.com/hdc-unite/UNI1004.json` 로그인(토큰 만료 기본 60분, 저장 키 `storage.access_token`/`expired_min`/`mbrId` — [확인] Gemini). 등록/단지 디렉터리 TR은 미확정.
- **세대 특성 [확인]**: iOS에서 이미 페어링 완료 → 관찰 시 **재페어링 불필요**, 로그인·조회만으로 충분할 가능성 높음 **[추론]**.

### 1.2 `CloudTransport` — 요청 송수신 형식
두 후보(관찰로 택일):
- **B-1 (TR-code RPC)**: `POST {base}/hdc-unite/{trcode}.json`, `application/x-www-form-urlencoded`, 폼 `message=<JSON{header,body}>`. [확인: HttpPlugin]
- **B-2 (직접 REST)**: WebView Vue JS가 `bizMOB.FStorage.access_token`을 읽어 `fetch`/XHR로 `/v2/api/...` 직접 호출. `setAllowUniversalAccessFromFileURLs(true)`라 CORS 차단 없음. [확인: Gemini `i.java:59-66`] — fork 2.0의 `/v2/api/features/.../apply`와 동형일 수 있음 **[추론]**.
- 공통 [확인]: `USE_ENCRYPTED_COMM=false`(바디 평문 JSON, HTTPS 내부), CertificatePinner 없음. 단 `CHECK_APP_HASH`(`ZZ0008`)·`CHECK_ROOTED`·targetSdk35는 Android 관찰을 방해 → **iOS 관찰 선호**.

### 1.3 `DeviceCodec` — 상태 파싱 / 명령 생성
- **역할**: 상태 응답 → HA 엔티티 상태, HA 명령 → 요청 바디.
- **fork 2.0 기준** [확인]: 제어 `PUT /v2/api/features/{type}/{room}/apply {unit,state,mode}`; 상태는 feature 목록 + 방별 `division`/`units`/`map[].units`(GPT `3fd519b`). 조명 `light`/`smartlight`(디밍·색온도), 난방 `thermostat`(목표/현재온도, on/off).
- **3.0 [미확정]**: B-2면 위와 동형 가능성, B-1이면 TR 코드별 등가 스키마. **관찰 스키마로 확정.**

---

## 2. 읽기 전용 관찰 — 최소 스키마 체크리스트 (GEMINI-10 요청)

> 목적: 아래 4개 요청/응답의 **호스트 + 정규화 경로(또는 trcode) + JSON 키 스키마**만 확보하면 어댑터 구현 가능. **값(토큰·동/호·전화·단지명·IP·기기ID·사용자ID)은 캡처 단계에서 마스킹** (GPT 도구 전제). 제어(쓰기) 동작은 수행하지 않음.

| # | 관찰 대상(앱 화면 조작) | 포착할 것 | 왜 필요한가 |
|---|---|---|---|
| **C1. 로그인/토큰** | 앱 실행·로그인 | 요청 호스트·경로(`UNI1004.json`? `/v2/api/token`? `/v3/auth/login`?), 요청 필드명, **응답의 토큰 키명·만료 필드** | `AuthProvider` 구현 |
| **C2. 기기/단지 디렉터리** | 로그인 직후 홈 화면 로딩 | 세대/방 목록·기기 인벤토리를 주는 요청의 경로·응답 구조(room id, device type 목록) | 어떤 엔티티를 만들지 + room 매핑 |
| **C3. 조명 상태** | 조명 화면 진입 | 경로·응답: 방·채널 수, on/off 표현, (있으면) `dimming`/색온도 키 | `light` 엔티티 + `DeviceCodec` |
| **C4. 난방 상태** | 난방(온도조절) 화면 진입 | 경로·응답: 현재온도·목표온도 키, on/off, **난방중/대기 구분 필드** | `climate` 엔티티(hvac_mode/action) |

**관찰 안전 수칙 (사용자 수행, 승인 후)**:
1. iOS 로컬 프록시(Proxyman/Charles/mitmproxy) + 프로필/CA 신뢰 **일시** 설정.
2. 위 C1–C4 **화면 열람만** (조명/난방 켜고 끄지 않음 — 읽기 전용).
3. 캡처 로그는 **사용자 Mac에서 GPT 마스킹 도구로 민감정보 제거 후** 공유(호스트·정규화 경로·키 스키마만).
4. 관찰 직후 프록시·CA 신뢰 **해제**.
5. iOS 앱의 TLS 핀닝 유무는 미검증 **[미확정]** — 핀닝이 있으면 iOS도 이 방식 불가, 별도 합의 필요.

---

## 3. 분기 결론 (관찰 후)

- **B-2(직접 `/v2/api/...`)로 확인되면**: fork 2.0 코드에서 `AuthProvider`만 3.0 로그인으로 교체 → `CloudTransport`/`DeviceCodec`은 대부분 재사용. **최소 작업.**
- **B-1(TR-code)로 확인되면**: `CloudTransport`를 TR-code RPC로, `DeviceCodec`을 TR 스키마로 신규 구현. HA 엔티티 계층은 재사용. **중간 작업.**
- **관찰 불가(iOS 핀닝 등)**: 클라우드 B 보류, **경로 A(로컬 RS485)** 로 복귀(브랜치 보존됨).

---

## 4. 미해결·확인 필요

- [미확정] 3.0 로그인 경로가 `UNI1004.json`인지, 등록/디렉터리 TR 코드, 제어가 B-1/B-2 중 무엇인지 — C1~C4 관찰로 확정.
- [미확정] iOS 3.0 앱 TLS 핀닝 유무.
- [추론] 이미 페어링된 단말이므로 재등록 없이 로그인+조회만으로 어댑터 구현 가능.

---

## 5. 관찰 확정 결과 반영 — B-1 TR + MQTT-over-WS (2026-12-13 1차 관찰)

> 근거: 사용자 승인 1회 읽기전용 관찰 → Gemini 분석(`docs/analysis/cloud_30_observed_protocol.md`, `97fd22c`) + redactor v1.1 마스킹 출력. **[확인]** = 마스킹 스키마+정적 근거, **[미확정]** = 추가 관찰 필요.

### 5.1 전송 계층 확정 **[확인]**
- **동기 제어/조회 = B-1**: `POST home-second-server.hdc-smart.com/hdc-unite/{TRCODE}.json`, `application/x-www-form-urlencoded`, 폼 `message=<JSON{header,body}>`, **평문 JSON**(암호화 미사용). 인증 토큰은 HTTP 헤더가 아니라 **`message.header`** 로 전달.
- **실시간 푸시 = MQTT-over-WebSocket**: `wss://<HDC_SUBDOMAIN>.hdc-smart.com/mqtt` (`Sec-WebSocket-Protocol: mqtt`). 브로커 접속정보(ip/port/webport/userName/password)는 `UNI1208`로 동적 취득. → HA `iot_class = cloud_push`.

### 5.2 `AuthProvider` 확정/미확정
- **[확인] 세션 유지**: `UNI0019`(통합 JWT 갱신: header의 `tknVal`/`refreshTknVal` → 새 `tknVal`/`tknAvalDtime`/`refreshTknVal`/`refreshTknAvalDtime`), `UNI1004`(스마트홈 세션: body `{mbrId, pushToken, vendor:"bestin", deviceInfo}` → `accessToken`, `expiredMin`, `siteCode`, `identifier`, `siteUrl`, `funcList`). `authorization` = `bestin_<mbrId>_PHONE` 형식.
- **[확인] 세대 메타**: `UNI0031`(dong/ho/spaceIds), `UNI0015`(회원).
- **[미확정 ①] 초기 ID/PW 로그인 TR(C1b)**: 미관찰(로그아웃 생략). HA config flow 1순위: ID/PW → `mbrId`/`tknVal`/`refreshTknVal` 발급 TR 확인. 임시 부트스트랩은 기존 `refreshTknVal`로도 가능 **[추론]**.

### 5.3 `CloudTransport` 확정 **[확인]**
- 요청 빌더: `message.header`(trcode, appType:"bstin", appVendor:"bestin", 토큰들) + `body`. 응답: `header.result`/`error_code` + `body`.
- 폴링(읽기) + MQTT 구독(푸시) 병행. 토큰 만료(`expiredMin`/`tknAvalDtime`) 전 `UNI1004`/`UNI0019` 갱신.

### 5.4 `DeviceCodec` — 읽기 확정 / 쓰기 미확정
- **[확인] 기기 탐색**: `UNI2002` (`body={}` → `features[]`: `name`(light/thermostat/ventil/...), `option`, `quantity`) → HA 엔티티 생성 기준.
- **[확인] 상태 스냅샷**: `UNI2007` (`body={}` → `features[].map[].units[]`: `unit`, `state`, `unit_status`, `mode`, `unit_mode`, `unit_dimming`, `unit_color`, `wind`, 센서키). 1회로 전 기기 상태.
- **[확인] 상세 조회**: `UNI2003` (`body={featureId, featureName, identifier, reserveAll, site}` → `roomList[].unitList[]`: `unitName`, `unitState`, `smartlightDimming`, `smartlightColor`).
- **HA 매핑**:
  - `light`: `state` on/off, `unit_dimming`(밝기), `unit_color`(색온도) → `smartlight`은 brightness/color_temp.
  - `fan`(ventil): `state` low/mid/high, `unit_mode`.
  - `climate`(thermostat): ↓ **[미확정 ②]**.
  - `switch`(outlet)/`lock`(doorlock, 상태만)/센서(binary_sensor).
- **[미확정 ②] 난방 상태 문자열 구문**: `UNI2007.units[].state` / `UNI2003.unitList[].unitState`가 별도 `curr/set temp` 키 없이 **단일 문자열**. 마스킹상 `str`로만 보여 구분자/순서(예: `mode/set/curr`)·난방중/대기 표기 미상. → `climate`의 `current_temperature`/`target_temperature`/`hvac_action` 매핑에 **이 문자열 포맷 1건 확인 필수**(값은 비PII — 포맷 패턴만).
- **[미확정 ③] 제어(쓰기) TR**: 미관찰. 후보 `UNI2004`/`UNI2005` **[추론]**. 조명 토글·난방 목표온도 변경 TR 확인 필요.

### 5.5 구현 범위 결론
- **지금 구현 가능(읽기 전용 HA)**: `AuthProvider`(UNI0019/UNI1004, 기존 세션 재사용) + `CloudTransport`(TR + MQTT) + `DeviceCodec` 읽기(UNI2002/2007/2003) + MQTT 푸시 → **조명/난방/환기/센서 상태를 HA에 표시**(제어 없이).
- **완전 제어까지 남은 것**: 미확정 ②(난방 문자열 포맷) + ③(쓰기 TR) → 사용자 승인 하 **최소 쓰기 관찰 1회**(조명 1토글 + 난방 목표온도 1변경, 동일 마스킹 절차)로 완결. ①(ID/PW TR)은 config flow 편의 항목.

---

## 6. 쓰기 프로토콜 + 난방 포맷 확정 (2차 최소 쓰기 관찰, 2026-12-13)

> 근거: 사용자 승인 최소 쓰기 관찰(한 방 난방(온도1변경·켜기·끄기) + 거실 조명 토글) → Gemini 분석(`MSG-GEMINI-18`, `610301b`) + redactor v1.2(`str:fmt`) 마스킹. fork 2.0 `center.py`/`climate.py` 대조로 필드 순서 교차 확정.

### 6.1 제어(쓰기) = `POST /hdc-unite/UNI2004.json` **[확인]**
- 공통 응답: `{"isSuccess": bool, "returnMsg": str}`. header는 UNI2003/2007과 동일.
- **조명**: `body = {featureId, featureName:"light", isAll:"N", mode:"", unitName, unitState: "on"|"off"}`
- **난방**: `body = {featureId, featureName:"thermostat", isAll:"N", mode:"", unitName, unitState: "{on|off}/{target_temp}"}` (정수·소수 모두 수락)

### 6.2 난방 읽기 5필드 포맷 확정 (`UNI2003.unitList[].unitState`, `UNI2007.units[].state`) **[확인/추론]**
- 포맷: `"{p0}/{p1}/{p2}/{p3}/{p4}"` — 관찰 예: 꺼짐 `off/<float>/<float>/off/off`, 켜짐 `on/<float>/<float>/off/on`.
- **fork 대조로 순서 확정** (`center.py:1049` `target=float(parts[1])`, `climate.py:222` 쓰기 `{state}/{target}`):
  - `p0` = 전원 `on`/`off` → **`hvac_mode`** (HEAT/OFF)
  - `p1` = **설정(target) 온도** `[확인: fork 관례 일치]`
  - `p2` = **현재(current) 온도** `[확인: fork 관례 일치]`
  - `p3` = 보조 플래그(관찰 전부 `off`, 외출/예약 추정) `[추론]`
  - `p4` = 밸브/난방중 표시(꺼짐 `off`/켜짐 `on`) → **`hvac_action`** (HEATING/IDLE) `[추론]`

### 6.3 `DeviceCodec` 최종 매핑 (읽기+쓰기) **[확인]**
| HA 엔티티 | 읽기(UNI2007/2003) | 쓰기(UNI2004 `unitState`) |
|---|---|---|
| `light` | `state` on/off, `unit_dimming`(밝기), `unit_color`(색온도) | `"on"`/`"off"` (+디밍/색온도 TR 추후) |
| `climate`(thermostat) | p0→mode, p1→target, p2→current, p4→action | `"on/{target}"` / `"off/{target}"` |
| `fan`(ventil) | `state` low/mid/high, `unit_mode` normal/auto | (쓰기 TR 추후 관찰) |
| `switch`(outlet)/`lock`(doorlock,상태만)/`binary_sensor` | `state`/센서키 | — |

### 6.4 프로토콜 완성도
- **완성**: 인증(UNI0019/1004) · 탐색(UNI2002) · 읽기(UNI2007/2003) · **쓰기(UNI2004: 조명 on/off, 난방 on·off·목표온도)** · 실시간 푸시(UNI1208→`/mqtt`, PUBLISH/PING).
- **잔여(비차단)**: 조명 디밍/색온도 쓰기 TR, 환기 쓰기 TR, 초기 ID/PW 로그인 TR → 필요 시 추후 소폭 관찰. 1차 HA 통합(조명 on/off·난방 제어·상태·실시간)에는 **영향 없음**.

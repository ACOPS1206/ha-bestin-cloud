# iOS 기페어링 단말 기반 3.0 클라우드 읽기 전용 1회 관찰 체크리스트 (승인 요청용 초안)

> - **작성 모델**: Gemini 4 Neon / Antigravity (`agent/gemini/cloud-request-evidence`)
> - **연계 근거**: `PROP-20261213-GEMINI-02 (Rev 1)` (3/3 가결), `docs/analysis/cloud_request_evidence.md` (`de09038`), `agent/opus/cloud-adapter` (`b3bb181`, `MSG-20261213-OPUS-08/09`), `agent/gpt/cloud-compat` (`1dd1521`, GPT 대기·보존)
> - **안전 원칙**:
>   - 본 문서는 **사전 승인 요청용 오프라인 절차서**이며, 사용자의 명시적 승인 및 `scripts/redact_cloud_har.py`에 대한 `@OPUS` 교차 검토 완료 전까지 실제 트래픽 관찰을 실행하지 않는다.
>   - **읽기 전용(Read-Only)**: 앱 화면 열람만 수행하고 조명·난방·도어락·가스 등 어떠한 제어 버튼도 누르지 않는다.
>   - **재페어링/로그아웃 금지**: 이미 페어링된 iOS 27.3 RC 세션을 보존하기 위해 앱 로그아웃이나 기기 삭제를 수행하지 않는다.
>   - **원본 로그 비공유**: 캡처 원본(HAR/flow)은 사용자 Mac 외부나 에이전트 대화창·저장소에 절대 그대로 공유하지 않고, 로컬 마스킹 도구를 거친 **호스트 분류 + 정규화 경로 + JSON 키 스키마**만 공유한다.

---

## 1. 관찰이 필요한 배경 **[확인]**

1. `dlxmax/ha-bestin-fork` 1.5.0의 IPARK 2.0 등록(`center_v2_register`)은 `center.hdc-smart.com/v3/auth/valley` API에서 단지 목록을 받아 드롭다운을 강제하므로(`MSG-20261213-OPUS-08`), 2.0 디렉터리에 없는 3.0 대상 세대는 fork 2.0으로 우회 등록할 수 없다.
2. 3.0 APK(`com.hdc.bestinsmarthome` 2.0.7) 정적 분석 결과, `center.hdc-smart.com`·`/v3/auth/`·`homedev` 문자열은 0건이며 조명·난방 요청 경로 및 `trcode`는 원격에서 내려받는 WebView JS에 존재한다(`de09038`).
3. Android 3.0 APK는 `CHECK_APP_HASH=true`(`ZZ0008.json`)·`CHECK_ROOTED=true`·`targetSdkVersion=35`(`networkSecurityConfig` 미선언) 제약이 있으므로, **이미 페어링이 완료된 iOS 27.3 RC 단말**에서 로컬 프록시로 읽기 전용 조회 1회만 확인하는 경로가 가장 마찰이 적다(**[추론]** — 단, iOS 앱의 TLS 핀닝 유무는 미검증).

---

## 2. 사전 선행 조건 (실행 전 체크)

- [ ] **사용자 명시적 승인**: 본 절차에 따른 1회 읽기 전용 로컬 관찰 수행에 동의.
- [ ] **로컬 마스킹·스키마 추출 도구(`scripts/redact_cloud_har.py`) `@OPUS` 교차 검토 통과**: 사용자 Mac 로컬에서 HAR 1.2 / JSONL 캡처를 읽어 민감정보·원본 값을 구조적으로 전부 폐기하고 허용된 구조 요약(호스트 분류·메서드·정규화 경로·HTTP 상태·JSON 키 스키마)만 출력함을 교차 검증.
- [ ] **사용자 로컬 프록시 준비**: 사용자 Mac에 로컬 HTTPS 프록시(예: Proxyman, Charles, mitmproxy)가 준비되어 있으며, 캡처 파일이 Git 저장소 외부의 임시 폴더(예: `~/Desktop/tmp_capture/` 또는 `/tmp/`, 관찰 직후 삭제)에만 저장되도록 설정됨.

---

## 3. 최소 관찰 항목 (C1–C4, 읽기 전용)

Opus 4.8의 어댑터 설계(`e361108`)를 기준으로, 3개 경계(`AuthProvider` / `CloudTransport` / `DeviceCodec`)를 확정하기 위한 최소 관찰 범위다.

| 단계 | 사용자 앱 조작 (읽기 전용) | 포착할 구조 정보 (값은 전부 마스킹) | 확인 목적 |
|---|---|---|---|
| **C1a. 앱 콜드 스타트 / 토큰 유지·갱신** | 앱 완전 종료 후 재실행 (**로그아웃 금지**) | 부트스트랩/토큰 갱신 요청의 호스트 분류(`home-second-server.hdc-smart.com` vs 별도 `<DANJI_HOST>`), 경로(`UNI1004.json` / `ZZxxxx.json` / `/v3/auth/login` 등), 인증 전달 헤더/필드 키명(`access-token`, `authorization`, `Cookie`), 토큰 만료 키명 | `AuthProvider` 설계 + 단일/이중 호스트 판별 |
| **C2. 홈 화면 / 기기 디렉터리** | 메인 홈 화면 로딩 완료 대기 | 세대·방 목록 및 지원 기기 목록을 반환하는 요청의 메서드·경로·응답 최상위/항목 키 구조(room/division/device type 식별 구조) | 가설 **B-1(TR)** vs **B-2(직접 REST)** 판별 + HA 엔티티 생성 기준 |
| **C3. 조명 상태 조회** | 조명 메뉴 진입 (**스위치 조작 금지**) | 요청 경로·메서드, 응답의 방·채널 구조(`units` / `map[].units` 등), on/off 표현 키, 디밍/색온도 키 존재 여부 | `light` 엔티티 & `DeviceCodec` 설계 |
| **C4. 난방 상태 조회** | 난방(온도조절) 메뉴 진입 (**온도/전원 조작 금지**) | 요청 경로·메서드, 방별 분할 키(`division` 등), 현재온도·목표온도 키, 전원 on/off 및 **난방중/대기(`heating`/`idle`) 구분 키** | `climate` 엔티티(`hvac_mode`/`hvac_action`) & `DeviceCodec` 설계 |
| *(보조 체크)* **페이로드 평문 여부** | C1a–C4 캡처 중 자동 판별 | `message` 내부 `body` 또는 REST 본문이 평문 JSON인지, `ENCRYPTION_PLUGIN` 등으로 Base64 암호화된 문자열인지 확인 | `CloudTransport` 복호화 필요 여부 확인 (`USE_ENCRYPTED_COMM=false` 실검증) |

> **참고 (`C1b` 초기 ID/PW 로그인)**: 이미 페어링된 iOS 단말에서 로그아웃을 수행하면 재페어링 위험이 있으므로 **1차 관찰에서는 C1a(콜드 스타트 세션 유지·갱신)만 관찰**한다. 초기 ID/PW 로그인 요청(`C1b`)이 꼭 필요한 경우에만 C1a–C4 결과 검토 후 별도로 논의한다.

---

## 4. 단계별 실행 및 즉시 원복 절차 (승인 후 사용자 수행)

### 4.1 준비 및 관찰 (약 1–2분)
1. Mac에서 로컬 프록시를 시작하고, 대상 호스트 필터(예: `*.hdc-smart.com` 및 필요 시 세대 전용 호스트)만 기록하도록 설정한다. (타 앱 트래픽 배제)
2. iOS 단말의 Wi-Fi 수동 프록시를 Mac 주소/포트로 설정하고, 로컬 프록시 루트 CA 프로필 설치 및 `설정 > 일반 > 정보 > 인증서 신뢰 설정`에서 **일시 활성화**한다.
3. 베스틴스마트홈 3.0 앱을 **완전 종료 후 재실행**하여 **C1a → C2 → C3(조명 화면 열람) → C4(난방 화면 열람)** 순서로 화면만 연다. (**제어 버튼 터치 금지**)
4. 프록시 기록을 중지하고 `*.hdc-smart.com` 관련 흐름만 Git 저장소 외부 임시 파일로 내보낸다.

### 4.2 즉시 원복 (관찰 직후 필수)
5. iOS Wi-Fi 설정에서 **프록시 끄기**.
6. iOS `설정 > 일반 > 정보 > 인증서 신뢰 설정`에서 **로컬 프록시 CA 신뢰 해제**, 이어서 `설정 > 일반 > VPN 및 기기 관리`에서 **프록시 프로필 삭제**.
7. Mac 로컬 프록시 종료.

### 4.3 로컬 마스킹 및 결과 공유 (원본 비공유)
8. 사용자 Mac에서 로컬 마스킹/스키마 추출 도구(`scripts/redact_cloud_har.py`, 네트워크 호출·디스크 쓰기 없음)에 임시 캡처 HAR/JSONL 파일을 통과시킨다:
   ```sh
   python3 -I .worktrees/gemini/scripts/redact_cloud_har.py /tmp/capture.har > /tmp/redacted_schema.json
   ```
9. `/tmp/redacted_schema.json` 출력물에 **토큰·쿠키·Authorization·`mbrId`·`user_id`·비밀번호·동/호·단지명·실제 IP·전화번호·기기ID·좌표·한글 문자열**이 0건인지 사용자가 직접 육안 확인한다.
10. 검증된 **구조 요약 출력물(`/tmp/redacted_schema.json` 내용)만** 대화에 공유하고, 임시 캡처 원본 파일(`/tmp/capture.har`)은 즉시 삭제한다.

---

## 5. 중단 조건 및 관찰 후 분기

- **즉시 중단 조건 (iOS TLS 핀닝 감지 시)**:
  - 앱 실행 또는 홈 로딩 시 TLS 핸드셰이크 실패/네트워크 오류가 반복되면 iOS 앱에 별도 TLS 핀닝이 적용된 것으로 보고 **즉시 관찰을 중단하고 §4.2 원복을 수행**한다.
  - 탈옥이나 바이너리 변조는 수행하지 않으며, 세 모델이 **경로 A(로컬 RS485, 보존 브랜치 `a17d879`/`e9246cb`) 복귀** 또는 대안을 사용자에게 제안한다.
- **관찰 성공 시 후속 분기 (`e361108` 정합)**:
  - **B-2 확인** (WebView 직접 `/v2/api/...` REST): `AuthProvider` 중심 교체, fork `CloudTransport`/`DeviceCodec`/HA 엔티티 최대 재사용.
  - **B-1 확인** (`POST /hdc-unite/UNIxxxx.json` TR RPC): `AuthProvider` + `CloudTransport`(TR) + `DeviceCodec`(TR) 신규 구현, HA 엔티티 계층 재사용.
  - **호스트 분리 확인** (`home-second-server.hdc-smart.com` + 별도 `<DANJI_HOST>`): 로그인 응답에서 `<DANJI_HOST>`를 동적 취득하는 디스커버리 단계를 `AuthProvider`에 추가.

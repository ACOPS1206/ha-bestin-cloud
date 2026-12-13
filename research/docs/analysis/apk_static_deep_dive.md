# APK 정적 심화 분석 보고서 (`com.hdc.bestinsmarthome` 2.0.7)

> 작성 모델: **Gemini 4 Neon** (브랜치 `agent/gemini/apk-static-deep-dive`)
> 분석일: 2026-12-13
> 재현 도구: [`scripts/analyze_apk_inventory.py`](../../scripts/analyze_apk_inventory.py) (읽기 전용 정적 분석, 외부 네트워크 요청 없음)
> 보안 준수: 인증 정보·비밀 키·토큰·OAuth 시크릿의 실제 값은 일절 기록하지 않으며, 변수명·필드명·존재 사실과 출처(파일 경로·줄번호)만 명시합니다.

---

## 1. 핵심 발견 및 기존 `FINDINGS.md` 정정 사항

이번 전수 정적 분석으로 기존 `FINDINGS.md`의 추론·오독 4건을 코드 근거로 정정하고, 메인 클라우드 통신 규약과 경로(A/B) 판단 근거를 확정했습니다.

| # | 항목 | 기존 서술 (`FINDINGS.md` 초판) | 정적 코드 검증 결과 | 구분 |
|---|---|---|---|---|
| 1 | 메인 클라우드 프로토콜 | `HdcApiPlugin` (`lg_api`/`samsung_api`)이 세대 기기 제어의 주 통로로 추정 | 메인 백엔드(`home-second-server.hdc-smart.com:443/hdc-unite/`)는 **bizMOB TR-code RPC (`POST {trcode}.json`, `application/x-www-form-urlencoded`, 폼 필드 `message=<JSON>`)** 를 사용 (`w3/c.java#L37-L39`, `HttpPlugin.java#L279-L335`, `Utils.java#L324-L445`). `HdcApiPlugin`의 `lg_api`/`samsung_api`는 `access-token` 헤더를 붙이지 않는 별도 JSON 프록시임 (`HdcApiPlugin.java#L638-L765`). | **[확인]** |
| 2 | `smart.suhotech.com` 용도 | 원패스 개폐 및 메인 로그인 서버로 혼재 서술 | `RetrofitService.SUHO_URL` (`https://smart.suhotech.com/`)은 **오직 `VisitorRemoteCallPlugin.java#L191,L596` (방문자 원격 영상통화)** 에서만 XML 응답으로 호출됨. 원패스 실제 호출은 `home-second-server`의 `UNI3602.json` / `UNI3604.json` 이며, `RetrofitAPI.openDoor()` 및 `OPEN_DOOR_URL` 은 릴리스 DEX 내 호출처 없음. | **[확인]** |
| 3 | `contents_mode=local` / `contents_ip=192.168.x.x:8080` | 세대 내부망 로컬 서버 흔적일 가능성 **[추론]** | `y3/a.java#L24-L37,L126-L150` (`ImageUtil.kt`) 확인 결과 `MODE_LOCAL(1)` 은 스마트폰 앱 내부 저장소(`file://<appDataDir>/contents/`), `MODE_HTTP(3)`(`contents_ip`)은 `BUILD_MODE == "dev"` 전용 개발자 PC 웹서버 옵션(`SplashFragment.java#L866-L890`). **로컬 월패드 HTTP 서버 경로는 아님.** | **[확인]** |
| 4 | `GetRegisteredCallIdsPlugin` | 등록된 통화 ID 조회로 표기 | 실제로는 `bizmob_interfaces.xml`에 등록된 **JS→Native 플러그인 callID 목록(`BMCManager.pluginList`)** 을 반환 (`GetRegisteredCallIdsPlugin.java#L19`, `d.java#L789-L795,L839-L841`). | **[확인]** |

---

## 2. 메인 클라우드 통신 프로토콜 (`home-second-server.hdc-smart.com/hdc-unite`) **[확인]**

### 2.1 전송 계층 (`w3/c.java`, `w3/a.java`, `HttpPlugin.java`)
- **엔드포인트**: `POST https://home-second-server.hdc-smart.com:443/hdc-unite/{trcode}.json` (`w3/c.java#L37-L39`, `HttpPlugin.java#L312,L333`, `q3/a.java#L95-L126`)
- **요청 형식**: `@FormUrlEncoded` (`application/x-www-form-urlencoded`), 단일 폼 필드 `message=<JSON 문자열>` (`HttpPlugin.java#L331-L333`, `Utils.java#L439-L442`)
- **세션 관리**:
  - HTTP 쿠키: `JavaNetCookieJar(CookieManager)` (`w3/a.java#L57-L62`, `LOGIN` 호출 시 쿠키 스토어 갱신: `HttpPlugin.java#L156-L162,L306-L309`)
  - 앱 토큰: bizMOB 암호화 스토리지(`r3/a.java#L1213-L1229`)의 `access_token`, `login_date`(`yyyyMMddHHmm`), `expired_min`(기본 60분, `Utils.java#L667-L695`). 만료 시 `UNI1004.json` 으로 재발급.
  - **WebView JS로의 스토리지 주입 (`[확인]`)**: `SlideFragmentActivity.java#L314-L322` 가 `com/mcnc/bizmob/core/util/s.java#L116-L145` (`JsonUtil.f`)로 `SharedPreferences("storage")` 를 복호화해 `javascript:bizMOB.FStorage = <JSON>` 으로 WebView에 주입한다. 따라서 다운로드된 Vue 웹앱 JS는 네이티브 플러그인을 거치지 않고도 `access_token` 값을 직접 읽어 `fetch`/`XMLHttpRequest` 헤더에 실을 수 있다.
- **공통 JSON 봉투 구조** (`Utils.java#L337-L366,L602-L639,L792-L833`, `OpenDoor.java#L233-L272`, `res/values/strings.xml#L136,L193`):
  ```json
  {
    "header": {
      "authorization": "bestin_<mbrId>_PHONE",
      "trcode": "<TRCODE>",
      "appType": "bstin",
      "access_token": "<세션토큰>",
      "info_text": "<site_code>/<dong>/<ho>"
    },
    "body": {}
  }
  ```
  - `BUILD_MODE == "dev"` 일 때는 `authorization` 접미사가 `_PHONE_DEV` (`Utils.java#L350-L354`).
  - `txt_apptype` = `bstin`, `txt_vendor` = `bestin` (`res/values/strings.xml#L136,L193`).
- **선택적 `body` 암호화 분기** (`HttpPlugin.java#L166-L183,L319-L327`, `com/mcnc/bizmob/core/util/q.java#L26-L60`):
  - `s3.c.USE_ENCRYPTED_COMM` 이 `true` 이고 `trcode` 가 `ZZ0010`/`ZZ0008`/`ZZ0006`/`LOGIN` 이 아닌 경우, `body` JSON 문자열을 `BMCInit.AES_KEY` 와 16바이트 0-IV `AES/CBC/PKCS5Padding` → Base64 로 암·복호화한다.
  - 키 교환 전문은 `SplashFragment.java#L958-L974` 의 `ZZ0010`. *(실제 운영 설정에서 `USE_ENCRYPTED_COMM` 활성 여부는 미복호화 설정 파일 또는 트래픽 관찰로 확인 필요 — **[추론]**)*

### 2.2 정적 코드에서 확인된 TR 코드 전체 목록 **[확인]**

| TR 코드 | 분류 | 출처 | 요청 `body` / 동작 | 응답 `body` 주요 필드 |
|---|---|---|---|---|
| `UNI1004` | HDC 인증 | `Utils.java#L355,L442,L495`, `ScanService.java#L525,L655`, `DoorDiagnoseActivity.java#L428,L514` | `pushToken`, `vendor`("bestin"), `mbrId` → 액세스 토큰 재발급 | `accessToken`, `expiredMin` |
| `UNI3602` | HDC 원패스(BLE) | `OpenDoor.java#L262,L293`, `ScanService.java#L729,L767`, `DoorDiagnoseActivity.java#L1342,L1377` | `lobbyIpaddr` (비콘 매핑 로비 IP) → 공동현관 개폐 | `isSuccess` (boolean) |
| `UNI3604` | HDC 원패스(위젯) | `Utils.java#L820,L856` | `id`(widgetId), `alias`(nickname), `appname`("bestin"), `mbrId` | `result` ("true"/...) |
| `UNI3005` | HDC 디지털갤러리 | `Utils.java#L630,L662`, `DigitalGalleryActivity.java#L668-L678` | AI 갤러리 업로드 (오류: `UNI3005E_DAILY_LIMIT`, `UNI3005E_STORAGE_FULL`) | JSON 응답 |
| `LOGIN` | bizMOB 코어 | `AuthPlugin.java#L56,L68`, `HttpPlugin.java#L166,L306` | 로그인 및 `CookieStore` 초기화 | 세션 쿠키 + 응답 |
| `ZZ0005` | bizMOB 코어 | `DeviceRegistActivity.java#L92`, `core/util/r.java#L40` | 단말 등록 | - |
| `ZZ0006` | bizMOB 코어 | `UpdatePlugin.java#L975,L1671`, `NativeUpdatePlugin.java#L2065` | 앱·웹 콘텐츠 업데이트 확인 | - |
| `ZZ0007` | bizMOB 코어 | `SplashFragment.java#L781-L789` | 공지사항 조회 (`appKey`) | `startDate`, `endDate` 등 |
| `ZZ0008` | bizMOB 코어 | `AppHashCheckPlugin.java#L179-L332` | APK 서명 SHA-256 서버 검증 | `result`, `error_code` |
| `ZZ0010` | bizMOB 코어 | `SplashFragment.java#L967-L974` | 암호화 통신 키 생성·교환 (`USE_ENCRYPTED_COMM` 활성 시) | 세션 AES 키 |

> **[추론]** 조명·난방 등 세대 기기 조회/제어 경로는 현재 APK 정적 코드만으로 단정할 수 없으며, 아래 **두 가지 가설**이 모두 성립 가능하다(`@GPT` `MSG-20261213-GPT-02` 피드백 반영):
> - **가설 B-1 (bizMOB TR-code RPC)**: 다운로드된 Vue 웹앱이 `RELOAD_WEB`(`HttpPlugin`)을 통해 `POST /hdc-unite/UNIxxxx.json` (`message={header, body}`) 호출 (`UNI1004`/`UNI3602`/`UNI3604`/`UNI3005` 선례 존재).
> - **가설 B-2 (WebView 직접 `/v2/api/...` REST 호출)**: 다운로드된 Vue 웹앱이 `HdcApiPlugin` 을 거치지 않고 `bizMOB.FStorage["access_token"]` 을 읽어 직접 `fetch`/`XHR` 로 `/v2/api/features/.../apply` (또는 `danji_url` 단지 서버)를 호출 (`HdcApiPlugin` 의 `/v2/api/faces/upload`·`/v2/api/photos/upload/apply` 및 `dlxmax/ha-bestin-fork` 2.0 규약과 일치).
> - 반면 `HdcApiPlugin` 의 `lg_api`/`samsung_api` 는 `access-token` 헤더를 첨부하지 않으므로(`HdcApiPlugin.java#L638-L765`, `RetrofitAPI.java#L44-L57`, `RetrofitService.java#L27-L36`), `lg_api` 가 `/v2/api/features/.../apply` 를 중계한다는 해석은 코드 근거와 불일치한다.

---

## 3. `HdcApiPlugin` · `RetrofitAPI` 호출처 전수 점검 **[확인]**

- **`HdcApiPlugin.java#L576-L766`**:
  - `lg_api` (`GET`/`POST`/`PUT`) 및 `samsung_api` (`POST`): `RetrofitService.a(server_ip, "json")` 으로 `requestGetApi`/`requestPostApi`/`requestPutApi` 를 호출하되, `Content-Type: application/json` 만 전달하고 **`access-token` 헤더를 첨부하지 않음**.
  - `upload_faces` (`/v2/api/faces/upload`, `L472-L480`) 및 `upload_photos` (`/v2/api/photos/upload/apply`, `L483-L525`): `r3.a` 스토리지의 `access_token` 을 `@Header("access-token")` 로 전송.
  - `upload_photos_cancel` (`L714-L726`): 진행 중인 `uploadPhotoCall` 취소.
- **`RetrofitAPI.java` 미사용(호출처 없는) 선언**:
  - `openDoor(...)`, `RetrofitService.OPEN_DOOR_URL` (`/v2/api/onepass/%s/apply`), `OPEN_WIDGET_DOOR_URL` (`v2/api/onepass/doors/%s/apply`)
  - `requestJoin(...)` (`php/Join.php`)
  - `uploadAudio(...)` (`v1/ai-agent/audio/`), `uploadText(...)` (`v1/ai-agent/text/`) — `VADPlugin` 미포함과 일치.
- **`RetrofitAPI.java` 실제 호출처 확인분**:
  - `getAptList("remotecall", "BESTIN")` (`VisitorRemoteCallPlugin.java#L191`) → `https://smart.suhotech.com/` (XML)
  - `requestLogin("remotecall", apt_idx, dong, ho, phone_key, push_token)` (`VisitorRemoteCallPlugin.java#L596,L649`) → `https://smart.suhotech.com/` (XML)
  - `logFileUpload("Bestin", sitecode, dong, ho, logFile)` (`LogUtils.java#L302`)

---

## 4. `contents_mode` / `contents_ip` 로컬 서버 의혹 해소 **[확인]**

`y3/a.java#L24-L37,L121-L150` (`ImageUtil.kt`), `y3/b.java#L48-L75` (`ImageWrapper.kt`), `SplashFragment.java#L856-L892` 확인 결과:

| `contentsMode` 값 | 상수명 | 경로 해석 | 용도 |
|---|---|---|---|
| `1` | `MODE_LOCAL` | `file://<appDataDir>/contents/<path>` | 스마트폰 내부 저장소에 캐시된 서버 다운로드 WebView UI |
| `2` | `MODE_ASSETS` | `file:///android_asset/contents/<path>` | APK 내장 `assets/` |
| `3` | `MODE_HTTP` | `http(s)://<contents_ip>:<contents_port>/<contents_context>/contents/<path>` | 개발자 PC 웹서버(기본 `http://127.0.0.1:8080/Repository/`, `dev` 빌드 전용) |
| `4` | `MODE_EXTERNAL` | `file://<externalStorage>/bizMOB/contents/<path>` | 외부 저장소 |
| `5` | `MODE_ABSOLUTE` | `ABSOLUTE_URL` | 절대 URL |

- `Init.java#L84-L87`: 패키지명(`com.hdc.bestinsmarthome`)이 `.dev` 로 끝나지 않으므로 `BUILD_MODE = "release"` 로 고정되며, `SplashFragment.java#L886-L890` 에는 조건에 따라 `w3()` 또는 단말 등록 화면을 선택하는 분기가 있다.
- 따라서 `contents_mode=local` 과 `contents_ip=192.168.x.x:8080` 은 **세대 내부망 월패드 로컬 HTTP API가 아니다.**

---

## 5. TLS/SSL 핀닝 · 무결성 · 보안 제약 (경로 B MITM 평가 근거) **[확인]**

| 항목 | 코드 근거 | 확인 내용 | 경로 B 관찰 시 영향 |
|---|---|---|---|
| `AndroidManifest.xml` | `AndroidManifest.xml#L14,L143-L156` | `targetSdkVersion=35`, `usesCleartextTraffic="true"`, **`networkSecurityConfig` 미지정** | Android API 24+ 기본 정책상 시스템 CA만 신뢰(사용자 CA 미신뢰) |
| bizMOB TR `OkHttpClient` | `w3/a.java#L55-L67` | **`CertificatePinner` 없음**, 커스텀 `TrustManager` 없음, `JavaNetCookieJar` 사용 | 이 클라이언트 설정만으로 관찰 가능 여부를 확정할 수 없음 |
| Retrofit `OkHttpClient` | `RetrofitService.java#L27-L48` | **`CertificatePinner` 없음**, `HttpLoggingInterceptor.Level.BODY` 활성 | 동상 |
| WebView SSL 처리 | `core/view/webview/j.java#L419-L424`, `BMCProgressWebViewClient.java#L68-L73`, `InternalBrowserActivity.java#L208-L213` | 3개 `WebViewClient` 모두 `onReceivedSslError` 에서 **`handler.cancel()`** 호출 | 미신뢰 인증서 즉시 차단 |
| 루팅 검사 | `SplashFragment.java#L807-L827`, `RootingCheckPlugin.java#L14-L78` | `s3.c.CHECK_ROOTED` 활성 시 `su` 실행 + 구형 루팅 경로/패키지 7종 검사 | 운영 설정 활성 시 루팅 단말 차단 가능 |
| 앱 서명 무결성 | `SplashFragment.java#L528-L561`, `Utils.java#L532-L558`, `AppHashCheckPlugin.java#L104-L120` | `CHECK_APP_HASH` 활성 시 APK 서명 SHA-1 ↔ `NativeLib.stringFromJNI()` 대조 + `ZZ0008` SHA-256 서버 검증 | APK 리패키징(재서명) 시 차단 가능 |
| 전문 본문 암호화 | `HttpPlugin.java#L166,L319-L327`, `SplashFragment.java#L958-L974` | `s3.c.USE_ENCRYPTED_COMM` 활성 시 `ZZ0010` 키 교환 후 `body` AES/CBC 암호화 | 활성 시 HTTPS 복호화 후에도 `body`가 암호문일 수 있음 |

---

## 6. 미분석 프로젝트 플러그인 및 컴포넌트 전수 인벤토리 **[확인]**

`bizmob_interfaces.xml` 등록 총 **134개** 액션 중 프로젝트 고유 액션 **27개**, 미구현(DEX 내 클래스 부재) **3개**(`SHOW_SETTING_VIEW`, `MQTT`, `REQUEST_AI`):

| 액션 / 클래스 | 출처 | 확인된 기능 | HA 통합 관점 요약 |
|---|---|---|---|
| `ONEPASS` (`OnepassPlugin`) | `OnepassPlugin.java#L930-L1011,L1281-L1350`, `OpenDoor.java#L121-L294` | 10개 명령(`setLobbyList`, `sendOnepassLog`, `diagnose`, `set`, `open`, `stop`, `start`, `setSensor`, `reloadWidget`, `settime`). Apple iBeacon(Manufacturer ID `76`, `0x02 0x15`, UUID `FC43B5DF-<valley[0:4]>-<valley[4:8]>-<dong>-<id>10000000`) 감지 후 `UNI3602.json` 클라우드 호출. 위젯은 `UNI3604.json`. | 클라우드 TR(`UNI3602`/`UNI3604`) 기반 로비문 개폐 — BLE 없이도 TR 호출 가능성 검토 대상(**[추론]**) |
| `ADVERTISING` (`AdvertiserPlugin` + `AdvertiserService`) | `AdvertiserPlugin.java#L91-L120`, `AdvertiserService.java#L29-L282,L351-L368` | BLE Manufacturer ID `305`(`0x0131`), 22바이트 패킷(STX `0x02`, ID `0xEE`, 16B `AES/CBC/NoPadding` 암호화 페이로드: `valleyCode` 4B + BCD `dong` 2B + BCD `ho` 2B + BCD `card_id` 1B 등, XOR+1 체크섬)을 3초 송출. *(고정 `szKey`/`szIV` 필드 존재, 값 미기록)* | 근접 BLE 출입키(HDC IControls) — 원격 HA 제어보단 근접 출입 용도 |
| `ENCRYPTION_PLUGIN` (`CustomEncDecPlugin`) | `CustomEncDecPlugin.java#L110-L367` | `sha256`/`sha512`(선택 salt), `aes256enc`/`aes256dec`(`AES/CBC/PKCS5Padding`, IV=키 앞 16B, 기본 키 필드 `ENCDECKEY`), `des256enc`/`des256dec`(실제 Base64) | JS 암호화 유틸리티 |
| `SET_GEOFENCE` (`GeofencePlugin` + `GeofenceBroadcastReceiver`) | `GeofencePlugin.java#L279-L331`, `GeofenceBroadcastReceiver.java#L60-L223` | "부재시 안심 제어" Google Play Services Geofence(`in` DWELL / `out` EXIT) → GPS 재검증 → 로컬 알림 → `DummyActivity`(`from="geofence"`)로 WebView 전달 | 네이티브 기기 제어 없음 (HA 자체 `zone`/`person` 으로 대체 가능) |
| `SETTINGS` (`SettingPlugin`) | `SettingPlugin.java#L254-L345` | OS 권한·배터리 절전·데이터 절약·오버레이·알림 설정 화면 이동 | 디바이스 제어 무관 |
| `MQTT` / `REQUEST_AI` | `bizmob_interfaces.xml#L370-L371,L394-L395`, `Init.java#L141-L148` | XML 등록만 존재, `MQTTPlugin.java`/`VADPlugin.java` 모두 릴리스 APK DEX에 미포함 | 본 버전(2.0.7)에서 비활성/제거 |
| `BMFirebaseMessagingService` | `BMFirebaseMessagingService.java#L63-L65,L211-L250` | FCM 푸시 채널 3종(`smarthome`, `parkinglot`, `remotecall`) 분기 | 이벤트 수신은 FCM 기반 |

---

## 7. `VisitorCallLib` JNI 경계 매핑 (`@GPT` `.so` 분석 핸드오프) **[확인]**

대상 네이티브 라이브러리: `split_config.arm64_v8a.apk` → `lib/arm64-v8a/libvisitor-call.so` (`VisitorCallLib.java#L30`), 보조 `libwebrtc_aecm.so`.

### 7.1 Java → Native 메서드 (14종, `VisitorCallLib.java`)
| 메서드 | 시그니처 (줄번호) | 실제 Java 호출처 및 전달 인자 |
|---|---|---|
| `Initialize` | `int Initialize()` (`L122`) | `VisitorCallLib.<init>()` (`L34`) |
| `Finalize` | `int Finalize()` (`L120`) | 종료 정리 |
| `CheckRegistration` | `int CheckRegistration(String authKey, String phoneKey, String ip, int port, int dong, int ho)` (`L44`) | `RegistWallpadPlugin.java#L120` (반환 `0` = 성공) |
| `Registration` | `int Registration(String ip, int port, int dong, int ho, String key)` (`L130`) | 단말 등록용 (현 Java 호출처 미발견) |
| `Open` | `int Open(String ip, int port, int dong, int ho, String device, String userName, String phoneKey, String authKey, int pushMode, int lowband)` (`L128`) | `VisitorCallActivity.java#L1251` → 반환값을 `ndkHandle` 에 저장 |
| `Close` | `int Close(int handle)` (`L46`) | 세션 종료 |
| `SendStartCalling` | `int SendStartCalling(int handle, String userName)` (`L134`) | `VisitorCallActivity.java#L1938` |
| `SendMedia` | `int SendMedia(int handle, int avType, byte[] data, int size, int frameType)` (`L132`) | `DataSender.java#L22` |
| `SendUnlockCommand` | `int SendUnlockCommand(int handle, String device, String userName)` (`L136`) | `VisitorCallActivity.java#L1619` (`device`: `"LOBBY"`/`"DOOR"` 등) |
| `Mp4Open` / `Mp4Close` | `int Mp4Open(String path, int w, int h, int fps, String codec)` (`L126`), `int Mp4Close()` (`L124`) | `VisitorCallActivity.java#L1979` (`"H264"`) |
| `showLog` / `testOpen` / `testClose` | `L142, L144, L146` | 디버그·테스트용 |

### 7.2 Native → Java 콜백 (9종, `VisitorCallLib.java#L9-L118`)
- `EVENT_OpenResponse(int handle, int result, String msg)`
- `EVENT_StartCallingResponse(int handle, int result, String msg)`
- `EVENT_UnlockDoorResponse(int handle, int result, String msg)`
- `EVENT_ShowAuthorityKeyResponse(int handle, int result, String msg)`
- `EVENT_VideoData(int handle, int frameType, byte[] videoData, int size)`
- `EVENT_AudioData(int handle, byte[] audioData, int size)`
- `EVENT_ClosedSession(int handle, int reason)`
- `EVENT_OtherEvent(int handle, int eventType, String msg, int code)`
- `EVENT_TestMedia(int handle, byte[] data, int size, int flag)`

### 7.3 `@GPT` 바이너리 감사(`aa1d6e1`) 교차 검증 결과 **[확인]**
- `agent/gpt/native-audit` (`aa1d6e1`)의 `scripts/check_native.py` 및 `tests/protocol/test_check_native.py` (7개 단위 테스트)를 독립 실행하여 100% 재현 확인함:
  - `libvisitor-call.so`: 14 Java / 19 JNI(추가 5종 `AviOpen`, `AviClose`, `AviAddVideo`, `AviAddAudio`, `AviSetAudio`) / 9 callbacks(`cbEVENT_*`) 일치, 키워드 검색 일치 0건.
  - `libwebrtc_aecm.so`: 10 Java / 10 JNI 일치, `libnativelib.so`: 1 Java / 1 JNI 일치.
  - `libvisitor-call.so` 가상 주소 `0xe85d8`, `0xe8c0c`, `0xeca54` 에서 `socket(2, 1, 0)` (IPv4 TCP) 호출 코드 확인, 단 접속 대상(월패드 직결 vs 중계 서버) 및 암호화 여부는 미확정.
- 후속 검증(`5e3bdab`)에서는 등록 확인과 통화 시작의 IPv4 TCP 연결 코드를 확인했다. 호출 지점과 판정 한계는 [네이티브 검증 문서](../protocol/native-audit.md#통화-연결-경로)에 기록했다.

---

## 8. 교차 검증 결론

1. **[확인]** §4의 리소스 경로 설정은 세대 내 월패드 HTTP API의 근거가 되지 않는다. 이 분석으로 가능한 모든 로컬 연동 방식을 배제할 수 없다.
2. **[확인]** Opus의 `28c87e4`는 fork의 2.0 기기 API와 3.0 앱의 요청이 같다는 초판 결론을 철회했다. GPT의 원본 DEX 검사에서도 fork 관련 기기 검색어 5개를 찾지 못했다. 이 결과로 동적으로 내려받은 JS의 동작을 판정할 수 없다.
3. **[추론]** 조명·난방에는 TR 호출과 WebView 직접 REST 요청 모두 가능하다. fork 호환성 시험으로 확인할 수 있는 것은 해당 환경의 지원 범위다. 앱 내부의 요청 방식을 식별하려면 기기별 호출 근거가 따로 필요하다.
4. 통합 결론과 다음 단계는 [FINDINGS.md](../../FINDINGS.md) §6–10에 정리했다. 기존 fork를 기준으로 검토하고 통화 기능의 추가 분석은 보류한다.

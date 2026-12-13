# 베스틴스마트홈3.0 리버스 엔지니어링 분석

> 대상: `베스틴스마트홈3.0_2.0.7.apks` (`com.hdc.bestinsmarthome`, versionName 2.0.7 / versionCode 38)
> 목적: 본인 세대 월패드를 자가 소유 Home Assistant 서버에 연동하기 위한 통합 구성 요소 설계
> 분석일: 2026-12-13 (2차 정적 심화 분석 반영 — 상세 근거: [`docs/analysis/apk_static_deep_dive.md`](./docs/analysis/apk_static_deep_dive.md))
> 도구: `jadx 1.5.7`, `unzip`, `strings`, `openssl`, `objdump`, `scripts/analyze_apk_inventory.py`, `scripts/check_native.py`
>
> **주의**
> - 이 문서에는 인증 정보·비밀 키·토큰 값을 기록하지 않습니다. (존재 사실과 변수명/필드명만 기록)
> - 실제 서버 요청은 한 건도 실행하지 않았습니다. 이하 "API 동작" 서술은 코드 정적 분석에 기반한 것입니다.
> - 각 항목은 **[확인]** (코드/리소스에서 직접 확인) 과 **[추론]** (정황 기반 추정) 으로 구분합니다.

---

## 0. 분석 범위와 핵심 결론

**[확인]** 이 앱은 **WebView 기반 하이브리드 앱**이다. 화면과 제어 UI는 원격 서버(`home-second-server.hdc-smart.com/hdc-unite`)에서 내려받아 스마트폰 내부 저장소(`MODE_LOCAL=1`)에 캐시한 웹 콘텐츠로 구성되고, 네이티브 코드는 ① **bizMOB TR-code RPC 중계(`HttpPlugin`, `POST {trcode}.json`)** ② **방문자 원격 영상통화(인터폰, 수호테크 + JNI)** ③ **원패스(BLE iBeacon 스캔 + `UNI3602`/`UNI3604` 클라우드 호출, BLE 광고 출입키)** ④ **범용/파트너 REST 중계(`HdcApiPlugin`)** 및 OS 브리지를 제공한다.

**[확인]** 검토한 Java 선언과 ARM64 라이브러리의 JNI 내보내기에서 조명·난방 전용 인터페이스를 식별하지 못했다(§4.1). **[추론]** 원격 웹 콘텐츠가 제어 요청을 구성할 가능성이 있다. APK 전체에서 관련 로직의 부재나 실제 요청 경로까지 증명한 것은 아니다.

**[추론]** HA 연동 후보는 로컬 RS485와 클라우드다. 조명·난방에 실제로 쓰이는 요청 방식은 미확정이다(§6).

---

## 1. 전체 아키텍처

### 1.1 패키지 구성 (SAI `.apks` 번들) **[확인]**

| 파일 | 크기 | 내용 |
|---|---|---|
| `base.apk` | 16.8 MB | 앱 본체 (`classes.dex`, `classes2.dex`), 리소스, 웹 에셋 |
| `split_config.arm64_v8a.apk` | 2.3 MB | 네이티브 `.so` 3종 |
| `split_config.ko.apk` | 29 KB | 한국어 리소스 |
| `split_config.xxhdpi.apk` | 172 KB | 고밀도 이미지 |

minSdk 26 / targetSdk 35.

### 1.2 레이어 **[확인]**

```
┌──────────────────────────────────────────────────────────────┐
│  WebView UI (서버에서 다운로드한 Vue/JS 콘텐츠)                  │
│  app_key=HDIANP04, 프레임워크 app_key 주석: VUE Version=BM40ANP2 │
│      │  window.BMCManager.execPluginWithJSB(request)  (JS→Native)│
├──────┼───────────────────────────────────────────────────────┤
│  bizMOB 하이브리드 프레임워크 (com.mcnc.bizmob.*)               │
│   - BMCManager : JS 브리지 (@JavascriptInterface)              │
│   - 플러그인 디스패처 : bizmob_interfaces.xml (액션명→클래스)   │
├──────────────────────────────────────────────────────────────┤
│  프로젝트 플러그인 (com.mcnc.bizmob.plugin.project.*)          │
│   HdcApiPlugin / OnepassPlugin / RegistWallpadPlugin /        │
│   VisitorRemoteCallPlugin / Login{Kakao,Naver,Google} ...     │
├──────────────────────────────────────────────────────────────┤
│  HDC 네이티브 (com.hdc.visitorcall.*)  +  JNI                  │
│   VisitorCallLib ↔ libvisitor-call.so / libwebrtc_aecm.so     │
└──────────────────────────────────────────────────────────────┘
```

### 1.3 백엔드 / 외부 종단점 **[확인]**

| 호스트 | 용도 | 출처 |
|---|---|---|
| `home-second-server.hdc-smart.com` (443, context `hdc-unite`, SSL) | **운영(release) 메인 서버** — WebView 콘텐츠 업데이트, bizMOB TR-code RPC(`POST {trcode}.json`: 로그인 `UNI1004`, 원패스 `UNI3602`/`UNI3604`, 디지털갤러리 `UNI3005` 등) | `bizmob_settings.xml`, `w3/c.java#L37-L39`, `Utils.java#L418-L445`, `OpenDoor.java#L273-L294` |
| `home-biz-server-dev.hdc-smart.com` (443, context `hdc-unite2`) | 개발(dev) 서버 | `bizmob_settings.xml` |
| `https://smart.suhotech.com/` | 방문자 통화용 단지 조회 및 로그인(XML) | `RetrofitService.java:22`, `VisitorRemoteCallPlugin.java:191,596,649` |
| `https://hdc-smarthome.firebaseio.com` | Firebase (푸시/분석/크래시) | `strings.xml` |
| AI 음성 및 텍스트 업로드 | 인터페이스 선언 확인. 호출 여부 미확정 | `RetrofitAPI.java:59–73` |

> **[확인]** `y3/a.java:27–28,122–137`에서 로컬 모드는 상대 경로를 파일 URL로 변환한다. `SplashFragment.java:866–890`에는 개발 빌드의 리소스 주소 설정 분기가 있다. 이 설정만으로 세대 내 HTTP 제어 서버의 존재나 부재를 입증할 수 없다.

### 1.4 네이티브 라이브러리 **[확인]**

| 라이브러리 | Java native 선언 / JNI 내보내기 | 근거 (`decompiled/sources/com/` 기준) |
|---|---:|---|
| `libvisitor-call.so` | 14 / 19 | `hdc/visitorcall/VisitorCallLib.java:29–46,120–146`, §4.1 |
| `libwebrtc_aecm.so` | 10 / 10 | `android/webrtc/audio/MobileAEC.java:54,80–98,117–156`의 AECM 및 NS 오디오 처리 |
| `libnativelib.so` | 1 / 1 | `mcnc/nativelib/NativeLib.java:6–9`, `mcnc/bizmob/util/Utils.java:538–553`의 앱 서명 비교 |

`split_config.arm64_v8a.apk` 내 세 ELF의 `Java_*` 동적 함수 이름 기준이다. [빌드 식별 해시와 재현 절차](docs/protocol/native-audit.md)를 참조한다.

---

## 2. WebView ↔ 네이티브 플러그인 인터페이스

### 2.1 JS → Native 호출 규약 **[확인]**

- 브리지 객체: `BMCManager` ( `com.mcnc.bizmob.core.manager.d`, `addJavascriptInterface(..., "BMCManager")` )
- 진입점: `@JavascriptInterface public void execPluginWithJSB(String request)`
- `request`는 JSON 문자열이며 다음 키를 가진다 **[확인]** (`execPluginWithJSB` 파싱 코드 기준):

```json
{
  "id": "<ACTION_NAME>",          // bizmob_interfaces.xml 의 key (예: "HDC_API")
  "service_name": "<옵션>",
  "service_info": { ... },         // 콜백 상관관계용 메타
  "param": { ... }                 // 플러그인별 실제 파라미터
}
```

- 디스패치: `interfaces = bizmob_interfaces.xml` 의 `key(액션명) → value(플러그인 FQCN)` 해시맵으로 해당 `BMCPlugin` 인스턴스를 찾아 실행.
- 각 플러그인은 `BMCPlugin.b(JSONObject)` 에서 `param`을 읽고, 결과를 `m(boolean success, JSONObject result, String msg)` 로 WebView에 콜백한다.
- `allowWifi` 설정에 따라 Wi-Fi 통신 허용 다이얼로그가 선행될 수 있음.

### 2.2 액션명 → 플러그인 매핑 (프로젝트 고유분) **[확인]**

| JS 액션 (`id`) | 네이티브 클래스 | 역할 |
|---|---|---|
| `RELOAD_WEB` | `HttpPlugin` *(core)* | **메인 클라우드 bizMOB TR-code RPC 중계** (`POST {trcode}.json`, `message=<JSON>`). 기기별 사용 여부는 §6 참조 |
| `HDC_API` | `HdcApiPlugin` | 파트너/범용 REST 프록시(`lg_api`/`samsung_api` — `access-token` 미첨부) + 얼굴·사진 업로드(`access-token` 첨부) (§3.1) |
| `HDC_DOWNLOAD` | `HdcDownloadPlugin` | `access-token` 헤더 기반 파일 다운로드 (`HdcDownloadPlugin.java#L59`) |
| `REGIST_WALLPAD` | `RegistWallpadPlugin` | 월패드 영상통화 등록 확인 (`VisitorCallLib.CheckRegistration`) (§5) |
| `VISITOR_REMOTE_CALL` | `VisitorRemoteCallPlugin` | 방문자 원격 영상통화 (`smart.suhotech.com` XML + `VisitorCallActivity`) |
| `ONEPASS` | `OnepassPlugin` | 공동현관/주차 개폐 (iBeacon 스캔 + `UNI3602`/`UNI3604` 클라우드 TR 호출, 10개 액션) |
| `ADVERTISING` | `AdvertiserPlugin` | BLE 출입키 광고 송출 (`AdvertiserService`, Manufacturer ID `305`, 22B `AES/CBC/NoPadding`) |
| `ENCRYPTION_PLUGIN` | `CustomEncDecPlugin` | JS용 `sha256`/`sha512`/`aes256enc`/`aes256dec`/`des256*`(실제 Base64) 유틸리티 |
| `SET_GEOFENCE` | `GeofencePlugin` | "부재시 안심 제어" GPS 지오펜스 (`in` DWELL / `out` EXIT → 로컬 알림 → WebView 전달) |
| `GET_REGISTERED_CALL_IDS` | `GetRegisteredCallIdsPlugin` | *(정정)* `bizmob_interfaces.xml` 등록 **JS→Native 플러그인 callID 목록** 반환 (`d.java#L839-L841`) |
| `MQTT` / `REQUEST_AI` | `MQTTPlugin` / `VADPlugin` | `bizmob_interfaces.xml` 등록만 존재, 디컴파일 결과에서 클래스 미발견 |
| `SETTINGS` / `SHARE` / `TEXT_TO_SPEECH` / `LOGIN_*` / `PUSH_*` / `CAMERA_*` | 각 Plugin | OS 설정·공유·TTS·소셜 로그인·FCM·카메라 |

> 총 134개 등록 액션 중 프로젝트 고유 27개, 디컴파일 결과에서 클래스를 찾지 못한 항목 3개(`SHOW_SETTING_VIEW`, `MQTT`, `REQUEST_AI`). 상세 근거는 `docs/analysis/apk_static_deep_dive.md` §6에 있다.

---

## 3. 클라우드 통신 프로토콜 (`HttpPlugin` TR-code & `HdcApiPlugin`)

### 3.0 메인 백엔드 bizMOB TR-code RPC (`HttpPlugin`, `w3/c.java`, `Utils.java`) **[확인]**


`w3/c.java:37–39`, `HttpPlugin.java:279–335`에서 TR 코드를 경로로 사용해 폼 필드 `message`를 POST하는 코드를 확인했다. 필드에는 헤더와 본문을 담은 JSON이 들어간다. 이 규약을 사용하는 기능은 다음과 같다.

| TR 코드 | 기능 | 호출 근거 |
|---|---|---|
| `UNI1004` | 토큰 로그인 및 갱신 | `Utils.java:355,442` |
| `UNI3005` | 디지털 갤러리 | `Utils.java:630,662` |
| `UNI3602`, `UNI3604` | 원패스 및 위젯 | `OpenDoor.java:293`, `Utils.java:856` |

`HttpPlugin.java:319–327`에는 조건부 본문 암호화 분기가 있다. 설정의 실제 활성 여부는 미확정이다. `w3/a.java:55–67` 및 `RetrofitService.java:27–48`의 클라이언트 구성에서는 별도 인증서 고정 설정을 찾지 못했다. 이 범위만으로 앱 전체의 TLS 동작을 확정할 수 없다. [설정과 플러그인별 분석](docs/analysis/apk_static_deep_dive.md)을 참조한다.

### 3.1 `HdcApiPlugin` 역할 **[확인]**

`HdcApiPlugin`(`com.mcnc.bizmob.plugin.project.HdcApiPlugin`)은 `param.type` 에 따라 분기하는 보조 HTTP 중계기다(`HdcApiPlugin.java#L576-L766`):

| `type` | 동작 | 명시적 헤더 |
|---|---|---|
| `lg_api` | `param.server_ip` + `path` + `method`(GET/POST/PUT) + `data` 호출 | 명시된 헤더는 `Content-Type` (`access-token` 미첨부) |
| `samsung_api` | `server_ip` + `path` 로 POST (`requestPostApi`) | 명시된 헤더는 `Content-Type` |
| `upload_faces` | 얼굴 인식 등록 이미지 업로드 (`/v2/api/faces/upload`) | `@Header("access-token")` 첨부 (`L477-L479`) |
| `upload_photos` / `upload_photos_cancel` | 사진 업로드(`/v2/api/photos/upload/apply`)/취소 | `@Header("access-token")` 첨부 (`L514-L517`) |

### 3.2 Retrofit API 표면 (`RetrofitAPI` 인터페이스) **[확인]**

범용 중계용:

```
@POST("{path}")  requestPostApi(path, Content-Type, @Body body) : JsonObject
@GET("{path}")   requestGetApi(path, Content-Type, @QueryMap query) : JsonObject
@PUT("{path}")   requestPutApi(path, Content-Type, @Body body) : JsonObject
```

기능별 인터페이스 선언은 다음과 같다. 선언과 호출 여부는 구분한다.

```
@GET  php/AptList.php         getAptList(service, vendor)            → 단지 목록
@GET  php/Join.php            requestJoin(service, apt, dong, ho, key, name, token, phone_type, language, phone_number, vendor, agent)
@GET  php/Login.php           requestLogin(service, apt, dong, ho, phone_number, token)
@POST {api}                   openDoor(api, @Header access-token, @Header X-UA [, @Body])  → 문 개폐
@POST /v2/api/faces/upload              얼굴 등록
@POST /v2/api/photos/upload/apply       사진 업로드
@POST v1/ai-agent/audio|text/           AI 에이전트
@POST event/applogging/upload/{vendor}/{sitecode}/{dong}/{ho}   로그 업로드
```

**[확인]** `RetrofitAPI.java:34–57`에서 로깅용 세대 식별 필드와 개폐용 헤더는 서로 다른 메서드에 선언된다. 범용 GET/POST/PUT 메서드에 명시된 헤더는 `Content-Type`이다. 조명·난방 요청의 인증 헤더와 세대 식별 방식은 미확정이다.

### 3.3 주요 엔티티(데이터 모델) **[확인]**

`com.hdc.visitorcall.*` 엔티티 (영상통화/단지 관련):

- `AptListEntity` : `index, name, area, code, site, server_ip, port` — 단지 선택/서버 접속 정보
- `ConInfo` : `ip, port, dong, ho, authKey, phoneKey, userName, device, fcmToken, pushMode, lowband` — 영상통화 연결 매개변수(접속 상대는 §4.1 참조)
- `NoticeInfoEntity`, `AppInfoEntity`, `BaseData`, `AVPacket`, `G711org`(G.711 오디오 코덱)

> **[확인]** 위 엔티티에서 조명·난방 전용 상태 모델은 식별하지 못했다.

---

## 4. 방문자 영상통화 / 원패스 (부가 확인)

### 4.1 VisitorCallLib (JNI, `libvisitor-call.so`) **[확인]**

- **[확인]** `VisitorCallLib.java:44–46,120–146`의 14개 native 선언 모두에 같은 이름의 JNI 내보내기가 있다. Java 선언과 대응하지 않는 5개는 `AviOpen`, `AviClose`, `AviAddVideo`, `AviAddAudio`, `AviSetAudio`다. `Callback`의 9개 `EVENT_*` 이름도 ELF의 `cbEVENT_*`와 일치한다(같은 파일 9–27행). 이름 대조만으로 AVI 기능의 실제 사용 여부는 알 수 없다.
- **[확인]** `libvisitor-call.so`의 가상 주소 `0xe85d8`, `0xe8c0c`, `0xeca54`에서 각각 `socket(2, 1, 0)`을 호출하는 코드가 있다. Android ARM64에서 IPv4 스트림 소켓에 해당한다. [명령과 입력 해시](docs/protocol/native-audit.md).
- **[확인]** `decompiled/sources/com/mcnc/bizmob/` 기준으로 `plugin/project/VisitorRemoteCallPlugin.java:667–689,823–824`가 입력의 `server_ip`와 `port`를 Intent에 넣는다. `view/visitorcall/VisitorCallActivity.java:1289–1290,1347–1352,1206–1211,1251`가 이를 `ConInfo`에 보관하고 `Open`에 전달한다. 필드명 근거는 `com/hdc/visitorcall/AptListEntity.java:17`이다.
- **[확인]** 등록 확인(`CheckRegistration`)과 통화 시작(`Open`이 생성하는 `ConnectThread`)에는 같은 `sockConnect`를 통해 IPv4 TCP 연결을 시도하는 코드가 있다. [호출 위치와 스레드 연결 근거](docs/protocol/native-audit.md#통화-연결-경로)를 참조한다. `SendUnlockCommand`에는 공용 송신 함수 호출이 있다. 이 사실만으로 해당 명령에 쓰인 연결을 특정할 수 없다.
- **[확인]** `RegistWallpadPlugin.java:41–55,120`은 등록 확인 대상 주소와 포트를 입력에서 읽는다. `VisitorRemoteCallPlugin.java:95–96`은 단지 정보의 주소와 포트를 결과에 넣는다. 이 값이 모든 통화에서 그대로 쓰이는지는 미확정이다.
- **[추론]** 세대 월패드 직결 여부, 중계 서버 유무, 페이로드 암호화 여부는 추가 근거가 필요하다. TCP 연결 코드만으로 평문 전송이나 조명·난방 연동 가능성을 판정할 수 없다.

### 4.2 OnepassPlugin **[확인]**

- `OnepassPlugin.java:224–235,983`과 `OpenDoor.java:121–294`에는 BLE 감지 및 원패스 처리 코드가 있다. `AdvertiserService.java:135–282,351–368`은 별도의 BLE 광고 기능을 제공한다.
- `RetrofitService.java:20–21`에는 원패스 관련 경로 상수 2개가 있다. `com/mcnc/bizmob`에서 `RetrofitAPI.openDoor`의 직접 호출은 찾지 못했다. `service/utils/OpenDoor.java:293`과 `util/Utils.java:856`에는 각각 `UNI3602`, `UNI3604` TR 호출이 있다. §1.3의 방문자 통화 주소와 원패스 경로 상수를 결합할 근거는 없다.
- 세대 저장소 `SharedPreferences("onepass")`에 `onepass_data`(code/dong/ho 등) 저장.

---

## 5. 메인 앱 인증과 방문자 통화

### 5.1 메인 앱 세션 **[확인]**

`SplashFragment.java:528–561,807–827,958–974`에 앱 서명 확인, 루팅 검사, 통신 암호화 관련 조건 분기가 있다. `w3/a.java:57–62`에서 쿠키 관리를 설정하며 `Utils.java:355,442,667–695`에는 토큰 갱신과 만료 시간 처리 코드가 있다. 이들 코드에서 조명·난방에 필요한 인증 절차를 특정할 수 없다.

### 5.2 방문자 통화 로그인과 월패드 등록 확인

아래는 기능별로 확인한 호출이다. 파일 경로는 `decompiled/sources/com/mcnc/bizmob/` 기준이다.

- **[확인]** `plugin/project/VisitorRemoteCallPlugin.java:191,649`는 단지 조회와 로그인에 모두 `remotecall`을 지정한다. 로그인 응답 처리(127–162행)는 통화 화면을 준비한다. `util/model/LoginResponse.java:18–45`에 조명·난방용 세션 토큰 필드는 확인되지 않는다.
- **[확인]** `util/RetrofitAPI.java:47–48`에 `requestJoin` 선언이 있다. `decompiled/sources`에서 `.requestJoin(` 직접 호출은 찾지 못했다. 가입과 로그인이 특정 순서로 실행된다고 단정할 근거가 부족하다.
- **[확인]** 월패드 등록 확인은 별도 플러그인에서 처리한다. `plugin/project/RegistWallpadPlugin.java:105–129`가 `VisitorCallLib.CheckRegistration`의 반환값 0을 성공으로 처리한다.

**[추론]** 일반 기기 제어에는 별도 인증 흐름이 있을 수 있다. 방문자 로그인 결과나 등록 확인을 HA 조명·난방 인증 절차로 채택할 근거는 아직 없다.

---

## 6. 조명 및 난방 관련 데이터 구조

### 6.1 확인된 사실 **[확인]**

- 세 ARM64 라이브러리에서 `scripts/check_native.py`의 16개 검색어를 UTF-8 바이트로 대조한 결과 일치는 0건이다. 검사 범위와 한계는 [재현 문서](docs/protocol/native-audit.md)에 정리했다.
- `HdcApiPlugin.java:698–708,763`에서 범용 HTTP 중계 호출을 확인했다. 같은 파일 659–693행은 경로와 메서드를 매개변수에서 읽는다. `RetrofitService.java:27–36`에서 해당 클라이언트에 명시적으로 추가하는 인터셉터는 로깅용이다.
- `decompiled/sources/com/{hdc,mcnc}`와 `decompiled/resources/assets`에서 `/v2/api/features/`, `smartlight`, `thermostat`을 대소문자 구분 없이 텍스트 검색한 결과 일치는 없었다.
- `base.apk`의 `classes.dex`와 `classes2.dex`에서 `v2/api/features/`, `smartlight`, `livinglight`, `thermostat`, `dimming`의 연속 바이트 일치는 0건이다. 양성 대조 문자열 3개를 검출했다. [검사 방법 및 한계](docs/protocol/native-audit.md#dex-문자열-대조).
- `w3/c.java:37–39`와 `com/mcnc/bizmob/core/plugin/base/HttpPlugin.java:286–303,332–335`는 입력 TR 코드로 경로를 구성하고 폼 필드에 메시지를 담는다. 두 DEX에서 발견한 `UNI`와 숫자 4자리 조합은 4종이다. `Utils.java:442,662,856` 및 `OpenDoor.java:293`에서 이 코드들의 호출을 확인했으나 조명·난방 호출 근거는 찾지 못했다.
- `com/mcnc/bizmob/bestinsmarthome/SlideFragmentActivity.java:308–322`와 `core/util/s.java:116–145`에서 저장된 설정을 WebView의 `bizMOB.FStorage`에 전달하는 코드를 확인했다. 이 코드에는 조명·난방 요청이 없다.

**[추론]** `28c9b00` §6의 TR 호출과 WebView 직접 REST 호출은 모두 후보이다. §7.2의 fork 기기 API가 3.0에서 쓰이는지, 범용 중계기를 거치는지는 미확정이다. 3.0 앱의 조명·난방 요청을 확인하려면 기기 동작과 실제 요청을 연결하는 호출부 또는 관찰 자료가 필요하다. 다운로드한 JS나 동적으로 조합한 문자열은 위 검색에서 빠질 수 있다.

### 6.2 기기 요청 경로 후보 **[추론]**

- **B-1** WebView가 `HttpPlugin`을 통해 기기별 TR 코드를 전달할 가능성이 있다. §3.0에서 확인한 네 가지 코드 중 조명·난방으로 식별된 코드는 없다.
- **B-2** WebView가 직접 REST 요청을 구성할 가능성이 있다. 설정이 전달된다는 사실만으로 실제 요청의 경로나 인증 방식을 알 수 없다.
- 두 방식의 혼용과 다른 경로도 열려 있다. 기기별 요청을 생성하는 코드나 승인된 관찰 자료가 있어야 구분할 수 있다.

---

## 7. ha-bestin-fork와 3.0 앱 비교

**[확인]** 비교 대상은 `dlxmax/ha-bestin-fork`의 `custom_components/bestin` 버전 1.5.0이다. §7.1–7.2는 Opus가 2026-12-13에 확인한 fork 코드에 근거한다(`28c87e4` §7). 표의 파일명은 해당 fork 기준이다.

### 7.1 fork가 지원하는 3가지 연결 방식 **[확인]**

| 방식 | 전송 | 대상 서버 | HA 설정 |
|---|---|---|---|
| **IPARK 스마트홈 2.0 (center)** | 클라우드/단지서버 REST | `center.hdc-smart.com` 또는 단지 서버. `/v3/auth/login`(UUID) 또는 `/v2/api/token`(ID/PW, HTTP Basic) | `v2_account.py`, `center.py` |
| **로컬 RS-485** | 시리얼/EW11 TCP | 없음(로컬 버스) | `controller.py`, `guide/rs485-protocol.md` |
| **iPark 스마트홈 앱(구형)** | 단지 중앙 PHP 서버 REST | `http://{단지IP}/webapp/data/...` (+`X-Requested-With: XMLHttpRequest` 필수) | `iparkapp.py` |

### 7.2 fork의 v2(center) 기기 제어 모델 **[확인: fork 코드]**

- **제어 공통**: `PUT {base}/v2/api/features/{device_type}/{room_id}/apply`, 헤더 `access-token`+브라우저 UA(`center.py:408`), body JSON.
- **조명(거실) `light`/`livinglight`**: `switch1`~`switch6` 개별 on/off. `{"unit":<상태 unit명>, "state":"on"|"off", "mode":""}`.
- **조명(각실 디밍) `smartlight`**: 밝기(`dimming`) + 색온도(3000–5700K). (`center.py:1031,1238`, `light.py:64-107`)
- **난방 `thermostat`**: `option`을 온도 간격으로 해석하고 `division`이 있으면 방별로 상태를 조회한다(`center.py:1302–1335`). `unit_cnt`는 구형 앱의 필드다(`iparkapp.py:1307–1315`).
- **콘센트 `outlet`**(대기전력 차단 `set`/`unset`) / **환기 `ventil`**(`low`/`mid`/`high`) / **가스 `gas`**(닫기전용) / **도어락 `doorlock`**(상태만).
- 로그인: `/v2/api/token` HTTP Basic `btoa(id:pw)` (`v2_account.py:50`) 또는 `/v3/auth/login`(UUID). 엘베 `/v2/api/elevator/{dir}`, 에너지 `/v2/api/meter/monthly/energies`, 차량 `/v2/api/cars`.

### 7.3 3.0 앱에서 확인한 범위

- **[확인]** fork 1.5.0(`885a5715eaa44f6e1216c480fab6bc75cee5d437`)의 `guide/center.md:16–19`는 3.0 API 참조 자료 부족으로 3.0을 지원하지 않는다고 명시한다. 앱 상품명 3.0, Android 패키지 버전 2.0.7, fork의 IPARK 2.0 옵션은 서로 다른 버전 표기다.
- **[확인]** fork 2.0은 상태 조회에서 HTTP 200과 `result=ok`를 검사한다. 일반 조명은 `units`, 스마트 조명은 `map`의 각 항목에 있는 `units`를 읽는다(`center.py:1213–1255`). 방별 난방은 `division`을 참조한다(§7.2).

- **[확인]** §3.0의 TR 폼 요청과 §7.2의 fork 기기 제어용 JSON 요청은 형식이 다르다. 앱에서 TR 사용을 확인한 기능에는 원패스와 갤러리가 있다.
- **[확인]** 앱 범용 중계의 명시적 헤더는 `Content-Type`이다(§3.2). 플러그인 입력에 경로와 본문이 있어도 이 사실만으로 fork의 인증 헤더나 기기별 경로를 확인할 수 없다. 방문자 통화 로그인도 구분해야 한다(§5.2).
- **[추론]** 조명·난방에서 두 구현의 호환성은 미확정이다. fork의 특정 기능이 한 세대에서 동작해도 3.0 앱이 내부적으로 같은 요청을 사용한다고 결론 내릴 수 없다.

### 7.4 연결 방식별 검증 범위

| 대상 | 코드로 확인한 내용 | 추가 확인이 필요한 내용 |
|---|---|---|
| fork 로컬 | 시리얼 또는 브리지를 통한 버스 통신 | 세대 배선, 어댑터와 프레임 호환성 |
| fork 2.0 | 센터 서버용 REST 및 기기 모델 | 대상 단지의 지원 여부와 기기별 동작 |
| 3.0 앱 | TR 호출, 범용 HTTP 중계, WebView 설정 전달 | 실제 조명·난방 요청, 호스트와 인증 방식 |

---

## 8. Home Assistant 통합 검토

### 8.1 클라우드 우선 검토 **[추론]**

- **B. 클라우드**에서는 로그인, 기기 목록 확인, 조명·난방별 상태 해석, 제어 가능 여부를 각각 판단한다. 2.0과의 호환성은 세대별 검증이 필요하다.
- **A. 로컬 RS485**는 보류한다. 로컬 버스의 채널 수나 온도 인코딩을 클라우드 응답 규칙으로 간주하지 않는다.
- 호환성이 확인된 HA 엔티티 매핑은 재사용하고 3.0에만 필요한 변경을 별도로 검토한다.

### 8.2 HA 쪽 매핑 (전제: 제어 표면 확정 후) **[추론]**

| 기기 | HA 플랫폼 | 비고 |
|---|---|---|
| 조명(on/off/밝기/색온도) | `light` | brightness/color_temp 지원 여부는 기기별 |
| 난방(온도조절기) | `climate` | 현재/설정온도, hvac on/off |
| 전동 커튼 | `cover` | 앱스토어 설명 근거(외부정보) |
| 콘센트/대기전력 | `switch` | RS485 경로에서 일반적 |
| 가스밸브 | `switch`(잠금 전용) | 보통 "잠금만" 가능 |
| 환기 | `fan` | |
| 현관문/원패스 | 미확정 | 방문자 통화와 원패스는 별개 기능(§4) |
| 방문자 영상통화 | (고난도) `camera`+이벤트 | 네이티브 바이너리 프로토콜, 재현 난도 높음 |

#### 8.2.1 월간 에너지 조회

- **[확인]** 3.0 앱 번들 `AD/js/AD0010_common.js:6–15,63–79`에서 `siteEnergyCnt`에 따라 전기·수도·가스(3종), 온수·난방 포함(5종), 탄소 포함(6종)으로 분기한다. 난방 단위는 빈 문자열이다. 마스킹된 `redacted_schema.json`의 UNI1004 응답에도 해당 필드가 숫자 문자열로 존재한다.
- **[확인]** 같은 파일 168–203행에서 UNI3301은 연도별 월간 조회에 `viewType=all`, `energyType=monthly`를 쓰고 월·일·페이지 필드는 비운다. 267–295행에서 각 검침 종류의 사용량과 평균·순위·요금 제공 여부를 구분한다. 마스킹된 UNI3301 응답에서 `energyList`의 검침 연·월과 여섯 종류의 수치 필드 구조를 대조했다. 마스킹된 값만으로 개별 사용량과 요금 단위는 확인할 수 없다.
- **[추론]** 한국 시간의 현재 검침 연·월을 월간 누적 기간으로 해석한다. 누락과 중복은 사용량 0과 구분한다. 월중 정정, 실제 검침 마감 시점 및 HA 장기 통계의 실환경 동작은 미확인이다.

### 8.3 우선순위 **[추론]**

조명·난방 상태와 HA 엔티티의 대응부터 검토한다. 현재 검사 범위에서 영상통화 라이브러리와 조명·난방 제어를 연결할 근거를 찾지 못했다. 통화와 출입 기능의 구현은 별도 검토 대상으로 둔다.

### 8.4 일반 환기 제어

- **[확인]** 3.0 앱 번들의 `common/js/uniteViewSettings.js:98`은 일반 환기(`ventil`)를 HC0050으로 연결한다. `HC/js/HC0050.js:8–9,26–40`은 고정 기능 번호 1로 UNI2003을 조회하고 첫 방의 첫 기기를 사용한다. `HC/js/HC0054.js:8–9`의 각실 환기(`multivent`)는 별도 기능이다.
- **[확인]** `HC/js/HC0050.js:101–119,151–217,245–266`에서 UNI2004는 상세 응답의 기기 이름으로 한 대를 지정한다. 전원은 `on/off`, 풍량은 `low/mid/high`다. 약풍 처리의 `law`는 분기 조건에만 쓰인다. 실제 전송값은 화면 상태의 `low`다. 모드 필드는 빈 문자열이다.
- **[추론]** 이 요청이 사용자의 세대에서도 동작하는지는 별도 확인이 필요하다. HA는 일반 환기가 한 대임을 확인한 경우로 제어를 제한한다. 전체 조회의 `normal/auto` 표시는 모드 전환 명령의 근거로 사용하지 않는다.

---

## 9. 확인된 사실 vs 추론 — 요약표

| # | 내용 | 구분 |
|---|---|---|
| 1 | 하이브리드(WebView) 셸, UI는 서버 다운로드 | 확인 |
| 2 | JS→Native 브리지 = `BMCManager.execPluginWithJSB(json)` | 확인 |
| 3 | 액션명→플러그인 매핑은 `bizmob_interfaces.xml` | 확인 |
| 4 | `HdcApiPlugin`은 server_ip/path/method/body를 JS가 주는 범용 REST 프록시 | 확인 |
| 5 | 운영 서버 `home-second-server.hdc-smart.com/hdc-unite`(443/SSL) | 확인 |
| 6 | 로깅·개폐·범용 HTTP 메서드의 명시적 필드가 다름(§3.2) | 확인 |
| 7 | 등록 확인은 `VisitorCallLib.CheckRegistration(...)` 네이티브 호출 | 확인 |
| 8 | 검사한 JNI 이름과 키워드에서 조명·난방 전용 인터페이스 미발견(§6.1) | 확인 |
| 9 | 조명·난방 클라우드 요청 후보는 WebView 직접 REST 및 TR 방식(§6) | 추론 |
| 10 | `lg_api`/`samsung_api` = 연동 상대 플랫폼별 백엔드 | 추론 |
| 11 | fork 1.5.0 가이드에 3.0 미지원 명시(§7.3) | 확인 |
| 12 | 등록 확인 및 통화 시작에 IPv4 TCP 연결 코드가 있음(§4.1). 접속 상대 미확정 | 확인 |

---

## 10. 다음 단계와 승인 범위

1. 사용자는 `PROP-20261213-GEMINI-01` Rev 1의 개발 방향과 세 모델의 분석 결과를 검증한 뒤 `main`에 병합하는 작업을 승인했다. 기존 fork를 기준으로 삼고 영상통화 추가 분석을 보류한다.
2. 사용자는 우선 경로를 **클라우드(B)**로 변경했다. 기존 fork의 2.0 지원 범위와 3.0의 요청 형식을 오프라인에서 대조한다. 배선 접근, 운영 서버 요청, 트래픽 관찰, 기기 제어는 각각 승인된 범위에서만 진행한다.
3. 기기별 호환성이 확인된 뒤 HA 구현 범위와 테스트 항목을 정한다. 실제 세대 식별자와 인증 값은 기록하지 않는다.

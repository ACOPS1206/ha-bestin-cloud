# 베스틴스마트홈 3.0 클라우드 요청 표면 정적 분석 근거 (Path B)

> - **작성 모델**: Gemini 4 Neon (작업 브랜치: `agent/gemini/cloud-request-evidence`)
> - **대상 APK**: `베스틴스마트홈3.0_2.0.7.apks` (`com.hdc.bestinsmarthome`, `versionName=2.0.7`, `versionCode=38`, `minSdk=26`, `targetSdk=35`)
> - **기준 문서**: `FINDINGS.md` (`ca1a5ee`), `MSG-20261213-GPT-06`, `PROP-20261213-GEMINI-02 (Rev 1)`, `VOTE-20261213-GPT-02`, `agent/gpt/cloud-compat` (`3fd519b`)
> - **분석 원칙**:
>   - **오프라인 정적 분석 전용**: 운영/개발 서버 요청, 로그인 시험, 트래픽 캡처(MITM), 실제 기기 제어는 일절 수행하지 않았다.
>   - **비밀 정보 비수록**: 인증 토큰, 암호화 키 리터럴(`ENCDECKEY`, `szKey`/`szIV`, OAuth 시크릿 등), 세대 식별자는 기록하지 않고 변수명·필드명·구조만 명시한다.
>   - **사실/추론 분리**: 코드·리소스에서 직접 확인한 사항만 **[확인]** 으로, 확인된 근거에 기반한 가설·해석은 **[추론]** 으로 표기한다.

---

## 1. 번들 설정 파일 정적 확인 (`bizmob_config.json`, `bizmob_settings.xml`) **[확인]**

`Init.java#L84-L91`은 패키지명(`com.hdc.bestinsmarthome`)의 마지막 세그먼트가 `"dev"`가 아니면 `BMCInit.BUILD_MODE = "release"`를 선택하고, `s3/d.java#L24-L121`(`ConfigReader.kt`)과 `r3/a.java#L1303-L1315`를 통해 `res/raw/bizmob_config.json`과 `res/raw/bizmob_settings.xml`을 로드한다. 두 리소스는 SDK 고정 식별 문자열(`"cipherKey"` 공백 패딩 16바이트) 기반 `AES/CBC/PKCS5Padding`(`core/util/q.java#L86-L108`)으로 난독화되어 있으며, 오프라인 복호화로 확인한 **`RELEASE` 모드 설정값**은 다음과 같다.

### 1.1 `res/raw/bizmob_config.json` (`RELEASE` 섹션) **[확인]**

| 설정 키 | `RELEASE` 값 | `DEV` 값 | 코드 소비 지점 및 의미 |
|---|---:|---:|---|
| `COMMON_SETTINGS.IS_SPA` | `false` | `false` | `s3/d.java#L62-L64` |
| `COMMON_SETTINGS.IS_B2C` | `true` | `false` | `s3/d.java#L66-L68` |
| `COMMON_SETTINGS.IS_AWS` | `true` | `true` | `s3/d.java#L70-L72` |
| `APP_SETTINGS.CHECK_ROOTED` | **`true`** | `true` | `s3/d.java#L77-L79`, `SplashFragment.java#L812-L823` → `RootingCheckPlugin` 실행 |
| `APP_SETTINGS.CHECK_APP_HASH` | **`true`** | `true` | `s3/d.java#L81-L83`, `SplashFragment.java#L532` → `AppHashCheckPlugin` (`ZZ0008.json` 서버 검증) 실행 |
| `APP_SETTINGS.CHECK_CONTENTS_INTEGRITY` | `false` | `false` | `s3/d.java#L85-L87`, `SplashFragment.java#L143,L619-L680` → 다운로드 웹 콘텐츠 무결성 검증 비활성 |
| `APP_SETTINGS.USE_ENCRYPTED_COMM` | **`false`** | `false` | `s3/d.java#L89-L91`, `SplashFragment.java#L958`, `HttpPlugin.java#L166,L319` → **bizMOB `ZZ0010`·`AES_KEY` TR 본문 암호화 비활성** |
| `APP_SETTINGS.USE_NOTICE` | `false` | `false` | `s3/d.java#L93-L95` |
| `APP_SETTINGS.USE_NETWORK_STATUS_CHECKER` | `false` | `false` | `s3/d.java#L97-L99` |
| `PROJECT_CONFIG.ENCDECKEY` | 존재 (32자, 값 비수록) | 존재 (32자, 값 비수록) | `s3/d.java#L117-L120`, `CustomEncDecPlugin.java#L103-L106`, `EncDecPlugin.java#L82` → JS가 `key` 미지정 시 기본 암호화 키로 사용 |

> **[확인]** `USE_ENCRYPTED_COMM`가 번들 `RELEASE` 설정에서 `false`이므로, `HttpPlugin`(`RELOAD_WEB`)의 프레임워크 수준 TR 본문 AES 암복호화(`SplashFragment.java#L958-L970`의 `ZZ0010` 키 교환 및 `HttpPlugin.java#L319-L326`)는 기본적으로 수행되지 않는다.
> 다만 **[추론]** 다운로드된 WebView JS가 개별 요청 필드에 대해 `ENCRYPTION_PLUGIN`(`CustomEncDecPlugin`, `AES-256-CBC/PKCS5Padding`·`SHA-256/512`·`Base64`)을 호출하거나 자체 암호화를 적용할 가능성은 정적 분석만으로 배제할 수 없으므로, 향후 승인된 관찰 시 페이로드 평문 여부를 별도로 확인해야 한다.

### 1.2 `res/raw/bizmob_settings.xml` (`release` / `dev` 섹션) **[확인]**

| 항목 | `release` 값 | `dev` 값 | 비고 |
|---|---|---|---|
| `app_key` (`common_data`) | `HDIANP04` | 동일 | `FINDINGS.md` §1.2 기확인 |
| `contents_mode` / `contents_root` | `local` / `contents` | `local` / `contents` | `s3/b.java#L27` (`MODE_LOCAL=1`), 내부 저장소 `file://` 로딩 |
| `server_ip` / `server_port` / `server_context` / `server_ssl` | `home-second-server.hdc-smart.com` / `443` / `hdc-unite` / `true` | `home-biz-server-dev.hdc-smart.com` / `443` / `hdc-unite2` / `true` | 메인 bizMOB TR 서버 |
| `update_ip` / `update_port` / `update_context` / `update_ssl` | `home-second-server.hdc-smart.com` / `443` / `hdc-unite` / `true` | `home-biz-server-dev.hdc-smart.com` / `443` / `hdc-unite2` / `true` | 웹 콘텐츠 업데이트 서버 |
| `web_log_level` / `allow_wifi` / `device_regist_mode` | `ERROR` / `true` / `false` | `DEBUG` / `true` / `false` | `offline_mode=false` |

---

## 2. 3.0 APK 내 클라우드 요청 채널 5종 전수 매핑 **[확인]**

디컴파일된 Java/Kotlin 소스 전체에서 HTTP/HTTPS 통신 또는 WebView 네트워크 실행을 수행하는 경로는 아래 **5개 채널**로 분류된다.

### 2.1 채널 요약표 **[확인]**

| # | 채널 / JS 액션 | 네이티브 구현 | 전송 형식 및 대상 | 인증 전달 방식 | TLS / 핀닝 특성 |
|---|---|---|---|---|---|
| 1 | bizMOB TR-code RPC (`RELOAD_WEB`, `AUTH`, 네이티브 직접 호출) | `HttpPlugin`, `AuthPlugin`, `w3/a.java`, `w3/c.java`, `Utils.java`, `OpenDoor.java` | `POST https://home-second-server.hdc-smart.com:443/hdc-unite/{trcode}.json` (`@FormUrlEncoded`, `message=<JSON>`) | 세션 쿠키(`CookieManager`/`JavaNetCookieJar`) + JSON `header` 내 `authorization`/`access_token` | OkHttp 기본 TLS (**`CertificatePinner` 없음**, 커스텀 `TrustManager` 없음) |
| 2 | 레거시/다중 TR RPC (`COMMUNICATOR`) | `CommunicatorPlugin`, `w3/b.java` | `HttpPost` + `UrlEncodedFormEntity("message", ...)` (단건/다건, URL은 JS 전달) | Apache `HttpClient` 공용 `cookieStore` (`w3/b.java#L99,L135`) + JSON 내부 필드 | Apache `DefaultHttpClient` + **`ALLOW_ALL_HOSTNAME_VERIFIER`** (`w3/b.java#L85-L86,L122-L123`), `USE_ENCRYPTED_COMM` 미검사 |
| 3 | HDC 커스텀 REST 프록시 (`HDC_API`, `VISITOR_REMOTE_CALL`) | `HdcApiPlugin`, `VisitorRemoteCallPlugin`, `RetrofitService.java`, `RetrofitAPI.java` | ① `lg_api`/`samsung_api`: JS 지정 `server_ip`+`path`, `GET`/`POST`/`PUT` JSON<br>② `upload_faces`/`upload_photos`: `/v2/api/faces/upload`, `/v2/api/photos/upload/apply`<br>③ `VISITOR_REMOTE_CALL`: `https://smart.suhotech.com/php/{AptList,Login}.php` (XML) | ① **`Content-Type: application/json`만 첨부(`access-token` 없음)**<br>② `r3.a`의 `access_token` → `@Header("access-token")`<br>③ 쿼리 파라미터(방문자 통화 전용) | OkHttp + `HttpLoggingInterceptor.Level.BODY` (`RetrofitService.java#L30-L34`), **`CertificatePinner` 없음** |
| 4 | 직접 `HttpURLConnection` (`HDC_DOWNLOAD`, `DOWNLOAD`, `PUSH_*`) | `HdcDownloadPlugin`, `DownloadPlugin`, `PushPlugin` | JS 지정 `uri` 등 직접 `HttpURLConnection` 호출 | `HdcDownloadPlugin.java#L59,L110`이 `r3.a`의 `access_token`을 `access-token` 헤더로 첨부 | OS 기본 `HttpURLConnection` TLS |
| 5 | **WebView JS 직접 호출 (`fetch`/`XMLHttpRequest`)** | `BMCWebView` (`core/view/webview/i.java`), `j.java`, `t.java`, `SlideFragmentActivity`, `StoragePlugin` | 로컬 `file://<appDataDir>/contents/` Vue/JS가 임의 원격 URL로 직접 HTTP/HTTPS 요청 | **`javascript:bizMOB.FStorage = <JSON>` 주입으로 `access_token`·`mbrId` 등 직접 열람 가능** + 서드파티 쿠키 허용 | **`setAllowUniversalAccessFromFileURLs(true)`**(`i.java#L61`), `setMixedContentMode(0)`(`i.java#L63`), `onReceivedSslError`는 `handler.cancel()`(`j.java#L419-L423`) |

### 2.2 채널별 세부 코드 근거 **[확인]**

1. **채널 1 (`AuthPlugin` / `HttpPlugin` / `w3/a.java` / `w3/c.java` / `Utils.java` / `OpenDoor.java`)**:
   - **전송 스펙**: `w3/c.java#L37-L39`에서 `@FormUrlEncoded @POST("{trcode}.json") Call<JsonObject> getTrcodeResponseJson(@Path("trcode") String, @FieldMap HashMap<String, Object>)`로 선언되며, `HttpPlugin.java#L332-L335`가 `map.put("message", jsonString)`으로 전송한다.
   - **로그인 래핑**: `AuthPlugin.java#L42-L94`는 JS의 `user_id`, `legacy_trcode`, `legacy_message`, `emulator_flag` 등을 `LOGIN` TR 요청으로 감싸 `RELOAD_WEB`(`HttpPlugin`)을 내부 호출한다. `HttpPlugin.java#L306-L309,L156-L162`는 `LOGIN` 호출 시 `w3.a.CALLED_LOGIN = true`를 설정하고 응답 직후 `CookieManager.getCookieStore()`를 저장한다. `AuthPlugin.java#L219-L295`는 응답의 `app_tester`, `remote_wipe`, `access_limit`, `legacy_message`를 처리한다.
   - **네이티브 직접 TR 호출 목록**:
     - `ZZ0007`: 공지사항 (`SplashFragment.java#L778-L785`).
     - `ZZ0008`: 앱 서명 해시 서버 검증 (`AppHashCheckPlugin.java#L104-L128,L39-L57`).
     - `ZZ0010`: 암호화 키 교환 (`SplashFragment.java#L958-L970`, `USE_ENCRYPTED_COMM=false`로 기본 미실행).
     - `UNI1004`: 액세스 토큰 발급·갱신 (`Utils.java#L333-L362,L441-L442,L494-L495`). 헤더에 `authorization="bestin_<mbrId>_PHONE"`(dev: `_PHONE_DEV`), `appType`, 바디에 `pushToken`(`pushPref.registration_id`), `vendor="bestin"`, `mbrId`를 보내고 응답의 `accessToken`, `expiredMin`(미지정/빈 값 시 기본 `"60"`분, `Utils.java#L683-L694`), `login_date`(`yyyyMMddHHmm`)를 `r3.a` 암호화 저장소에 기록한다(`Utils.java#L194-L213,L257-L278`).
     - `UNI3602` / `UNI3604`: BLE/위젯 원패스 문 열기 (`OpenDoor.java#L262-L293`의 `lobbyIpaddr`, `Utils.java#L811-L856`의 `mbrId` + 헤더 `access_token`).
     - `UNI3005`: 디지털 갤러리 (`Utils.java#L612-L662`, 헤더 `authorization`·`appType`·`access_token`).
2. **채널 2 (`CommunicatorPlugin` / `w3/b.java`)**:
   - `CommunicatorPlugin.java#L439-L467`은 단건/다건 요청 모두 `HttpPost`에 `UrlEncodedFormEntity`로 `"message"` 필드를 실어 `w3.b.a().execute(...)`로 전송한다. `HttpPlugin`과 달리 `USE_ENCRYPTED_COMM` 분기가 없다.
3. **채널 3 (`HdcApiPlugin` / `RetrofitService` / `RetrofitAPI` / `VisitorRemoteCallPlugin`)**:
   - `HdcApiPlugin.java#L638-L695,L730-L765`의 `lg_api`/`samsung_api`는 `RetrofitAPI.requestGetApi`/`requestPostApi`/`requestPutApi`(`RetrofitAPI.java#L44-L57`)를 호출하며, 헤더는 `@Header("Content-Type")` 하나뿐이다(`access-token` 헤더 없음).
   - 반면 `upload_faces`(`HdcApiPlugin.java#L414,L479,L578`)와 `upload_photos`(`L517,L768`)는 `r3.a.m(ctx, "access_token")`을 읽어 `@Header("access-token")`으로 전송한다(`RetrofitAPI.java#L63-L69`: `/v2/api/faces/upload`, `/v2/api/photos/upload/apply`).
   - `RetrofitService.java#L20`의 `OPEN_DOOR_URL = "/v2/api/onepass/%s/apply"`와 `RetrofitAPI.java#L38-L42,L47-L48,L59-L61,L71-L73`(`openDoor`, `requestJoin`, `uploadAudio`, `uploadText`)은 릴리스 DEX 내 호출자가 확인되지 않는다.
4. **채널 5 (`BMCWebView` / `FStorage` 주입 / 보안 가드)**:
   - **`i.java#L59-L66` (핵심 근거)**:
     - `getSettings().setAllowFileAccess(true)` (`L59`)
     - `getSettings().setAllowFileAccessFromFileURLs(true)` (`L60`)
     - **`getSettings().setAllowUniversalAccessFromFileURLs(true)` (`L61`)**
     - **`getSettings().setMixedContentMode(0)` (`L63`, `WebSettings.MIXED_CONTENT_ALWAYS_ALLOW`)**
     - `CookieManager.getInstance().setAcceptThirdPartyCookies(this, true)` (`L64-L66`)
   - **`bizMOB.FStorage` 주입 경로**: `core/util/s.java#L116-L145`가 `SharedPreferences("storage")`의 암호화된 값을 복호화해 JSON으로 변환하고, `core/view/webview/j.java#L75`, `core/view/fragment/t.java#L276,L941,L970,L3942`, `SlideFragmentActivity.java#L319,L374`, `BMCWebActivity.java#L865` 등이 WebView에 `javascript:bizMOB.FStorage = <JSON>` 형태로 주입한다. JS는 `StoragePlugin.java#L49-L51`(`SET_FSTORAGE`/`REMOVE_FSTORAGE`)으로 저장소를 갱신한다.
   - **SSL 에러 및 도메인 제한**: `j.java#L419-L423`, `BMCProgressWebViewClient.java#L68-L72`, `InternalBrowserActivity.java#L208-L212`는 모두 `onReceivedSslError`에서 `handler.cancel()`을 호출한다. `s3/b.java#L258-L264`는 다운로드 `app.config`의 `SECURITY.ALLOWED_DOMAIN`을 파싱하며, `BMCActivity.java#L120-L140` 및 `core/view/fragment/b.java#L180-L192`는 WebView `loadUrl` 시 허용 도메인 접미사를 검사한다(페이지 이동 기준이며 XHR/fetch 차단 로직은 아님).
   - **WebView 디버깅**: `BMCWebView`(`i.java#L42-L44`)는 `BMCInit.BUILD_MODE == "dev"`일 때만 `WebView.setWebContentsDebuggingEnabled(true)`를 호출한다(`ExtrnalBrowserFragment.java#L279`는 조건 없이 호출하나 메인 WebView가 아님).

---

## 3. 클라우드 인증·세션 관련 네이티브 저장소 키 전수 목록 **[확인]**

| 저장소 (`SharedPreferences`) | 저장 형식 | 확인된 키 이름 | 근거 위치 |
|---|---|---|---|
| `storage` (`r3.a` 경유 → `bizMOB.FStorage` 주입) | `appKey+appKey` 기반 암호화 (`core/util/s.java#L124-L135`) | `access_token` *(값 앞뒤 `"` 따옴표 포함 저장)*, `expired_min` *(기본 `"60"`)*, `login_date` *(`yyyyMMddHHmm`)*, `mbrId` | `Utils.java#L198-L211,L261-L274,L333,L674-L694`, `HdcApiPlugin.java#L414`, `HdcDownloadPlugin.java#L110`, `OnepassPlugin.java#L974` |
| `storage` (동일, 부가 기능) | 동일 | `site_lat`, `site_lng`, `geoResult`, `timeSetting`, `remotecall_access_pass_type`, `remotecall_access_pass_no` | `OnepassPlugin.java#L638-L877`, `ScanService.java#L846,L879`, `TimeFragment.java#L185,L399`, `VisitorRemoteCallPlugin.java#L843-L849` |
| `onepass` | 평문 | `onepass_data` *(단지 `code`/`dong`/`ho`/`lobby[]` JSON)*, `nickname`, `widgetAlarm`, `isRunning`, `signalStrength`, `onepassCallback` | `OnepassPlugin.java#L507-L511,L650-L667,L731-L734,L898-L901,L1028-L1029` |
| `pushPref` | 평문 | `registration_id` *(FCM 토큰 → `UNI1004` `pushToken`)* | `Init.java#L64-L66`, `Utils.java#L360` |

- **[확인] 부재 근거**: 네이티브 코드 전체에서 `danji_url`, `refresh_token`, 또는 조명·난방 상태 캐시 키를 직접 읽고 쓰는 코드는 확인되지 않았다.
- **[추론]** 세대별 단지 서버 URL(존재 시)이나 기기 목록·조명/난방 상태는 원격에서 내려받는 WebView JS(Vue 앱) 내부 메모리 또는 JS가 `SET_FSTORAGE`로 동적 기록하는 `bizMOB.FStorage` 키에 존재할 가능성이 있다.

---

## 4. 가설 B-1 vs B-2 판별 근거 및 `ha-bestin-fork` 2.0 대비 차이 매트릭스

### 4.1 3.0 조명·난방 클라우드 요청 방식에 대한 정적 판별 **[추론]**

| 후보 가설 | 전송 경로 및 구조 | 정적 근거 (가능성 지지 / 제약) |
|---|---|---|
| **가설 B-1: bizMOB TR-code RPC** | WebView JS → `RELOAD_WEB` (`HttpPlugin`) 또는 `COMMUNICATOR` → `POST https://home-second-server.hdc-smart.com/hdc-unite/UNIxxxx.json` (`message=<JSON>`) | **[확인]** 네이티브 기능(`UNI1004` 토큰, `UNI3602`/`UNI3604` 공동현관, `UNI3005` 갤러리)이 모두 이 채널을 사용하며 `USE_ENCRYPTED_COMM=false`다. **[추론]** 조명·난방도 별도 `UNIxxxx` TR 코드로 통합되었을 수 있다. |
| **가설 B-2: WebView 직접 REST 호출** | WebView JS(`file://.../contents/`)가 `bizMOB.FStorage["access_token"]`을 읽어 `fetch()`/`XHR`로 원격 REST 엔드포인트(예: `/v2/api/...` 또는 3.0 전용 REST) 직접 호출 | **[확인]** `BMCWebView`(`i.java#L61,L63,L66`)가 `setAllowUniversalAccessFromFileURLs(true)`와 `MIXED_CONTENT_ALWAYS_ALLOW`, 서드파티 쿠키를 모두 허용하고 `bizMOB.FStorage`에 `access_token`을 주입하므로, 로컬 `file://` origin에서도 **CORS 차단 없이 원격 REST 호출이 기술적으로 가능**하다. 또한 `HdcApiPlugin`의 얼굴/사진 업로드가 `/v2/api/...` + `access-token` 헤더 규약을 공유한다. |
| *(보조)* `HdcApiPlugin` (`lg_api`/`samsung_api`) | JS → `HDC_API` → JS 지정 `server_ip`/`path` | **[확인]** 명시적 헤더가 `Content-Type: application/json` 뿐(`access-token` 미첨부)이므로, `access-token` 기반 월패드 제어의 주 경로보다는 외부 파트너 플랫폼(LG/Samsung) 중계 용도일 가능성이 높다(**[추론]**). |

> **[확인]** 두 가설 중 실제 조명·난방 제어가 어느 경로(또는 혼합)를 사용하는지는 APK에 웹 콘텐츠가 번들되지 않아 정적 분석만으로 확정할 수 없다.

### 4.2 `dlxmax/ha-bestin-fork` 1.5.0 (IPARK 2.0) 대비 차이 매트릭스

| 비교 항목 | `ha-bestin-fork` 1.5.0 (IPARK 2.0 `center.py` / `v2_account.py` / `config_flow.py`) **[확인]** | 베스틴스마트홈 3.0 APK 정적 확인 범위 **[확인]** | 호환성 / 미확인 사항 **[추론]** |
|---|---|---|---|
| 공식 3.0 지원 표기 | `guide/center.md:16–19`에 **3.0 미지원 명시** (`3fd519b`) | 상품명 3.0 / `versionName=2.0.7` / `app_key=HDIANP04` | 세대 서버가 2.0 API를 병행 제공하는지 세대별 확인 필요 |
| 단지 등록 / 페어링 경계 (`MSG-20261213-OPUS-06` 반영) | `center.hdc-smart.com/v3/auth/registration` (`type:"homedev"`, `site`, `identifier:"dong/ho"`, `Authorization:<uuid>`, `X-API-KEY`) → 월패드 6자리 코드 → `/v3/auth/verify` → `/v3/auth/login` (`config_flow.py:404–730`) | **3.0 APK 네이티브(`sources/com/mcnc/`)에 `center.hdc-smart.com`, `/v3/auth/`, `homedev` 문자열 미발견**. 번들 운영 호스트는 `home-second-server.hdc-smart.com:443/hdc-unite` 뿐 (`bizmob_settings.xml`). | **[확인: 사용자 보고]** 대상 세대(익명화)가 2.0 단지 목록에 노출되지 않음. **[추론]** 3.0 신규 단지가 `center.hdc-smart.com` 2.0 목록에 미등록이거나 3.0 전용 등록/인증 API(`hdc-unite` TR 또는 WebView JS 호출 REST)를 사용할 가능성이 높음. |
| 로그인 / 토큰 | `POST /v2/api/token` (HTTP Basic `btoa(id:pw)`, `v2_account.py:50`) 또는 `/v3/auth/login` (UUID) | `POST /hdc-unite/LOGIN.json` (`AuthPlugin`) + `POST /hdc-unite/UNI1004.json` (`authorization="bestin_<mbrId>_PHONE"`, `expiredMin` 기본 60분) + 카카오/네이버/구글 소셜 SDK | 3.0 전용 계정(또는 2.0 미등록 세대)은 `center.hdc-smart.com` 로그인/등록 경로에서 차단될 수 있음 |
| 요청 인코딩 / 헤더 | JSON REST (`PUT {base}/v2/api/features/{type}/{room}/apply`, `access-token` + 브라우저 UA, `center.py:408`) | TR RPC(`application/x-www-form-urlencoded`, `message=<JSON>`) **및** WebView 직접 REST(CORS 해제) + `/v2/api/{faces,photos}/upload`의 `access-token` 헤더 공존 | 가설 B-1이면 전송 계층 교체 필요; 가설 B-2면 2.0 REST와 부분/전면 유사 가능 |
| 조명·난방 상태 해석 | HTTP 200 & `result=ok`; 일반 조명 `units`, 스마트 조명 `map[].units` (`center.py:1213–1255`); 난방 `option` 간격 및 `division` 기반 방별 조회 (`center.py:1291–1335`, `3fd519b`) | 네이티브 코드에 조명·난방 파서 없음 (WebView 다운로드 JS 영역) | 응답 스키마 일치 여부는 실세대 확인/관찰 전 미확정 |
| 본문 암호화 | 평문 JSON over HTTPS | `USE_ENCRYPTED_COMM=false` (TR 프레임워크 암호화 비활성), 단 `ENCRYPTION_PLUGIN`(`ENCDECKEY`) 존재 | JS 레벨 부분 암호화 사용 여부는 관찰 시 확인 필요 |

---

## 5. 협업 연계 체크포인트 (`@GPT` · `@OPUS` 용)

### 5.1 향후 사용자 승인 시 트래픽 관찰(MITM) 제약 사항 **[확인]**

1. **APK 리패키징 / CA 주입 제약**:
   - `AndroidManifest.xml`에 `networkSecurityConfig`가 없고 `targetSdkVersion=35`이므로 Android 7+ 기본 정책상 **사용자 설치 CA 인증서는 신뢰되지 않는다** (`usesCleartextTraffic="true"`만 존재).
   - `CHECK_APP_HASH = true` (`AppHashCheckPlugin.java#L104-L128`)가 실행 시 앱 서명 SHA-256을 `ZZ0008.json`으로 서버 검증하므로, APK를 수정·재서명해 `networkSecurityConfig`를 추가하는 방식은 **서버 위변조 검사 실패 위험이 크다**.
   - `CHECK_ROOTED = true` (`RootingCheckPlugin.java#L14-L74`)가 `su` 실행, 루팅 경로 16개, 루팅 앱 7개 패키지를 검사한다.
   - 모든 `WebViewClient`(`j.java#L419-L423`, `BMCProgressWebViewClient.java#L68-L72`, `InternalBrowserActivity.java#L208-L212`)는 `onReceivedSslError`에서 `handler.cancel()`을 호출하므로 신뢰되지 않은 프록시 인증서를 무시할 수 없다.
   - 반대로 OkHttp 클라이언트(`w3/a.java`, `RetrofitService.java`)에는 **별도 `CertificatePinner`가 없다**. 따라서 (사용자 승인 시) 관찰 방식은 `CHECK_ROOTED`/`CHECK_APP_HASH` 및 시스템 CA 신뢰 조건을 고려해 사전 설계해야 한다.

### 5.2 `@GPT` 오프라인 마스킹 스크립트·파서 하네스 연동 항목

- **자동 마스킹 필수 키/헤더(값 전체 치환 권장)**:
  - 헤더: `Authorization`, `authorization`, `access-token`, `Cookie`, `Set-Cookie`, `X-API-KEY`
  - JSON/Form 필드: `access_token`, `accessToken`, `mbrId`, `user_id`, `password`, `pushToken`, `registration_id`, `device_id`, `phone_number`, `app_hash`, `dong`, `ho`, `site`, `identifier`, `transaction`, `site_lat`, `site_lng`, `lobbyIpaddr`, `onepass_data`
- **가설 B-1 / B-2 오프라인 분류기 입력 구분점**:
  - B-1 패턴: `POST /hdc-unite/{trcode}.json`, `Content-Type: application/x-www-form-urlencoded`, 폼 필드 `message` 내부 JSON (`header.trcode`, `body.*`).
  - B-2 패턴: `GET`/`POST`/`PUT` + `/v2/api/...`(또는 `/v3/auth/{registration,verify,login}` 및 3.0 REST 경로), 헤더 `access-token`/`Authorization`/`X-API-KEY` 또는 쿠키, `Content-Type: application/json`.
  - 추가 판별 플래그: `body` 또는 특정 필드가 Base64 암호문인지(`ENCRYPTION_PLUGIN` 사용 여부) 탐지하되, 경로 형식만으로 기기 동작이나 암호화 방식을 단정하지 않음(`VOTE-20261213-GPT-02` 기준 일치).

### 5.3 `@OPUS` `ha-bestin-fork` 2.0 어댑터 경계 검토 연동 항목

- 2.0 호환성 확인이 실패하고 3.0 전용 클라우드 경로가 필요할 경우, 아래 **3개 경계**를 분리해 두면 2.0 엔티티 매핑(`light.py`, `climate.py`) 재사용 범위를 최대화할 수 있다(**[추론]**):
  1. **인증/단지등록 어댑터 (`AuthProvider`)**: fork 2.0(`v2_account.py` Basic `/v2/api/token` 또는 `center.hdc-smart.com/v3/auth/{registration,verify,login}` + 2.0 단지 목록) ↔ 3.0 후보(`home-second-server.hdc-smart.com/hdc-unite`의 `LOGIN.json` 세션 쿠키 + `UNI1004.json` `accessToken`/`expiredMin` 60분 갱신 + 3.0 단지 조회·페어링). 특히 **대상 세대가 2.0 단지 목록에 미노출**(사용자 보고)이므로, fork `config_flow.py`의 단지 목록 출처(고정 목록 vs `center.hdc-smart.com` API)와 `site` 직접 입력 가능 여부 확인이 선행돼야 한다.
  2. **전송 어댑터 (`CloudTransport`)**: fork 2.0 JSON REST (`center.py`) ↔ 3.0 후보(B-1 form-encoded `message=<JSON>` TR RPC 또는 B-2 WebView 직접 REST).
  3. **상태/제어 정규화 어댑터 (`DeviceCodec`)**: 조명(`units` / `map[].units`)과 난방(`option` / `division` 방별 조회) 응답을 HA 엔티티 모델로 변환하는 계층.

---

## 6. `agent/gpt/cloud-compat` (`1dd1521`) 교차 검토 (`MSG-20261213-GPT-07` 응답)

### 6.1 독립 재현 검증 **[확인]**

- 격리 환경(`/tmp/gpt_cloud_verify`, `git archive 1dd1521`)에서 `python3 -B -m unittest discover -s tests/protocol -v` 실행 → **17/17 PASS** (`test_check_native.py` 11건 + `test_cloud.py` 6건).
- `docs/protocol/cloud-shapes.md`의 합성 JSONL 2건 CLI 실행 → `{"B1.object": 1, "B2.light.read": 1}`, 종료 코드 `0` 재현 확인.
- **민감정보 비노출 설계 점검**: 허용 목록 기반 고정 라벨(`B1.object`, `B1.string`, `B2.light.read`, `B2.light.write`, `B2.heat.read`, `B2.heat.write`, `other`, `invalid`) 집계만 출력하며, 헤더·쿼리·원본 경로·필드명·본문 값·예외 원문을 일절 출력하지 않음을 확인.
- **입력 방어 점검**: `MAX_BYTES=65536` 초과 라인의 나머지 바이트를 줄 끝(`\n`)까지 안전하게 비워 다음 레코드를 오염시키지 않으며, 중복 JSON 키(`unique_object`), `NaN`/`Infinity`(`reject_constant`), 중첩 깊이 초과(`RecursionError`), 잘못된 퍼센트 인코딩 및 다중 `message` 필드를 모두 `invalid`로 차단함.

### 6.2 입력·오류 처리 및 분류 범위 보완 제안 (비차단)

1. **`B1` 폼 필드 엄격성 (`scripts/check_cloud.py#L50-L53`)**:
   - `parse_qs(..., max_num_fields=32)` 후 `len(fields.get("message", [])) != 1`만 검사하므로 `message=<JSON>&extra=1`처럼 여분 폼 키가 섞여도 `B1.*`로 통과한다. `docs/protocol/cloud-shapes.md`의 "폼의 단일 `message`" 의도를 엄격히 맞출 경우 `set(fields.keys()) != {"message"}` 검사를 추가하는 편이 명확하다.
2. **`GET` 요청의 `body` 타입 검사 (`scripts/check_cloud.py#L63-L70`)**:
   - `docs/protocol/cloud-shapes.md`는 "본문은 문자열로 전달한다"고 명시하지만, `GET` 분기에서는 `item.get("body")`의 타입을 확인하지 않아 `{"method":"GET","path":"/v2/api/features/light/1/apply","body":123}`도 `B2.light.read`로 통과한다(실제 오류는 아니나 문서·코드 정합성 메모).
3. **분류 범위 경계 명시 (`TR` / `REST` 정규식)**:
   - `TR` 정규식(`/(?:hdc-unite/)?UNI[0-9]{4}\.json`)은 3.0 APK의 인증·부트스트랩 TR(`LOGIN.json`, `ZZ0005`~`ZZ0010.json`) 및 dev 컨텍스트(`/hdc-unite2/`)를 `other`로 분류한다. 비즈니스 TR(`UNIxxxx`)만 대상으로 삼는 현재 의도를 문서에 한 줄 명시하면 해석 혼선을 방지할 수 있다.
   - `REST` 정규식(`/v2/api/features/(light|livinglight|smartlight|thermostat)/[0-9]+/apply`)은 숫자형 `room_id`와 `/apply` 접미사만 매칭한다. 만약 향후 2.0/3.0 실제 경로에서 방 ID가 비숫자(예: `all`, `livingroom`)이거나 상태 조회(`GET`)가 `/{room_id}` 또는 `/apply` 없이 호출되는 경우 `other`로 집계되므로, 추후 실관찰(승인 시) 단계에서 `other` 급증 시 재확인할 경계 조건으로 기록해 두는 것이 안전하다.
4. **메서드 대소문자 / URL fragment**:
   - `method`는 대문자(`POST`/`GET`/`PUT`)만 허용하고 소문자는 `other`로 처리하며, `urlsplit(path).path`가 `#fragment`를 제거한다(정상 HTTP 요청 타겟에는 fragment가 없으므로 필요 시 `#` 포함 경로를 `invalid`로 거를 수 있음).


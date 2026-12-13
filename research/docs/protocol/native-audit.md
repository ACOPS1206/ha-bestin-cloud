# 베스틴스마트홈 2.0.7 ARM64 네이티브 분석 재현

분석 결론은 [FINDINGS.md §4.1](../../FINDINGS.md#41-visitorcalllib-jni-libvisitor-callso-확인)에 기록했다. 아래 절차는 동일 입력에서 Java와 ELF 함수 이름을 대조하고 IPv4 스트림 소켓 생성 지점을 확인한다. 앱과 라이브러리를 실행하거나 통신하지 않는다.

## 실행

검증 환경은 macOS, Python 3.9.6, Apple LLVM 21.0.0의 `/usr/bin/objdump`, jadx 1.5.7 출력이다. 스크립트가 있는 체크아웃 최상위에서 실행한다. APKS와 디컴파일 결과가 다른 폴더에 있다면 아래 `root`에 그 폴더를 지정한다.

```sh
root=<workspace>
python3 -I scripts/check_native.py "$root"/*.apks "$root/decompiled/sources"
python3 -B -m unittest discover -s tests/protocol -v
```

`split_config.arm64_v8a.apk`의 `lib/arm64-v8a/`에서 아래 세 파일만 메모리로 읽는다. 원본이 하나일 때 위 와일드카드를 사용한다. 출력한 SHA-256을 표와 대조하면 같은 빌드인지 확인할 수 있다. 스크립트는 해시 일치 여부를 자동 판정하지 않는다.

| 파일 | 바이트 | SHA-256 |
|---|---:|---|
| libvisitor-call.so | 1,908,072 | `19d7d344c697e4676e63ad58f178c58fbc0b9e67c26b0ef821d64168302028aa` |
| libwebrtc_aecm.so | 112,216 | `fd9bd4ee35052eef70d614410ddbb966dedd395f8170c164193130fab64f5706` |
| libnativelib.so | 250,512 | `abe3dd823ebfdfdfa3080acef6dd93ac9a16166266e49250b239aacd46a88185` |

## 자동 검사의 범위

- `objdump -T`가 표시하는 `.text`의 전역·약한 정의 중 `Java_`로 시작하는 이름을 세 클래스의 단순 `native` 선언과 대조한다. 방문자 통화 클래스에서는 알려진 AVI 함수 5개를 추가로 허용하고, 내부 인터페이스의 `EVENT_*` 이름과 `cbEVENT_*`도 대조한다.
- 이름과 개수를 확인한다. JNI 인자 형식, 동적 등록, 실행 중 호출 여부는 검증 범위 밖이다. 오버로드와 JNI 이름 이스케이프가 없는 이 버전의 세 클래스에 한정한다.
- 각 바이너리 전체에서 `scripts/check_native.py`의 `WORDS`를 UTF-8 바이트로 검색한다. 영문은 대소문자를 구분하지 않는다. 출력에는 검색어 일치 목록만 포함한다. 일치가 생기면 문맥 검토를 위해 실패로 처리한다. 다른 인코딩, 숫자 명령, 압축 데이터는 검색에서 빠질 수 있다.

## 소켓 호출 수동 대조

동일 환경에서 아래 명령으로 통화 라이브러리의 호출 직전 명령만 확인한다.

```sh
unzip -p "$root"/*.apks split_config.arm64_v8a.apk |
  python3 -I -c 'import io,sys,zipfile
with zipfile.ZipFile(io.BytesIO(sys.stdin.buffer.read())) as z:
    sys.stdout.buffer.write(z.read("lib/arm64-v8a/libvisitor-call.so"))' |
  /usr/bin/objdump -d - | grep -B 6 'bl.*<socket@plt>'
```

세 호출 모두 직전에 `w0=2`, `w1=1`, `w2=0`이 설정되는지 확인한다. 주소는 해당 ELF의 가상 주소이며 파일 오프셋과 구별한다. 목적지가 세대 내부인지, 각 호출이 어떤 기능에서 실행되는지는 이 명령만으로 판정할 수 없다.

## 통화 연결 경로

위와 같은 빌드에서 아래 절차로 등록 확인과 통화 시작의 연결 코드를 구분한다. 출력은 대상 함수의 분기와 스레드 진입점에 한정한다.

```sh
visitor_library() {
  unzip -p "$root"/*.apks split_config.arm64_v8a.apk |
    python3 -I -c 'import io,sys,zipfile
with zipfile.ZipFile(io.BytesIO(sys.stdin.buffer.read())) as z:
    sys.stdout.buffer.write(z.read("lib/arm64-v8a/libvisitor-call.so"))'
}
visitor_library | /usr/bin/objdump -d - | awk '
  /^[[:xdigit:]]+ <.*>:/ {fn=$2}
  /[[:space:]]bl?[[:space:]].*<(CheckRegistration|Open|sockConnect|socket|connect)@plt>/ ||
  (fn=="<Open>:" && $1 ~ /^e9b[34]/) {print fn, $0}'
visitor_library | /usr/bin/objdump -R - | grep 'GLOB_DAT.*ConnectThread$'
```

| 확인 지점 | ARM64 가상 주소 | 판독 결과 |
|---|---|---|
| 등록 확인 | `0xe5ab4`, `0xe97b4` | JNI 진입점이 `CheckRegistration`으로 분기하며 이 함수가 `sockConnect`를 호출한다. |
| 통화 시작 | `0xe5bf0`, `0xe5c50`, `0xe9b34–0xe9b48` | JNI의 `Open` 호출 지점이 두 곳이다. 네이티브 `Open`은 `pthread_create`의 세 번째 인자에 `0x1d0000 + 0x198`에서 읽은 함수 포인터를 넣는다. |
| 스레드 | `0x1d0198`, `0xe906c` | 재배치 항목이 가리키는 함수는 `ConnectThread`이며 이 함수가 `sockConnect`를 호출한다. |
| 공통 연결 | `0xe85d8`, `0xe8678` | `sockConnect`는 IPv4 스트림 소켓을 생성하고 같은 파일 디스크립터로 `connect`를 호출한다. |

`ListenThread`와 `socketConnect`에 있는 나머지 두 소켓 생성 지점은 위 판정에서 제외했다. 위 표는 연결 시도 코드에 한정한다. 연결 성공, 실제 목적지, 암호화 여부, 다른 명령의 소켓 공유 여부는 확인하지 않았다.

## DEX 문자열 대조

```sh
python3 -I scripts/check_native.py --check-dex "$root"/*.apks "$root/decompiled/sources"
```

`--check-dex`를 추가하면 기존 ARM64 검사 후 같은 번들의 `base.apk`를 메모리에서 읽는다. 다음은 검증한 입력이다.

| 파일 | 바이트 | SHA-256 |
|---|---:|---|
| classes.dex | 8,919,752 | `c4507e06f6463ef2c7b21a7a225f041d4aeaf11b08a60ac1959d56c90879591b` |
| classes2.dex | 3,466,752 | `d482c13aa6e8e8e3c67bf4d4202783f7051e17dbb5b18db0c3db640250528334` |

- 두 DEX를 합쳐 `lg_api`, `getTrcodeResponseJson`, `/v2/api/onepass/`가 모두 검출되는지 확인한다. 검색어와 대조어는 영문 대소문자를 구분하지 않는다.
- §6.1의 fork 관련 5개 문자열이 검출되거나 대문자 `UNI` 뒤 숫자 네 자리의 집합이 `UNI1004`, `UNI3005`, `UNI3602`, `UNI3604`와 달라지면 재검토를 위해 실패로 처리한다.
- 이 검사는 연속 바이트만 비교한다. 문자열이 실제로 호출되었는지, 동적 JS가 어떤 요청을 만드는지, 서버가 어느 API와 호환되는지는 판정하지 않는다.

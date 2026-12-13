# Bestin Cloud 3.0 for Home Assistant

HDC 베스틴 스마트홈 3.0(클라우드 경로)을 Home Assistant에 연동하기 위한 비공식 커스텀 통합 구성요소 및 프로토콜 연구 저장소입니다.

## 지원 기능

| 영역 | 기능 |
|---|---|
| 인증 | ID/비밀번호 로그인 (`UNI0001`), 기존 리프레시 토큰 등록, 2계층 자동 갱신 (`UNI0019` → `UNI1004`), 비밀번호 미저장 |
| 조명 | 그룹별(1..20) 자동 탐색 및 개별 ON/OFF (`UNI2003` / `UNI2004`) |
| 난방 | 자동 탐색, 전원 ON/OFF, 목표 온도 제어 (0.5°C / 1°C 스텝 자동 감지), 현재 온도 표시 |
| 일반 환기 | 단일 기기 자동 탐색, 전원 ON/OFF 및 3단 풍량(약/중/강) 제어 |
| 엘리베이터 | 상·하행 단일 선택(`select`: 대기/상행/하행), 공유 10초 쿨다운 및 비재시도 |
| 에너지 모니터링 | 이번 달 전기·수도·가스·온수·난방·탄소 읽기 전용 센서 (`UNI3301`, 30분 독립 갱신, KST 월초 리셋) |
| 실시간 갱신 | MQTT-over-WS 푸시(`UNI1208`, 토픽 설정 시) + 60초 폴링 폴백 |
| 기타 센서 | 콘센트·도어락·자석/동체 접점 읽기 전용 상태 |

## 설치 방법

### 1. 설치 스크립트 사용 (권장)
`install.sh`는 기본적으로 `sudo` 권한으로 실행되며, 인자 없이 실행하면 인터랙티브 CLI로 경로를 안내합니다.

```bash
chmod +x install.sh
./install.sh
```

명령줄 인자로 바로 설치할 수도 있습니다:

```bash
# 호스트 HA config 디렉터리에 설치
./install.sh /path/to/ha/config --restart compose

# 실행 중인 Docker 컨테이너에 직접 설치
./install.sh --container homeassistant --restart homeassistant

# sudo 없이 실행이 필요한 경우
./install.sh --no-sudo /path/to/ha/config
```

기존 설치가 있으면 Home Assistant가 중복 로드하지 않도록 `custom_components/` 바깥의 `.bestin_cloud_backups/`로 자동 백업합니다.

### 2. 수동 설치 / HACS 스타일
루트의 `custom_components/bestin_cloud/` 디렉터리를 Home Assistant의 `<config>/custom_components/bestin_cloud/`로 복사한 뒤 HA를 재시작하세요.

### 3. Home Assistant 등록
1. **설정 → 기기 및 서비스 → 통합 구성요소 추가 → Bestin Cloud** 선택
2. 베스틴 로그인 아이디와 비밀번호 입력 *(앱 전역 AES 키·IV는 기본 내장되어 있어 평소에는 비워 둡니다)*
3. 등록 후 기기·센서가 자동 탐색됩니다.

## 저장소 구조

```text
.
├── README.md
├── install.sh                    # sudo + 인터랙티브 CLI 설치 스크립트
├── pyproject.toml                # 오프라인 pytest 설정
├── custom_components/
│   └── bestin_cloud/             # Home Assistant 커스텀 컴포넌트
├── code/
│   ├── scripts/                  # 오프라인 HAR 리댁터 및 검증 스크립트
│   └── tests/                    # 오프라인 단위/통합 테스트 (216개)
└── research/
    ├── FINDINGS.md               # 프로토콜·앱 정적 분석 종합 보고서
    └── docs/                     # 상세 분석·설계·HA 사용 문서
```

## 오프라인 테스트

```bash
pytest -q
ruff check custom_components/bestin_cloud code/tests
```

## 주의사항

- 비공식 개인 연구 프로젝트이며 제조사(HDC)와 무관합니다.
- 실제 기기 및 공용 엘리베이터를 제어할 수 있으므로 본인 세대 권한이 있는 환경에서만 사용하세요.
- 자세한 동작·한계·업그레이드 주의사항은 [research/docs/ha/bestin_cloud.md](research/docs/ha/bestin_cloud.md)를 참고하세요.

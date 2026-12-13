# 클라우드 요청 형식의 오프라인 대조

`scripts/check_cloud.py`는 합성 요청을 분류해 **분류별 개수만** 출력한다. 네트워크 연결, 프록시, 인증, 복호화, 요청 재생 기능은 없다. 실제 세대 정보나 원본 트래픽은 사용하지 않는다.

## 실행

저장소 루트에서 실행한다. 아래 두 줄은 전송되지 않는 합성 데이터다. `UNI0000`은 예시용이다.

```sh
python3 -I scripts/check_cloud.py <<'JSONL'
{"method":"POST","path":"/hdc-unite/UNI0000.json","body":"message=%7B%22header%22%3A%7B%7D%2C%22body%22%3A%7B%7D%7D"}
{"method":"GET","path":"/v2/api/features/light/1/apply"}
JSONL
python3 -B -m unittest discover -s tests/protocol -b
```

예상 집계는 `{"B1.object": 1, "B2.light.read": 1}`이다.

## 판정 범위

입력은 한 줄에 UTF-8 JSON 객체 하나이며 줄바꿈을 포함해 65,536바이트까지 허용한다. `method`와 호스트를 제외한 `path`가 필요하다. 본문은 문자열로 전달한다. 헤더, 쿼리, 원본 경로, 임의 필드명, 본문 값과 오류 원문은 출력하지 않는다. 입력 파일이나 셸 기록은 도구의 보호 범위 밖이다.

| 출력 | 조건과 해석 |
|---|---|
| `B1.object`, `B1.string` | TR 형식의 POST 요청이며 폼의 단일 `message`가 JSON 객체다. 내부 `header`는 객체이고 `body`는 각각 객체 또는 문자열이다. 문자열만으로 암호화를 판정할 수 없다. |
| `B2.light.read`, `B2.heat.read` | fork의 일반·거실·스마트 조명 또는 난방 경로 형식과 일치하는 GET이다. |
| `B2.light.write`, `B2.heat.write` | 같은 경로 형식과 일치하는 PUT이며 본문은 JSON 객체다. 실제 동작이나 성공 여부를 뜻하지 않는다. |
| `other` | 대상 밖의 경로나 메서드다. |
| `invalid` | 크기 초과, 중복 JSON 키, 파싱 오류 또는 지원 형식의 필수 정보 누락이다. |

오류가 있거나 분류된 대상이 없으면 종료 코드는 1이다. B-1과 B-2는 [FINDINGS.md §6](../../FINDINGS.md)의 비교 가설이다. 형식 일치는 앱의 호출 주체, 실제 기기 종류, 서버 호환성을 입증하지 않는다. 범용 캡처 파일이나 HAR를 직접 처리하지 않는다.

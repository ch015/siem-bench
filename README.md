# siem-bench

> **상태: v0.3 (pre-alpha).** Windows 로그를 OCSF 1.10으로 바꾸는 `convert`, 그 변환이 내 Sigma 규칙에 주는 영향을 보는 `sigma-impact`가 **공개 데이터(EVTX-ATTACK-SAMPLES 278개 EVTX, Splunk attack_data 174개 파일)로 끝까지 실행해 확인됐다**([실사용 검증](#실사용-검증-공개-데이터)). 연구용 벤치마크(매핑 정확도·정보 손실·탐지 영향 분해)는 v0.2 그대로다. **LLM 매퍼의 실제 모델 결과는 없고**, 정답은 사람이 검토하지 않은 silver다. 무엇이 되고 안 되는지는 [아래](#v03에서-되는-것과-안-되는-것)에 있다.

**siem-bench**는 두 가지 일을 한다.

1. **도구**: 내 Windows 로그(EVTX, Splunk·Elastic·Winlogbeat·NXLog 내보내기)를 [OCSF](https://github.com/ocsf/ocsf-schema) 1.10 NDJSON으로 바꾸고, 필드마다 무엇이 OCSF 속성에 들어갔고 무엇이 빠졌는지, 내 [Sigma](https://github.com/SigmaHQ/sigma) 규칙이 원본과 OCSF에서 어떻게 다르게 발화하는지(어느 경보가 사라지고 왜 사라지는지)를 보고한다.
2. **연구 벤치마크**: OCSF 정규화의 정확도, 정보 손실, 탐지 영향을 같은 데이터·같은 정답·같은 지표로 매퍼끼리 비교한다([아래](#연구-벤치마크-v01v02)).

## 내 데이터로 5분 안에 써 보기

필요한 것: [uv](https://docs.astral.sh/uv/) 0.12 이상(또는 pipx), Python 3.12~3.14(uv가 없으면 받아 온다), 네트워크(설치할 때만). 로그는 이 컴퓨터를 떠나지 않는다.

### 1. 설치

```bash
uv tool install git+https://github.com/ch015/siem-bench     # 또는: pipx install git+https://github.com/ch015/siem-bench
siem-bench --version                                          # siem-bench 0.3.0
```

clone한 저장소에서는 `uv tool install .`(또는 `uv tool install /path/to/siem-bench`)로 설치한다. 모든 명령에 `--help`가 있다.

`uv tool install`은 `uv.lock`을 쓰지 않는다. 직접 의존성은 `pyproject.toml`에 버전이 고정돼 있지만, 그 하위 의존성은 설치할 때의 최신 버전이 된다. 하위 의존성까지 lock과 같게 설치하려면 clone한 저장소에서 다음처럼 lock을 제약 파일로 내보내 함께 준다(또는 컨테이너나 `uv sync --locked`를 쓴다).

```bash
uv export --frozen --no-dev --no-hashes --no-emit-project -o constraints.txt
uv tool install --constraints constraints.txt .
```

### 2. 로그를 OCSF로 바꾸기

```bash
siem-bench convert ./my-logs/ --out-dir out          # 파일이나 폴더(하위 폴더까지), 여러 개 가능
open out/convert-report.html                           # Linux: xdg-open
```

| 입력 | 예 |
|---|---|
| `.evtx` | 이벤트 뷰어에서 저장한 로그, `wevtutil epl` |
| 이벤트 XML | Splunk `XmlWinEventLog` 원시 이벤트(줄마다 `<Event>`), `wevtutil qe Security /f:xml` |
| JSON Lines / JSON 배열 | Winlogbeat·Elastic Agent 문서(`winlog.event_data`), Elasticsearch `_search` 결과(`hits.hits[]._source`), Splunk 내보내기(`result._raw`에 XML 이벤트), NXLog `im_msvistalog` JSON, `evtx_dump -o jsonl` |

`.gz`(`.evtx.gz` 포함)와 BOM이 있는 UTF-16·UTF-8 텍스트(PowerShell 5.1의 `>` 리디렉션 결과)는 그대로 읽는다. 형식은 파일마다 자동 판별한다(`--format`으로 지정 가능). 건너뛰는 것은 개수와 예를 보고서에 적고, `--fail-on skipped`로 CI에서 잡을 수 있다.

- 읽을 수 없는 레코드
- 폴더 안에서 로그가 아닌 파일(`unrecognised_file`). 명령줄에 이름으로 준 파일이면 오류다
- 헤더보다 짧은 잘린 EVTX(`evtx_truncated`)
- 16 MB를 넘거나 닫히지 않은 `<Event>`(`xml_record_too_large`, `xml_unclosed_event`)

**Elastic ingest 파이프라인이 ECS 필드로 옮기고 `winlog.event_data`를 지운 문서**(Elastic의 Sysmon·Security 통합)에는 이벤트 자체의 필드가 없다. 그래서 매핑이 있는 유형이면 거의 빈 레코드를 만드는 대신 건너뛰고 `no_event_data`로 센다. 원본 Winlogbeat 출력이나 `.evtx`를 쓰면 된다.

출력(`--out-dir`):

- `ocsf.ndjson`: 레코드마다 OCSF 1.10 이벤트 한 줄(core + host 프로필 + windows 확장). `--gzip`이면 `.ndjson.gz`, `--per-file`이면 입력 파일마다 `ocsf/<입력>.ndjson`.
- `convert-report.html` / `.md` / `.json`: 이벤트 유형별 OCSF 클래스와 매핑률, **Sigma 규칙이 읽는 필드(tier-1)** 중 OCSF 속성에 못 들어간 필드, 매핑 못한 필드 전체, 스키마 검증 결과, 처리량.

매핑이 있는 이벤트 유형은 35개다(Sysmon 1, 2, 3, 5~15, 17, 18, 22, 23, 26, 29 / Security 4624, 4625, 4672, 4688, 4697, 4720, 4728, 4732, 4768, 4769, 4776, 5140, 5145 / System 7045 / PowerShell 4104). 나머지 유형은 OCSF Base Event(`class_uid` 0)로 쓰고 모든 필드를 `unmapped`에 남긴다(`--unsupported skip`이면 출력하지 않음). 매핑이 모르는 필드(새 Sysmon 버전의 필드 등)도 버리지 않고 `unmapped`에 둔다. 스키마 검증은 기본으로 모든 레코드에 자체 검증기를 쓰고, `--validate both`이면 공식 OCSF JSON Schema로도 검사한다.

### 3. 내 Sigma 규칙에 주는 영향 보기

```bash
siem-bench sigma-impact --rules ./my-sigma-rules/ --logs ./my-logs/ --out-dir impact
open impact/sigma-impact.html
```

같은 규칙을 원본 필드(pySigma Windows 파이프라인)와 OCSF 변환 결과(`pySigma-pipeline-ocsf`)에 각각 적용해, 규칙마다 원본에서만 발화한 경보(**lost**)와 OCSF에서만 발화한 경보(**gained**)를 세고 원인을 단계별로 적는다.

| 단계 | 뜻 | 예 |
|---|---|---|
| schema | 그 필드에 OCSF 자리가 없다(변환기가 `unmapped`에 둠) | Sysmon 10 `CallTrace` |
| value | 변환기가 값을 바꿨다(형 변환, `-` → 빈 값, 경로 분리) | `GrantedAccess` `0x1410` → 정수 5136 |
| pipeline | 공식 OCSF 파이프라인이 변환기와 다른 클래스·경로를 읽는다 | `ParentImage` → `process.parent_process`, `image_load` → Process Activity |

출력은 `sigma-impact.html` / `.md` / `.json` / `.sarif`(SARIF 2.1.0: 바뀐 규칙마다 결과 하나)다.

- **평가 범위**: 단일 이벤트 규칙만 평가한다(상관·집계 규칙은 제외 목록에 적음). 로그 소스가 35개 유형 밖인 규칙은 범위 밖으로 센다.
- **경보가 바뀐 규칙**: 해당 레코드 예(입력 파일:레코드 번호, EventRecordID)를 최대 5개 적는다. 단일 필드로 원인을 찾지 못하면 그 단계에서 함께 바뀐 필드를 `multiple: A + B`로 적는다.
- **`id`가 같은 규칙**: 여러 개면 `<id>@<경로>`로 나눠 따로 세고 경고한다.
- **평가가 없을 때**: 규칙이나 레코드를 하나도 평가하지 못하면 보고서를 쓰고 종료 코드 2로 끝난다. CI 게이트가 공짜로 통과하지 않게 하려는 것이다.
- **메모리**: 레코드는 모두 메모리에 올린다([처리량과 크기](#처리량과-크기)).

### 로그나 규칙이 없을 때

공개 샘플 EVTX 한 개(EVTX-ATTACK-SAMPLES, GPL-3.0, 고정 커밋)와 고정 릴리스의 SigmaHQ 규칙으로 해 볼 수 있다.

```bash
curl -L -o sample.evtx "https://raw.githubusercontent.com/sbousseaden/EVTX-ATTACK-SAMPLES/4ceed2f4706daf601c212a8f91c113dd85349a2c/Credential%20Access/CA_sysmon_hashdump_cmd_meterpreter.evtx"
echo "897206ca4c3c427753fde880970048494cd5a99be9aaba6154b4e3ac499e24c9  sample.evtx" | shasum -a 256 -c -
git clone --quiet --depth 1 --branch r2026-07-01 https://github.com/SigmaHQ/sigma.git sigma-rules
siem-bench convert sample.evtx --out-dir out
siem-bench sigma-impact --rules sigma-rules/rules/windows --logs sample.evtx --out-dir impact   # 30초 안팎: 규칙 2,403개 변환이 대부분
```

저장소를 clone했다면 합성 예제(`examples/logs/`, 값은 모두 지어낸 것)도 있다: `siem-bench convert examples/logs --out-dir out`.

### CI에서 쓰기 (종료 코드)

| 코드 | 뜻 |
|---|---|
| 0 | 성공 |
| 1 | `--fail-on` 조건에 걸림 (`lint-specs`, `validate`는 검사 실패) |
| 2 | 사용법·입력 오류(잘못된 옵션, 없는 파일, 읽을 수 없는 형식, 쓸 수 없는 출력 경로, `sigma-impact`가 아무 규칙이나 레코드도 평가하지 못함) |
| 3 | 내부 오류(`SIEM_BENCH_DEBUG=1`이면 traceback) |

```bash
siem-bench convert logs/ --out-dir out --fail-on invalid,skipped           # 스키마 위반 레코드나 읽지 못한 레코드가 있으면 1
siem-bench sigma-impact --rules rules/ --logs logs/ --fail-on lost         # 원본에서 발화했는데 OCSF에서 사라진 경보가 있으면 1
```

`--fail-on` 값: `convert`는 `invalid`, `skipped`, `unsupported`, `sigma-impact`는 `lost`, `gained`, `changed`, `not-converted`. SARIF 파일은 코드 스캐닝 도구에 올릴 수 있다.

### 처리량과 크기

Apple M4 Pro(24 GB, macOS 26.5, Python 3.12)에서 [실사용 검증](#실사용-검증-공개-데이터) 때 잰 벽시계 값이다. 같은 기기에서 다른 작업이 함께 돌아 부하가 없을 때보다 느릴 수 있다. 100만 건은 공개 데이터 파일을 반복해 만든 입력이다.

| 작업 | 입력 | 레코드 | 시간 | 처리량 | 최대 메모리 |
|---|---|---|---|---|---|
| `convert` (자체 검증, gzip 출력) | Splunk attack_data XML 반복 | 1,280,660 | 476초 | 2,696건/초 | 73 MiB |
| `convert` (자체 검증, gzip 출력) | EVTX-ATTACK-SAMPLES EVTX 반복 | 1,008,828 | 224초 | 4,528건/초 | 63 MiB |
| `convert --validate both` | attack_data 174개 파일 | 320,165 | 385초 | 832건/초 | |
| `sigma-impact` (SigmaHQ 규칙 2,121개 평가) | attack_data 174개 파일 | 317,211(매핑 있는 것) | 54분(평가 52분) | | 약 3.0 GiB |

`convert`는 스트리밍이라 메모리가 입력 크기와 거의 무관하다(JSON 배열이나 단일 JSON 문서는 통째로 읽으므로 큰 입력은 JSON Lines로 줄 것). `sigma-impact`는 모든 레코드를 메모리에 올린다.

### 컨테이너로 실행

베이스 이미지는 digest로 고정했다(`Dockerfile`). 실행할 때 네트워크가 필요 없고 비특권 사용자로 돈다.

```bash
docker build -t siem-bench:0.3.0 .
docker run --rm -v "$PWD/my-logs:/in:ro" -v "$PWD/out:/out" siem-bench:0.3.0 convert /in --out-dir /out
```

## 실사용 검증 (공개 데이터)

"실사용 검증됨"은 실제 공개 데이터와 공개 규칙으로 새 clone에서 끝까지 돌려 결과를 확인했다는 뜻이다. 합성 데이터로만 확인한 기능은 그렇게 부르지 않는다. 명령, 버전, 출력 일부는 [docs/real-use.md](docs/real-use.md)에 있고, `scripts/real_use.sh OUT_DIR`가 같은 단계를 처음부터(또는 중단한 곳부터) 다시 돌린다.

| 데이터 | 고정 | 입력 | 결과 |
|---|---|---|---|
| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (GPL-3.0, 재배포 안 함) | 커밋 `4ceed2f4`, 파일 278개 SHA-256 | `.evtx` 278개, 레코드 37,364건 | 읽기 실패 0. 매핑된 유형 4,376건, 나머지는 Base Event(RPC, BITS, RDP 등 121개 유형). 자체 검증기와 공식 JSON Schema가 레코드 단위로 모두 일치(무효 54건 = 원본에 행위자가 없는 Sysmon 5·6) |
| [Splunk attack_data](https://github.com/splunk/attack_data) (Apache-2.0, 재배포 안 함) | 커밋 `282ddc73`, 파일 174개 SHA-256(LFS oid) | XmlWinEventLog 174개, 레코드 320,165건 | 읽기 실패 0. 매핑된 유형 317,211건. 두 검증기 일치(무효 268건 = Sysmon 5·6 행위자 없음) |
| SigmaHQ 규칙 (DRL-1.1) | 릴리스 `r2026-07-01`, 파일 2,403개 SHA-256 | Windows 규칙 중 단일 이벤트·범위 안 2,121개 | EVTX: native 1,031 → OCSF 799 경보(lost 239, gained 7). attack_data: native 10,273 → OCSF 9,923(lost 875, gained 525). native에서 발화한 규칙 중 OCSF에서도 발화한 비율 77.5% / 83.9% |

이 결과로 확인된 것: 변환 전후로 탐지가 사라지는 주된 원인은 OCSF 구성에 자리가 없는 필드(예: `CallTrace`)보다 **값 변환**(`GrantedAccess`의 정수화, 레지스트리 경로 분리)과 **공식 OCSF Sigma 파이프라인과의 경로 차이**(`process.parent_process` 대 `actor.process`, Module Activity 대 Process Activity, Security 4624/4625에 붙는 존재하지 않는 `type_uid` 3002001)였다. 자세한 표는 [docs/real-use.md](docs/real-use.md)에 있다.

## v0.3에서 되는 것과 안 되는 것

**되는 것** ("실사용 검증됨" 표시는 위 공개 데이터로 확인함)

- `convert`: EVTX·이벤트 XML·Splunk·Winlogbeat/Elastic 입력 (실사용 검증됨: EVTX, Splunk XML). Winlogbeat/Elastic·NXLog·evtx_dump JSON은 **합성 데이터와 OTRF(NXLog) 레코드로만** 확인했다
- 35개 유형의 OCSF 매핑, Base Event 보존, 자체 검증기(제약 포함)와 공식 OCSF JSON Schema 교차 검증 (실사용 검증됨)
- `sigma-impact`: 원본 ↔ OCSF 경보 차이와 원인, SARIF (실사용 검증됨)
- tier-1 필드 자동 계산(`tiers`), 파일 단위 이어 가기(`--per-file --resume`), 종료 코드 규약, `uv tool install`(로컬 clone 경로로 확인), 컨테이너 빌드(Rancher Desktop에서 빌드하고 `--network none`으로 실행해 확인)
- (v0.2 그대로) 연구 벤치마크: G1 정답, 정확도·손실, 탐지 영향 분해(Δ_schema / Δ_g1_value / Δ_pipeline / Δ_mapper), SQLite 백엔드 교차 검증. v0.2 실데이터 실행 결과는 v0.3 코드에서도 바이트 단위로 같다(실행 시간은 사전 필터로 약 12분 → 약 7분)

**안 되는 것 (아직)**

- 35개 밖의 이벤트 유형(예: Security 4663, 5136, 5156, 4648, Sysmon 19~21 WMI, 24, 25, 27, 28): Base Event로만 나간다. 실제 EVTX-ATTACK-SAMPLES 레코드의 88%가 이런 유형이었다
- Sysmon 5·6은 원본에 행위자(actor) 정보가 없어 OCSF 필수 속성 `actor`를 채우지 않는다(지어내지 않음). 이 레코드는 두 검증기 모두 무효로 판정한다
- 상관·집계·`near` 규칙, 35개 유형 밖의 로그 소스(Sysmon WMI, 방화벽, 프록시 등)는 `sigma-impact`가 평가하지 않는다. Windows 이외 로그(Linux, CloudTrail)는 없다
- Elastic ingest 파이프라인이 `winlog.event_data`를 지우고 ECS 필드로만 남긴 문서는 변환하지 않는다. 건너뛰고 `no_event_data`로 센다(ECS → 원본 이름 역매핑 없음). Splunk의 비XML `WinEventLog`(key=value 텍스트) 형식은 읽지 않는다
- `sigma-impact`는 모든 레코드를 메모리에 올린다. 수백만 건은 나눠서 돌려야 한다
- 공식 OCSF 서버(ocsf-server 컨테이너) `/api/v2/validate`로 교차 검증하기: 안 됨(JSON Schema로만 함)
- **실제 LLM 결과가 없다**(유료 API를 부르지 않았다). **사람이 검토한 정답이 없다**(silver). Gained 경보의 원인 판정은 양식만 있다
- 실제 계정·원격 환경 대상 기능은 없다(이 도구는 파일만 읽는다)

비밀값은 필요 없다. CI는 비밀값 없이 돌고(`SIEM_BENCH_LLM_LIVE=0`), 공개 데이터를 받는 실사용 검증 job은 수동 실행(`workflow_dispatch`)이다.

## 문제 보고

버그는 GitHub 이슈로, 보안 취약점은 [SECURITY.md](SECURITY.md)에 따라 비공개로 보고한다. 이슈에는 명령줄, `siem-bench --version`, 입력 형식을 적되 실제 로그는 올리지 말 것. 변경 내역은 [CHANGELOG.md](CHANGELOG.md)에 있다.

---

## 연구 벤치마크 (v0.1/v0.2)

이 절부터는 연구용 벤치마크다. 측정 대상은 세 가지다.

1. **정확도**: 이벤트가 올바른 OCSF 클래스와 활동으로 분류되고, 필드가 올바른 경로와 값으로 옮겨지는가.
2. **손실**: 원본 정보 중 무엇이 사라지는가. 특히 탐지에 쓰이는 필드가 사라지는가.
3. **탐지 영향**: 같은 Sigma 규칙을 원본 로그와 OCSF 로그에 적용했을 때 결과가 얼마나 달라지는가. 그 차이는 선택한 OCSF 구성으로 표현할 수 없어서인가, 규칙 변환 파이프라인 때문인가, 매퍼 오류 때문인가.

**규칙 기반 매퍼**와 **LLM 기반 매퍼**(직접 생성 방식, LLM이 매핑 명세를 작성하는 방식 등)를 같은 데이터, 같은 정답, 같은 지표로 비교한다. 설계는 [DESIGN.md](DESIGN.md)에 있다.

### 왜 필요한가

정규화가 틀리면 탐지는 조용히 실패한다. `CommandLine` 하나가 빠지거나 부모 프로세스 정보가 엉뚱한 경로에 들어가도 오류 메시지는 나오지 않는다. 경보가 나오지 않을 뿐이다.

LLM으로 파서와 OCSF 매핑을 만드는 연구(예: [Matryoshka](https://arxiv.org/abs/2506.17512))와 로깅 표준 간 탐지 효용 비교 연구(예: [arXiv 2605.05531](https://arxiv.org/abs/2605.05531))가 이미 있다. siem-bench는 하나의 OCSF 구성 안에서 **매퍼 간 차이가 탐지 손실로 어떻게 이어지는지를 원인별로 분해**하는 데 집중한다. 관련 연구 비교는 [DESIGN.md §1.2](DESIGN.md#12-관련-연구-r3-본문-일부-확인)에 있다.

### 벤치마크 빠른 시작

uv 0.12 이상(0.12.19에서 확인), Python 3.12·3.13·3.14(기본 3.12). 아래 명령은 네트워크 없이 동작한다(패키지 설치 제외).

```bash
git clone https://github.com/ch015/siem-bench.git
cd siem-bench
uv sync --locked                                   # 고정된 의존성 설치(uv.lock)
uv run pytest                                      # 오프라인 테스트(합성 픽스처만 사용)
uv run siem-bench run experiments/sample.yaml --out results/sample   # 합성 샘플로 전체 파이프라인 실행
cat results/sample/report.md
```

샘플 실행은 매퍼 4종(`rule-ref`, `unmapped-baseline`, 그리고 **합성 응답을 재생하는** `llm-direct-mock`, `llm-spec-author-mock`)과 합성 Sigma 규칙 12개(`examples/sigma/`)로 정확도·손실·탐지 영향을 모두 계산한다. `results/sample/`에 `report.json`(같은 입력이면 바이트 단위로 같음), `report.md`, `manifest.json`(run_id, 실행 시각, 환경, git 커밋과 작업 트리 변경 여부), `gold.jsonl`, 매퍼별 출력 `outputs.<mapper>.jsonl`, 탐지 상세 `detection.json`, 사람 검토용 빈 양식 `review-gained-alerts.csv`를 쓴다. `--out`을 빼면 `results/<실험 이름>/<run_id>/`에 쓴다. `results/`는 git에서 제외된다. `report.json`에는 결과를 만든 입력의 지문(include를 펼친 명세, 매퍼 매핑 파일, 벤더링 스키마, `uv.lock`)이 들어 있다.

실험 파일 안의 상대 경로는 그 파일의 위치를 기준으로 풀린다. 그래서 다른 디렉터리에서 `uv run --project <저장소> siem-bench run <저장소>/experiments/sample.yaml --out <어디든>`으로도 실행된다.

#### 실제 데이터로 실행 (선택, 네트워크 필요)

```bash
# v0.1: 정확도와 손실 (OTRF zip 12개, 레코드 유형·데이터셋당 200건 표본)
uv run siem-bench fetch --experiment experiments/v0.1-rule.yaml   # 실험이 쓰는 OTRF zip만 받아 SHA-256 검증 (data/, git 제외)
uv run siem-bench run experiments/v0.1-rule.yaml --out results/v0.1-rule

# v0.2: 탐지 영향 (같은 12개 데이터셋 전체 레코드 + SigmaHQ r2026-07-01 Windows 규칙)
uv run siem-bench fetch --experiment experiments/v0.2-detect.yaml
uv run siem-bench fetch-sigma                                      # SigmaHQ 규칙 2,403개, 파일마다 SHA-256 검증 (data/sigma/, git 제외)
uv run siem-bench run experiments/v0.2-detect.yaml --out results/v0.2-detect   # 이 기기(Apple Silicon)에서 약 7분
uv run siem-bench crosscheck-sqlite --experiment experiments/v0.2-detect.yaml    # 평가기를 pySigma SQLite 백엔드와 대조(native + 정답 OCSF, 약 8분)
```

`fetch`는 `specs/datasets/otrf-atomic-windows.yaml`에 고정된 커밋과 SHA-256으로 받고, 체크섬이 다르면 실패한다. 받은 파일은 저장소 안 경로 그대로 `data/raw/<레지스트리>/` 아래에 두므로 이름이 같은 파일끼리 덮어쓰지 않는다. 모두 받은 뒤 다시 검증한다. 데이터셋 선택은 고정된 분할 파일(`specs/splits/otrf-atomic-windows.json`)의 dev 분할에서 전술별 층화로 12개다. `fetch-sigma`는 `specs/sigma/sigmahq.yaml`(릴리스 `r2026-07-01`, 커밋 `552f3fee`)의 소스 아카이브를 받아 `specs/sigma/sigmahq-rules.json`에 적힌 파일만 꺼내고 각각의 SHA-256을 검사한다. 규칙(DRL-1.1)은 저장소에 넣지 않는다. 테스트와 샘플 실행은 이 단계들을 쓰지 않는다.

#### 그 밖의 명령

| 명령 | 하는 일 |
|---|---|
| `siem-bench lint-specs` | G1 명세를 고정 스키마로 검사 |
| `siem-bench map --input FILE.jsonl [--mapper rule-ref]` | OTRF 형식 JSONL을 OCSF JSONL로 변환해 출력 |
| `siem-bench validate --input FILE.jsonl [--official]` | OCSF JSONL을 스키마(C1)로, 또는 공식 OCSF JSON Schema로 검증. 출력이 없는(`"ocsf": null`) 행은 `skipped`로 따로 센다 |
| `siem-bench tiers [--rules DIR] [--compare-specs specs/gold/dev]` | Sigma 규칙이 유형마다 읽는 필드(tier-1) 계산, G1의 손 tier와 비교 |
| `siem-bench splits [--write FILE]` | 시뮬레이션 그룹 단위 dev/test 분할 출력 또는 고정 파일 작성 |
| `siem-bench fetch --split dev --select N` | 고정 분할에서 전술별 층화로 N개를 골라 받기 |
| `siem-bench fetch --registry specs/datasets/evtx-attack-samples.yaml` | 실사용 검증 데이터 받기(EVTX-ATTACK-SAMPLES, `splunk-attack-data.yaml`도 같음) |
| `siem-bench profile [--input FILE.jsonl]` | 이벤트 유형 분포 집계 |
| `siem-bench fetch-sigma` | 고정된 SigmaHQ 규칙을 받아 파일별 SHA-256 검증 (네트워크) |
| `siem-bench crosscheck-sqlite --experiment FILE` | native 경보와 정답 OCSF 경보를 자체 평가기와 pySigma-backend-sqlite로 각각 계산해 비교 |
| `siem-bench review-form --experiment FILE --out F.csv` | 정답 사람 검토용 빈 양식 내보내기 ([docs/review-procedure.md](docs/review-procedure.md)) |
| `siem-bench review-summary F.csv ...` | 채운 검토 양식의 판정 집계 |

#### 벤치마크 결과 요약 (v0.2, silver 정답 기준)

- **Sigma 탐지 영향**: SigmaHQ `r2026-07-01`의 Windows 규칙을 범위·상태·단일 이벤트 조건으로 고르고, 원본(G0)·G1이 담을 수 있는 필드만 남긴 원본·정답 정렬(G1)·공식 OCSF 파이프라인·매퍼 출력 다섯 가지에 같은 규칙을 적용한다. **실제 OTRF 데이터(12개 데이터셋, 27,903건)와 규칙 1,528개로 실행했다**. 경보는 native 145 / G1 정렬 177 / 공식 OCSF 파이프라인 453건이었고, 공식 파이프라인(커밋 `3a84aec8`)의 결함 두 가지(Security 4624에 없는 `type_uid` 3002001, registry 규칙의 `Image`를 클래스에 없는 `reg_key.path`로 바꿈)가 Δ_pipeline의 대부분을 설명했다([DESIGN.md §17.3](DESIGN.md#173-v02-실측-결과-참고용-silver-정답-기준))
- 평가기 교차 검증: native 집합과 정답 OCSF 집합을 `pySigma-backend-sqlite` 결과와 비교해 실제 데이터에서 둘 다 완전히 일치했다
- LLM 매퍼 코드 경로: `llm-direct`, `llm-spec-author`, 캐시와 재생, 호출·토큰·비용 상한, opt-in Anthropic 공급자. 테스트와 샘플은 **합성 응답 재생**으로만 돈다. 보고서의 `llm-*-mock` 수치는 어떤 모델의 성능도 아니다
- v0.3에서 찾은 벤치마크 결함: G1의 Security 4624 명세가 OCSF 제약 두 가지(Authentication의 `service`/`dst_endpoint` 중 하나, `logon_process`의 pid/uid 중 하나)를 어긴다. 공식 JSON Schema 교차 검증으로 드러났다. v0.2 수치의 비교 가능성을 위해 G1은 고치지 않았다(변환기 사본만 고침, DESIGN §18)

### 측정 방식 (요약)

```
원본 로그 ─▶ native(G0) ─┬─▶ 매퍼 ─▶ OCSF ─▶ 스키마 검증 / 정답 대비 채점
                        │
                        ├─▶ Sigma(원본 필드)                          ─▶ A_native     ┐ Δ_schema   : OCSF 구성(G1)에 자리가 없는 필드
   G0, G1이 담는 필드만 ──┼─▶ Sigma(원본 필드, 원래 값)                 ─▶ A_gold*repr  ┤ Δ_g1_value : G1이 값을 바꿔 담음(변환, '-' → 빈 값)
   정답 OCSF ────────────┼─▶ Sigma(G1 정렬: G1 경로로 읽음)             ─▶ A_gold*      ┤ Δ_pipeline : 규칙 변환 파이프라인 결함
   정답 OCSF ────────────┼─▶ Sigma(pySigma-pipeline-ocsf)              ─▶ A_gold       ┤ Δ_mapper   : 매퍼 오류
   매퍼 OCSF ────────────┴─▶ Sigma(pySigma-pipeline-ocsf)              ─▶ A_mapper     ┘
```

각 Δ는 **놓친 경보(Lost)와 추가된 경보(Gained)를 따로** 보고한다. 대상 스키마는 OCSF 1.10.0에 host 프로파일과 windows 확장을 더한 구성으로 고정한다.

주요 지표: Field F1(경로+값, 주 지표), Class/Activity Accuracy, Schema Validity, Hallucination, Source Field Coverage, Critical Field Loss, 탐지 Lost/Gained, Rule Convertibility, 비용과 지연, 반복 실행 일치도. 정의는 [DESIGN.md §6](DESIGN.md#6-평가-지표-정의)에 있다.

### 데이터와 표준

siem-bench는 공개 데이터와 공개 표준만 사용한다. **현재 방침은 원본 로그와 Sigma 규칙을 이 저장소에 재배포하지 않는 것이다.** 고정된 커밋과 해시로 사용자 환경에 내려받는다. 원본 값을 담은 레코드 단위 정답(dev 분할, MIT/Apache 출처)을 공개할지는 아직 정하지 않았다(v0.2에서도 공개하지 않음).

LLM 학습 데이터 오염을 막기 위해 **보류(held-out) 유형의 명세와 참조 매핑, test 분할의 검토된 정답은 공개하지 않을 계획**이다(v0.1에는 아직 없다). 공개 명세 파일에는 canary 문자열(`specs/CANARY`)을 넣는다. 자세한 내용은 [DESIGN.md §4.4](DESIGN.md#44-라이선스-준수와-공개-정책)와 [§7.4](DESIGN.md#74-분할과-오염-대응-r2-개정)에 있다.

| 출처 | 용도 | 라이선스 |
|---|---|---|
| [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) | 원본 로그(1차, v0.1에서 사용) | LICENSE는 MIT, README에 GPL-3.0 절 잔존(아래 주의) |
| [Splunk attack_data](https://github.com/splunk/attack_data) | 실사용 검증(v0.3, Windows XML 174개, 고정 커밋·SHA-256) | Apache-2.0 |
| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | 실사용 검증(v0.3, EVTX 278개, 로컬 전용·재배포 안 함) | GPL-3.0 |
| [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) | 공격 절차 참조 | MIT |
| [OCSF schema](https://github.com/ocsf/ocsf-schema) | 대상 스키마(설명을 지운 컴파일본, 제약·캡션, 클래스별 JSON Schema를 포함, [NOTICE](NOTICE)) | Apache-2.0 |
| [SigmaHQ rules](https://github.com/SigmaHQ/sigma) | 탐지 규칙 | Detection Rule License 1.1 |
| [pySigma](https://github.com/SigmaHQ/pySigma) | 규칙 파싱 | LGPL-2.1 |
| [pySigma-pipeline-ocsf](https://github.com/SigmaHQ/pySigma-pipeline-ocsf) | Sigma → OCSF 주 참조 파이프라인 | MIT |
| [evtx](https://github.com/omerbenamram/pyevtx-rs) 0.15.0 (Rust [evtx](https://github.com/omerbenamram/evtx) 바인딩) | EVTX 파싱 | MIT 또는 Apache-2.0 |
| [jsonschema](https://github.com/python-jsonschema/jsonschema) 4.26.0 | 공식 OCSF JSON Schema 검증 | MIT |
| [MITRE ATT&CK](https://github.com/mitre-attack/attack-stix-data) | 기법 레이블 | MITRE ATT&CK License |

라이선스는 2026-11-29(EVTX-ATTACK-SAMPLES, attack_data, evtx는 2026-12-02)에 저장소 단위로 확인했고, OTRF 메타데이터 100개에는 별도 라이선스 언급이 없음을 확인했다. 개별 데이터 파일 안의 예외까지는 확인하지 않았다. 확인한 항목과 미확인 항목은 [DESIGN.md §14](DESIGN.md#14-사실-확인-로그)에 있다.

> **OTRF 라이선스 주의**: OTRF Security-Datasets의 LICENSE 파일은 MIT지만(2021-08-02에 GPL-3.0에서 변경), README에는 아직 "License: GPL-3.0" 절이 있다. siem-bench는 OTRF 데이터를 GPL-3.0일 수도 있다고 보고, 원본과 원본 값이 든 파생 정답을 배포하지 않는다. 자세한 내용은 [DESIGN.md §4.1](DESIGN.md#41-원본-로그-데이터셋)에 있다.

LLM 매퍼 실험(v0.4)의 비용은 공식 단가 기준으로 약 $611(54,000호출)로 추정한다. 이는 호출당 토큰을 가정한 추정치이며 파일럿 측정 후 갱신한다([DESIGN.md §12.1](DESIGN.md#121-llm-호출-수와-비용-추정-r3-금액-추정-추가)).

### 저장소 구성

| 경로 | 내용 |
|---|---|
| `src/siem_bench/` | 패키지: `inputs`(EVTX·XML·JSON 리더), `convert`(변환기, 보고서), `adapters`(OTRF → G0), `ocsf`(스키마, 검증, 공식 JSON Schema), `mapping`(엔진, 변환), `gold`(G1, 생성기, 검토 양식), `mappers`(rule-ref, baseline, LLM), `llm`(공급자, 상한, 프롬프트), `detection`(Sigma 평가기, 파이프라인, 탐지 영향, `sigma-impact`, tier 계산, SQLite 교차 검증), `data`(변환 매핑 35개 유형, Sigma 범위, tier, OCSF JSON Schema), `scoring`, `datasets`, `experiment.py`, `cli.py`, `userreport.py` |
| `specs/` | 고정값: `ocsf/CONFIG`, `datasets/*.yaml`(레지스트리: OTRF, EVTX-ATTACK-SAMPLES, Splunk attack_data), `gold/dev/*.yaml`(G1), `sigma/`(SigmaHQ 커밋과 파일 해시, v0.2 범위), `CANARY` |
| `experiments/` | 실행 구성(`sample`, `v0.1-rule`, `v0.2-detect`, 실행하지 않는 `llm-live.example`) |
| `examples/` | 합성 샘플 `sample/`, 합성 Windows 로그 `logs/`, 합성 Sigma 규칙 `sigma/`, 합성 LLM 응답 `llm/`(모두 직접 생성, 실제 데이터나 모델 출력 아님) |
| `docs/` | 실사용 검증 기록(`real-use.md`), 사람 검토 절차 |
| `scripts/` | 실사용 검증 실행(`real_use.sh`), 스키마·제약·JSON Schema 벤더링, 레지스트리·Sigma 해시 목록 생성(네트워크 필요), 합성 샘플·로그·LLM 응답 생성 |
| `tests/` | 오프라인 테스트와 합성 픽스처 |

### 로드맵

| 버전 | 내용 |
|---|---|
| v0.0 | 설계 확정 전 선행 과제: 관련 연구 조사, OCSF 파이프라인과 검증 도구 점검 |
| v0.1 | Windows(Sysmon, Security) 어댑터, 분할(데이터셋 단위), 정답 명세, 규칙 기반 매퍼, 정확도와 손실 채점 |
| v0.2 | Sigma 평가기, 탐지 영향(Δ_schema / Δ_g1_value / Δ_pipeline / Δ_mapper), LLM 매퍼 인터페이스와 오프라인 재생 |
| **v0.3 (현재)** | 실사용 도구: `convert`, `sigma-impact`, 35개 유형, 공식 JSON Schema 교차 검증, tier-1 자동 계산, 공개 데이터 실사용 검증 |
| v0.4 | 가설 사전 등록 후 LLM 매퍼(실호출)와 외부 매퍼 평가, 비용·지연·재현성 지표 |
| v0.5 | Linux / CloudTrail 소스, 주석자 간 일치도 연구, G1 tier 자동값 반영 |
| v0.6 | 일반화(held-out 유형, 값 암기 민감도, 컷오프 이후 데이터), 오류 원인 분석 |
| v0.7~v0.9 | 제출 형식과 비공개 분할 채점 절차, 보고서 도구, 실험실 안전 지침, 지표 동결 |
| v1.0 | 벤치마크 사양 동결, 기준 결과와 기술 보고서 공개 |

자세한 내용은 [DESIGN.md §13](DESIGN.md#13-로드맵)에 있다.

## 기여

초기 단계라 이슈와 토론 중심으로 받을 예정이다. 기여 원칙:

- 공개 표준, 공개 데이터, 일반 지식만 사용한다. 비공개 매핑, 내부 문서, 비공개 코드는 사용하지 않는다(클린룸 원칙).
- 라이선스가 없는 저장소의 내용은 복사하지 않는다.
- 테스트 픽스처는 직접 만든 합성 데이터만 쓴다.

`CONTRIBUTING.md`는 아직 없다.

## 라이선스

이 저장소의 코드와 문서는 [MIT License](LICENSE)를 따른다. 외부 데이터셋, Sigma 규칙, ATT&CK 데이터는 각 출처의 라이선스를 따른다.

MITRE ATT&CK®은 The MITRE Corporation의 등록 상표다.

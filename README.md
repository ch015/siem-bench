# siem-bench

> **상태: v0.2 (pre-alpha).** 매핑 정확도·정보 손실 측정과 **Sigma 탐지 영향 분해**(실제 OTRF 데이터와 고정된 SigmaHQ 규칙으로 실행함)가 동작한다. **LLM 매퍼는 인터페이스와 오프라인 재생 경로만 있고, 실제 모델 결과는 없다.** 정답은 아직 사람이 검토하지 않은 **silver**다. 무엇이 되고 안 되는지는 [아래](#v02에서-되는-것과-안-되는-것)에 있다. 설계는 [DESIGN.md](DESIGN.md)에 있다.

**siem-bench**는 보안 로그를 [OCSF](https://github.com/ocsf/ocsf-schema)로 정규화하는 과정을 측정하는 공개 연구 벤치마크다. 측정 대상은 세 가지다.

1. **정확도**: 이벤트가 올바른 OCSF 클래스와 활동으로 분류되고, 필드가 올바른 경로와 값으로 옮겨지는가.
2. **손실**: 원본 정보 중 무엇이 사라지는가. 특히 탐지에 쓰이는 필드가 사라지는가.
3. **탐지 영향**: 같은 [Sigma](https://github.com/SigmaHQ/sigma) 규칙을 원본 로그와 OCSF 로그에 적용했을 때 결과가 얼마나 달라지는가. 그 차이는 선택한 OCSF 구성으로 표현할 수 없어서인가, 규칙 변환 파이프라인 때문인가, 매퍼 오류 때문인가.

**규칙 기반 매퍼**와 **LLM 기반 매퍼**(직접 생성 방식, LLM이 매핑 명세를 작성하는 방식 등)를 같은 데이터, 같은 정답, 같은 지표로 비교한다.

## 왜 필요한가

정규화가 틀리면 탐지는 조용히 실패한다. `CommandLine` 하나가 빠지거나 부모 프로세스 정보가 엉뚱한 경로에 들어가도 오류 메시지는 나오지 않는다. 경보가 나오지 않을 뿐이다.

LLM으로 파서와 OCSF 매핑을 만드는 연구(예: [Matryoshka](https://arxiv.org/abs/2506.17512))와 로깅 표준 간 탐지 효용 비교 연구(예: [arXiv 2605.05531](https://arxiv.org/abs/2605.05531))가 이미 있다. siem-bench는 하나의 OCSF 구성 안에서 **매퍼 간 차이가 탐지 손실로 어떻게 이어지는지를 원인별로 분해**하는 데 집중한다. 관련 연구 비교는 [DESIGN.md §1.2](DESIGN.md#12-관련-연구-r3-본문-일부-확인)에 있다.

## 빠른 시작

필요한 것: [uv](https://docs.astral.sh/uv/) 0.12 이상(0.12.19에서 확인). 지원 Python은 **3.12, 3.13, 3.14**다. 기본은 3.12(`.python-version`)이고, 없으면 uv가 내려받는다. 아래 명령은 네트워크 없이 동작한다(패키지 설치 제외).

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

### 실제 데이터로 실행 (선택, 네트워크 필요)

```bash
# v0.1: 정확도와 손실 (OTRF zip 12개, 레코드 유형·데이터셋당 200건 표본)
uv run siem-bench fetch --experiment experiments/v0.1-rule.yaml   # 실험이 쓰는 OTRF zip만 받아 SHA-256 검증 (data/, git 제외)
uv run siem-bench run experiments/v0.1-rule.yaml --out results/v0.1-rule

# v0.2: 탐지 영향 (같은 12개 데이터셋 전체 레코드 + SigmaHQ r2026-07-01 Windows 규칙)
uv run siem-bench fetch --experiment experiments/v0.2-detect.yaml
uv run siem-bench fetch-sigma                                      # SigmaHQ 규칙 2,403개, 파일마다 SHA-256 검증 (data/sigma/, git 제외)
uv run siem-bench run experiments/v0.2-detect.yaml --out results/v0.2-detect   # 이 기기(Apple Silicon)에서 11~18분
uv run siem-bench crosscheck-sqlite --experiment experiments/v0.2-detect.yaml    # 평가기를 pySigma SQLite 백엔드와 대조(native + 정답 OCSF, 약 7분)
```

`fetch`는 `specs/datasets/otrf-atomic-windows.yaml`에 고정된 커밋과 SHA-256으로 받고, 체크섬이 다르면 실패한다. 받은 파일은 저장소 안 경로 그대로 `data/raw/<레지스트리>/` 아래에 두므로 이름이 같은 파일끼리 덮어쓰지 않는다. 모두 받은 뒤 다시 검증한다. 데이터셋 선택은 고정된 분할 파일(`specs/splits/otrf-atomic-windows.json`)의 dev 분할에서 전술별 층화로 12개다. `fetch-sigma`는 `specs/sigma/sigmahq.yaml`(릴리스 `r2026-07-01`, 커밋 `552f3fee`)의 소스 아카이브를 받아 `specs/sigma/sigmahq-rules.json`에 적힌 파일만 꺼내고 각각의 SHA-256을 검사한다. 규칙(DRL-1.1)은 저장소에 넣지 않는다. 테스트와 샘플 실행은 이 단계들을 쓰지 않는다.

### 그 밖의 명령

| 명령 | 하는 일 |
|---|---|
| `siem-bench lint-specs` | G1 명세를 고정 스키마로 검사 |
| `siem-bench map --input FILE.jsonl [--mapper rule-ref]` | OTRF 형식 JSONL을 OCSF JSONL로 변환해 출력 |
| `siem-bench validate --input FILE.jsonl` | OCSF JSONL을 스키마(C1)로 검증. 출력이 없는(`"ocsf": null`) 행은 `skipped`로 따로 센다 |
| `siem-bench splits [--write FILE]` | 시뮬레이션 그룹 단위 dev/test 분할 출력 또는 고정 파일 작성 |
| `siem-bench fetch --split dev --select N` | 고정 분할에서 전술별 층화로 N개를 골라 받기 |
| `siem-bench profile [--input FILE.jsonl]` | 이벤트 유형 분포 집계 |
| `siem-bench fetch-sigma` | 고정된 SigmaHQ 규칙을 받아 파일별 SHA-256 검증 (네트워크) |
| `siem-bench crosscheck-sqlite --experiment FILE` | native 경보와 정답 OCSF 경보를 자체 평가기와 pySigma-backend-sqlite로 각각 계산해 비교 |
| `siem-bench review-form --experiment FILE --out F.csv` | 정답 사람 검토용 빈 양식 내보내기 ([docs/review-procedure.md](docs/review-procedure.md)) |
| `siem-bench review-summary F.csv ...` | 채운 검토 양식의 판정 집계 |

## v0.2에서 되는 것과 안 되는 것

"된다"는 실제 데이터와 실제 도구로 끝까지 한 번 실행해 결과를 얻었다는 뜻이다. 실행한 명령과 결과는 [DESIGN.md §17](DESIGN.md#17-v02-구현-현황과-실측)에 있다.

**되는 것**

- (v0.1) OCSF 1.10.0 스키마(core + host 프로파일 + windows 확장, 클래스 88개) 고정과 해시 검사, 자체 검증기. OTRF 레코드(네 가지 수집기 형식) → G0 어댑터. 이벤트 유형 6종(Sysmon 1/3/11/13, Security 4624/4688)의 G1 정답 명세. `rule-ref`, `unmapped-baseline`. Field F1 등 정확도·손실 지표와 데이터셋 클러스터 부트스트랩 CI. 체크섬 검증 다운로드, 고정 분할, 결정론적 보고서
- **Sigma 탐지 영향(v0.2)**: SigmaHQ `r2026-07-01`(커밋 고정, 파일별 SHA-256)의 Windows 규칙을 범위·상태·단일 이벤트 조건으로 고르고, 원본(G0)·G1이 담을 수 있는 필드만 남긴 원본·정답 정렬(G1)·공식 OCSF 파이프라인(`pySigma-pipeline-ocsf`)·매퍼 출력 다섯 가지에 같은 규칙을 적용한다. Δ_schema(구성에 자리가 없음) / Δ_g1_value(G1이 값을 바꿈) / Δ_pipeline / Δ_mapper를 Lost와 Gained로 따로 내고, 원인을 필드 단위로 분해한다. Rule Convertibility, 규칙 단위 보존율, 수식어 사용 빈도를 보고한다. **실제 OTRF 데이터(12개 데이터셋, 27,903건)와 규칙 1,528개로 실행했다**. 경보는 native 145 / G1 정렬 177 / 공식 OCSF 파이프라인 453건이었고(G1 표현 가능 필드만 쓴 경우는 §17.3), 공식 파이프라인(커밋 `3a84aec8`)의 결함 두 가지(Security 4624에 없는 `type_uid` 3002001을 붙임, registry 규칙의 `Image`를 클래스에 없는 `reg_key.path`로 바꿈)가 Δ_pipeline의 대부분을 설명했다(silver 정답 기준 잠정 수치, [DESIGN.md §17.3](DESIGN.md#173-v02-실측-결과-참고용-silver-정답-기준))
- 평가기 교차 검증: 같은 규칙을 공식 `pySigma-backend-sqlite`로 SQL로 바꿔 돌린 결과와 비교한다. 대상은 **native 집합(native 파이프라인)과 정답 OCSF 집합(`pySigma-pipeline-ocsf`)** 두 가지이고, 실제 데이터에서 둘 다 완전히 일치했다(목록 아래 경로를 읽는 경우는 SQL 한 행에 담을 수 없어 건너뛰고 센다). G1 정렬 집합과 매퍼 집합은 같은 평가기·접근자를 쓰므로 따로 대조하지 않았다
- **LLM 매퍼 코드 경로(v0.3 준비)**: `llm-direct`(이벤트마다 OCSF JSON 생성), `llm-spec-author`(유형마다 매핑 명세 작성 → 결정론적 실행), 클래스 힌트 on/off, 요청 키 캐시와 재생, 호출 수·토큰·비용 상한, opt-in Anthropic 공급자(공식 SDK. SDK 자동 재시도를 끄고 모든 HTTP 시도를 상한에 세며, 캐시를 먼저 읽고, 상한은 이전 실행까지 누적되고 실행 전체 USD 상한 `llm_max_usd_total`이 필요하다). 테스트와 샘플은 **합성 응답 재생**으로 돈다
- 사람 검토 도구: 정답 검토 양식 내보내기와 집계(`review-form`, `review-summary`), Gained 경보 검토 양식(실행마다 생성), 절차 문서([docs/review-procedure.md](docs/review-procedure.md))

**안 되는 것 (아직)**

- **실제 LLM 결과가 없다.** 유료 API를 한 번도 부르지 않았다. 보고서의 `llm-direct-mock`, `llm-spec-author-mock` 수치는 `scripts/make_mock_llm_fixtures.py`가 rule-ref 출력을 일부러 망가뜨려 만든 **합성 응답**의 점수이고, 어떤 모델의 성능도 아니다. 실호출 구성 예시는 `experiments/llm-live.example.yaml`(실행하지 않음)
- **사람이 검토한 정답이 없다.** 정답은 모두 G1 명세에서 생성한 silver다. `rule-ref`와 G1 명세도 같은 작성자가 썼다. 검토 도구와 절차는 있지만 검토는 하지 않았다(사람이 해야 하는 일). 그래서 점수는 채점기와 분해 절차가 동작한다는 확인이지, 매퍼나 파이프라인 품질의 확정된 증거가 아니다
- Gained 경보의 원인 판정(정답 오류 / 매퍼가 파이프라인 경로에 맞춤 / 우연): 양식만 있고 미판정
- Δ_pipeline Lost의 원인은 치환 검증이 아니라 후보 목록이다(DESIGN §8.2). Δ_schema와 Δ_g1_value의 원인은 단일 필드 치환으로만 찾는다(두 필드가 함께 원인인 경우는 `multiple_or_unknown`)
- C0 구성 비교, Splunk attack_data, EVTX-ATTACK-SAMPLES, `regression_data`, Technique Recall(공격 구간 레이블): 안 됨
- tier-1 필드를 Sigma 규칙에서 자동 계산하기: 안 됨(수식어·필드 사용 빈도는 보고하지만 tier에 반영하지 않음)
- 외부 매퍼(Matryoshka 등), 오픈 가중치 모델, k=3 반복, 사전 등록(`docs/prereg.md`): 안 됨
- ocsf-server와 JSON Schema로 교차 검증, 커밋에서 스키마 직접 컴파일, test/held-out 비공개 정답 저장소: 안 됨

비밀값은 필요 없다. 테스트, 샘플, 실제 데이터 실행 모두 키 없이 돈다. `.env_template`에는 opt-in 실호출용 변수 이름만 있고, siem-bench는 `.env`를 읽지 않는다(`.env`는 `.gitignore`에 있다). CI는 `SIEM_BENCH_LLM_LIVE=0`으로 돌고 비밀값을 쓰지 않는다.

## 측정 방식 (요약)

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

## 데이터와 표준

siem-bench는 공개 데이터와 공개 표준만 사용한다. **현재 방침은 원본 로그와 Sigma 규칙을 이 저장소에 재배포하지 않는 것이다.** 고정된 커밋과 해시로 사용자 환경에 내려받는다. 원본 값을 담은 레코드 단위 정답(dev 분할, MIT/Apache 출처)을 공개할지는 아직 정하지 않았다(v0.2에서도 공개하지 않음).

LLM 학습 데이터 오염을 막기 위해 **보류(held-out) 유형의 명세와 참조 매핑, test 분할의 검토된 정답은 공개하지 않을 계획**이다(v0.1에는 아직 없다). 공개 명세 파일에는 canary 문자열(`specs/CANARY`)을 넣는다. 자세한 내용은 [DESIGN.md §4.4](DESIGN.md#44-라이선스-준수와-공개-정책)와 [§7.4](DESIGN.md#74-분할과-오염-대응-r2-개정)에 있다.

| 출처 | 용도 | 라이선스 |
|---|---|---|
| [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) | 원본 로그(1차, v0.1에서 사용) | LICENSE는 MIT, README에 GPL-3.0 절 잔존(아래 주의) |
| [Splunk attack_data](https://github.com/splunk/attack_data) | 원본 로그(2차, Windows 로그 파일만 허용 목록으로) | Apache-2.0 |
| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | 원본 EVTX(로컬 전용) | GPL-3.0 |
| [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) | 공격 절차 참조 | MIT |
| [OCSF schema](https://github.com/ocsf/ocsf-schema) | 대상 스키마(설명을 지운 컴파일본을 포함, [NOTICE](NOTICE)) | Apache-2.0 |
| [SigmaHQ rules](https://github.com/SigmaHQ/sigma) | 탐지 규칙 | Detection Rule License 1.1 |
| [pySigma](https://github.com/SigmaHQ/pySigma) | 규칙 파싱 | LGPL-2.1 |
| [pySigma-pipeline-ocsf](https://github.com/SigmaHQ/pySigma-pipeline-ocsf) | Sigma → OCSF 주 참조 파이프라인 | MIT |
| [python-evtx](https://github.com/williballenthin/python-evtx) / [evtx (Rust)](https://github.com/omerbenamram/evtx) | EVTX 파싱 | Apache-2.0 / MIT 또는 Apache-2.0 |
| [MITRE ATT&CK](https://github.com/mitre-attack/attack-stix-data) | 기법 레이블 | MITRE ATT&CK License |

라이선스는 2026-11-29에 저장소 단위로 확인했고, OTRF 메타데이터 100개에는 별도 라이선스 언급이 없음을 확인했다. 개별 데이터 파일 안의 예외까지는 확인하지 않았다. 확인한 항목과 미확인 항목은 [DESIGN.md §14](DESIGN.md#14-사실-확인-로그)에 있다.

> **OTRF 라이선스 주의**: OTRF Security-Datasets의 LICENSE 파일은 MIT지만(2021-08-02에 GPL-3.0에서 변경), README에는 아직 "License: GPL-3.0" 절이 있다. siem-bench는 OTRF 데이터를 GPL-3.0일 수도 있다고 보고, 원본과 원본 값이 든 파생 정답을 배포하지 않는다. 자세한 내용은 [DESIGN.md §4.1](DESIGN.md#41-원본-로그-데이터셋)에 있다.

LLM 매퍼 실험(v0.3)의 비용은 공식 단가 기준으로 약 $611(54,000호출)로 추정한다. 이는 호출당 토큰을 가정한 추정치이며 파일럿 측정 후 갱신한다([DESIGN.md §12.1](DESIGN.md#121-llm-호출-수와-비용-추정-r3-금액-추정-추가)).

## 저장소 구성

| 경로 | 내용 |
|---|---|
| `src/siem_bench/` | 패키지: `adapters`(G0), `ocsf`(스키마, 검증), `mapping`(엔진, 변환), `gold`(G1, 생성기, 검토 양식), `mappers`(rule-ref, baseline, LLM), `llm`(공급자, 상한, 프롬프트), `detection`(Sigma 평가기, 파이프라인, 탐지 영향, SQLite 교차 검증), `scoring`, `datasets`, `experiment.py`, `cli.py` |
| `specs/` | 고정값: `ocsf/CONFIG`, `datasets/*.yaml`(레지스트리), `gold/dev/*.yaml`(G1), `sigma/`(SigmaHQ 커밋과 파일 해시, 범위), `CANARY` |
| `experiments/` | 실행 구성(`sample`, `v0.1-rule`, `v0.2-detect`, 실행하지 않는 `llm-live.example`) |
| `examples/` | 합성 샘플 `sample/`, 합성 Sigma 규칙 `sigma/`, 합성 LLM 응답 `llm/`(모두 직접 생성, 실제 데이터나 모델 출력 아님) |
| `docs/` | 사람 검토 절차 |
| `scripts/` | 스키마 벤더링, 레지스트리·Sigma 해시 목록 생성(네트워크 필요), 합성 샘플·합성 LLM 응답 생성 |
| `tests/` | 오프라인 테스트와 합성 픽스처 |

## 로드맵

| 버전 | 내용 |
|---|---|
| v0.0 | 설계 확정 전 선행 과제: 관련 연구 조사, OCSF 파이프라인과 검증 도구 점검 |
| v0.1 | Windows(Sysmon, Security) 어댑터, 분할(데이터셋 단위), 정답 명세, 규칙 기반 매퍼, 정확도와 손실 채점 |
| **v0.2 (현재)** | Sigma 평가기, 탐지 영향(Δ_schema / Δ_g1_value / Δ_pipeline / Δ_mapper), LLM 매퍼 인터페이스와 오프라인 재생. 사람 검토 정답과 실제 LLM 결과는 아직 없음 |
| v0.3 | 가설 사전 등록 후 LLM 매퍼(실호출)와 외부 매퍼 평가, 비용·지연·재현성 지표 |
| v0.4 | Linux / CloudTrail 소스, 주석자 간 일치도 연구 |
| v0.5 | 일반화(held-out 유형, 값 암기 민감도, 컷오프 이후 데이터), 오류 원인 분석 |
| v0.6~v0.9 | 제출 형식과 비공개 분할 채점 절차, 보고서 도구, 실험실 안전 지침, 지표 동결 |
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

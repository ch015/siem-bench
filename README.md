# siem-bench

> **상태: 설계 단계 (pre-alpha).** 아직 코드가 없다. 설계는 [DESIGN.md](DESIGN.md)에 있다. 독립 설계 검토를 반영했다(검토 기록은 저장소 밖에 별도 보관).

**siem-bench**는 보안 로그를 [OCSF](https://github.com/ocsf/ocsf-schema)로 정규화하는 과정을 측정하는 공개 연구 벤치마크다. 측정 대상은 세 가지다.

1. **정확도**: 이벤트가 올바른 OCSF 클래스와 활동으로 분류되고, 필드가 올바른 경로와 값으로 옮겨지는가.
2. **손실**: 원본 정보 중 무엇이 사라지는가. 특히 탐지에 쓰이는 필드가 사라지는가.
3. **탐지 영향**: 같은 [Sigma](https://github.com/SigmaHQ/sigma) 규칙을 원본 로그와 OCSF 로그에 적용했을 때 결과가 얼마나 달라지는가. 그 차이는 선택한 OCSF 구성으로 표현할 수 없어서인가, 규칙 변환 파이프라인 때문인가, 매퍼 오류 때문인가.

**규칙 기반 매퍼**와 **LLM 기반 매퍼**(직접 생성 방식, LLM이 매핑 명세를 작성하는 방식 등)를 같은 데이터, 같은 정답, 같은 지표로 비교한다.

## 왜 필요한가

정규화가 틀리면 탐지는 조용히 실패한다. `CommandLine` 하나가 빠지거나 부모 프로세스 정보가 엉뚱한 경로에 들어가도 오류 메시지는 나오지 않는다. 경보가 나오지 않을 뿐이다.

LLM으로 파서와 OCSF 매핑을 만드는 연구(예: [Matryoshka](https://arxiv.org/abs/2506.17512))와 로깅 표준 간 탐지 효용 비교 연구(예: [arXiv 2605.05531](https://arxiv.org/abs/2605.05531))가 이미 있다. siem-bench는 하나의 OCSF 구성 안에서 **매퍼 간 차이가 탐지 손실로 어떻게 이어지는지를 원인별로 분해**하는 데 집중한다. 관련 연구 비교는 [DESIGN.md §1.2](DESIGN.md#12-관련-연구-초록-수준-확인)에 있다.

## 측정 방식 (요약)

```
원본 로그 ─▶ native(G0) ─┬─▶ 매퍼 ─▶ OCSF ─▶ 스키마 검증 / 정답 대비 채점
                        │
                        ├─▶ Sigma(원본 필드)                  ─▶ A_native ┐ Δ_schema   : OCSF 구성으로 표현할 수 없음
   정답 OCSF ────────────┼─▶ Sigma(정답 정렬 파이프라인)         ─▶ A_gold*  ┤ Δ_pipeline : 규칙 변환 파이프라인 결함
   정답 OCSF ────────────┼─▶ Sigma(pySigma-pipeline-ocsf)        ─▶ A_gold   ┤ Δ_mapper   : 매퍼 오류
   매퍼 OCSF ────────────┴─▶ Sigma(pySigma-pipeline-ocsf)        ─▶ A_mapper ┘
```

각 Δ는 **놓친 경보(Lost)와 추가된 경보(Gained)를 따로** 보고한다. 대상 스키마는 OCSF 1.10.0에 host 프로파일과 windows 확장을 더한 구성으로 고정한다.

주요 지표: Field F1(경로+값, 주 지표), Class/Activity Accuracy, Schema Validity, Hallucination, Source Field Coverage, Critical Field Loss, 탐지 Lost/Gained, Rule Convertibility, 비용과 지연, 반복 실행 일치도. 정의는 [DESIGN.md §6](DESIGN.md#6-평가-지표-정의)에 있다.

## 데이터와 표준

siem-bench는 공개 데이터와 공개 표준만 사용한다. **현재 방침은 원본 로그와 Sigma 규칙을 이 저장소에 재배포하지 않는 것이다.** 고정된 커밋과 해시로 사용자 환경에 내려받는다. 원본 값을 담은 레코드 단위 정답(dev 분할, MIT/Apache 출처)을 공개할지는 v0.2에 다시 검토한다.

LLM 학습 데이터 오염을 막기 위해 **test와 held-out 분할의 정답과 참조 매핑은 공개하지 않고** 해시만 공개한다. 공개 파일에는 canary 문자열을 넣는다. 자세한 내용은 [DESIGN.md §4.4](DESIGN.md#44-라이선스-준수와-공개-정책)와 [§7.4](DESIGN.md#74-분할과-오염-대응-r2-개정)에 있다.

| 출처 | 용도 | 라이선스 |
|---|---|---|
| [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) | 원본 로그(1차) | MIT |
| [Splunk attack_data](https://github.com/splunk/attack_data) | 원본 로그(2차, Windows 로그 파일만 허용 목록으로) | Apache-2.0 |
| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | 원본 EVTX(로컬 전용) | GPL-3.0 |
| [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) | 공격 절차 참조 | MIT |
| [OCSF schema](https://github.com/ocsf/ocsf-schema) | 대상 스키마 | Apache-2.0 |
| [SigmaHQ rules](https://github.com/SigmaHQ/sigma) | 탐지 규칙 | Detection Rule License 1.1 |
| [pySigma](https://github.com/SigmaHQ/pySigma) | 규칙 파싱 | LGPL-2.1 |
| [pySigma-pipeline-ocsf](https://github.com/SigmaHQ/pySigma-pipeline-ocsf) | Sigma → OCSF 주 참조 파이프라인 | MIT |
| [python-evtx](https://github.com/williballenthin/python-evtx) / [evtx (Rust)](https://github.com/omerbenamram/evtx) | EVTX 파싱 | Apache-2.0 / MIT 또는 Apache-2.0 |
| [MITRE ATT&CK](https://github.com/mitre-attack/attack-stix-data) | 기법 레이블 | MITRE ATT&CK License |

라이선스는 2026-11-29에 저장소 단위로 확인했고, OTRF 메타데이터 100개에는 별도 라이선스 언급이 없음을 확인했다. 개별 데이터 파일 안의 예외까지는 확인하지 않았다. 확인한 항목과 미확인 항목은 [DESIGN.md §14](DESIGN.md#14-사실-확인-로그)에 있다.

> **OTRF 라이선스 주의**: OTRF Security-Datasets의 LICENSE 파일은 MIT지만(2021-08-02에 GPL-3.0에서 변경), README에는 아직 "License: GPL-3.0" 절이 있다. siem-bench는 OTRF 데이터를 GPL-3.0일 수도 있다고 보고, 원본과 원본 값이 든 파생 정답을 배포하지 않는다. 자세한 내용은 [DESIGN.md §4.1](DESIGN.md#41-원본-로그-데이터셋)에 있다.

LLM 매퍼 실험(v0.3)의 비용은 공식 단가 기준으로 약 $611(54,000호출)로 추정한다. 이는 호출당 토큰을 가정한 추정치이며 파일럿 측정 후 갱신한다([DESIGN.md §12.1](DESIGN.md#121-llm-호출-수와-비용-추정-r3-금액-추정-추가)).

## 사용법 (계획, 아직 구현되지 않음)

```bash
# 계획된 CLI. v0.1에서 구현 예정
uv sync
siem-bench fetch  --dataset otrf-atomic-windows
siem-bench run    experiments/v0.1-rule.yaml
siem-bench report results/<run_id>
```

## 로드맵

| 버전 | 내용 |
|---|---|
| v0.0 | 설계 확정 전 선행 과제: 관련 연구 조사, OCSF 파이프라인과 검증 도구 점검 |
| v0.1 | Windows(Sysmon, Security) 어댑터, 분할(데이터셋 단위), 정답 명세, 규칙 기반 매퍼, 정확도와 손실 채점 |
| v0.2 | Sigma 평가기, 탐지 영향(Δ_schema / Δ_pipeline / Δ_mapper) |
| v0.3 | 가설 사전 등록 후 LLM 매퍼와 외부 매퍼 평가, 비용·지연·재현성 지표 |
| v0.4 | Linux / CloudTrail 소스, 주석자 간 일치도 연구 |
| v0.5 | 일반화(held-out 유형, 값 암기 민감도, 컷오프 이후 데이터), 오류 원인 분석 |
| v0.6~v0.9 | 제출 형식과 비공개 분할 채점 절차, 보고서 도구, 실험실 안전 지침, 지표 동결 |
| v1.0 | 벤치마크 사양 동결, 기준 결과와 기술 보고서 공개 |

자세한 내용은 [DESIGN.md §13](DESIGN.md#13-로드맵)에 있다.

## 기여

설계 단계라 이슈와 토론 중심으로 받을 예정이다. 기여 원칙:

- 공개 표준, 공개 데이터, 일반 지식만 사용한다. 비공개 매핑, 내부 문서, 비공개 코드는 사용하지 않는다(클린룸 원칙).
- 라이선스가 없는 저장소의 내용은 복사하지 않는다.
- 테스트 픽스처는 직접 만든 합성 데이터만 쓴다.

`CONTRIBUTING.md`는 v0.1에서 추가한다.

## 라이선스

이 저장소의 코드와 문서는 [MIT License](LICENSE)를 따른다. 외부 데이터셋, Sigma 규칙, ATT&CK 데이터는 각 출처의 라이선스를 따른다.

MITRE ATT&CK®은 The MITRE Corporation의 등록 상표다.

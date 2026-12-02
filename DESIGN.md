# siem-bench 설계 문서 (DESIGN.md)

- 상태: **r8, v0.3 구현됨(실사용 도구)**. 독립 검토를 반영한 개정판(r2), 미확인 항목 보강(r3), v0.1 구현(r4), v0.1 구현 검토 반영(r5)에 이어 v0.2(Sigma 탐지 영향)와 LLM 매퍼 기반(공급자 인터페이스, 오프라인 재생, opt-in 실호출)을 구현했고(r6), v0.2 구현 검토를 반영해 Δ_schema를 나누고 비용 상한을 보강했다(r7). r8(v0.3)은 사용자가 자기 Windows 로그를 OCSF로 바꾸고(`convert`) 그 변환이 자기 Sigma 규칙에 주는 영향을 보는(`sigma-impact`) 실사용 경로를 더했다. 로드맵 번호는 한 칸씩 밀렸다(LLM 매퍼 실험은 v0.4). v0.1은 **§16**, v0.2는 **§17**, v0.3은 **§18**에 정리했다.
- 작성일: 2026-11-29 (r1), 개정: 2026-11-29 (r2, r3, r4, r5), 2026-11-30 (r6, r7), 2026-12-02 (r8)
- 라이선스: MIT (본 저장소의 코드와 문서. 외부 데이터와 규칙은 각자의 라이선스를 따른다. §4 참조)

> **사실 확인 표기 규칙**
> - ✅ **확인**: 1차 출처(저장소 LICENSE 파일, GitHub API 메타데이터, 스키마 원본 파일, 공식 문서, 논문 초록)를 작성일 기준으로 직접 확인함. 확인 방법은 §14 "사실 확인 로그"에 기록.
> - ⚠️ **미확인**: 일반 지식이나 추정에 기반함. 구현 전에 확인해야 함.
> - ⚖️ **법적 해석 필요**: 사실은 확인했지만 적용 방식이 법적 해석에 달려 있음. 이 문서는 법률 자문이 아님.

## 목차

0. [한 줄 요약](#0-한-줄-요약)
1. [배경, 동기, 관련 연구](#1-배경-동기-관련-연구)
2. [연구 질문과 가설](#2-연구-질문과-가설)
3. [범위와 비범위](#3-범위와-비범위)
4. [데이터셋, 표준과 라이선스](#4-데이터셋-표준과-라이선스)
5. [정답 데이터 구성](#5-정답-데이터ground-truth-구성)
6. [평가 지표 정의](#6-평가-지표-정의)
7. [매퍼 구성과 공정성](#7-매퍼-구성과-공정성)
8. [아키텍처와 디렉터리 구조](#8-아키텍처와-디렉터리-구조)
9. [재현성](#9-재현성)
10. [언어와 도구 선택 근거](#10-언어와-도구-선택-근거)
11. [타당성 위협과 대응](#11-타당성-위협과-대응)
12. [예산과 외부 의존](#12-예산과-외부-의존)
13. [로드맵](#13-로드맵)
14. [사실 확인 로그](#14-사실-확인-로그)
15. [열린 질문](#15-열린-질문)
16. [v0.1 구현 현황과 설계 차이](#16-v01-구현-현황과-설계-차이)
17. [v0.2 구현 현황과 실측](#17-v02-구현-현황과-실측)
18. [v0.3 실사용 도구: 구현과 실측](#18-v03-실사용-도구-구현과-실측)

---

## 0. 한 줄 요약

원본 보안 로그(Windows Security/Sysmon, 이후 Linux·클라우드)를 **OCSF로 정규화할 때 얼마나 정확하고 무엇이 손실되는지**, 그리고 **그 손실이 Sigma 탐지 성능에 어떻게 전파되는지**를 결정론적으로 측정하는 공개 벤치마크다. **규칙 기반 매퍼와 LLM 기반 매퍼**를 같은 조건에서 비교한다.

## 1. 배경, 동기, 관련 연구

### 1.1 동기

- OCSF(Open Cybersecurity Schema Framework)는 벤더 중립 이벤트 스키마다. 정규화 품질은 탐지 품질로 직결된다. `CommandLine`이 빠지거나 부모 프로세스 정보가 엉뚱한 경로에 들어가면 Sigma 규칙은 오류 없이 조용히 실패한다.
- LLM으로 파서와 매핑을 자동화하는 연구가 나오고 있다(§1.2). 그러나 **같은 원본, 같은 정답, 같은 Sigma 규칙**으로 매퍼 오류가 탐지 손실로 어떻게 전파되는지 분해해 보여 주는 공개 벤치마크는 확인하지 못했다(웹 검색 1회와 아래 문헌 초록 기준. 체계적 조사는 v0.0 과제 ⚠️).

### 1.2 관련 연구 (r3: 본문 일부 확인)

r3에서 arXiv HTML 본문을 읽었다. 앞부분(약 40k자)은 원문으로 읽었고, 나머지는 자동 추출 요약으로만 봤다. 요약에만 근거한 내용은 ⚠️로 표시한다. 코드 저장소 라이선스는 GitHub API로 직접 확인했다.

| 연구 | 내용 | 확인 | siem-bench와의 관계 |
|---|---|---|---|
| Matryoshka, "Semantic-Aware Parsing for Security Logs" (Piet 외, arXiv 2506.17512, v2 2025-11) | LLM으로 레이블 없이 구문 분석기와 OCSF 등 공통 스키마로의 매핑 규칙을 생성하고, 생성물을 결정론적으로 적용한다. 서론에 "the inherent difficulty of mapping to normalized security taxonomies for both humans and machines"라는 서술이 있다(원문 ✅). 다만 매핑이 "가장 어려운 단계"라고 단정하지는 않는다. 평가 지표는 Mapping Accuracy와 질의 단위 precision/recall이고, Sigma 같은 탐지 규칙 영향은 평가하지 않는다(⚠️ 요약 기준) | ✅ 초록, 서론 원문 / ⚠️ 평가 절 세부 | `llm-spec-author`(§7.2)와 같은 계열이다. 코드는 `julien-piet/matryoshka`에 있고 **GPL-3.0**이다 ✅. 외부 기준선으로 쓰려면 import하지 않고 **별도 프로세스로 실행하는 어댑터**로만 연결한다(§7.2, ⚖️) |
| "Beyond Collection: Measuring the Detection Efficacy of Modern Security Logging Standards" (Holeman 외, arXiv 2605.05531, 2026-05) | SETC로 RCE 50건을 재현해 CIM, OCSF(1.6.0, 원문 ✅), ECS를 비교한다. 탐지 가능성은 수동 분석과 LLM 분석으로 판정한다(⚠️ 요약 기준). 같은 표준 안에서 매퍼를 비교하지는 않는다(⚠️ 요약 기준) | ✅ 초록, 앞부분 원문 / ⚠️ 방법 세부 | **표준 간 비교**다. siem-bench는 하나의 표준 안에서 **매퍼 간 비교**와 손실 원인 분해(Δ_schema/Δ_pipeline/Δ_mapper)에 집중하고, 탐지는 Sigma 규칙으로 결정론적으로 판정한다. SETC 코드 `hackgnar/setc`(MIT ✅)와 데이터 `hackgnar/setc-data`(MIT ✅)는 컷오프 이후 데이터 후보로 검토한다(v0.5) |
| AuditBench ("Benchmarking and Exploring the Capabilities of LLMs for Attack Investigations", arXiv 2606.10281, v2 2026-09) | Linux/Windows 감사 로그로 경보 분류부터 지속성 메커니즘 식별까지 4개 조사 과제를 평가하는 LLM 벤치마크 | ✅ 초록 | 조사 과제다. 초록에는 OCSF나 정규화 언급이 없다. 본문은 확인하지 않았다(v0.0) |
| SigmaHQ `pySigma-pipeline-ocsf` | Sigma 필드 → OCSF 경로 공식 처리 파이프라인(MIT, v0.1.2 2026-05-07, pre-release 표시) | ✅ | **주 참조 파이프라인**으로 채택(§8.2) |
| `Bobby-Gray/pysigma_ocsf` | 개인 저장소의 Sigma→OCSF 매핑(MIT, 마지막 갱신 2024-06) | ✅ | 참조만 |

**차별점(주장 범위)**: (1) 정규화 오류를 Sigma 탐지 손실로 연결하고 원인을 스키마 한계, 규칙 변환 파이프라인 결함, 매퍼 오류로 분해한다. (2) LLM 심사 없이 결정론적 채점기만 쓴다. (3) 데이터, 버전, 응답 캐시를 고정해 재현할 수 있게 한다. 이 주장은 v0.0 관련 연구 조사로 검증한 뒤 확정한다.

## 2. 연구 질문과 가설

| ID | 질문 | 핵심 지표(§6) |
|---|---|---|
| **RQ1 정확도** | 매퍼는 이벤트를 올바른 OCSF 클래스와 활동으로 분류하고, 필드를 올바른 경로와 값으로 옮기는가? | Class/Activity Acc, Field F1(path, path+value), Schema Validity |
| **RQ2 손실** | 원본 정보 중 무엇이 얼마나 사라지는가? 사라진 것 중 탐지에 중요한 필드는 얼마나 되는가? | Source Field Coverage, Weighted Retention, Critical Field Loss, 손실 유형 분포 |
| **RQ3 탐지 영향** | 같은 Sigma 규칙을 원본 로그와 OCSF 로그에 적용하면 결과가 얼마나 달라지는가? 차이의 원인은 스키마 구성의 한계인가, 규칙 변환 파이프라인인가, 매퍼인가? | Rule Convertibility, (Lost, Gained)의 Δ_schema / Δ_g1_value / Δ_pipeline / Δ_mapper 분해(r7) |
| **RQ4 규칙 vs LLM** | 규칙 기반 매퍼와 LLM 기반 매퍼(여러 방식)는 정확도, 손실, 환각, 비용, 지연, 재현성에서 어떻게 다른가? | 위 지표 전체, Hallucination, Cost/1k events, Latency, Run-to-run Agreement |
| **RQ5 일반화** (v0.5+) | 매퍼가 처음 보는 이벤트 유형에서도 성능을 유지하는가? 값 암기에 얼마나 민감한가? 학습 컷오프 이후 데이터에서 성능이 달라지는가? | held-out 분할 성능, 값 치환 세트 성능 하락폭, 컷오프 전후 성능 차 |

### 2.1 주 평가 지표 (primary endpoint)

- **주 지표**: test 분할에서 **Field F1(path+value), micro 평균** (§6.2).
- **보조 주 지표**: test 분할에서 **Δ_mapper의 Lost 비율** (§6.4).
- 나머지 지표는 모두 탐색적(exploratory) 지표로 보고한다.

### 2.2 가설 (사전 등록 대상)

모든 가설은 v0.3 LLM test 실행 전에 `docs/prereg.md`로 동결한다. 저장소를 만든 뒤에는 그 커밋 해시를 결과에 적는다. OSF 등 외부 등록은 선택이다. 아래 임계값은 초기 제안이며, 동결 시점에 dev 파일럿 결과만 보고 조정할 수 있다(test 결과를 본 뒤에는 바꾸지 않는다).

| ID | 가설 | 지표와 비교 쌍 | 최소 의미 효과(SESOI) | 검정 |
|---|---|---|---|---|
| H1 | 규칙 기반 참조 매퍼는 자신이 다루는 이벤트 유형에서 가장 좋은 LLM 직접 변환 매퍼보다 Field F1이 높다 | 주 지표. `rule-ref` vs `llm-direct-*` 중 dev에서 가장 좋은 구성(클래스 힌트 제공 조건) | ΔF1 ≥ 0.05 | 데이터셋 단위 쌍체 클러스터 부트스트랩 95% CI의 하한 > 0.05이면 지지. 0을 포함하면 기각 |
| H2a | LLM 직접 변환은 Schema Validity Rate가 규칙 기반보다 낮다 | Schema Validity Rate. `rule-ref` vs 위와 같은 LLM 구성 | 5%p | 같은 방식 |
| H2b | LLM이 매핑 명세를 작성하는 방식은 LLM 직접 변환보다 규칙 기반과의 F1 격차를 절반 이하로 줄인다 | gap_spec = F1(rule-ref) − F1(llm-spec-author), gap_direct = F1(rule-ref) − F1(llm-direct) | gap_spec / gap_direct ≤ 0.5 | 비율의 부트스트랩 95% CI 상한 ≤ 0.5이면 지지 |
| H3a | 매퍼 오류로 놓친 경보(Δ_mapper Lost)는 소수의 원본 필드에 집중된다 | Error Attribution(§6.4)이 찾은 원인 필드의 분포 | 원인 필드 상위 5개(전체 규칙 합산)가 Δ_mapper Lost의 ≥ 80%를 설명 | 기술 통계 + 부트스트랩 CI. 하한 < 80%이면 기각 |
| H3b | Δ_mapper Lost의 대부분은 클래스/활동 오분류가 아니라 필드 경로 또는 값 오류에서 온다 | Δ_mapper Lost를 "클래스/활동 오분류로 logsource 조건 불일치"와 "필드 오류"로 나눈 비율 | 필드 오류 ≥ 50% | 같은 방식 |

- r1의 H1 후반부("범위 밖 유형에서 커버리지가 0에 가깝다")는 규칙 기반 매퍼의 정의상 참이므로 가설에서 뺐다. Coverage of event types(§6.5)로 서술만 한다.
- r1의 H3("하락의 대부분은 tier-1 필드 오류로 설명된다")는 tier-1의 정의상 참이 되므로 버렸다. 대신 "**어느 필드에 얼마나 집중되는가**"(H3a)와 "**어떤 종류의 오류인가**"(H3b)를 묻는다. 둘 다 결과에 따라 기각될 수 있다.
- 비교 가족: 위 5개 가설을 하나의 가족으로 보고 Holm 보정을 적용한다. 그 밖의 비교는 탐색적 결과로 표시하고 보정하지 않는다.

## 3. 범위와 비범위

### 3.1 범위 (In scope)

- **소스 (단계적 확대)**
  - v0.1~v0.3: Windows Security 이벤트 로그, Sysmon(Microsoft-Windows-Sysmon/Operational).
  - v0.4+: Linux auditd/syslog, AWS CloudTrail. 공개 데이터셋에 있는 범위 안에서.
- **대상 스키마**: OCSF `1.10.0`. 커밋 SHA로 고정한다(§9.1). **스키마 구성(profile/extension 조합)을 명시적으로 고정**한다(§3.3).
- **탐지 규칙**: SigmaHQ 규칙 중 §8.2의 선택 규칙을 통과한 단일 이벤트 규칙.
- **매퍼**: (a) 규칙 기반 참조 매퍼, (b) LLM 기반 매퍼(여러 방식), (c) 라이선스가 허용하는 외부 매퍼(v0.3 기준선에 최소 1개 목표).
- **평가**: 결정론적 채점기. LLM 심사(LLM-as-judge)는 핵심 지표에 쓰지 않는다.

### 3.2 비범위 (Out of scope)

- 상용 SIEM의 수집 처리량과 쿼리 성능 벤치마크.
- 운영용 매퍼 제공. 참조 매퍼는 기준선일 뿐이다.
- Sigma 이외 탐지 언어로의 변환 품질과 pySigma 백엔드 품질 평가.
- Sigma correlation 규칙과 시간창 집계 규칙(v1.0 이후 검토).
- LLM 파인튜닝(외부 기여자가 파인튜닝한 모델을 제출하는 것은 허용).
- 실제 기업 환경 로그, 비공개 로그, 개인정보가 들어 있는 로그. **공개 연구 데이터셋과(v1.0 이후) 격리 실험실에서 직접 생성한 데이터만 쓴다.**
- pcap 파싱, 네트워크 센서 로그(Zeek, Suricata)는 v1.0 이후 후보.
- 탐지 규칙 자체의 품질 평가.

### 3.3 OCSF 스키마 구성 (r2 신설)

OCSF 1.10에서 확인한 사실 ✅:

- System 카테고리(1) 클래스(Process Activity 1007, File System Activity 1001 등)는 `system.json`에서 `actor`와 `device`를 필수 속성으로 가진다. 프로세스와 파일 이벤트는 core만으로 표현할 수 있다.
- Network Activity(4001)의 속성에는 `process`, `actor`, `device`가 없다. `actor`와 `device`는 **host 프로파일**(`profiles/host.json`)로만 추가된다. 같은 Network 카테고리의 DNS Activity(4003)도 같은 사정이다. IAM 카테고리(Authentication 3002 등)는 `iam.json`에 `actor`(recommended)가 있지만 `device`는 없으므로 호스트 정보는 host 프로파일이 필요하다.
- Sysmon 12/13/14에 대응하는 Registry Key Activity와 Registry Value Activity는 core가 아니라 **windows 확장**(`extensions/windows`, 확장 uid 2)에 있다. 최종 class_uid는 Registry Key Activity **201001**, Registry Value Activity **201002**다 ✅(schema.ocsf.io `/api/1.10.0/classes/win/registry_*_activity`, r3 확인).
- `time_dt` 같은 `*_dt` 형제 속성은 **datetime 프로파일**이 붙을 때만 생긴다.

따라서 구성을 다음과 같이 정의한다.

| 구성 ID | 내용 | 역할 |
|---|---|---|
| **C1 (주 구성)** | core + host 프로파일 + windows 확장 | 모든 주요 결과의 기준. 정답(G1/G2)은 C1 기준으로 작성 |
| C0 | core만 | 비교 조건. C1에서 C0으로 내리면 host 프로파일 속성은 `unmapped`, windows 확장 클래스는 Base Event(0) 등으로 바뀐다. 이 차이를 Δ_schema(C0) − Δ_schema(C1)로 보고한다 |
| C1+dt | C1 + datetime 프로파일 | 선택. 시간 정밀도 보존 비교용 |

- 구성 정보(프로파일과 확장 목록)는 `specs/ocsf/CONFIG`에 OCSF 버전, 커밋 SHA와 함께 고정한다.
- 매퍼는 출력 `metadata.profiles`에 사용한 프로파일을 적어야 한다. 채점은 선택된 구성의 스키마로 한다.
- 구성을 실험 변수로 두면 RQ3가 "OCSF가 표현할 수 없다"와 "그 구성을 선택하지 않았다"를 구분할 수 있다.

### 3.4 클린룸 원칙

- 공개 표준(OCSF, Sigma, MITRE ATT&CK), 공개 데이터셋, 일반 지식만 사용한다.
- 특정 조직의 내부 매핑, 비공개 문서, 비공개 코드는 참조하지 않는다. 기여 가이드(CONTRIBUTING, v0.1)에 같은 원칙을 명시하고 기여자에게 확인을 받는다.
- 라이선스가 없는 공개 저장소(예: `ocsf/examples`)는 내용을 복사하지 않고 링크로만 참조한다.

## 4. 데이터셋, 표준과 라이선스

### 4.1 원본 로그 데이터셋

| 데이터셋 | 저장소 | 라이선스 | 확인 | 형식과 특징 | 사용 계획 |
|---|---|---|---|---|---|
| OTRF Security-Datasets | `OTRF/Security-Datasets` | LICENSE 파일: MIT. **단, README에 "License: GPL-3.0" 절이 남아 있다**(아래 주의사항) | ✅ (LICENSE 파일, README, LICENSE 변경 이력) ⚖️ | zip 안에 JSON Lines. **EVTX 원문이 아니라 수집기를 거쳐 평탄화된 JSON**이다(§4.1.1 실측) | **v0.1 1차 소스**. 소스 어댑터로 native 정규 표현으로 바꾼다(§5.0). 재배포하지 않는다 |
| Splunk attack_data | `splunk/attack_data` | Apache-2.0 | ✅ (저장소 단위) | 데이터 파일은 Git LFS. 데이터셋마다 YAML 메타데이터(`mitre_technique`, `sourcetype`, `source`). 같은 기법 디렉터리 안에 Windows 로그와 벤더 제품 로그(`crowdstrike_falcon.log`, `cisco_evm_*.log` 등)가 섞여 있다 ✅(T1003.001/atomic_red_team 확인) | v0.2 2차 소스. **허용 목록 방식**으로 파일을 고른다: `windows-sysmon*.log`, `windows-security.log`만. 벤더 제품 로그와 최상위 `cisco_*`, `malware`, `honeypots`, `m365_copilot` 등은 제외 |
| EVTX-ATTACK-SAMPLES | `sbousseaden/EVTX-ATTACK-SAMPLES` | GPL-3.0 | ✅ (`LICENSE.GPL`) | 원본 `.evtx` 파일 | v0.2+ EVTX 직접 파싱 경로 검증용. **로컬 전용**(§4.4) |
| SigmaHQ `regression_data` | `SigmaHQ/sigma` 안의 `regression_data/` | 디렉터리 안에 별도 라이선스 파일은 없다. 저장소 README의 "Licenses" 절은 "The content of this repository is released under the Detection Rule License (DRL) 1.1"이라고 적는다 ✅. LICENSE 파일은 규칙(DRL)과 명세(퍼블릭 도메인)만 언급한다 | ✅ (README 기준 DRL 1.1) ⚖️ (규칙이 아닌 로그 샘플에 DRL 조건이 어떻게 적용되는지) | r2026-07-01 기준 evtx/json 파일 394개 ✅. 규칙별로 일치해야 하는 샘플 | **G3 보조 기준 후보**(이벤트 단위 정답). DRL 1.1을 적용해 내려받아 쓰고, 재배포하지 않는다. 경보 출력에는 규칙 author를 보존한다 |
| Atomic Red Team | `redcanaryco/atomic-red-team` | MIT | ✅ | 로그가 아니라 공격 절차 정의 | OTRF 메타데이터가 링크하는 절차 확인용. 직접 실행은 v1.0 이후, `docs/lab-safety.md` 선행 |

세부 주의사항:

- **OTRF 라이선스 불일치 (r3 발견)** ✅: `LICENSE` 파일은 처음(2018)에 GPL-3.0이었고, 2021-08-02 커밋 `16404401`("Create LICENSE")에서 MIT로 바뀌었다. 그런데 README에는 지금도 "# License: GPL-3.0" 절이 있고 이전 저장소(`Cyb3rWard0g/Security-Datasets`)의 GNU GPL 링크를 건다(README 상단 배지는 MIT). 2021-08-02 이전에 공개된 데이터가 어느 조건으로 배포되는지, 기여자 동의 없이 재라이선스가 유효한지는 ⚖️ 법적 해석이 필요하다. **대응**: OTRF 데이터는 GPL-3.0일 수도 있다고 보고 EVTX-ATTACK-SAMPLES와 같은 보수적 정책을 적용한다. 즉 원본과 원본 값을 담은 파생 레코드(G2)를 배포하지 않는다(§4.4). 재배포 여부를 바꾸려면 OTRF 메인테이너에게 확인을 받아야 한다(소유자 결정 사항).
- 파일 단위 라이선스 예외: OTRF Windows 메타데이터 YAML 100개 중 라이선스를 언급하는 파일은 0개다 ✅(r3 전수 검색). Splunk attack_data의 `datasets/TEMPLATE.yml`에는 라이선스 필드가 없다 ✅. 개별 데이터 파일 안에 조건이 숨어 있을 가능성까지 배제할 수는 없으므로, 새 데이터셋을 추가할 때마다 README와 메타데이터를 확인해 `specs/datasets/*.yaml`의 `license_note`에 남긴다.
- 데이터 시기: OTRF 샘플은 2020년 수집, OTRF 저장소 마지막 푸시는 2024-03-20 ✅. 대부분 현행 LLM의 학습 컷오프 이전 공개분이다(§7.4 오염).

#### 4.1.1 OTRF atomic/windows 실측 (r3)

커밋 `d9d40ef1`의 `datasets/atomic/windows` zip 155개(85.0MB)와 `_metadata/SDWIN-*.yaml` 100개를 격리 디렉터리에 받아 전수 측정했다 ✅.

- zip 구성: JSON 멤버 131개, 패킷 캡처 47개(`.cap` 43, `.pcapng` 4), macOS 리소스 포크(`__MACOSX/._*`) 14개(JSON이 아님). 어댑터는 JSON Lines 멤버만 읽고 `__MACOSX/`는 건너뛴다.
- 레코드 수: **788,932건**.
- 메타데이터 대응: 메타데이터가 가리키는 Windows zip 링크는 144개다. 그중 142개가 실제 zip과 맞고, 2개는 없는 파일을 가리킨다. **메타데이터가 없는 zip은 13개**다. 이 13개는 G3 보조 기준에서 뺀다.
- 수집기 형식은 **넷**이다(r3에서 둘로 적었으나 v0.1 구현 중 전수 처리로 정정, r4). (a) NXLog 계열로 보이는 형식: `@version`, `EventReceivedTime`, `SourceModuleName`, `SourceModuleType`, `host`, `port`, `tags`, `EventTime`, `Severity`, `SeverityValue` 등이 붙는다. (a') (a)와 같은 수집기 필드에 더해 `"type": "nxlog-mordor"`가 있고 System 필드를 원래 이름(`ProviderName`, `Computer`, `EventRecordID`, `ProcessID`)으로 쓴다. 이 형식의 Sysmon 레코드에는 EventData `ProcessId`가 없다(수집기의 대소문자 무시 키 충돌로 추정, 미확인 ⚠️). (b) `Level`, `TimeCreated`가 있는 형식. (c) 제공자 이름이 없고 `Channel`만 있는 형식(1,363건). 어댑터는 (c)에서 type_key를 채널로 추론하되 G0에 필드를 만들어 넣지는 않는다. 어느 수집기인지는 데이터에 명시되어 있지 않다. 모든 레코드의 90% 이상에 있는 키는 `@timestamp`, `Channel`, `EventID`, `Hostname`, `Keywords`, `ProviderGuid`, `SourceName`, `Task`다.
- 주요 이벤트 유형(레코드 수 / 포함 데이터셋 수):

  | 유형 | 레코드 | 데이터셋 | | 유형 | 레코드 | 데이터셋 |
  |---|---|---|---|---|---|---|
  | Sysmon 10 | 250,676 | 114 | | Security 5156 | 10,782 | 110 |
  | Sysmon 12 | 148,641 | 114 | | Sysmon 11 | 6,650 | 113 |
  | Sysmon 7 | 76,227 | 114 | | Sysmon 3 | 3,842 | 94 |
  | Sysmon 13 | 65,137 | 114 | | Security 4688 | 1,970 | 107 |
  | PowerShell 800 | 41,032 | 66 | | Sysmon 1 | 1,534 | 106 |
  | PowerShell 4103 | 35,913 | 64 | | Security 4624 | 1,221 | 92 |
  | Security 4658 | 33,060 | 109 | | Sysmon 22 | 710 | ⚠️ 미집계 |

  측정 스크립트는 v0.1의 `siem-bench profile` 명령으로 구현해 재현할 수 있게 한다(§13).

### 4.2 표준, 규칙, 도구

| 항목 | 저장소 | 라이선스 | 확인 | 비고 |
|---|---|---|---|---|
| OCSF 스키마 | `ocsf/ocsf-schema` | Apache-2.0 | ✅ | 릴리스 태그 `1.10`(2026-11-20) → 커밋 `2d209039`, `version.json` = `1.10.0` ✅. **주의**: 태그 `v1.10.0`은 릴리스 직후의 버전 올림 커밋 `9695d9be`(`version.json` = `1.11.0-dev`)를 가리킨다 ✅. 태그 이름이 아니라 커밋 SHA로 고정한다 |
| OCSF 서버 | `ocsf/ocsf-server` | Apache-2.0 | ✅ | `/api/validate`, `/api/v2/validate`, `/api/v2/validate_bundle` 라우트가 있다 ✅. **이벤트 인스턴스 검증 후보 1** |
| OCSF 검증기 | `ocsf/ocsf-validator` | Apache-2.0 | ✅ | README상 **스키마 기여물 검증 도구**다 ✅. 이벤트 검증에는 쓰지 않는다 |
| OCSF Python 라이브러리 | `ocsf/ocsf-lib-py` | Apache-2.0 | ✅ | `ocsf.compile`(스키마 컴파일), `ocsf.validate.compatibility`(버전 간 호환성 검사) ✅. 고정 스키마를 단일 JSON으로 만드는 데 쓴다 |
| OCSF 스키마 컴파일러 | `ocsf/ocsf-schema-compiler` | Apache-2.0 | ✅ | 대안 |
| Sigma 규칙 | `SigmaHQ/sigma` | 규칙: DRL 1.1, 명세와 로고: 퍼블릭 도메인 | ✅ | 최신 릴리스 `r2026-07-01` ✅. 규칙 디렉터리: `rules`, `rules-threat-hunting`, `rules-emerging-threats`, `rules-dfir`, `rules-compliance`, `rules-placeholder`, `deprecated`, `unsupported` ✅. `rules/windows/` 규칙 2,403개 ✅ |
| Sigma 명세 | `SigmaHQ/sigma-specification` | 퍼블릭 도메인 | ✅ | 수식어 목록은 `specification/sigma-appendix-modifiers.md` ✅ |
| pySigma | `SigmaHQ/pySigma` | LGPL-2.1 | ✅ | 규칙 파싱과 처리 파이프라인 |
| **pySigma OCSF 파이프라인** | `SigmaHQ/pySigma-pipeline-ocsf` | MIT | ✅ | 2025-02 생성, 최신 릴리스 v0.1.2(2026-05-07), README에 pre-release 표시. HEAD(`3a84aec8`)의 pyproject는 0.1.3(미릴리스) ✅. 지원 logsource: process_creation, network_connection, dns_query, image_load, file_*, registry_* 등 ✅. 대상 OCSF 버전은 문서나 패키지 메타데이터에 선언되어 있지 않다. 다만 PR #18 제목이 "correct and deepen network_connection field mappings to OCSF 1.5 Network Activity"라서 1.5 무렵을 기준으로 작성된 것으로 보인다 ✅(PR 제목). **1.10.0 C1 호환성 점검 결과는 §8.2** |
| pySigma 파이프라인(sysmon, windows) | `SigmaHQ/pySigma-pipeline-*` | LGPL-2.1 | ✅ | native 기준선 필드 매핑 참고 |
| pySigma SQLite 백엔드 | `SigmaHQ/pySigma-backend-sqlite` | LGPL-3.0 | ✅ | 자체 평가기 교차 검증용 로컬 백엔드 후보(§8.2) |
| sigma-cli | `SigmaHQ/sigma-cli` | LGPL-2.1 | ✅ | 선택 |
| MITRE ATT&CK (STIX) | `mitre-attack/attack-stix-data`, `mitre/cti` | MITRE ATT&CK 라이선스(무료, 비독점, 저작권 표시 필수) | ✅ | 최신 릴리스 `v20.1`(2026-11-05) ✅ |
| EVTX 파서 | `williballenthin/python-evtx` | Apache-2.0 | ✅ | 순수 Python |
| EVTX 파서 | `omerbenamram/evtx` (Rust) | **MIT/Apache-2.0 이중** | ✅ (`LICENSE-MIT`, `LICENSE-APACHE`, Cargo.toml) | 빠른 대안(`evtx_dump`) |
| EVTX 파서 Python 바인딩 | `omerbenamram/pyevtx-rs` | 메타데이터상 MIT/Apache-2.0 (Cargo.toml), pyproject 분류자는 MIT. **LICENSE 파일 없음** | ✅ (메타데이터 확인) | 라이선스 파일이 없으니 기본 경로로 쓰지 않는다. 쓰려면 배포 패키지(wheel)의 라이선스 메타데이터를 다시 확인한다 |

### 4.3 참조만 하는 저장소

| 저장소 | 라이선스 | 확인 | 처리 |
|---|---|---|---|
| `ocsf/examples` | 없음(`license: null`) | ✅ | 복사 금지, 링크로만 참조 |
| `Bobby-Gray/pysigma_ocsf` | MIT | ✅ | 참조 |

### 4.4 라이선스 준수와 공개 정책

1. **원본 로그는 재배포하지 않는다.** `fetch` 단계가 고정 커밋 SHA와 파일별 SHA-256으로 사용자 환경에 내려받는다.
2. **정답과 참조 매퍼는 분할별로 공개 범위를 나눈다.** 오염 방지(§7.4) 정책과 라이선스 정책을 함께 적용한다.

   | 대상 | dev 분할 | test / held-out 분할 |
   |---|---|---|
   | G1 매핑 명세 (본 프로젝트 저작물, 원본 값 없음) | 공개(MIT) + canary | **비공개 보관**. 공개 저장소에는 파일별 SHA-256만 커밋(사전 약속, commitment) |
   | G2 레코드 단위 정답 (원본 값 포함) | MIT/Apache 출처: 로컬 생성이 기본. 공개 여부는 v0.2에 결정 ⚖️ | 비공개 보관 |
   | `rule-ref` 매핑 YAML | 공개 | **비공개 보관**. 참조 매퍼의 매핑은 사실상 정답과 같은 정보이기 때문 |
   | GPL 출처(EVTX-ATTACK-SAMPLES)와 GPL 가능성이 있는 출처(OTRF, §4.1)에서 만든 G2 | 배포하지 않음 ⚖️. 명세와 생성 스크립트만 공개 | 비공개 |

   **정정(r4)**: G1은 이벤트 유형 단위라서, 보류 유형이 아닌 유형의 G1은 dev와 test가 같은 문서를 쓴다. 따라서 test 분할을 위해 따로 숨길 G1은 없다. 비공개 대상은 (a) **보류 유형의 G1과 rule-ref 매핑**, (b) test·held-out 분할의 **검토된 G2**다. 또 데이터셋 목록이 공개되어 있으므로 test 분할의 **구성(어떤 데이터셋이 test인지)은 비밀이 아니다**. 위 표의 "test / held-out 분할" 열은 이 정정에 따라 읽는다.

   비공개 분할은 메인테이너가 보관하고, 제출된 매퍼를 메인테이너 환경에서 채점한다(§9.5). 메이저 버전이 바뀌어 test 분할을 퇴역시킬 때 공개하고, 커밋해 둔 SHA-256으로 그동안 내용이 바뀌지 않았음을 보인다.
3. **Sigma 규칙(DRL 1.1)**: 규칙 파일을 저장소에 복사하지 않는다. 릴리스 태그와 규칙 ID 목록으로 고정한다. 결과 보고서와 경보 출력에는 규칙의 `author`를 보존하고, 규칙 링크와 DRL 링크를 둔다 ✅(DRL 원문 확인).
4. **ATT&CK**: 기법 데이터를 저장소에 포함하면 MITRE 저작권 표시와 라이선스 문구를 그대로 둔다 ✅.
5. **LGPL 의존성(pySigma LGPL-2.1, pySigma-backend-sqlite LGPL-3.0)**: 수정하지 않고 라이브러리로 import한다. 소스를 복사하거나 수정본을 포함하지 않는다. Python 패키지 import는 LGPL과 충돌하지 않는다는 것이 일반적 해석이다 ⚖️. 수정이 필요하면 upstream에 기여하고 수정본을 쓰지 않는다.
6. **테스트 픽스처**: 채점기 골든 테스트와 Sigma 평가기 명세 테스트는 **직접 작성한 합성 레코드와 합성 규칙만** 쓴다. GPL EVTX나 DRL 규칙을 픽스처로 넣지 않는다. 실제 규칙이 꼭 필요하면 DRL 표시(author, 링크, 라이선스)를 붙인다.
7. **LLM 출력** (r3 확인, 2026-11-29 조회): 세 제공자의 주 약관 모두 출력의 권리를 고객에게 둔다. 주 약관 본문에는 출력 공개를 직접 금지하는 조항이 없다. 대신 경쟁 모델 개발 금지 조항이 공통으로 있다.
   - Anthropic Commercial Terms(Effective Jun 17, 2025): "Customer … owns its Outputs". 경쟁 제품·모델 개발 목적의 이용을 금지한다(D.4) ✅.
   - OpenAI Services Agreement(Effective Jan 1, 2026): "Customer … owns all Output". Output으로 경쟁 모델을 개발하는 것을 금지한다(3.3(e)) ✅. 본문이 참조하는 "Sharing and Publication Policy"는 읽지 않았다 ⚠️.
   - Google Gemini API Additional Terms(Effective Mar 23, 2026): Google은 생성 콘텐츠의 소유권을 주장하지 않는다. 경쟁 모델 개발을 금지한다. Search/Maps grounding 결과는 캐시와 학습을 제한한다 ✅. 참조하는 Google APIs Terms of Service는 읽지 않았다 ⚠️.
   - **방침**: 공개하는 응답 캐시는 연구 재현용으로만 쓰도록 README에 명시하고, grounding 기능은 쓰지 않는다. 연결된 하위 정책(Usage Policy, Sharing and Publication Policy, Google APIs ToS)은 v0.3에서 모델을 확정할 때 확인한다. 이 문서는 법률 자문이 아니다 ⚖️.
8. `NOTICE`와 `third_party/LICENSES/`(v0.1)에 위 내용을 모은다.

## 5. 정답 데이터(Ground Truth) 구성

```
G0 native 정규 표현 (소스 어댑터 산출, 모든 매퍼의 공통 입력)
G1 매핑 명세   (이벤트 유형 단위, 사람이 작성, C1 구성 기준)
G2 레코드 정답 (G1 + 레코드별 보정)   ── gold: 사람이 검토함 / silver: 생성기만 적용
G3 탐지 정답   (A_native 경보 집합 + 보조 레이블)
```

### 5.0 G0: native 정규 표현 (r2 신설)

- 기준은 **EVTX XML 의미 구조**다: `System`(Provider Name/Guid, EventID, Version, Level, Task, Opcode, Keywords, TimeCreated SystemTime, EventRecordID, Execution ProcessID/ThreadID, Channel, Computer, Security UserID)과 `EventData`(Name/값 쌍). 원본 필드명을 유지한다.
- **소스별 어댑터**가 각 데이터셋 형식을 G0로 바꾼다.
  - OTRF JSON: 수집기가 붙인 필드(`@timestamp`, `Message`, `Hostname`처럼 System 필드와 중복되거나 수집 과정에서 생긴 것)는 `collector.*` 네임스페이스로 분리한다. 어떤 키가 System/EventData에 대응하고 어떤 키가 수집기 산물인지 어댑터 표로 문서화한다(v0.1 데이터 조사 산출물).
  - Splunk XmlWinEventLog: XML을 파싱해 같은 구조로 만든다.
  - EVTX: 파서 출력을 그대로 쓴다.
- `collector.*` 필드는 매퍼에 입력으로 주되 **손실 판정 대상 F(s)에서 뺀다**.
- `Message`(렌더링된 텍스트)는 모든 값을 중복해서 담고 있다. F(s)에서 빼고, 정보가 `message`나 `raw_data` 같은 문자열 안에만 남은 경우 `raw_only`로 판정할 때만 참조한다(§6.3).
- 소스 간 비교는 G0 수준에서만 한다. 같은 이벤트 유형이라도 소스마다 G0에 없는 필드가 다를 수 있으므로 지표는 소스별로 분해해 보고한다.

### 5.1 이벤트 유형 정의와 표본

- 이벤트 유형 키 = `(source, provider, event_id[, 판별자])`. 같은 ID라도 구조가 다르면 판별자를 둔다(예: 4624의 LogonType).
- v0.1 후보 유형(8~12개)과 C1 대상 클래스:

  | 원본 | 대상 클래스(C1) | 구성 의존 |
  |---|---|---|
  | Sysmon 1, Security 4688 | Process Activity (1007) | core만으로 가능 |
  | Sysmon 11 | File System Activity (1001) | core |
  | Sysmon 7 | Module Activity 등 ⚠️ 클래스 선택은 G1 작성 시 확정 | |
  | Sysmon 3 | Network Activity (4001) | **host 프로파일 필요**(`actor.process`, `device`) |
  | Sysmon 22 | DNS Activity (4003) | **host 프로파일 필요** |
  | Sysmon 12/13 | Registry Key/Value Activity | **windows 확장 필요** |
  | Security 4624/4625 | Authentication (3002) | `actor`는 core(IAM 카테고리), `device`는 host 프로파일 |
  | Security 4720 | Account Change 계열 ⚠️ G1 작성 시 확정 | |

  최종 선택 기준은 데이터셋 안의 빈도와 Sigma 규칙의 참조 정도다(v0.1 데이터 조사 후 확정).

- **두 모집단을 나눈다** (r2 개정):
  - **P_acc (정확도·손실 평가용)**: 사람이 검토한 gold 표본. 유형별로 데이터셋을 층으로 하는 층화 추출을 한다. 공격 구간 레코드는 과대표집하되 **포함 확률의 역수를 가중치로 써서** 모집단 추정치를 보고한다(가중치 없는 값도 함께).
  - **P_det (탐지 평가용)**: 선택된 데이터셋의 **전체 레코드**. 정답은 생성기만 적용한 **silver**다. 단, A_native ∪ A_gold ∪ A_mapper에 들어간 레코드(경보와 관련된 레코드)는 수가 적으므로 **전부 사람이 검토해 gold로 올린다**. 나머지 silver 레코드의 오류율은 P_acc에서 "생성기 출력 대 검토된 gold" 차이로 추정해 함께 보고한다.
- **표본 크기**: v0.1은 유형당 50건으로 파일럿을 한다. 파일럿에서 설계 효과(DEFF, 데이터셋 클러스터 때문)를 추정한 뒤 다음 목표를 만족하도록 유형당 N을 다시 계산한다: 유형별 Class Accuracy 95% CI 반폭 ≤ 0.05, 전체 Field F1 95% CI 반폭 ≤ 0.03. 참고로 단순 무작위 추출에서 p = 0.9, 반폭 0.05에 필요한 n은 약 139이고, 여기에 DEFF를 곱한다. 클러스터(데이터셋)가 10개 미만인 유형은 §6.6 규칙을 따른다.
- 표본 목록(데이터셋, 파일, 레코드 해시)과 표본 추출 스크립트, 시드를 고정한다. 공개 범위는 분할별 정책(§4.4)을 따른다.

### 5.2 G1: 매핑 명세

이벤트 유형마다 사람이 YAML로 작성한다(C1 구성 기준).

- 대상 `class_uid`, `activity_id`(판별 규칙 포함), `category_uid`. `type_uid`는 OCSF 정의(class_uid × 100 + activity_id)에 따라 계산한다.
- **base event 필수 속성 채우기 규칙**: `severity_id`(Windows `Level`에서의 매핑 또는 근거 있는 상수), `metadata.product`, `metadata.version`(OCSF 버전), `metadata.profiles`, `time`. Windows 이벤트에는 OCSF severity에 직접 대응하는 값이 없는 경우가 많으므로 규칙과 근거를 명세 템플릿에 둔다.
- **원본 필드별 판정**(G0의 모든 leaf 필드를 빠짐없이 다룬다. `collector.*`와 `Message`는 제외):
  - `map`: OCSF 경로와 변환. 예: Sysmon 1의 `Image → process.file.path`, `Image`의 basename → `process.file.name`, `ParentImage → process.parent_process.file.path`.
  - `unmapped`: C1 구성에 맞는 속성이 없어 `unmapped`에 보존해야 하는 필드.
  - `drop_ok`: 다른 필드에서 유도할 수 있거나 중복이라 버려도 되는 필드(근거 기록).
- **허용 대안**: OCSF 해석이 갈리는 곳은 대안을 둔다. 대안에는 두 종류가 있다.
  - **경로별 대안**: 한 원본 필드에 대해 허용되는 OCSF 경로 집합. 각 필드에서 독립적으로 판정한다.
  - **구조 변형**: 여러 필드가 함께 움직이는 해석 차이(예: Sysmon 3에서 원본의 Source/Destination을 `src_endpoint`/`dst_endpoint`에 그대로 둘지, `Initiated`에 따라 바꿀지). (매퍼, 유형) 단위로 **한 번만** 선택한다(레코드마다 고르지 않는다).
  - r1의 "Sysmon 3에서 `actor.process`와 `process` 중 선택" 예시는 사실과 달랐다. Network Activity에는 `process` 속성이 없고, 프로세스는 host 프로파일의 `actor.process`에만 둘 수 있다 ✅.
  - 대안과 변형 목록 자체를 "OCSF 모호성 목록"으로 공개한다(dev 분할 범위).
- **근거 인용**: 각 결정에 고정 버전 OCSF 스키마의 해당 속성 정의를 링크한다.

### 5.3 G2: 레코드 단위 정답

- G1을 레코드에 적용하는 **정답 생성기**(결정론적)로 초안(silver)을 만든다. 사람이 레코드별로 검토하고 예외(빈 값, 다중 값, 파싱 이상)를 `overrides`로 보정하면 gold가 된다.
- 정답은 C1 구성 스키마로 검증한다(§8.4). 검증에 실패하는 정답은 허용하지 않는다.
- **주석자 간 일치도(IAA)**:
  - 단위: **(이벤트 유형 × 원본 leaf 필드)별 판정**(map/unmapped/drop_ok + 대상 경로). 이벤트 유형 단위의 클래스 판정은 표본이 약 10개라 통계로 쓰지 않고 불일치 사례만 기술한다.
  - 통계: Krippendorff α(명목 척도). 목표 α ≥ 0.8.
  - v0.1: 1인 작성 + 1인 검토. v0.4: 독립 주석자 2명이 정식으로 측정. 불일치는 조정 기록과 함께 해소한다.

### 5.4 필드 중요도 등급 (손실 가중치)

| 등급 | 정의 | 기본 가중치 |
|---|---|---|
| tier-1 | 선택된 Sigma 규칙(고정 릴리스)이 `detection`에서 참조하는 원본 필드 | 3 |
| tier-2 | 조사(triage)에 흔히 쓰는 식별자, 시간, 주체/객체 필드(사람이 지정) | 2 |
| tier-3 | 나머지 | 1 |

tier-1은 규칙 집합에서 자동으로 계산한다. **v0.1 구현에서는 Sigma 규칙을 아직 쓰지 않으므로 G1 작성자가 tier를 손으로 매긴 잠정값**을 쓴다(§16). 따라서 v0.1의 Weighted Retention과 Critical Field Loss는 잠정 지표다.

**r8(v0.3) 구현**: `siem-bench tiers`(`detection/tiers.py`)가 규칙 집합에서 tier-1을 계산한다. 단일 이벤트 규칙마다 유형의 Provider에 맞는 native 파이프라인(Sysmon, Security 감사, Windows 로그 소스)으로 변환하고, 변환된 규칙이 읽는 필드(`EventID`, `Channel` 제외)를 범위(`siem_bench/data/sigma/logsources.yaml`) 안의 유형마다 센다. 서비스 규칙은 `EventID` 조건이 가리키는 유형에만 센다. 고정 SigmaHQ 릴리스로 계산한 결과(`siem_bench/data/tiers/sigmahq-r2026-07-01.json`, 31개 유형, 규칙 2,121개)는 `convert` 보고서의 "tier-1 매핑률"에 쓴다. **G1 명세의 tier는 바꾸지 않았다**(v0.1/v0.2 수치의 비교 가능성 유지). 손으로 매긴 tier와 비교하면 G1 6개 유형 모두에서 규칙이 읽는데 손 tier-1에 없는 필드가 있었다(예: 4624 `ImpersonationLevel`, `IpPort`, 4688 `ParentCommandLine` 등, §18.4). G1 tier를 자동값으로 바꾸는 일은 v0.5(정답 품질)로 넘긴다. 가중치는 민감도 분석으로 보고한다(동일 가중 결과 병기). tier는 손실 가중치에만 쓰고, H3 판정에는 쓰지 않는다(§2.2).

### 5.5 G3: 탐지 정답

1. **원본 기준 경보 집합 A_native (주 기준, 상대 평가)**: Sigma 규칙을 G0에 적용한 결과. 정규화가 보존해야 할 탐지로 정의한다. 규칙 자체의 정오는 묻지 않는다.
2. **보조 기준 (절대 평가)**:
   - 데이터셋 메타데이터의 ATT&CK 기법과 시뮬레이션 설명을 바탕으로 한 공격 구간 레이블(일부 데이터셋). **메타데이터가 없는 데이터셋은 보조 기준에서 제외**한다.
   - SigmaHQ `regression_data`의 규칙별 일치 샘플(라이선스 확인 후, §4.1).

비교 대상과 Δ 분해는 §6.4에서 정의한다.

## 6. 평가 지표 정의

표기: 레코드 집합 R. 레코드 r의 정답 OCSF g(r), 매퍼 출력 m(r). `pairs(x)` = OCSF 객체 x를 평탄화한 (경로, 정규화된 값) 쌍의 집합. 배열은 `path[]`로 표기하고 순서를 무시한 다중집합으로 비교한다.

### 6.1 값 정규화 (채점 전 공통)

- 타임스탬프: OCSF `timestamp_t`인 epoch ms(UTC) 정수로 비교한다. EVTX `SystemTime`은 100ns 정밀도이므로 ms로 바꾸면 정밀도 손실이 생긴다. 이 손실은 Loss Taxonomy의 `coerced(precision)`로 기록한다. `*_dt` 속성은 datetime 프로파일을 켠 구성(C1+dt)에서만 채점한다.
- enum: `*_id` 정수를 기준으로 비교한다. 캡션 문자열은 별도 지표(Caption Consistency)로 본다.
- 문자열: 앞뒤 공백 제거. 대소문자는 기본으로 구분하고, 명세가 지정한 필드(예: Windows 경로)만 무시한다.
- 숫자: 스키마 타입으로 바꾼 뒤 비교한다. 바꿀 수 없으면 오답이다. **구현(r5)**: 값마다 스키마 기본 타입으로 바꾼 태그 값(`("i", 443)`, `("s", "x")`, `("b", True)`)으로 비교한다. 그래서 정수 속성의 `"443"`과 `443`은 같고, `True`와 `1`은 다르며, 바꿀 수 없는 값은 어떤 값과도 같지 않다. 배열 경로의 대안 비교는 `[]`를 뺀 기본 경로로 한다.
- 메타데이터 필드(`metadata.product`, `metadata.uid` 등)는 별도로 집계하고 기본 F1에서 뺀다.

### 6.2 매핑 정확도 (RQ1)

| 지표 | 정의 |
|---|---|
| **Class Accuracy** | `class_uid` 일치 비율. 유형별 macro와 micro를 함께 보고 |
| **Activity Accuracy** | class가 맞은 레코드 중 `activity_id` 일치 비율(조건부) |
| **type_uid 일관성** | 출력의 `type_uid`가 class_uid × 100 + activity_id와 같은 비율. type_uid는 class와 activity로 결정되므로 **정확도 지표가 아니라 내부 일관성 검사**로만 쓴다 |
| **Field Precision / Recall / F1 (path+value)** | P = Σ\|pairs(m)∩pairs(g)\| / Σ\|pairs(m)\|, R = Σ\|pairs(m)∩pairs(g)\| / Σ\|pairs(g)\|. micro(레코드 합산)가 주 지표, 유형별 macro 병기. 경로별 대안은 해당 경로에서 대안 중 하나와 일치하면 맞음으로 처리. 구조 변형은 (매퍼, 유형) 단위로 고정된 하나를 쓴다 |
| **빈 출력 처리** | 파싱 실패나 빈 출력 레코드는 pairs(m) = ∅. micro P의 분자와 분모에 0을 더하고(P에는 영향 없음), R의 분모에는 정답 쌍 수를 더한다(R과 F1이 깎임). 레코드 단위 macro를 계산할 때는 그 레코드의 P = 0으로 둔다 |
| **Structural F1 (path-only)** | 값을 무시하고 경로 집합만 비교 |
| **Schema Validity Rate** | 선택된 구성의 스키마 검증(필수 속성, 타입, enum 범위, 객체 구조)을 통과한 레코드 비율. 위반 유형별 집계 |
| **Parse Failure Rate** | 유효한 JSON 객체를 내지 못한 비율 |
| **Hallucinated Attribute Rate** | 출력 경로 중 선택된 구성의 스키마에 없는 경로의 비율. 분모는 free-form 속성(`unmapped`, `json_t`) 아래의 leaf를 뺀 출력 leaf 수다(r5). `unmapped`에 많이 넣어 비율을 낮출 수 없다 |
| **Unsupported Value Rate** | 출력 값 중 원본에서 유도할 수 없는 값의 비율. supported 판정: (1) G0의 값과 정규화 후 정확히 일치, (2) 명세에 정의된 변환으로 만들 수 있는 값, (3) 스키마 상수(enum, 메타데이터), (4) **길이 4자 이상**이면서 원본 값 안에서 **토큰 경계**(경로 구분자, 공백, 구두점)에 맞춰 나타나는 부분 문자열. 숫자는 정확히 일치해야 한다. 4자 미만 문자열은 (1)~(3)으로만 판정한다. 수집기 필드(`collector.*`)는 G0 판정 대상이 아니므로, 수집기 값에서 만든 출력 값(예: `@timestamp`로 채운 `time`)은 정답에 같은 값이 없으면 unsupported로 센다(v0.1 실측에서 unmapped-baseline의 unsupported 0.292가 이 경우다) |

### 6.3 정보 손실 (RQ2)

G0 레코드 s의 판정 대상 leaf 필드 집합을 F(s)라 한다(`collector.*`, `Message`, 명세상 `drop_ok` 제외). 필드 f의 보존 상태를 다음과 같이 판정한다.

- `queryable`: f에 대한 정답 경로(또는 경로별 대안) 중 하나에 **정규화한 원본 값과 같은 값**이 있다. 값만 같고 경로가 다르면 queryable이 아니다(흔한 값의 우연 일치 방지).
- `unmapped`: 출력의 `unmapped` 객체 안에 f의 원본 필드명(또는 그 경로)으로 같은 값이 있다.
- `raw_only`: `raw_data`, `message` 등 문자열 안에만 값이 나타난다.
- `misplaced`: 다른 OCSF 경로에 값이 있다(queryable도 unmapped도 아님). **우연 일치 배제(r5)**: 분류·메타데이터 경로(`class_uid`, `category_uid`, `activity_id`, `type_uid`, `severity_id`, `status_id`, `metadata.*`), 명세의 상수 경로(`const`, `const_if_parent`, `unscored`), 그리고 정답 쌍과 같은 출력 쌍(다른 필드가 제자리에 놓인 것)은 증거로 쓰지 않는다. 값은 타입 태그로 비교하고, 불리언, 정수 0과 1, 4자 미만 문자열은 후보에서 뺀다. v0.1 구현 검토 시점 코드로 실데이터 12개를 채점하면 misplaced가 5,638건이었고, 같은 12개에서 r5 코드로는 555건이다. 남은 것의 대부분은 사용자 문자열을 나누지 않은 경우처럼 실제 배치 오류다.
- `lost`: 어디에도 없다.

| 지표 | 정의 |
|---|---|
| **Source Field Coverage** | (queryable + unmapped) / \|F\| |
| **Queryable Coverage** | queryable / \|F\| |
| **Weighted Retention** | Σ_f w(f)·(1·[queryable] + 0.5·[unmapped]) / Σ_f w(f). w는 §5.4 가중치. unmapped의 0.5는 민감도 분석 대상(0, 0.5, 1 병기) |
| **Critical Field Loss Rate** | 선택된 구성으로 **표현할 수 있는**(명세 판정이 `map`인) tier-1 필드 중 queryable이 아닌 비율(r5). 매퍼 오류만 잰다 |
| **Tier-1 Unrepresentable Rate** | tier-1 필드 중 명세 판정이 `unmapped`인(구성에 맞는 속성이 없는) 비율. 구성 한계를 따로 보고한다(r5) |
| **민감도 지표** | `weighted_retention_unmapped_0`, `weighted_retention_unmapped_1`(unmapped 점수 0과 1), `equal_weight_retention`(tier 동일 가중), `field_f1_macro_by_type`(유형별 F1의 단순 평균)을 함께 보고한다(r5) |
| **Loss Taxonomy** | lost / raw_only / misplaced / truncated / coerced(type, precision) / merged 건수 |

`raw_data`에 원본 전체를 넣어 coverage를 부풀리는 것을 막기 위해 `raw_only`는 coverage에 넣지 않고 따로 보고한다. v0.1 구현은 `truncated`, `coerced`, `merged`를 판정하지 않는다(§16).

### 6.4 탐지 영향 (RQ3)

경보 = (규칙 ID, 레코드 ID) 쌍. 탐지 평가는 P_det(§5.1)에서 한다.

**비교 대상** (r2 개정, Δ 분해를 셋으로):

```
A_native : G0 + Sigma(native 필드명, pySigma-pipeline-sysmon/windows)
A_gold   : 정답 OCSF + Sigma(주 참조 파이프라인 = pySigma-pipeline-ocsf, 버전 고정)
A_gold*  : 정답 OCSF + Sigma(정답 정렬 파이프라인 = G1에서 자동 생성한 Sigma 필드→OCSF 경로 매핑)
A_mapper : 매퍼 출력 OCSF + Sigma(주 참조 파이프라인)
```

- **정답 정렬 파이프라인(A_gold\*)**: G1이 각 원본 필드를 어느 OCSF 경로에 두었는지를 그대로 Sigma 필드 매핑으로 바꾼 것이다. 수작업 없이 G1에서 자동 생성하므로 "OCSF 구성이 그 필드를 담을 수 있다면 탐지는 보존된다"는 상한이 된다.
- 두 집합 X→Y의 차이를 **2차원**으로 정의한다: Lost(X→Y) = A_X \ A_Y, Gained(X→Y) = A_Y \ A_X. 비율은 \|Lost\| / \|A_X\|, \|Gained\| / \|A_Y\|.

| 분해 | 비교 | 의미 |
|---|---|---|
| **Δ_schema** | native → gold\*repr | 선택한 OCSF 구성으로는 표현할 수 없어서 생긴 차이(필드가 `unmapped`로만 갈 수 있음, 클래스 구분 손실 등). **r7**: gold\*repr = native 규칙을 G0 값 그대로, 단 G1이 OCSF 경로를 준 필드만 남겨 평가한 집합 |
| **Δ_g1_value** (r7 신설) | gold\*repr → gold\* | 표현할 수 있는 필드지만 G1이 값을 바꿔 담아서 생긴 차이(변환 `user_name`·`reg_key_path`·`sysmon_hashes`, 빈 값 정규화 `'-'` → 없음). 구성의 한계가 아니라 정답 작성 방식의 차이다 |
| **Δ_pipeline** | gold\* → gold | 공식 파이프라인이 정답과 다른 경로를 쓰거나 필드를 다루지 못해서 생긴 차이 |
| **Δ_mapper** | gold → mapper | 매퍼 오류 |

- r1의 Δ_repr = Δ_schema + Δ_g1_value + Δ_pipeline이다(r7). README와 DESIGN 모두 이 정의로 통일한다.
- **r7 개정 이유**: v0.2 구현 검토(J2)에서 gold\*가 규칙의 원래 값을 G1이 변환한 값과 비교하므로, r6까지의 Δ_schema(native → gold\*)가 실데이터에서 Lost 16건 중 15건, Gained 48건 중 45건을 "G1 값 변환·정규화"로 세고 있음이 확인됐다. 그래서 표현 가능성(gold\*repr)과 값 차이(Δ_g1_value)를 나눴다.
- **"음수" 방향(Gained가 Lost를 상쇄하는 경우)의 해석**: 매퍼가 정답보다 경보를 더 보존하는 경우(예: Lost(gold→mapper)가 작고 Gained(gold→mapper) ∩ A_native가 큼)는 다음 중 하나를 뜻한다. (a) 정답 오류, (b) 매퍼가 파이프라인이 기대하는 경로에 맞춰 출력해 Δ_pipeline을 우회함, (c) 우연. 이런 경보는 **전부 사람이 검토**해 원인을 분류하고, (a)이면 정답을 고친다(버전 기록). 상쇄된 순 차이는 보고하지 않고 Lost와 Gained를 항상 따로 보고한다.

| 지표 | 정의 |
|---|---|
| **Rule Convertibility** | 선택된 규칙 중 주 참조 파이프라인으로 변환할 수 있는 비율. 변환 실패는 사유별로 집계(미지원 logsource, 미매핑 필드, 미지원 수식어) |
| **Lost / Gained 비율** | 위 세 분해 각각에 대해 |
| **Rule-level 보존** | A_native에서 하나 이상 발화한 규칙 중 같은 레코드에서도 발화한 규칙의 비율 |
| **Technique Recall (보조)** | 공격 구간 레이블이 있는 데이터셋에서, 해당 기법 태그를 가진 규칙이 공격 구간 안에서 하나 이상 발화한 비율 |
| **Error Attribution** | 아래 알고리즘 |

**Error Attribution 알고리즘** (Δ_mapper Lost의 각 경보에 대해):

1. 레코드의 class/activity가 정답과 다르면 "분류 오류"로 분류하고 끝낸다(H3b).
2. 규칙이 참조하는 OCSF 경로 집합 P에서, 매퍼 출력과 정답이 다른 경로만 후보 D로 둔다.
3. D의 원소를 **하나씩** 정답 값으로 바꿔 경보가 되살아나는지 본다. 되살리는 단일 경로가 있으면 그것을 원인으로 기록한다.
4. 단일로 안 되면 **쌍**을 시도한다(|D| ≤ 10일 때).
5. 그래도 안 되면 **delta debugging(ddmin)**으로 경보를 되살리는 최소 부분집합을 찾는다.
6. 경보 1건당 규칙 평가 호출을 200회로 제한하고, 넘으면 "원인 미상"으로 분류한다.
7. 원인 경로는 G1을 거슬러 원본 필드로 바꿔 집계한다(H3a).

### 6.5 운영 지표 (RQ4)

| 지표 | 정의 |
|---|---|
| Cost / 1k events | 입출력 토큰 × 공개 단가(측정일 기록). 로컬 모델은 GPU 시간 |
| Latency p50/p95, Throughput | 이벤트당 지연과 처리량(배치 크기, 동시성 기록) |
| Run-to-run Agreement | 같은 설정으로 k=3회 **독립 호출**한 출력 간 Field F1(쌍별 평균). 캐시를 쓰지 않는다(§9.4). 결정론적 매퍼는 1.0이어야 함 |
| Coverage of event types | 매퍼가 출력을 내는 이벤트 유형의 비율. 서술용(가설 아님) |

### 6.6 통계

- **신뢰구간**: 데이터셋 단위 클러스터 부트스트랩 95% CI(B ≥ 2,000). 같은 데이터셋의 레코드는 독립이 아니다.
- **클러스터가 적은 경우**: 어떤 비교 단위(유형 등)의 데이터셋 클러스터가 10개 미만이면 와일드 클러스터 부트스트랩(Webb 가중치)을 쓰고 "클러스터 부족" 표시를 붙인다. 5개 미만이면 CI를 내지 않고 데이터셋별 값만 보고한다. **v0.1 구현은 5~9개에서도 일반 퍼센타일 클러스터 부트스트랩을 쓰고 `few_clusters` 표시만 붙인다**(와일드 부트스트랩 미구현, §16).
- **매퍼 간 비교**: 레코드 단위 지표는 데이터셋 클러스터 단위 쌍체 부트스트랩. 경보 단위 보존 여부는 같은 레코드에 여러 규칙이 발화해 독립 가정이 깨지므로 McNemar를 쓰지 않는다. 대신 **데이터셋 클러스터 단위 쌍체 순열 검정**(매퍼 라벨을 클러스터 안에서 교환)을 쓴다.
- **다중 비교**: 사전 등록한 가설 가족(§2.2)에만 Holm 보정을 적용한다.
- 모든 지표를 이벤트 유형별, 데이터셋별, 소스별로 분해해 보고한다.

## 7. 매퍼 구성과 공정성

### 7.1 공통 인터페이스 (개념)

```
Mapper.map_batch(events: list[NativeEvent], ctx: RunContext) -> list[MapResult]
MapResult = { ocsf: dict | None, error: str | None, usage: {tokens_in, tokens_out, latency_ms}, trace_id }
RunContext = { ocsf_config: "C1", class_hint: list[int] | None, ... }
```

- 입력은 G0다(`collector.*` 포함, 모든 매퍼 동일).
- 매퍼 실행 환경에서는 정답, 채점기, test/held-out 분할 목록에 접근할 수 없다(경로 분리, 비공개 분할은 메인테이너 환경에만 있음).

### 7.2 매퍼 종류

| ID | 방식 | 설명 |
|---|---|---|
| `rule-ref` | 규칙 기반 | 선언형 YAML 매핑 + 소형 해석기. G1과 별도로 작성(§11) |
| `llm-direct-0shot` | LLM | 이벤트 1건 → OCSF JSON 생성. 스키마 발췌 제공 |
| `llm-direct-fewshot` | LLM | 위에 dev 예시 k개 추가(같은 데이터셋에서 온 예시는 쓰지 않음, §7.3) |
| `llm-direct-schema` | LLM | 구조화 출력/JSON 스키마 강제(제공자 지원 시) |
| `llm-spec-author` | LLM + 결정론 | 유형마다 LLM이 dev 샘플을 보고 rule-ref와 같은 DSL로 매핑 명세를 작성한다. 실행은 결정론적 해석기로 한다 |
| `external-*` | 외부 | 라이선스가 허용하는 외부 매퍼. 1순위 후보는 Matryoshka 구현 `julien-piet/matryoshka`(**GPL-3.0** ✅, r3)다. 본 저장소(MIT)에 코드를 넣거나 import하지 않고, 별도 설치한 도구를 **하위 프로세스로 실행해 입출력만 주고받는 어댑터**로 연결한다(⚖️). 이 도구는 원래 비정형 로그 라인용이므로, 이미 구조화된 Windows 이벤트에 어떻게 적용할지는 v0.3에서 확인한다 ⚠️. **v0.3 기준선에 최소 1개**를 목표로 하고, 없으면 조사 내역을 보고한다 |

### 7.3 공정성 규칙 (r2 신설)

| 항목 | `rule-ref` | `llm-direct-*` | `llm-spec-author` | `external-*` |
|---|---|---|---|---|
| dev 분할 접근 | 전체 | 전체(few-shot 예시와 프롬프트 튜닝) | 전체 | 해당 없음(있는 그대로) |
| test/held-out 접근 | 없음 | 없음 | 없음 | 없음 |
| 개발 반복 상한 | 작업 시간 기록(상한 40시간 제안) | 프롬프트 버전 20개 이하 | 프롬프트 버전 20개 이하 | 설정 조정만 |
| 동결 시점 | test 실행 전 해시 고정 | 같음 | 같음 | 버전 고정 |
| 클래스 힌트 | 유형 키로 클래스를 안다(힌트 조건과 동등) | **두 조건 모두 실행**: hint(유형 키에서 정한 대상 클래스 제공), no-hint | 두 조건 | 해당 없음 |

- **주 비교(H1, H2)는 hint 조건**으로 한다. rule-ref가 유형 키로 클래스를 아는 것과 같은 정보를 LLM에도 주기 위해서다. no-hint 결과는 Class Accuracy 비교와 함께 탐색적으로 보고한다.
- **DSL 적합성 검증**: `llm-spec-author`가 DSL의 표현력 한계를 함께 지지 않도록, dev 분할의 G1 명세 전부를 DSL로 표현할 수 있는지 검사하고 그 비율을 보고한다. 100%가 아니면 v0.3 LLM 실행 전에 DSL을 확장한다.
- 모델: 상용 API 모델 1~2개와 로컬 실행 가능한 오픈 가중치 모델 1~2개. 모델 ID(스냅샷), 학습 컷오프(공개된 경우), 매개변수를 결과표에 적는다.

### 7.4 분할과 오염 대응 (r2 개정)

**분할 단위는 시뮬레이션 그룹**이다(r5 정정). OTRF 메타데이터 ID가 같은 zip(같은 시뮬레이션)과 파일 이름이 같은 zip(같은 실행의 host/network 캡처)을 union-find로 묶은 그룹 전체가 한 분할에 들어간다. 155개 zip은 106개 그룹이 된다. r4까지는 zip 단위라 같은 시뮬레이션이 dev와 test로 갈렸다.

**배정은 그룹마다 독립적이다.** `sha256(seed:group) / 2^256 < test_fraction`이면 test다. 레지스트리에 데이터셋을 더해도 기존 배정은 바뀌지 않는다(r4의 순위 기반 배정은 바뀌었다). 결과는 `specs/splits/otrf-atomic-windows.json`에 레지스트리 SHA-256과 함께 고정하고, 실험은 이 파일을 읽는다. 레지스트리가 바뀌면 실험이 멈춘다. 현재 배정: dev 107, test 48(seed `siem-bench-v0.1`, test_fraction 0.3).

| 분할 | 정의 | 공개 |
|---|---|---|
| `dev` | dev 데이터셋 × 비보류 유형 | 공개 + canary |
| `test` | test 데이터셋 × 비보류 유형 | 비공개(SHA-256만 공개) |
| `heldout` | test 데이터셋 × **보류 유형 H**. H 유형은 dev 어디에도 정답, 명세, 예시가 없다. dev 데이터셋 안의 H 유형 레코드는 레이블 없이 버린다 | 비공개 |

- 분할 생성 코드(`siem-bench splits --write`)와 시드를 공개한다. 비공개 분할의 레코드 목록은 해시만 공개한다.
- 실험에 쓸 데이터셋 일부를 고를 때는 전술(경로 첫 부분)별로 층화해 시드로 돌아가며 고른다(`select`, r5). r4의 "정렬된 목록 앞 N개"는 한 전술에 치우쳤다.
- **canary**: 프로젝트 고유 GUID를 하나 정해 공개 명세, 정답, 프롬프트 파일에 넣는다(v0.1에서 생성). 결과에 **canary 유도 탐침**(모델에 canary 문자열을 완성하게 하는 질의)을 포함한다. canary는 학습자가 필터링해야만 효과가 있고 일부 개발사는 필터링하지 않는다고 알려져 있다 ✅(검색 확인, §14). 그래서 **비공개 test가 주 대책이고 canary는 보조**다.
- **결과표에 시점 기록**: 명세 공개일, 데이터 공개일(커밋 날짜), 각 모델의 학습 컷오프.
- **값 암기 민감도 실험**(r1의 "섭동 세트"를 이름을 바꿈): 호스트명, 사용자명, 비탐지 관련 경로, IP, GUID를 일관되게 치환하고 필드 순서를 섞는다. **tier-1 필드 중 선택 규칙의 조건이 참조하는 값은 치환하지 않는다.** 치환 후 A_native가 바뀌지 않았는지 native 평가기로 확인하고, 바뀐 레코드는 실험에서 뺀다. 이 실험은 "값 암기"만 측정하며, 매핑 지식 자체의 오염은 측정하지 못한다는 것을 명시한다.
- **오염 추정(RQ5)**: 학습 컷오프 이후에 공개된 데이터로 한다. 후보: (a) Splunk attack_data의 최근 추가분(저장소 마지막 푸시 2026-11-28 ✅. 단, 커밋 날짜는 데이터 생성일이 아니므로 파일별 추가 커밋 날짜로 고른다), (b) v1.0 이후 격리 실험실에서 직접 생성한 데이터.

## 8. 아키텍처와 디렉터리 구조

### 8.1 파이프라인

```
 fetch ─▶ parse/adapter ─▶ G0 JSONL ─┬─▶ mapper(s) ─▶ OCSF JSONL ─▶ validate ─┐
 (SHA,     (소스별 어댑터,             │                                       │
  sha256)   collector.* 분리)          │   G1 ─▶ 생성기 ─▶ silver/gold OCSF ────┤
                                     │                                       ▼
                                     │                          score: mapping / loss (P_acc)
                                     │
                                     ├─▶ sigma-eval(native 파이프라인) ─▶ A_native
            gold OCSF ───────────────┼─▶ sigma-eval(G1 정렬 파이프라인) ─▶ A_gold*
            gold OCSF ───────────────┼─▶ sigma-eval(pySigma-pipeline-ocsf) ─▶ A_gold
            mapper OCSF ─────────────┴─▶ sigma-eval(pySigma-pipeline-ocsf) ─▶ A_mapper
                                                                              ▼
                                               score: Δ_schema / Δ_pipeline / Δ_mapper, attribution (P_det)
                                                                              ▼
                                                                   report (JSON + Markdown/HTML)
```

### 8.2 Sigma 평가기 설계

- **규칙 선택**(`specs/sigma/selection.yaml`):
  - 포함 디렉터리: `rules/`만(주 실험). `rules-threat-hunting`, `rules-emerging-threats`는 탐색적 추가 실험. `rules-dfir`, `rules-compliance`, `rules-placeholder`, `deprecated`, `unsupported`는 제외.
  - status: `stable`, `test`를 주 실험에 쓰고 `experimental`은 따로 보고한다.
  - logsource: 주 참조 파이프라인과 native 파이프라인이 모두 지원하는 Windows logsource.
  - **단일 이벤트 규칙의 판정**: correlation 규칙이 아니고, `timeframe`이 없으며, condition에 집계(`count()` 등 구형 집계 문법)나 `near`가 없는 규칙.
  - 필터 결과(포함/제외 사유별 규칙 수)를 보고한다.
- **처리 파이프라인**:
  - native: `pySigma-pipeline-sysmon` / `-windows` (버전 고정).
  - **주 참조 OCSF 파이프라인: SigmaHQ `pySigma-pipeline-ocsf`**(릴리스 v0.1.2 또는 착수 시점 최신 릴리스. 커밋 SHA 고정). 정답 작성자와 독립적으로 만들어진 공식 파이프라인을 써서 자체 파이프라인의 순환성 교란을 피한다.
  - 정답 정렬 파이프라인: G1에서 자동 생성(§6.4). 비교 조건.
  - **1.10.0 C1 호환성 점검 (r3)** ✅: HEAD `3a84aec8`의 `ocsf.py`에서 필드 매핑 블록 38개, 매핑 261개를 추출해 OCSF 1.10.0 C1 스키마(schema.ocsf.io export, `extensions=win&profiles=host`)의 클래스·객체 트리로 경로를 풀어 봤다. 결과: **149개는 유효한 OCSF 경로**, **49개는 의도적으로 `unmapped.*`**에 넣는 매핑, **63개는 원본 필드명을 그대로 두는 항등 매핑**(예: `windows_security`의 `SubjectUserName → SubjectUserName`, `pipe_created`), **스키마에 없는 OCSF 경로는 0개**였다. 경로 존재만 본 점검이며, 각 경로가 그 logsource의 대상 클래스에 속하는지는 v0.2에서 클래스별로 다시 검사한다. 항등 매핑 63개를 참조하는 규칙은 OCSF 출력에서 발화할 수 없으므로 Rule Convertibility에서 "미매핑 필드"로 분류한다.
  - 관찰 사항(HEAD `3a84aec8`): `dns_query` 매핑에서 `Image`가 `query.hostname`으로 매핑되어 있다 ✅. 경로 자체는 유효하지만 의미상 결함으로 보이며 Δ_pipeline이 잡아낼 사례다. 2026-11-29 기준 upstream에 관련 이슈는 없다(저장소 이슈 검색 "dns" ✅. 열린 PR #36은 레지스트리 카테고리의 `Image` 매핑을 다룬다). upstream 보고는 외부 공개 행동이므로 **소유자 결정 사항**으로 남긴다.
- **v0.2 구현과 다른 점 (r6)**:
  - 주 참조 OCSF 파이프라인은 릴리스 v0.1.2가 아니라 **HEAD 커밋 `3a84aec8`(pyproject 0.1.3, 미릴리스)**로 고정했다. v0.1.2는 `pysigma<2.0`을 요구해 `pySigma-pipeline-sysmon`/`-windows` 3.0.0(`pysigma>=2`)과 함께 설치할 수 없다 ✅(PyPI 메타데이터, 2026-11-30).
  - native 파이프라인은 두 변형이다: Sysmon(`sysmon_pipeline` + `windows_logsource_pipeline`)과 Security 감사(`windows_audit_pipeline` + `windows_logsource_pipeline`). 규칙의 logsource를 다루는 변형 중 하나라도 발화하면 native 경보다. `windows_audit_pipeline`은 process_creation에 `EventID: 4688` 조건만 더하고 필드 이름(`Image` → `NewProcessName`)은 바꾸지 않으므로, Sysmon 필드명을 쓰는 규칙은 4688에서 native로도 발화하지 않는다. 이것은 공식 파이프라인의 동작 그대로다.
  - **r7**: 같은 native 변환을 G0 값으로, 단 G1이 OCSF 경로를 준 필드(`map`, `map_transformed`)만 읽어 평가한 집합 **A_gold\*repr**을 더했다. Δ_schema는 native → gold\*repr, Δ_g1_value는 gold\*repr → gold\*다(§6.4). Δ_g1_value의 원인은 단일 필드 치환으로 찾고, 변환 이름이나 `normalized_empty`(G0에는 값이 있는데 G1이 쓰지 않음)로 표시한다. OCSF에 없는 `type_uid` 조건을 받은 규칙은 Rule Convertibility에서 `invalid_logsource_condition`으로 따로 세고(규칙 단위), 평가는 그대로 한다. Δ_pipeline 후보 원인은 `g1_alt_not_populated`(파이프라인 경로가 G1의 대안 경로인데 정답이 채우지 않음), `g1_has_no_path`, `path_differs`, `field_not_mapped_by_pipeline`으로 나눈다. 술어 실행 중 예외는 불일치로 치되 유형별로 세어 보고한다.
  - **정답 정렬 조건(A_gold\*)은 pySigma 파이프라인으로 만들지 않았다.** native 변환 결과를 그대로 쓰고, 필드 이름을 레코드 유형의 G1에서 만든 표(Sigma 필드 → G1이 그 원본 필드에 준 OCSF 경로)로 정답 OCSF 레코드에서 찾는다. 유형마다 표가 달라도 되고(같은 Sigma 필드가 유형에 따라 다른 경로), native의 `EventID`/`Channel` 조건도 G1의 `metadata.event_code`/`metadata.log_name`으로 그대로 풀린다. G1이 `unmapped`나 `drop`으로 판정한 필드는 경로가 없어 조건이 참이 될 수 없다. 변환이 값을 바꾸는 필드(`user_name`, `sysmon_hashes`, `reg_key_path` 등)는 바뀐 값으로 비교한다. 값을 보존하는 변환(`int`, `str`, `bool`, `lower`)이 있으면 그 경로를 먼저 쓴다.
  - 규칙 선택은 `specs/sigma/logsources.yaml`(G1 명세가 있는 유형이 다루는 logsource)로 범위를 정한다. service 규칙(`service: security` 등)은 `EventID` 값이 다루는 유형과 겹칠 때만 넣는다.
  - 평가 대상 레코드(P_det)는 G1 명세가 있는 유형의 레코드 전부다(정답이 스키마 검증을 통과한 것만).
  - 지원하지 않는 값(`expand` 자리표시자, 질의 표현식, 시간 부분 수식어)이나 Python `re`로 컴파일되지 않는 정규식을 쓰는 규칙은 변환 단계에서 제외하고 사유별로 센다.
  - OCSF 파이프라인이 클래스·이벤트 조건(`type_uid`, `class_name`, `category_uid`, `metadata.event_code` 등)을 하나도 더하지 않으면 그 규칙은 OCSF 쪽에서 평가하지 않는다(모든 레코드에 걸리므로). 사유는 `no_logsource_condition`.
  - Rule Convertibility = 평가한 규칙 중 OCSF 파이프라인이 오류 없이 변환하고, 모든 필드가 그 클래스의 OCSF 경로인 규칙의 비율. `unmapped.*` 경로를 쓰는 규칙과 OCSF에 없는 이름을 남기는 규칙은 따로 센다.
  - Error Attribution은 Δ_mapper에 대해 §6.4 알고리즘 그대로 구현했다(단일 → 쌍 → ddmin, 경보당 평가 200회 상한). Δ_schema Lost와 Δ_g1_value Lost/Gained는 **단일 필드 치환**(그 필드만 G0 값으로 바꾸면 결과가 뒤집히는가)으로, Δ_pipeline Lost는 **후보 원인 나열**(변환 실패 사유, 정답에서 거짓인 logsource 조건, G1과 다른 경로로 매핑된 필드)로 분해한다. 후자는 치환 검증이 아니라 후보 목록이다.
- **평가 방식**: pySigma로 규칙을 파싱해 AST를 얻고, **AST를 JSON 레코드에 직접 평가하는 자체 평가기**를 쓴다. SIEM 백엔드 의존성과 백엔드 변환 버그를 측정에서 빼기 위해서다.
- **수식어 지원**: Sigma 명세의 수식어 전체 목록 ✅ — generic(`all`, `startswith`, `endswith`, `contains`, `exists`, `cased`, `neq`), string(`windash`, `re`와 하위 수식어), encoding(`base64`, `base64offset`, `utf16le`, `utf16be`, `utf16`, `wide`), numeric(`lt`, `lte`, `gt`, `gte`), time(`minute`~`year`), IP(`cidr`), specific(`expand`, `fieldref`). v0.2에서 선택된 규칙의 **수식어 사용 빈도를 먼저 측정**하고, 사용 규칙 비율이 높은 순으로 지원 목록을 정한다. 지원하지 않는 수식어를 쓰는 규칙은 제외하고 비율을 보고한다(목표: 제외 5% 이하).
- **평가기 검증**: 명세 테스트(합성 규칙과 합성 레코드, §4.4-6)와 `pySigma-backend-sqlite`(LGPL-3.0) 결과의 교차 비교. **r7**: A_native(native 변환)와 A_gold(`pySigma-pipeline-ocsf` 변환, 정답 OCSF를 점 경로 열로 평탄화)를 모두 비교한다. 목록 아래 경로를 읽는 (규칙, 레코드) 쌍은 SQL 한 행에 담을 수 없어 건너뛰고 센다. gold\*/gold\*repr/mapper 집합은 같은 평가기와 접근자를 쓰므로 별도 비교는 하지 않는다.

### 8.3 디렉터리 구조 (계획)

> v0.1 구현은 이 계획의 일부만 만들었다. 실제로 있는 디렉터리: `src/siem_bench/{adapters,datasets,gold,mapping,mappers,ocsf,scoring}`, `specs/{datasets,gold/dev,ocsf}`, `examples/sample`, `experiments`, `scripts`, `tests`, `third_party/LICENSES`. `sigma/`, `llm/`, `docs/`, `CONTRIBUTING.md`, `CITATION.cff`, 비공개 저장소는 아직 없다(§16).

```
siem-bench/
├── DESIGN.md  README.md  LICENSE
├── NOTICE  CONTRIBUTING.md  CITATION.cff                      # v0.1에서 추가
├── pyproject.toml  uv.lock
├── src/siem_bench/
│   ├── cli.py                 # siem-bench fetch|parse|map|gold|score|detect|report|run
│   ├── datasets/              # 레지스트리, 다운로더(SHA/sha256 검증), 허용 목록 필터
│   ├── adapters/              # 소스 → G0 (otrf_json, splunk_xml, evtx, ...)
│   ├── ocsf/                  # 고정 스키마 로딩, 구성(C0/C1), 인스턴스 검증
│   ├── mappers/
│   │   ├── base.py
│   │   ├── rule/              # DSL 해석기 (공개 매핑 YAML은 dev 범위만)
│   │   └── llm/               # 프롬프트, 제공자 어댑터, 응답 캐시
│   ├── gold/                  # 명세 로더, 생성기, overrides, G1→Sigma 정렬 파이프라인 생성
│   ├── sigma/                 # 규칙 선택, 파이프라인 연결, AST 평가기
│   ├── scoring/               # mapping.py, loss.py, detection.py, attribution.py, stats.py
│   └── report/
├── specs/
│   ├── datasets/*.yaml        # 출처 URL, 커밋 SHA, 파일 sha256, license_note
│   ├── ocsf/CONFIG            # 버전 1.10.0, 커밋 SHA, 구성(C1: host + windows), 스키마 해시
│   ├── sigma/selection.yaml   # 릴리스 태그, 선택 규칙, 규칙 ID 목록, 제외 사유
│   ├── attack/VERSION
│   ├── gold/dev/<source>/<event_type>.yaml       # 공개 G1 (MIT, canary 포함)
│   ├── gold/private.sha256    # 비공개 G1/G2/rule-ref 파일의 해시 (commitment)
│   ├── splits/                # dev 목록, test/heldout 해시 목록, 생성 스크립트 시드
│   └── prompts/               # 버전이 붙은 LLM 프롬프트 (canary 포함)
├── experiments/*.yaml         # 실행 구성(매퍼, 모델, 매개변수, 시드, budget_usd)
├── docs/                      # prereg.md, annotation-guide.md, lab-safety.md, 지표 상세
├── third_party/LICENSES/
├── tests/                     # 합성 픽스처만 (§4.4-6)
├── data/        (gitignore)
├── cache/       (gitignore)
└── results/     (gitignore; 공개 결과는 releases/로 승격)

비공개 저장소 (메인테이너 보관, 공개 저장소와 분리)
└── private/  gold/{test,heldout}/  rule-ref/{test,heldout}/  splits/
```

### 8.4 OCSF 인스턴스 검증

세 방법을 두고 서로 교차 검증한다.

1. **ocsf-server 컨테이너**(버전 고정)의 `/api/v2/validate` ✅(라우트 확인). 구성 지정 방식 ✅(r3, `lib/schema/validator2.ex` @ `b573f347`): 프로파일은 **이벤트의 `metadata.profiles` 배열**로 정하고, 정의되지 않은 프로파일은 `profile_unknown` 오류가 된다. 클래스(확장 클래스 포함)는 이벤트의 `class_uid`로 찾는다. 질의 매개변수는 `missing_recommended`(권장 속성 누락 경고) 하나다. 따라서 매퍼 출력에 `metadata.profiles: ["host"]`가 있어야 C1 기준으로 검증된다.
2. 고정 스키마를 `ocsf-lib-py`로 컴파일하고, 선택된 구성의 JSON Schema를 만들어 `jsonschema`로 검증.
3. 자체 검증기(필수 속성, 타입, enum, 경로 존재 여부). Hallucinated Attribute Rate 계산에 쓴다.

v0.1에서 합성 레코드로 세 방법의 판정을 비교하고, 불일치는 원인을 기록한 뒤 기준 검증기를 정한다. **v0.1 구현은 방법 3(자체 검증기, `src/siem_bench/ocsf/validate.py`)만 있다.** 방법 1, 2와의 교차 검증은 v0.2로 미뤘다(§16).

**r8(v0.3)**: 방법 2를 바꿔 구현했다. `ocsf-lib-py`로 컴파일하는 대신 OCSF 스키마 서버가 클래스마다 내주는 draft-07 JSON Schema(`/schema/1.10.0/classes/<class>?profiles=host&extensions=win`)를 고정했다(`siem_bench/data/ocsf-jsonschema-1.10.0/`, 응답 SHA-256과 받은 날짜를 manifest에 기록). `jsonschema`(Draft 7)로 검증한다(`ocsf/official.py`, `convert --validate official|both`, `validate --official`). 이 교차 검증으로 **자체 검증기가 클래스·객체 `constraints`(`at_least_one`, `just_one`)를 검사하지 않는다**는 것이 드러났다. 축소 스키마가 이를 지웠기 때문이다. 고정 export(SHA-256 `f991e01f…`)에서 제약만 뽑아 따로 고정하고(`ocsf/data/ocsf-1.10.0-constraints.json`, `scripts/vendor_ocsf_constraints.py`), `convert`는 제약까지 검사한다. **v0.1/v0.2의 Schema Validity 지표는 제약을 쓰지 않는다**(수치 비교 가능성). 실제 EVTX 37,364건에서 두 검증기의 레코드 단위 판정이 모두 일치했다(§18.3). 방법 1(ocsf-server 컨테이너)은 아직 없다.

## 9. 재현성

### 9.1 고정 대상

| 대상 | 고정 방식 |
|---|---|
| 데이터셋 | 저장소 커밋 SHA + 파일별 SHA-256. 검증 실패 시 중단 |
| OCSF | 버전 `1.10.0` + **커밋 SHA**(릴리스 태그 `1.10` = `2d209039…` ✅) + 구성(C1) + 컴파일한 스키마 JSON의 해시. 태그 `v1.10.0`은 개발 버전 커밋을 가리키므로 쓰지 않는다 ✅. 메이저 결과 발표 사이에는 바꾸지 않는다 |
| Sigma | 릴리스 태그(작성일 최신 `r2026-07-01` ✅) + 선택 규칙 + 규칙 ID 목록 |
| Sigma 파이프라인 | `pySigma-pipeline-ocsf` 릴리스와 커밋 SHA, native 파이프라인 버전 |
| ATT&CK | STIX 릴리스(작성일 최신 `v20.1` ✅) |
| Python 의존성 | `uv.lock`. 핵심 라이브러리는 정확한 버전 |
| 실행 환경 | Dockerfile(베이스 이미지 digest 고정) |
| LLM | 제공자, 모델 ID(스냅샷), temperature, top_p, max_tokens, seed(지원 시), 프롬프트 해시, 호출 날짜, 모델 학습 컷오프(공개된 경우) |

### 9.2 실행 매니페스트

모든 실행은 `results/<run_id>/manifest.json`을 남긴다. 위 고정값 전부, 저장소 커밋(저장소 생성 후), 입력 파일 해시, 실행 명령, 시작/종료 시각, 호스트 정보(CPU/GPU), 누적 비용을 담는다. 보고서의 모든 수치는 run_id로 추적할 수 있어야 한다.

**구현(r5)**: run_id는 실행마다 고유하다(UTC 시각 + 무작위 8자리). `--out`이 없으면 출력 디렉터리는 `results/<실험 이름>/<run_id>/`다. `report.json`의 `specs`는 include를 펼친 명세의 해시이고, `fingerprints`에 매퍼별 지문(매핑 파일 내용과 버전), 벤더링 스키마 SHA-256, `uv.lock` SHA-256이 있다. `manifest.json`의 `git`에는 커밋과 작업 트리 변경 여부(`dirty`)가 있다. 실행 전에 벤더링 스키마가 `specs/ocsf/CONFIG`의 해시와 같은지 검사한다.

### 9.3 결정론

- 규칙 기반 매퍼, 생성기, 채점기, Sigma 평가기는 같은 입력에 바이트 단위로 같은 출력(JSON 키 정렬)을 내야 한다. CI에서 검사한다.
- 부트스트랩 등 난수는 시드를 고정한다.

### 9.4 LLM 비결정성과 캐시 (r2 개정)

- 캐시 키 = 모델 + 매개변수 + 프롬프트 해시 + 입력 해시 + **`replicate_id`**(0, 1, 2, …).
- 반복 측정(k=3) 모드에서는 **캐시 읽기를 끄고 쓰기만** 한다. 각 반복은 실제 독립 호출이다.
- 캐시는 **재채점용 기록 저장소**다. 채점기만 바꿨을 때 LLM을 다시 부르지 않고 결과를 재현하는 데 쓴다.
- 상용 모델은 단종되면 재현할 수 없으므로 오픈 가중치 모델 결과를 기준선으로 함께 둔다.
- **구현(r6)**: 키 = SHA-256(모델, 매개변수(프롬프트 버전, 매퍼 종류, effort 등), 시스템 프롬프트, 사용자 프롬프트, `replicate_id`, `max_tokens`). 실호출 응답은 재생 파일과 같은 JSONL 형식으로 덧붙여 기록하고, `provider: replay`로 그대로 재채점한다. 재생에서 키가 없으면 오류이며 실호출로 넘어가지 않는다. "캐시 읽기 끄고 쓰기만" 모드는 아직 없다(실호출이 항상 쓰기만 하므로, k회 반복은 `replicate_id`를 바꿔 별도 매퍼로 둔다).
- 응답 캐시 공개 여부는 제공자 약관 확인 후 결정한다 ⚠️. 비공개 분할에 대한 응답은 공개하지 않는다(정답 유추 방지).

### 9.5 비공개 분할의 재현성

- 비공개 분할 채점은 메인테이너가 제출된 매퍼(컨테이너 또는 패키지)를 받아 실행하고, 매니페스트와 점수를 공개한다.
- 제3자 재현은 dev 분할과 공개된 해시로 부분 검증하고, test 퇴역 시 전체 검증한다.
- 메인테이너가 1인이라는 점은 운영 위험이다(§11).

## 10. 언어와 도구 선택 근거

**주 언어: Python (3.12+)**

| 근거 | 설명 |
|---|---|
| Sigma 생태계 | pySigma(LGPL-2.1)와 `pySigma-pipeline-ocsf`(MIT, `requires-python >= 3.11`) ✅가 Python이다 |
| OCSF 도구 | `ocsf-lib-py`(Apache-2.0)의 컴파일 기능 ✅ |
| EVTX 파싱 | `python-evtx`(Apache-2.0) ✅. 속도가 필요하면 Rust `evtx_dump`(MIT/Apache-2.0) ✅ |
| LLM 연동 | 주요 제공자 SDK와 로컬 추론 서버 클라이언트가 Python을 1급으로 지원한다(일반 지식) |
| 분석과 통계 | 부트스트랩, 집계, 시각화를 같은 언어에서 처리한다 |
| 기여 장벽 | 보안 연구자와 탐지 엔지니어에게 익숙하다(일반 지식) |

대안: Rust/Go는 처리량에 유리하지만 이 벤치마크의 병목은 정확도 측정과 LLM 호출이다. JVM(`ocsf-java-tools` ✅)은 Sigma와 LLM 쪽 비용이 크다.

**매핑 DSL은 언어 중립 YAML**로 둔다. 명세를 비교하기 쉽고, `llm-spec-author`가 같은 형식을 출력한다.

## 11. 타당성 위협과 대응

| 위협 | 설명 | 대응 |
|---|---|---|
| **정답과 규칙 매퍼의 순환성** | 같은 사람이 G1과 rule-ref를 만들면 rule-ref가 유리하다. 1인 프로젝트에서는 독립 작성을 검증할 수 없다. **v0.1 실제 상황(r4)**: G1과 rule-ref를 같은 작성자가 같은 세션에서 썼고, 매핑 엔진과 변환 함수도 공유한다. 계획한 대응 (1)(작성 순서 기록)은 지켜지지 않았다 | (1) rule-ref를 G1보다 먼저 OCSF 문서만 보고 작성하고, 작성 순서를 해시와 날짜로 기록한다. (2) v0.4에서 독립 주석자가 test 유형 G1을 새로 작성해 rule-ref와 무관한 정답과의 일치도를 측정한다. (3) Sigma 파이프라인은 외부 공식 파이프라인을 쓴다(§8.2). (4) 외부 매퍼를 v0.3 기준선에 넣는다. (5) **완전히 해소할 수 없으므로 결과에 한계로 명시**한다 |
| 스키마 구성 선택 | 프로파일과 확장 선택이 결과를 좌우한다 | 구성을 고정하고(C1), C0와의 차이를 보고한다(§3.3) |
| 정답의 주관성 | OCSF 해석이 갈린다 | 경로별 대안과 구조 변형, IAA(필드 판정 단위 α), 모호성 목록 공개 |
| silver 정답의 오류 | 탐지 평가는 검토하지 않은 정답을 쓴다 | 경보 관련 레코드는 전부 검토, 나머지 오류율은 P_acc로 추정해 보고(§5.1) |
| 데이터셋 단위 레이블 | 이벤트 단위 공격 정답이 없다 | 원본 경보 기준의 상대 평가를 주로, 절대 평가는 보조로 한정 |
| 배경(정상) 트래픽 부족 | 오탐률을 일반화할 수 없다 | Gained는 "원본 대비 추가 경보"로만 해석. 정상 로그 확보는 v1.0 이후 과제 |
| LLM 학습 데이터 오염 | 공개 데이터와 OCSF 지식이 학습에 쓰였을 수 있다. 이 프로젝트의 공개물도 오염원이 될 수 있다 | 비공개 test/held-out, canary와 탐침, 시점 기록, 컷오프 이후 데이터(§7.4) |
| Sigma 파이프라인 교란 | 파이프라인 품질이 결과를 좌우한다 | 외부 공식 파이프라인을 주로 쓰고, G1 정렬 파이프라인으로 Δ_pipeline을 분리 |
| 자체 평가기와 실제 SIEM의 차이 | 수식어 의미 해석이 다를 수 있다 | 명세 기준 구현, 합성 명세 테스트, SQLite 백엔드 교차 비교 |
| 소스 편중 | v0.x는 Windows 중심 | 결론의 범위를 소스별로 한정 |
| 운영 위험(1인 메인테이너) | 비공개 분할 보관과 채점이 한 사람에게 달려 있다 | 해시 공개, 채점 절차 문서화, 공동 메인테이너 확보를 v1.0 조건으로 둔다 |

## 12. 예산과 외부 의존 (r2 신설, r3 보강)

### 12.1 LLM 호출 수와 비용 추정 (r3: 금액 추정 추가)

호출 수 = 레코드 수 × 직접 변환 변형 수 × 클래스 힌트 조건 수 × 모델 수 × 반복 k (+ 값 치환 세트).

| 시나리오 | 레코드 | 변형 | 힌트 조건 | 모델 | k | 호출 수 |
|---|---|---|---|---|---|---|
| 전체 실행(상한 예시) | 10,000 | 3 | 2 | 4 | 3 | 720,000 (모델당 180,000) |
| **v0.3 계획** | P_acc 표본 약 1,500 | 3 | hint는 3개 모델, no-hint는 1개 모델 | 3 | 3 | **54,000** (hint 40,500 + no-hint 13,500) |
| 파일럿 | 100 | 3 | 1 (hint) | 3 | 1 | 900 (모델당 300) |

r2의 "v0.3 약 30,000~40,000"은 no-hint 조건을 빠뜨린 계산이었다. r3에서 54,000으로 바로잡았다.

**금액 추정 (추정치다. 파일럿 실측 후 갱신한다)**

- 단가 출처(조회일 2026-11-29, 각 사 공식 가격 페이지, 표준 등급, 배치 아님, USD / 1M 토큰) ✅:
  - Anthropic https://platform.claude.com/docs/en/about-claude/pricing : Claude Sonnet 5.5 입력 $2 / 출력 $10. Claude Haiku 5.5 입력 $0.10 / 출력 $0.50(프롬프트 100,000토큰 이하. 초과 시 $0.50 / $2.50). Batch는 50% 할인으로 명시.
  - Google https://aistudio.google.com/docs/pricing (ai.google.dev에서 이동됨) : gemini-3.8-flash 입력 $0.75 / 출력 $3.75(2026-12-31까지), **2027-01-01부터 $1.50 / $7.50**.
  - 대표 모델은 상위 중간 등급 1개(Sonnet 5.5), 저가 등급 1개(Haiku 5.5), 다른 제공자의 중간 등급 1개(gemini-3.8-flash)로 골랐다. 실제 실험 모델은 v0.3에서 정한다.
- **가정(호출당 토큰)**: 입력은 지시문 약 400 + 스키마 발췌 약 3,000 + 이벤트 1건 약 600 = **4,000**(0-shot, schema 강제). few-shot은 예시 3개(각 이벤트 600 + 정답 800)를 더해 **8,000**. 세 변형 평균 입력 **5,333**, 출력 **800**(OCSF JSON 1건). 이 값은 OTRF 실측 레코드 크기를 토큰으로 바꾼 측정값이 아니라 설계 가정이다 ⚠️.
- 호출당 비용 = 5,333 × 입력 단가 / 1e6 + 800 × 출력 단가 / 1e6:
  - Sonnet 5.5 ≈ $0.0187, Haiku 5.5 ≈ $0.00093, gemini-3.8-flash ≈ $0.0070(2027년 단가 $0.0140).

| 시나리오 | Sonnet 5.5 | Haiku 5.5 | gemini-3.8-flash (현재 / 2027) | 합계 |
|---|---|---|---|---|
| 파일럿(모델당 300호출) | $5.6 | $0.3 | $2.1 / $4.2 | **약 $8~10** |
| v0.3 hint(모델당 13,500호출) | $252.0 | $12.6 | $94.5 / $189.0 | — |
| v0.3 no-hint(Sonnet 5.5만 13,500호출) | $252.0 | — | — | — |
| **v0.3 계획 합계(54,000호출, 입력 약 288M / 출력 약 43M 토큰)** | | | | **약 $611 (2027 단가 적용 시 약 $706)** |
| 상한 예시(모델당 180,000호출, 위 3개 모델만 계산) | $3,360 | $168 | $1,260 / $2,520 | 약 $4,788 / $6,048 + 4번째 모델(오픈 가중치는 GPU 비용) |

- Batch API(Anthropic 50% 할인)를 쓰면 지연 측정이 어려워지므로 지연 측정용 표본만 표준 호출로 하고 나머지는 배치로 돌리는 방안을 v0.3에서 검토한다. 위 표는 할인 없는 상한이다.
- 프롬프트 캐싱(스키마 발췌 고정 부분)을 쓰면 입력 비용이 더 줄 수 있으나 위 추정에는 넣지 않았다.
- **구현(r6, r7)**: 매퍼 구성마다 `budget`(`max_calls`, `max_input_tokens`, `max_output_tokens`, `max_usd`)과 `prices`가 모두 있어야 실호출 공급자가 만들어지고, 실행 전체의 USD 상한 `llm_max_usd_total`도 있어야 한다. 호출 전에 입력 상한(UTF-8 바이트 수. 바이트 단위 BPE 토큰은 1바이트 이상을 덮으므로 토큰 수 ≤ 바이트 수)과 `max_tokens`로 검사하고, 넘을 수 있으면 보내지 않고 멈춘다. SDK 자동 재시도는 끄고(`max_retries=0`) 직접 재시도하며, 실패한 시도를 포함해 모든 HTTP 시도를 `max_calls`에 센다(실패한 시도의 과금 여부는 미확인 ⚠️, 토큰 0으로 기록). 상한은 캐시 파일에 기록된 이전 실행의 사용량부터 누적되고, 이미 답을 받은 요청은 캐시에서 다시 쓴다. 호출 실패나 상한 초과로 멈추면 `aborted.json`에 지출을 남긴다. 이번 작업에서 실호출은 0건이다.
- **갱신 조건**: 파일럿(900호출)에서 호출당 실제 입력·출력 토큰을 측정하고, 그 시점 단가로 이 표를 다시 계산한다. 실행 구성에는 **`budget_usd` 상한**(v0.3 제안 $800)을 두고 누적 비용이 넘으면 멈춘다.
- `llm-spec-author`는 유형 수 × 소수 호출이라 무시할 만하다.
- 탐지 평가(P_det 전체 레코드)는 비용이 크므로 LLM 매퍼는 **P_det의 부분집합**(test 데이터셋 중 일부 전체)에만 돌린다. 범위는 파일럿 결과로 정한다.

### 12.2 연산 자원

- 오픈 가중치 모델: 단일 GPU(VRAM 24~80GB)에 올라가는 크기를 우선한다. 양자화 여부와 추론 서버 버전을 기록한다. 구체 모델과 VRAM 요구는 v0.3 착수 시 확정 ⚠️.
- 나머지(파싱, 채점, Sigma 평가)는 CPU로 충분하다고 예상한다 ⚠️ v0.1에서 측정.

### 12.3 외부 의존

| 의존 | 위험 | 대응 |
|---|---|---|
| Splunk attack_data Git LFS | GitHub 문서(https://docs.github.com/en/billing/concepts/product-billing/git-lfs, 2026-11-29 조회) ✅: LFS 파일 다운로드 대역폭은 **저장소 소유자**의 사용량으로 계산된다. 무료 할당은 계정 플랜별(Free/Pro 10 GiB, Team/Enterprise Cloud 250 GiB)이고 청구 주기마다 초기화된다. 소유자 예산이 $0이면 초과 시 그 달의 LFS 사용이 막힌다. 즉 우리의 다운로드가 Splunk의 할당량을 쓰고, 할당량이 차면 그 달에는 받을 수 없다 | 꼭 필요한 파일만 허용 목록으로 받고(§4.1), SHA-256으로 검증해 로컬 캐시에 두어 다시 받지 않는다. CI에서는 받지 않는다(테스트는 합성 픽스처만). 팀 내부 미러를 두되 공개 재배포는 하지 않는다 |
| 상용 LLM API | 단종, 가격 변경, 동작 변경 | 스냅샷 ID 고정, 응답 캐시, 오픈 가중치 기준선 |
| GitHub 저장소 | 이동, 삭제, 강제 푸시 | 커밋 SHA 고정, 해시 검증. 소실 시 해당 데이터셋을 결과에서 표시 |
| `pySigma-pipeline-ocsf` | pre-release, 매핑 변경 가능 | 커밋 SHA 고정, 버전 간 차이는 Δ_pipeline으로 보고 |

## 13. 로드맵

각 마일스톤의 완료 기준(DoD)을 함께 적는다.

### v0.0: 설계 확정 전 선행 과제 (r2 신설)
- 관련 연구 체계적 조사(Matryoshka, SETC 논문 정독 포함). §1.2 차별점 확정.
- `pySigma-pipeline-ocsf`의 대상 OCSF 버전과 C1 호환성 사전 점검.
- OCSF 인스턴스 검증 방법 3종 확인(§8.4).
- **DoD**: §1.2와 §8.2가 조사 결과로 갱신되고, 차별점이 선행 연구와 대비해 서술된다.

### v0.1: 기반과 매핑 정확도 (Windows, 규칙 기반만)
> **상태(2026-11-29)**: 코드 범위는 구현됨. 사람 검토 정답, 파일럿 표본 크기 재계산, rule-ref 선작성 기록은 안 됨. 자세한 내용은 §16.
- 데이터 조사: OTRF atomic/windows 유형 분포, 수집기 필드 목록, zip과 메타데이터 대응.
- 데이터셋 레지스트리, fetch, 어댑터(G0), 분할 생성(데이터셋 단위, canary 생성).
- OCSF 1.10.0 + C1 구성 고정, 인스턴스 검증기.
- G1(dev 공개 / test·held-out 비공개), 생성기, P_acc 파일럿(유형당 50건) → 표본 크기 재계산.
- `rule-ref`(G1보다 먼저 작성, 해시 기록), 채점기(§6.2, §6.3), 매니페스트, 결정론 CI. 합성 픽스처.
- **DoD**: `siem-bench run experiments/v0.1-rule.yaml` 한 번으로 정확도와 손실 보고서가 나오고, 다시 실행하면 같은 수치가 나온다.

### v0.2: 탐지 영향
> **상태(2026-11-30)**: 규칙 선택, 수식어 빈도, AST 평가기(SQLite 백엔드와 교차 검증), native / G1 정렬 / 공식 OCSF 파이프라인, A_native·A_gold\*·A_gold·A_mapper, Lost/Gained 분해와 원인 분석이 구현되고 실제 OTRF 데이터로 실행됐다. C0 비교, Splunk attack_data, EVTX-ATTACK-SAMPLES, `regression_data`, Technique Recall은 안 됨. 자세한 내용은 §17.
- 규칙 선택 규칙, 수식어 빈도 측정, AST 평가기, native/공식 OCSF/G1 정렬 파이프라인.
- A_native, A_gold\*repr(r7), A_gold\*, A_gold, A_mapper. Δ_schema / Δ_g1_value(r7) / Δ_pipeline / Δ_mapper(Lost, Gained), Error Attribution.
- C0 비교 실행. Splunk attack_data 허용 목록 하위 집합. EVTX-ATTACK-SAMPLES 로컬 경로. `regression_data` 라이선스 확인.
- 레코드 단위 정답(dev) 공개 여부 결정.
- **DoD**: 규칙별 Lost/Gained 목록과 원인(스키마/파이프라인/매퍼)이 보고서에 나온다.

### v0.3: 실사용 도구 (r8 신설)
> **상태(2026-12-02)**: 구현됨. 자세한 내용과 실측은 §18.
- `convert`: EVTX(고정 파서), 이벤트 XML(Splunk XmlWinEventLog, wevtutil), JSON(evtx_dump, Winlogbeat/Elastic, Splunk 내보내기, NXLog) → OCSF 1.10 NDJSON, 스키마 검증(자체 + 공식 JSON Schema), 필드별 매핑률과 매핑 못한 필드 보고, 파일 단위 이어 가기.
- 매핑 대상 유형 확대(6 → 35): Sysmon 1~3, 5~15, 17, 18, 22, 23, 26, 29, Security 4624, 4625, 4672, 4688, 4697, 4720, 4728, 4732, 4768, 4769, 4776, 5140, 5145, System 7045, PowerShell 4104.
- `sigma-impact`: 사용자 규칙 폴더 × 사용자 로그에서 native ↔ OCSF 발화 차이와 원인(스키마/값/파이프라인).
- tier-1 자동 계산(§5.4), Markdown·단일 HTML·JSON·SARIF 출력, 종료 코드 규약, `uv tool install`, 고정 digest 컨테이너.
- **DoD**: 공개 데이터(EVTX-ATTACK-SAMPLES, Splunk attack_data)를 새 clone에서 README 명령대로 끝까지 돌려 결과를 얻는다.

### v0.4: LLM 매퍼 (r8 전: v0.3)
> **상태(2026-11-30)**: 공급자 인터페이스, 캐시/재생(replicate_id 포함 키), `llm-direct`·`llm-spec-author`(hint/no-hint), 호출·토큰·비용 상한, opt-in Anthropic 공급자를 v0.2에서 먼저 만들었다. **실제 모델로 실행한 결과는 없다**(유료 API를 부르지 않았다). 사전 등록, 파일럿, 외부 매퍼, 오픈 가중치 모델, k=3 반복은 안 됨. 자세한 내용은 §17.
- **착수 전**: `docs/prereg.md` 동결(가설, 임계값, 비교 가족), 예산표 갱신(파일럿), `budget_usd` 설정, DSL 적합성 검증.
- `llm-direct-*`(hint/no-hint), `llm-spec-author`, 외부 매퍼 1개 이상. 제공자 어댑터, 캐시(replicate_id), 비용과 지연 계측.
- 상용 1~2개 + 오픈 가중치 1~2개, k=3 독립 반복. canary 탐침.
- **DoD**: H1, H2a, H2b 판정표(신뢰구간 포함)와 캐시만으로 재채점하는 경로가 있다.

### v0.5: 소스 확대와 정답 품질 (r8 전: v0.4)
- Linux(auditd/syslog), AWS CloudTrail 중 1~2개.
- IAA 정식 연구(독립 주석자 2명, 필드 판정 단위 α). 독립 주석자의 test 유형 G1 재작성(순환성 점검).
- `docs/annotation-guide.md` 공개.
- **DoD**: 소스별 결과표와 IAA 수치가 공개된다.

### v0.6: 일반화와 원인 분석 (r8 전: v0.5)
- held-out 분할 평가, 값 암기 민감도 실험, 컷오프 이후 데이터 평가(RQ5).
- H3a, H3b 판정.
- **DoD**: 오염 영향 추정치와 원인 필드 분포가 나온다.

### v0.7~v0.9: 안정화 (r8 전: v0.6~v0.9)
- 매퍼 제출 형식(컨테이너 또는 패키지)과 비공개 분할 채점 절차 확정, 제출 가이드.
- 보고서 HTML, 결과 비교 도구. 대용량 처리 개선(Rust 파서 선택 경로).
- `docs/lab-safety.md`(격리 실험실, 스냅샷, 외부 통신 차단, 허가 범위) 작성 후 자체 데이터 생성 시험.
- 공개 피드백을 반영해 지표 정의를 확정하고 동결.

### v1.0: 벤치마크 동결과 공개
- 사양 동결(`siem-bench-1.0`): 데이터셋, OCSF 버전과 구성, Sigma와 파이프라인 버전, ATT&CK 버전, 분할, 지표.
- 기준 결과 공개, 기술 보고서, CITATION.cff, 결과 아카이브(DOI 서비스 검토 ⚠️).
- 공동 메인테이너 확보(비공개 분할 운영).
- **DoD**: 외부 사용자가 문서만 보고 매퍼를 제출하고 같은 조건의 점수를 받을 수 있다.

## 14. 사실 확인 로그

확인일: 2026-11-29(r1, r2, r3). 방법: GitHub REST API(`gh api`: 저장소 메타데이터, `/license`, `/releases`, `/git/matching-refs`, `/contents?ref=`, 트리), 저장소 파일 직접 열람, arXiv API 초록, 웹 검색. r2에서 검토자 주장도 모두 직접 다시 확인했다.

| 항목 | 결과 | 상태 |
|---|---|---|
| OTRF/Security-Datasets 라이선스, 마지막 푸시 | LICENSE 파일 MIT(2021-08-02 커밋 `16404401`에서 GPL-3.0 → MIT), README에 "License: GPL-3.0" 절 잔존, 마지막 푸시 2024-03-20 | ✅ (r3) / ⚖️ 적용 해석 |
| OTRF 구조와 개수 | `atomic/windows` zip 155개, `_metadata` YAML 104개(SDWIN 100, SDLIN 2, SDAWS 2). 메타데이터 링크 144개 중 142개 일치, 2개 깨짐, 메타데이터 없는 zip 13개 | ✅ (r3 전수) |
| OTRF atomic/windows 레코드 분포 | 788,932건, 유형 분포는 §4.1.1 | ✅ (r3 전수, 커밋 `d9d40ef1`) |
| OTRF 메타데이터의 라이선스 언급 | 100개 중 0개 | ✅ (r3) |
| OTRF 레코드 형식 | 샘플 1개(110건) 실측: 모든 레코드에 `@timestamp`, `Channel`, `EventID`, `Hostname`, `Keywords`, `Level`, `Message`, `ProviderGuid`, `SourceName`, `Task`, `TimeCreated` | ✅ |
| splunk/attack_data 라이선스, LFS, 메타데이터 | Apache-2.0, `.gitattributes` LFS 지정, `datasets/TEMPLATE.yml` 필드 | ✅ |
| splunk/attack_data 벤더 로그 혼재 | T1003.001/atomic_red_team에 `crowdstrike_falcon.log`, `cisco_evm_*.log` 등 | ✅ |
| splunk/attack_data 마지막 푸시 | 2026-11-28 | ✅ |
| EVTX-ATTACK-SAMPLES 라이선스 | GPL-3.0(`LICENSE.GPL`) | ✅ |
| SigmaHQ/sigma 라이선스와 릴리스 | 규칙 DRL 1.1, 명세·로고 퍼블릭 도메인, `r2026-07-01` | ✅ |
| DRL 1.1 조건 | 공유 시 author·링크·라이선스 표시, 경보 메시지에 author 보존 | ✅ |
| Sigma 디렉터리와 규칙 수 | 규칙 디렉터리 8종, `rules/windows/` 2,403개(r2026-07-01) | ✅ |
| Sigma `regression_data` | 파일 394개(r2026-07-01). 별도 라이선스 파일 없음. 저장소 README "Licenses" 절: 저장소 콘텐츠 전체가 DRL 1.1 | ✅ (r3) / ⚖️ 로그 샘플에 대한 DRL 적용 해석 |
| Sigma 수식어 목록 | `sigma-appendix-modifiers.md` 기준 §8.2 목록 | ✅ |
| pySigma, sigma-cli, pipeline-sysmon/windows | LGPL-2.1 | ✅ |
| `SigmaHQ/pySigma-pipeline-ocsf` | MIT, 2025-02-26 생성, v0.1.2(2026-05-07), HEAD `3a84aec8` pyproject 0.1.3, pre-release, 지원 logsource 목록 | ✅ |
| `pySigma-pipeline-ocsf`의 dns_query `Image → query.hostname` | HEAD `3a84aec8`의 `ocsf.py`에서 확인 | ✅ |
| `pySigma-pipeline-ocsf` 대상 OCSF 버전 | 공식 선언 없음. PR #18 제목이 "OCSF 1.5 Network Activity" | ✅ (r3, 선언 없음 확인) |
| `pySigma-pipeline-ocsf`의 1.10.0 C1 경로 호환성 | 매핑 261개: 유효 경로 149, `unmapped.*` 49, 항등 63, 무효 경로 0 (경로 존재만 검사) | ✅ (r3) |
| dns_query 매핑 upstream 이슈 | 2026-11-29 기준 관련 이슈 없음 | ✅ (r3) |
| `pySigma-backend-sqlite` | LGPL-3.0, v2.3.0(2026-11-28) | ✅ |
| OCSF 1.10 릴리스와 태그 | 릴리스 태그 `1.10` → `2d209039`(`version.json` 1.10.0). 태그 `v1.10.0` → `9695d9be`(`version.json` 1.11.0-dev). 브랜치 `v1.10.0` → `2d209039` | ✅ |
| OCSF 1.10 Network Activity | 속성: activity_id, dst_endpoint, initiator, initiator_id, is_src_dst_assignment_known, src_endpoint, url (+ network 상위 속성). `process`/`actor`/`device` 없음 | ✅ |
| OCSF host 프로파일 | 속성 `actor`, `device` | ✅ |
| OCSF system 카테고리 | `system.json`에 `actor`, `device` 필수 | ✅ |
| OCSF iam 카테고리 | `iam.json`에 `actor`(recommended), `src_endpoint` 등. `device` 없음 | ✅ |
| OCSF windows 확장 | uid 2, 레지스트리 키/값 활동·조회, prefetch, 서비스, 리소스 클래스 | ✅ |
| windows 확장 레지스트리 클래스의 최종 class_uid | Registry Key Activity 201001, Registry Value Activity 201002 | ✅ (r3, schema.ocsf.io API) |
| OCSF 1.10.0 컴파일 스키마 export | `https://schema.ocsf.io/1.10.0/export/schema?extensions=win&profiles=host`: 클래스 88개, 객체 201개. host 프로파일 속성에는 `profile: host` 표시가 붙는다 | ✅ (r3) |
| OCSF datetime 프로파일 | `timestamp_t`마다 `*_dt` 형제 속성 추가 | ✅ |
| OCSF base event 필수 속성 | severity_id, type_uid, class_uid, activity_id, time, metadata, category_uid 모두 required | ✅ |
| ocsf-server 검증 라우트 | `/api/validate`, `/api/v2/validate`, `/api/v2/validate_bundle` | ✅ |
| ocsf-validator 용도 | 스키마 기여물 검증(README) | ✅ |
| ocsf-lib-py 기능 | `ocsf.compile`, `ocsf.validate.compatibility` | ✅ |
| OCSF 도구들의 라이선스 | ocsf-schema, server, validator, lib-py, schema-compiler, java-tools 모두 Apache-2.0 | ✅ |
| ocsf/examples | 라이선스 없음 | ✅ |
| MITRE ATT&CK | 라이선스(비독점·무료·저작권 표시), STIX `v20.1` | ✅ |
| atomic-red-team | MIT | ✅ |
| python-evtx | Apache-2.0 | ✅ |
| omerbenamram/evtx | MIT/Apache-2.0 이중(`LICENSE-MIT`, `LICENSE-APACHE`, Cargo.toml) | ✅ (r1 표기 정정) |
| omerbenamram/pyevtx-rs | Cargo.toml `MIT/Apache-2.0`, pyproject 분류자 MIT, LICENSE 파일 없음 | ✅ (메타데이터) |
| Bobby-Gray/pysigma_ocsf | MIT, 2024-06-18 | ✅ |
| Matryoshka (arXiv 2506.17512) | 초록과 서론 원문 확인. 코드 `julien-piet/matryoshka` GPL-3.0. 평가 절 세부는 요약만 봄 | ✅ (r3) / ⚠️ 평가 절 |
| arXiv 2605.05531 (SETC, CIM/OCSF/ECS 비교) | 초록과 앞부분 원문(OCSF 1.6.0 사용). 코드 `hackgnar/setc` MIT, 데이터 `hackgnar/setc-data` MIT. 방법 세부는 요약만 봄 | ✅ (r3) / ⚠️ 방법 절 |
| AuditBench (arXiv 2606.10281) | 초록 확인(조사 과제 4종, OCSF 언급 없음). 본문 미확인 | ✅ 초록 / ⚠️ 본문 |
| canary 문자열 관행과 한계 | BIG-bench canary 목적, 일부 개발사가 필터링하지 않는다는 보고, BetterBench 권고 | ✅ (2차 출처 검색) |
| 데이터셋 파일 단위 라이선스 예외 | OTRF 메타데이터 0건, Splunk TEMPLATE에 라이선스 필드 없음. 개별 파일 내용까지는 배제 불가 | ✅ (r3 범위) / 새 데이터셋 추가 시마다 확인 |
| 데이터셋별 이벤트 수와 유형 분포 | OTRF atomic/windows 전수 실측(§4.1.1). Splunk는 미측정 | ✅ OTRF / ⚠️ Splunk(v0.2) |
| GitHub LFS 대역폭 정책 | 다운로드 대역폭은 저장소 소유자 사용량, Free/Pro 10 GiB, $0 예산이면 초과 시 그 달 차단 | ✅ (r3, GitHub Docs) |
| ocsf-server 검증 시 프로파일/확장 지정 방법 | 프로파일은 이벤트의 `metadata.profiles`, 클래스는 `class_uid`로 결정, 질의 매개변수는 `missing_recommended` | ✅ (r3, `validator2.ex`) |
| 외부 매퍼(Matryoshka 등) 구현 공개 여부와 라이선스 | Matryoshka 공개(GPL-3.0). 구조화된 Windows 이벤트에 적용하는 방법은 미확인 | ✅ 라이선스 / ⚠️ 적용 방법(v0.3) |
| LLM 제공자의 출력 조건 | Anthropic, OpenAI, Google 주 약관: 출력 권리는 고객, 공개 직접 금지 조항 없음, 경쟁 모델 개발 금지. 하위 정책은 미확인 | ✅ 주 약관(r3) / ⚠️ 하위 정책(v0.3) |
| LLM 단가 | Anthropic, Google 공식 가격 페이지(2026-11-29 조회), §12.1 | ✅ (r3) |
| LLM 호출당 토큰 | 설계 가정(입력 평균 5,333, 출력 800) | ⚠️ 파일럿 실측 전(v0.3) |
| GPL 데이터 파생 정답의 배포 가능성 | 법적 해석 필요 | ⚖️ |
| LGPL(2.1, 3.0) 라이브러리 import와 MIT 배포의 양립 | 일반적 해석상 가능 | ⚖️ |


### 14.1 r6 추가 확인 (2026-11-30)

| 항목 | 결과 | 상태 |
|---|---|---|
| SigmaHQ 릴리스 고정 | 최신 릴리스는 여전히 `r2026-07-01`. 주석 태그 `19aee0af` → 커밋 `552f3fee420ef232a8e5790c4fae591847e32347`. `rules/windows/*.yml` 2,403개, 파일별 SHA-256을 `specs/sigma/sigmahq-rules.json`에 기록 | ✅ (GitHub API, 아카이브 전수) |
| pySigma와 파이프라인 버전·라이선스 | PyPI: pysigma 2.2.0(LGPL-2.1-only, pyyaml>=6.0.4 요구), pysigma-pipeline-sysmon 3.0.0, -windows 3.0.0(LGPL-2.1-only, pysigma>=2), pysigma-pipeline-ocsf 0.1.2(pysigma<2.0 요구), pysigma-backend-sqlite 2.3.0(LGPL-3.0-only) | ✅ (PyPI JSON) |
| pySigma-pipeline-ocsf HEAD | `3a84aec8`(2026-11-18, pyproject 0.1.3, `pysigma>=2.0.1,<3`, MIT) | ✅ (GitHub API) |
| OCSF 파이프라인의 Security 4624 조건 | `ocsf_windows_eventid_mapping`이 4624/4625에 `type_uid: 3002001`을 준다. OCSF 1.10.0 Authentication(3002) Logon(1)의 type_uid는 300201이다. 3002001 // 100 = 30020은 없는 클래스다 | ✅ (코드와 스키마, 실행 결과 §17.3) |
| OCSF 파이프라인의 registry_set `Image` | `Image → reg_key.path`. Registry Value Activity(201002) 클래스에는 `reg_key` 속성이 없다(C1 스키마) | ✅ (코드와 스키마) |
| anthropic Python SDK | 2.14.0, Apache-2.0, Python >= 3.10 | ✅ (PyPI JSON) |
| Anthropic 단가 | 예시 opt-in 구성의 가격 값: Opus 5.5 $4/$20, Sonnet 5.5 $2/$10, Haiku 5.5 $0.10/$0.50 per 1M 토큰. Sonnet/Haiku는 §12.1(2026-11-29 공식 가격 페이지 조회)과 같다. Opus 5.5는 공식 페이지를 이번에 다시 열지 않았고, 도구에 내장된 가격표(2026-11-03 캐시)에서 가져왔다 | ⚠️ Opus 5.5 단가는 실호출 전에 공식 페이지로 다시 확인 |

### 14.2 r8 추가 확인 (2026-12-02)

| 항목 | 결과 | 방법 |
|---|---|---|
| EVTX-ATTACK-SAMPLES 라이선스 | ✅ GPL-3.0 (`LICENSE.GPL`), 기본 브랜치 `master`, 커밋 `4ceed2f4706d…`(2023-01-24) | GitHub API(`repos/…`, `git/trees`) |
| EVTX-ATTACK-SAMPLES 파일 | ✅ `.evtx` 278개, 48,717,824바이트. 내려받은 파일마다 git blob id = 고정 트리 항목 | `scripts/build_realuse_registries.py` |
| Splunk attack_data 라이선스 | ✅ Apache-2.0, 커밋 `282ddc739c55…`(2026-12-01). 데이터 파일은 Git LFS(포인터에 `oid sha256`, `size`) | GitHub API, 포인터 파일 |
| `evtx` PyPI 0.15.0 | ✅ `Cargo.toml` `license = "MIT/Apache-2.0"`, 휠 메타데이터 MIT 분류자. cp310-abi3·cp314t 휠(macOS, manylinux, musllinux, Windows) | PyPI JSON, 저장소 `Cargo.toml` |
| `jsonschema` 4.26.0과 의존성 | ✅ 모두 MIT(attrs, referencing, rpds-py, jsonschema-specifications) | 설치된 패키지 메타데이터 |
| OCSF JSON Schema 엔드포인트 | ✅ `/schema/1.10.0/classes/<name>?profiles=host&extensions=win`는 draft-07 문서를 준다(`additionalProperties: false`, 제약은 `anyOf`). 매개변수 없이 받으면 다른 프로필의 속성까지 들어 있다. `/api/version`은 `1.10.0` | 직접 요청, 응답 비교 |
| 고정 OCSF export의 제약 | ✅ 클래스 24개·객체 89개에 `at_least_one`/`just_one`. 축소 스키마에는 없었음 | export(SHA-256 `f991e01f…`) 파싱 |
| `pySigma-pipeline-ocsf` @ `3a84aec8` 로그 소스 | ✅ `image_load`, `dns_query`, `registry_event`는 `class_name` 조건, 나머지 범주는 `type_uid`. 4624/4625는 `type_uid` 3002001(존재하지 않음) | 설치된 소스 `ocsf.py` |
| pySigma-pipeline-sysmon 3.0.0 범주 → EventID | ✅ `registry_add` = 12 + `EventType: CreateKey`, `registry_delete` = 12 + `DeleteKey`/`DeleteValue`, `file_delete` = 23, `file_delete_detected` = 26 등 | 파이프라인 항목의 조건 출력 |

## 15. 열린 질문

1. `unmapped` 보존에 Weighted Retention 0.5점을 주는 것이 적절한가? 민감도 분석 후 확정한다.
2. dev 레코드 단위 정답을 공개할 것인가, 로컬 생성만 지원할 것인가? r3에서 OTRF의 GPL 이력이 드러나 OTRF 출처는 로컬 생성으로 기울었다. Splunk(Apache-2.0) 출처만 v0.2에 결정한다.
3. 독립 주석자(v0.4)와 공동 메인테이너(v1.0)를 어떻게 확보하는가?
4. 정상(benign) 배경 로그를 공개적으로 확보할 방법이 있는가?
5. 비공개 test 분할 운영(채점 서버 방식)과 공개 재현성 사이의 균형을 어디에 둘 것인가? 현재는 해시 약속 + 퇴역 시 공개로 정했다.
6. `pySigma-pipeline-ocsf`의 항등 매핑(63개)과 의미 결함(dns_query)을 어떻게 다룰 것인가? 그대로 두고 Δ_pipeline으로 보고할 것인가, upstream에 기여한 뒤 새 버전으로 고정할 것인가? 경로 존재 점검에서는 무효 경로가 0개였다(r3).
7. **소유자 결정 사항(외부 행동)**: (a) `pySigma-pipeline-ocsf` dns_query 매핑을 upstream에 보고할지, (b) OTRF 메인테이너에게 README의 GPL-3.0 절과 LICENSE(MIT)의 불일치를 문의할지.

## 16. v0.1 구현 현황과 설계 차이

v0.1 구현(2026-11-29)의 실제 범위다. 설계 본문과 다른 점은 여기와 해당 절에 함께 적었다.

### 16.1 구현된 것

| 항목 | 위치 | 비고 |
|---|---|---|
| OCSF 1.10.0 스키마 벤더링과 고정(C1/C0) | `src/siem_bench/ocsf/data/`, `specs/ocsf/CONFIG`, `scripts/vendor_ocsf_schema.py` | schema.ocsf.io export의 **클래스 88개 전부**와 객체 184개(r5. r4는 8개 클래스만 있어 다른 정당한 클래스를 `class_unknown`으로 처리했다). 설명은 지움. 실행 시 해시 검사. Apache-2.0, NOTICE에 출처 |
| 자체 인스턴스 검증기(§8.4 방법 3) | `src/siem_bench/ocsf/validate.py` | 필수 속성, 미정의 경로, 타입, 정수 enum, 미선언 프로파일 |
| OTRF 어댑터(G0) | `src/siem_bench/adapters/otrf.py` | 네 가지 레코드 형식(§4.1.1), `collector.*` 분리 |
| 데이터셋 레지스트리와 체크섬 검증 다운로드 | `specs/datasets/otrf-atomic-windows.yaml`, `siem-bench fetch` | zip 155개 전부의 SHA-256. 데이터는 커밋하지 않음 |
| 데이터 조사 명령 | `siem-bench profile` | §4.1.1 표를 재현 |
| 시뮬레이션 그룹 단위 분할과 고정 | `siem-bench splits --write`, `specs/splits/otrf-atomic-windows.json` | §7.4. held-out 유형은 아직 정의만 있고 쓰이지 않음 |
| G1 명세 6종(dev, canary 포함) | `specs/gold/dev/` | Sysmon 1/3/11/13, Security 4624/4688. OTRF 해당 유형 레코드 전부에서 미판정 필드 0, 생성 정답의 스키마 위반 0을 확인(검사 시점 2026-11-29) |
| 정답 생성기와 명세 lint | `src/siem_bench/gold/spec.py`, `siem-bench lint-specs` | |
| 매퍼 2종 | `rule-ref`, `unmapped-baseline` | baseline은 지표 하한 확인용 |
| 매핑 정확도와 손실 채점, 클러스터 부트스트랩 | `src/siem_bench/scoring/` | §6.2, §6.3 지표 대부분 |
| 실행기, 보고서, 매니페스트 | `siem-bench run`, `report.json`/`report.md`/`manifest.json` | `report.json`은 같은 입력에서 바이트 단위로 같다(테스트로 확인). 지문과 run_id는 §9.2. 스키마 검증에 실패한 정답 레코드는 채점에서 빼고 개수를 보고한다(§5.3, r5) |
| 합성 샘플과 오프라인 테스트 | `examples/sample/`, `tests/` | 테스트 79개, 네트워크 미사용. 유형마다 손으로 쓴 정답·rule-ref 기대 출력 골든 파일(`tests/golden/`, r5) |
| CI | `.github/workflows/ci.yml` | 비밀값 없음. Python 3.12/3.13/3.14 |

### 16.2 구현되지 않은 것 (v0.1 로드맵 대비)

| 항목 | 상태 | 이유 / 다음 단계 |
|---|---|---|
| **사람이 검토한 gold(G2)와 P_acc 파일럿(유형당 50건)** | 안 됨 | 모든 정답은 생성기 출력(silver)이다. 보고서에 `gold_status: silver`로 표시한다. 사람 검토는 작성자가 직접 해야 하는 작업이라 v0.1 코드 범위 밖이다 |
| 표본 크기 재계산(DEFF) | 안 됨 | 파일럿 후 |
| rule-ref를 G1보다 먼저 쓰고 해시로 기록 | 안 됨 | §11. 같은 세션에서 함께 작성 |
| test/held-out 비공개 저장소와 해시 약속 | 안 됨 | 공개 저장소에는 dev 범위만 있다. 보류 유형도 아직 정하지 않았다 |
| 검증 방법 1, 2(ocsf-server, JSON Schema)와 교차 검증 | 안 됨 | v0.2 |
| 커밋에서 스키마 직접 컴파일 | 안 됨 | 현재는 schema.ocsf.io export. v0.2에서 `ocsf-lib-py` 컴파일 결과와 비교 |
| Loss Taxonomy의 truncated / coerced / merged | 안 됨 | lost, raw_only, misplaced, unmapped, queryable만 |
| tier-1의 Sigma 기반 자동 계산 | 안 됨 | v0.2. v0.1은 손으로 매긴 잠정 tier |
| 와일드 클러스터 부트스트랩 | 안 됨 | 5~9 클러스터에서도 일반 부트스트랩 + `few_clusters` 표시 |
| 구조 변형(structural variant) 선택 | 안 됨 | 경로별 대안(`alt`)만 구현 |
| C0 구성 실행 비교 | 부분 | 스키마는 C0를 지원하지만 G1 명세가 C1 전용이라 C0 실행은 의미가 없다 |
| 공개 원격 저장소 | 해당 없음 | 원격은 소유자 계정에 비공개로 있다. README의 clone URL은 공개 전까지 접근 권한이 있어야 동작한다 |
| Sigma 평가, LLM 매퍼 | 범위 밖 | §17(v0.2)에서 구현 |

### 16.3 v0.1 실측 결과 (참고용, silver 정답 기준, r5 코드)

`experiments/v0.1-rule.yaml`: OTRF dev 분할에서 전술별 층화로 고른 12개 데이터셋(10개 전술), (데이터셋, 유형)별 최대 200건, 채점 대상 4,380건. r4 결과(2,199건)는 앞 12개를 골라 credential_access 11개에 치우쳤으므로 비교하지 않는다.

| 지표 | rule-ref | unmapped-baseline |
|---|---|---|
| Field F1 (95% CI, 데이터셋 클러스터 12) | 0.803 [0.780, 0.846] | 0.137 [0.132, 0.147] |
| Field F1, 유형별 macro | 0.807 | 0.147 |
| Class accuracy | 1.000 | 0.000 |
| Schema validity | 1.000 | 1.000 |
| Queryable coverage | 0.430 [0.399, 0.494] | 0.011 |
| Weighted retention (잠정, unmapped 0 / 0.5 / 1) | 0.570 / 0.570 / 0.570 | 0.006 / 0.503 / 1.000 |
| Critical field loss (표현 가능 tier-1 기준, 잠정) | 0.227 [0.156, 0.258] | 1.000 |
| Tier-1 unrepresentable rate | 0.021 | 0.021 |
| Loss status (queryable / misplaced / lost) | 42,121 / 1,169 / 54,605 | 1,029 / 0 / 0 (unmapped 96,866) |

이 수치는 **같은 작성자가 쓴 silver 정답 대비** 값이라 매퍼 품질의 증거로 쓰면 안 된다. rule-ref의 손실은 대부분 설계상 선택(`unmapped`를 보존하지 않음, 사용자 문자열을 나누지 않음, 해시를 파싱하지 않음)에서 온다. 채점기가 이런 차이를 잡아내는지 확인하는 용도다.

## 17. v0.2 구현 현황과 실측

v0.2 구현(2026-11-30)의 실제 범위와 실측이다. 설계와 다른 점은 §8.2 "v0.2 구현과 다른 점"에 함께 적었다. **"구현됨"은 실제 데이터와 실제 도구로 끝까지 실행해 결과를 얻은 항목만 뜻한다.**

### 17.1 구현된 것

| 항목 | 위치 | 실행 확인 |
|---|---|---|
| SigmaHQ 규칙 고정과 체크섬 검증 다운로드 | `specs/sigma/sigmahq.yaml`, `specs/sigma/sigmahq-rules.json`, `siem-bench fetch-sigma` | `r2026-07-01`(커밋 `552f3fee`) 아카이브에서 2,403개를 꺼내 파일별 SHA-256 검증. 규칙은 커밋하지 않음(DRL-1.1) |
| 규칙 선택과 수식어 빈도 | `detection/rules.py`, `specs/sigma/logsources.yaml` | 2,403개 → 1528개. 제외 {'out_of_scope_eventid': 134, 'out_of_scope_logsource': 621, 'status': 120} |
| AST 평가기 | `detection/evaluator.py` | pySigma 조건 트리를 JSON에 직접 평가. 범위 안 규칙의 수식어(contains, endswith, all, startswith, windash, re, cidr, base64offset)는 모두 지원해 변환 단계 제외 0개 |
| 평가기 교차 검증 | `detection/crosscheck.py`, `siem-bench crosscheck-sqlite` | 같은 12개 데이터셋 27,903건, 규칙 1,528개. A_native: 평가기 145건, `pySigma-backend-sqlite` 2.3.0 145건, 일치 145건, 불일치 0건. A_gold(r7, `pySigma-pipeline-ocsf`): 평가기 453건, SQLite 453건, 일치 453건, 불일치 0건, 목록 아래 경로라 건너뛴 경보 0건. 백엔드 변환 실패 0 / 0개. 6분 57초(r7, A_gold 포함) |
| 네 가지 경보 집합과 Δ 분해, 원인 분석 | `detection/pipelines.py`, `detection/impact.py` | 아래 §17.3 |
| Gained 경보 검토 양식 | 실행마다 `review-gained-alerts.csv` | 빈 양식(PENDING)만 생성 |
| 정답 검토 도구와 절차 | `gold/review.py`, `siem-bench review-form` / `review-summary`, `docs/review-procedure.md` | 양식 생성과 집계를 테스트로 확인. **검토 자체는 하지 않음** |
| LLM 공급자 인터페이스, 캐시/재생, 상한 | `llm/providers.py`, `llm/budget.py` | 재생은 샘플과 테스트에서 실행. Anthropic 공급자는 공식 SDK로 **루프백 스텁 서버**에 대해서만 실행(요청 본문, usage, 캐시 기록, refusal, 다른 모델 응답 거부, 상한 초과 시 HTTP 호출 전 중단) |
| LLM 매퍼 2종 | `mappers/llm.py`(`llm-direct`, `llm-spec-author`) | **합성 응답 재생으로만 실행.** 실제 모델 결과 없음 |

### 17.2 구현되지 않은 것

| 항목 | 상태 | 이유 / 다음 단계 |
|---|---|---|
| **실제 LLM 실행 결과** | 안 됨 | 이번 작업 범위에서 유료 API 호출을 하지 않기로 했다. 실행 경로는 `experiments/llm-live.example.yaml`(opt-in, 상한 필수). v0.3 파일럿(§12.1) 전에 사전 등록과 단가 재확인이 먼저다 |
| 사람이 검토한 정답, Gained 경보 원인 판정 | 안 됨 | 사람이 해야 하는 판정이라 대신 만들지 않았다. 도구와 절차만 있다(`docs/review-procedure.md`) |
| Δ_pipeline Lost의 치환 검증 | 부분 | 후보 원인 나열만 한다. 공식 파이프라인 변환 트리와 G1 변환 트리를 경로 단위로 맞바꿔 검증하는 방법은 v0.3 |
| C0 구성 비교 실행 | 안 됨 | G1 명세가 C1 전용(§16.2) |
| Splunk attack_data, EVTX-ATTACK-SAMPLES, `regression_data` | 안 됨 | 레지스트리와 라이선스 재확인이 먼저다 |
| Technique Recall(공격 구간 레이블) | 안 됨 | 메타데이터 기반 공격 구간 레이블을 아직 만들지 않았다 |
| tier-1의 Sigma 기반 자동 계산 | 안 됨 | 규칙별 사용 필드는 계산하지만 tier에 반영하지 않았다. 반영하면 v0.1 지표의 정의가 바뀌므로 별도 버전으로 한다 |
| 레코드 단위 정답(dev) 공개 여부 결정 | 안 됨 | 소유자 결정 사항 |
| upstream(`pySigma-pipeline-ocsf`)에 4624 `type_uid`, registry `Image` 문제 보고 | 안 됨 | 외부 공개 행동이라 소유자 결정 사항(§8.2) |
| `rules-threat-hunting`, `rules-emerging-threats`, experimental 상태 규칙 | 안 됨 | §8.2의 탐색적 추가 실험 |

### 17.3 v0.2 실측 결과 (참고용, silver 정답 기준)

`experiments/v0.2-detect.yaml`: v0.1과 같은 12개 데이터셋(dev 분할, 전술 층화), **표본 추출 없이** G1 명세가 있는 6개 유형의 레코드 27,903건(유형별 {'security:4624': 325, 'security:4688': 721, 'sysmon:1': 590, 'sysmon:11': 1210, 'sysmon:13': 24218, 'sysmon:3': 839}). 이 유형의 레코드가 있는 데이터셋은 11개다. SigmaHQ `r2026-07-01` Windows 규칙 1,528개. 실행 시간은 이 기기(Apple Silicon, 단일 프로세스)에서 17분 52초(r7, 다른 테스트와 CPU를 나눠 쓴 상태. r6 코드는 10분 51초~11분 57초)였다(규칙 변환 약 16초, 평가 약 17분). 30분 상한 안이다. 먼저 (데이터셋, 유형)별 50건 표본 1,733건으로 76초를 확인하고 전체 실행 시간을 약 14분으로 추정한 뒤 실행했다.

| 항목 | 값 |
|---|---|
| Rule Convertibility (공식 OCSF 파이프라인) | 0.918 ({'converted': 1402, 'converted_with_non_ocsf_field': 73, 'converted_with_unmapped_field': 39, 'invalid_logsource_condition': 14}) |
| 없는 클래스를 가리키는 `type_uid` 조건을 받은 규칙 | {'3002001': 14} (규칙 수, r7. r6 표의 16은 조건 수였다). 이 규칙들은 `invalid_logsource_condition`으로 분류되어 Rule Convertibility에서 빠진다 |
| OCSF 경로가 아닌 필드를 남기는 규칙(상위) | `reg_key.path` 73개 등(4624 규칙의 비-OCSF 필드는 이제 `invalid_logsource_condition` 쪽으로 센다) |
| 경보 수 (native / gold\*repr / gold\* / gold / rule-ref) | 145 / 144 / 177 / 453 / 486 |
| 발화 규칙 수 (native / gold\*repr / gold\* / gold / rule-ref) | 44 / 44 / 38 / 31 / 38 |
| 규칙 단위 보존율 vs native (gold\*repr / gold\* / gold / rule-ref) | 1.000 / 0.818 / 0.636 / 0.795 |
| 술어 실행 예외(불일치로 처리) | 0건 |

| 분해 | Lost (비율) | Gained (비율) |
|---|---|---|
| Δ_schema (native → gold\*repr) | 1 (0.007) | 0 (0.000) |
| Δ_g1_value (gold\*repr → gold\*) | 15 (0.104) | 48 (0.271) |
| Δ_pipeline (gold\* → gold) | 62 (0.350) | 338 (0.746) |
| Δ_mapper rule-ref (gold → rule-ref) | 9 (0.020) | 42 (0.086) |
| Δ_mapper unmapped-baseline | 453 (1.000) | 0 (–) |

원인 분석(상위):

- Δ_schema Lost: sysmon:13 EventData.EventType (drop) 1.
- Δ_g1_value Lost: sysmon:1 EventData.User (user_name) 11; sysmon:13 EventData.TargetObject (reg_key_path) 4.
- Δ_g1_value Gained: security:4624 EventData.IpAddress (normalized_empty) 45; sysmon:13 EventData.TargetObject (reg_key_path) 3.
- Δ_pipeline Lost: security:4624 logsource:type_uid=3002001 (gold 300201) 52; security:4624 path_differs:ProcessName pipeline=ProcessName g1=actor.process.file.path 1; security:4688 field_not_mapped_by_pipeline:NewProcessName 3; security:4688 field_not_mapped_by_pipeline:ParentProcessName 5.
- Δ_mapper Lost (rule-ref): sysmon:13 EventData.TargetObject 9.

해석과 주의:

1. **Δ_pipeline Lost의 대부분은 공식 파이프라인의 Security 4624 조건 결함 하나에서 온다.** 파이프라인이 4624에 붙이는 `type_uid: 3002001`은 OCSF에 없는 값이라(Authentication Logon은 300201), 4624 규칙은 OCSF 쪽에서 절대 발화하지 않는다(§14.1).
2. **Δ_pipeline Gained는 규칙 하나("Scheduled TaskCache Change by Uncommon Program", `registry_set`)에 몰려 있다.** 파이프라인이 `Image`를 Registry Value Activity에 없는 `reg_key.path`로 바꾸므로 `Image` 기반 제외 필터가 언제나 거짓이 되고, 제외되어야 할 레코드에서 경보가 난다. 경보가 늘었다고 탐지가 좋아진 것이 아니라 오탐이 늘어난 것이다. 그래서 Lost와 Gained를 항상 따로 보고한다.
3. **r6의 Δ_schema 수치(Lost 16, Gained 48)는 대부분 정답(G1)의 값 변환이었다(구현 검토 J2).** r7에서 Δ_schema(구성으로 담을 수 없는 필드)와 Δ_g1_value(G1이 값을 바꿔 담음)를 나눴더니 위 표와 같이 갈렸다. 예를 들어 "External Remote SMB Logon from Public IP" 규칙의 Gained는 원본의 `IpAddress: '-'`를 G1이 빈 값으로 정규화해 `'-'` 제외 필터가 동작하지 않아 생긴 것이고, 이제 Δ_g1_value Gained(`normalized_empty`)로 분류된다. 표현 차이가 오탐으로 이어지는 사례이며 사람 검토 대상이다.
4. rule-ref의 Δ_mapper Gained 42건 중 30건은 "Potential AutoLogger Sessions Tampering"(`registry_set`) 규칙이다. rule-ref는 `TargetObject` 전체(값 이름 포함)를 `reg_value.path`에 두고, G1은 값 이름을 뺀 키 경로를 `reg_value.path`에, 값 이름을 `reg_value.name`에 둔다(OCSF `reg_value.path`의 뜻에 대한 해석 차이 ⚠️). 그래서 `TargetObject|endswith: '\Enabled'` 조건은 rule-ref 출력에서만 참이 된다. 여기에 2번의 `Image → reg_key.path` 결함으로 `wevtutil.exe` 제외 필터가 동작하지 않아 경보가 난다. native에서는 이 필터가 같은 레코드를 제외한다. 어느 쪽 표현이 맞는지는 검토 양식으로 사람이 판정해야 한다.
5. 같은 실행의 매핑 정확도(표본 추출 없음): rule-ref Field F1 0.873 [0.844, 0.879] (데이터셋 클러스터 11). 레코드의 87%가 Sysmon 13이라 v0.1 표본 결과(§16.3)와 직접 비교하지 않는다.
6. 모든 수치는 **같은 작성자가 쓴 silver 정답 대비**다. 파이프라인 결함 두 건은 정답과 무관하게 코드와 스키마로 확인했다(§14.1). 나머지는 사람 검토 전까지 잠정이다.

### 17.4 합성 샘플의 LLM 경로 (실제 모델 결과 아님)

`experiments/sample.yaml`은 `llm-direct-mock`과 `llm-spec-author-mock`을 포함한다. 이 둘은 `examples/llm/`의 **합성 응답**(rule-ref 출력에 일부러 넣은 오류: 필드 누락, OCSF에 없는 이름, 잘못된 activity, 코드 블록 감싸기, 깨진 JSON, 명세의 잘못된 경로)을 재생한다. 보고서는 이 매퍼들에 "replay of SYNTHETIC fixtures: not a model result"를 붙인다. 샘플에서 `llm-direct-mock` Field F1 0.716, 깨진 JSON 7건이 실패로 집계된다. 이 수치는 채점과 실패 집계 경로가 동작한다는 확인일 뿐이다.

### 17.5 비용과 호출

이번 작업에서 실제 LLM API 호출은 0건, 비용은 $0이다. opt-in 실호출은 `SIEM_BENCH_LLM_LIVE=1`, 매퍼별 호출 수·입력 토큰·출력 토큰·USD 상한과 단가, 실행 전체 USD 상한 `llm_max_usd_total`이 모두 있어야 시작된다. 상한을 넘을 수 있는 호출은 보내기 전에 거부되어 실행이 멈추고, 재시도를 포함한 모든 HTTP 시도가 상한에 들어가며, 상한은 캐시 파일에 기록된 이전 실행의 사용량부터 누적된다(r7, §12.1). 로컬 스텁 서버로만 확인했다. §12.1의 v0.3 추정($611)은 그대로이며 파일럿 측정 후 갱신한다.


## 18. v0.3 실사용 도구: 구현과 실측

r8에서 더한 실사용 경로의 설계와 실측이다. 연구 벤치마크(§16, §17)의 정의와 수치는 바꾸지 않았다.

### 18.1 구현된 것

- **입력(`inputs/windows.py`)**: 모든 리더가 G0(§5.0)를 낸다. 값은 문자열로 맞춘다(EVTX 파서의 정수 → 10진 문자열). 그래서 같은 이벤트를 `.evtx`, XML, `evtx_dump` JSON으로 읽으면 같은 G0가 된다(합성 예제로 테스트).
  - **EVTX**: `evtx` 0.15.0(Rust `evtx` 크레이트 바인딩, MIT/Apache-2.0)의 JSON 출력을 읽는다.
  - **이벤트 XML**: 문자열 스트림에서 `<Event …>…</Event>`를 잘라 `xml.etree`로 파싱한다. DTD·엔터티 선언은 거부한다.
  - **JSON**: 레코드 모양으로 판별한다(`Event.System`, `winlog`, `_source`, `_raw`/`result._raw`, 평면 `EventID`). Winlogbeat의 렌더링된 `level`/`task`/`opcode`/`keywords`는 숫자 System 값이 아니므로 collector로 보낸다.
  - **오류 처리**: 읽지 못한 레코드는 종류별로 세고 예를 남긴다. 파일을 열 수 없거나 형식을 알 수 없으면 종료 코드 2로 끝낸다.
- **변환 매핑 집합(`data/mappings/windows/`)**: G1 명세 형식(§5.2)을 그대로 쓴다. v0.2의 6개 유형은 `specs/gold/dev`의 사본이다. 사본이 어긋나도 되는 곳은 `converter_deviations`에 적은 곳뿐이고, 테스트로 지킨다. 지금은 세 개다.
  - 4624: OCSF 제약 때문(§18.3)
  - Sysmon 1, 4688: 부모 프로세스를 `process.parent_process`에도 씀. 공식 파이프라인이 그 경로를 읽고, G1도 대안 경로로 허용한다. 실데이터에서 lost 161건이 이 차이 하나에서 나왔다.

  나머지 29개 유형은 v0.3에서 새로 썼고 tier가 없다. 엔진에 세 가지를 더했다.
  - `values`(조회표) 규칙
  - 원본 필드로 `activity_id`를 정하는 규칙(`type_uid`가 따라감)
  - 공유 판정을 유형마다 바꾸는 `override`(4104, 7045의 `System.UserID`는 행위자)
- **변환기(`convert/converter.py`)**:
  - 매핑이 없는 유형은 Base Event(class 0)로 내고 모든 필드를 `unmapped`에 둔다.
  - 매핑이 모르는 필드(`not_judged`)도 `unmapped`에 남긴다. 조용히 버리는 값은 없다. `drop` 판정만 버린다.
  - OCSF 캡션 속성(`class_name`, `category_name`, `activity_name`, `type_name`, `severity`, `status`)을 고정 export의 enum 캡션으로 채운다(`ocsf/data/ocsf-1.10.0-captions.json`). OCSF에서 선택 속성이지만 `pySigma-pipeline-ocsf`가 일부 로그 소스(`image_load`, `dns_query`, `registry_event`)를 `class_name`으로 고르기 때문이다.
  - 원본 필드 발생마다 상태를 센다: `mapped`(`unmapped` 밖의 OCSF 속성에 들어감), `unmapped`, `dropped`, `not_judged`, `map_failed`.
- **보고서와 출력**: Markdown과 단일 HTML은 같은 블록 목록에서 만든다(`userreport.py`). HTML은 모든 값을 escape하고 스크립트가 없다. 그 밖에 JSON 보고서와 SARIF 2.1.0(`sigma-impact`)을 쓴다.
- **종료 코드**: 0 성공, 1 `--fail-on` 조건, 2 사용법·입력 오류, 3 내부 오류.
- **tier-1 자동 계산**: §5.4.
- **공식 JSON Schema 교차 검증과 제약 검사**: §8.4.
- **`sigma-impact`(`detection/user_impact.py`)**:
  - §6.4의 집합 정의를 쓰되, 변환기가 G1 역할을 한다. 집합 이름은 native / repr(=gold\*repr) / converted(=gold\*) / ocsf(=gold)다.
  - 매퍼 집합은 없다. lost = native \ ocsf, gained = ocsf \ native이고, 단계별(schema / value / pipeline) Lost·Gained와 원인을 규칙마다 적는다.
  - 범위는 `data/sigma/logsources.yaml`(35개 유형)이다. native 변형에 `windows_logsource_pipeline` 단독(PowerShell 스크립트 블록, System 로그)을 더했다. v0.2 범위의 규칙에는 쓰이지 않으므로 v0.2 수치는 그대로다.
  - Δ_pipeline 원인에 `logsource:class_name=…`을 더했다. 레코드에 `class_name`이 있을 때만 붙는다. G1 레코드에는 `class_name`이 없으므로 v0.2 수치는 그대로다.
- **정확한 사전 필터(`impact.compute`)**:
  - **native 쪽 집합**: native 변환 규칙에는 로그 소스 조건(EventID, Channel)이 들어 있다. 그래서 범위가 그 규칙에 준 유형의 레코드에서만 평가한다. 서비스 목록이 그 Provider의 모든 유형을 담는다는 전제는 테스트로 지킨다.
  - **OCSF 쪽 집합**: 변환된 규칙의 루트에서 AND로만 닿는 `type_uid ==`·`class_name ==` 잎(와일드카드 없음)이 있으면, 그 값이 맞는 레코드에서만 평가한다.
  - 두 필터 모두 결과를 바꾸지 않는다. 합성 데이터에서 필터 유무의 집합을 비교했고, **v0.2 실데이터 실행의 `detection.json`, `gold.jsonl`, 매퍼 출력, 검토 양식이 바이트 단위로 같았다**. 실행 시간은 12분 30초에서 7분 19초로 줄었다.
- **실사용 검증 데이터 레지스트리**:
  - EVTX-ATTACK-SAMPLES: 278개 전부를 받아 git blob 해시가 고정 커밋 트리와 같은지 확인하고 SHA-256을 기록했다.
  - Splunk attack_data: 기법 폴더 18개에서 XmlWinEventLog(Sysmon/Security/System/PowerShell) 174개를 골랐다. LFS 포인터의 oid를 SHA-256으로 쓴다.
  - 실행 스크립트 `scripts/real_use.sh`는 단계마다 완료 표시를 남겨 중단한 곳부터 이어 간다.

### 18.2 매핑 결정 (요약)

공식 OCSF Sigma 파이프라인과 다른 선택을 한 곳은 OCSF 1.10 스키마가 정한 자리를 따른 것이다. 그 결과 생기는 차이는 `sigma-impact`가 원인으로 보고한다.

| 유형 | OCSF | 비고 |
|---|---|---|
| Sysmon 7 | Module Activity 1005 / Load | 공식 파이프라인은 Process Activity + `module.file.path`를 기대한다(→ pipeline 원인) |
| Sysmon 8 | Process Activity / Inject(4) | 파이프라인과 같음(100704) |
| Sysmon 10 | Process Activity / Open(3) | `GrantedAccess` → 정수 `actual_permissions`(OCSF 형). `CallTrace`는 `unmapped` |
| Sysmon 12/14 | Registry Key Activity 201001 | 12는 `EventType`으로 activity를 정하고 `unmapped.EventType`에도 원래 값을 남긴다(Sigma `registry_add`/`delete`가 읽음) |
| Sysmon 17/18 | File System Activity, `file.type_id` 6(Named Pipe) | 파이프라인은 `PipeName`을 OCSF 밖 필드로 둔다 |
| Sysmon 22 | DNS Activity / Query | `QueryStatus` → `rcode_id`(0, 9003→NXDomain, 그 밖 Other) |
| Security 4625/4776/4768/4769 | Authentication 3002 | 4625는 status Failure, 4768/4769는 Kerberos. `Status` 0x0이면 Success |
| Security 4672 | Authorize Session / Assign Privileges | `PrivilegeList` → `privileges[]` |
| Security 4720 / 4728·4732 | Account Change / Group Management(Add User) | |
| Security 5140/5145 | SMB Activity 4006 | 5140은 Other(99), 5145는 File Open(2) |
| Security 4697, System 7045 | Windows Service Activity 201004 / Create | |
| PowerShell 4104 | Script Activity 1009 / Execute | `script.type_id` 2(PowerShell) |

Sysmon 5·6은 원본에 행위자가 없어 OCSF 필수 `actor`를 비워 둔다(지어내지 않음). 두 검증기 모두 이 레코드를 무효로 판정한다.

### 18.3 교차 검증에서 드러난 것과 처리

1. 자체 검증기가 `constraints`를 검사하지 않았다(§8.4). 제약을 고정해 `convert`에서 검사하게 했다.
2. 변환기 출력이 제약을 어겼다. 다음처럼 고쳤다.
   - Module의 `load_type_id`(0=Unknown)
   - 인증·SMB의 `dst_endpoint.hostname`(로그를 남긴 컴퓨터)
   - DNS의 `src_endpoint.hostname`
   - `logon_process`는 pid·uid가 없어 제약을 만족할 수 없다. 그래서 `LogonProcessName`을 `unmapped`로 옮겼다.
3. **G1의 Security 4624 명세도 같은 두 제약을 어긴다.** v0.2 수치의 비교 가능성을 위해 G1은 고치지 않았다. 변환기 사본만 `converter_deviations`로 고쳤다. G1 수정은 v0.5(정답 품질)에서 한다.
4. 고친 뒤 실제 EVTX 37,364건과 attack_data 320,165건에서 두 검증기의 레코드 단위 판정이 모두 일치했다(§18.4).

### 18.4 실측 (공개 데이터)

2026-12-02, 새 clone(코드 커밋 `22456b8`)에서 `scripts/real_use.sh`로 실행했다. 환경은 Apple M4 Pro, macOS 26.5, Python 3.12.13이다. 같은 기기에서 다른 작업이 함께 돌았다. 명령과 출력 발췌는 [docs/real-use.md](docs/real-use.md)에 있다.

| | EVTX-ATTACK-SAMPLES | Splunk attack_data |
|---|---|---|
| 파일 / 레코드 / 읽기 실패 | 278 / 37,364 / 0 | 174 / 320,165 / 0 |
| 매핑 있는 유형의 레코드 | 4,376 | 317,211 |
| 자체 검증기 = 공식 JSON Schema (무효) | 54 = 54, 레코드 단위 전부 일치 | 268 = 268, 레코드 단위 전부 일치 |
| `sigma-impact`: 평가 규칙 | 2,121 | 2,121 |
| 경보 native → ocsf | 1,031 → 799 | 10,273 → 9,923 |
| lost / gained (규칙 수) | 239 (75) / 7 (3) | 875 (52) / 525 (5) |
| 단계별 Lost: schema / value / pipeline | 61 / 133 / 64 | 264 / 338 / 643 |
| 규칙 보존율(native에서 발화한 규칙 중 ocsf에서도 발화) | 77.5% | 83.9% |
| 시간 | 263초 | 54분, 최대 RSS 약 3.0 GiB |

**처리량**(`convert --gzip`, 자체 검증기, 입력 반복):
- attack_data XML 1,280,660건: 476초(초당 2,696건), 최대 RSS 73 MiB
- EVTX 1,008,828건: 224초(초당 4,528건), 최대 RSS 63 MiB

`convert`는 스트리밍이라 메모리가 입력 크기와 무관하다. `sigma-impact`는 전체 레코드를 메모리에 둔다.

**원인 해석**(silver가 아니라 공개 데이터 그대로, 사람 검토 없음):
- **가장 큰 손실 원인은 값 변환과 공식 파이프라인 차이다.**
  - 값 변환: `GrantedAccess` 정수화, 레지스트리 키/값 분리, `User`에서 도메인 분리, `Initiated` → `direction_id`
  - 공식 파이프라인 차이: 4624/4625에 붙는 존재하지 않는 `type_uid` 3002001, 파이프 규칙에 로그 소스 조건 없음, `image_load`를 Process Activity로 가정, `dns_query`의 `Image` → `query.hostname`
- OCSF 구성에 자리가 없어 생긴 손실은 대부분 Sysmon 10 `CallTrace` 하나다.
- 공식 파이프라인 결함은 v0.2(§17.3)에서 OTRF로 본 두 가지에 다음이 더해졌다.
  - `dns_query`의 `Image` 매핑으로 생기는 gained 421건
  - 파이프 규칙 변환 실패

검증 중에 고친 것은 §18.3과 docs/real-use.md에 있다(제약, ` UTC` 시각, 캡션 속성, 부모 프로세스 경로, URL 인코딩).

### 18.4a v0.3 구현 검토 반영 (IMPL-REVIEW-v0.3)

| 지적 | 처리 |
|---|---|
| K1 ECS-only Elastic 문서 | Winlogbeat 리더가 `winlog.event_data`/`user_data`가 없는 문서를 표시한다. 매핑이 있는 유형이면 변환기가 건너뛰고 `no_event_data`로 센다(`--fail-on skipped`가 잡음). 보고서 요약에 따로 적는다. tier-1 필드가 하나도 없는 유형의 tier-1 매핑률은 `n/a`가 아니라 0%로 쓰고, 없는 필드를 적는다 |
| K2 규칙 `id` 중복 | 중복된 `id`의 규칙은 내부 키 `<id>@<경로>`로 나눈다. 고유 `id`는 그대로다(v0.2 결과 불변). 보고서와 stderr에 경고한다 |
| K3 `--per-file` 이름 충돌 | 출력 이름을 충돌 없이 정한다(대소문자 무시, `#2`…, 비ASCII 유지). 상태 파일에 입력 라벨·크기·mtime을 적고, `--resume`은 셋이 같을 때만 건너뛴다 |
| m1~m5 입력 | 폴더 안의 로그 아닌 파일은 건너뛰고 센다. `.evtx.gz`, BOM 기반 UTF-16/UTF-8을 읽는다. 헤더의 청크 수보다 짧은 EVTX는 `evtx_truncated`로 센다. `<Event>` 하나의 상한은 16 MB이고, 닫히지 않은 요소는 `xml_unclosed_event`로 센다. 끝 태그 검색은 멈춘 곳에서 이어 간다 |
| m6 빈 평가 | `sigma-impact`가 규칙이나 레코드를 하나도 평가하지 못하면 종료 코드 2 |
| m7 레코드 예와 다중 원인 | 규칙마다 lost/gained 레코드 예 5개. 단일 필드 치환으로 원인을 못 찾으면 그 단계에서 바뀐 규칙 필드를 적는다(사용자 보고서에서만; v0.2 출력 불변) |
| m8 Winlogbeat와 EVTX의 차이 | GUID 소문자 정규화(v0.3 리더만), `log.level` → Level, `TokenElevationType… (n)` 렌더링 텍스트 |
| m9, m10, n1~n4 | 파일 시스템 오류는 종료 코드 2, NOTICE에 제약·캡션 파일 추가, Markdown 보고서의 HTML 이스케이프, 1초 미만 실행·이어 가기에서 처리량 표시 수정, README에 lock 제약 설치 방법, 문장 수정 |

### 18.5 구현되지 않은 것

- 35개 밖의 이벤트 유형(Security 4663, 5136, 5156, 4648, 4634, Sysmon 19~21, 24, 25, 27, 28 등): Base Event로만 보존한다.
- ocsf-server 컨테이너 검증(§8.4 방법 1).
- Winlogbeat ECS 필드 역매핑, Splunk 비XML `WinEventLog` 텍스트 형식.
- 상관·집계 규칙, Windows 밖 로그 소스.
- `sigma-impact`의 스트리밍(지금은 모든 레코드를 메모리에 둔다).
- G1 tier를 자동값으로 바꾸기(§5.4)와 G1 4624 수정(§18.3).

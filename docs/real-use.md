# 실사용 검증 기록 (v0.3)

이 문서는 v0.3 사용자 기능(`convert`, `sigma-impact`)을 **실제 공개 데이터와 공개 규칙**으로 끝까지 돌린 기록이다. 수치는 아래 환경에서 새로 clone한 저장소로 `scripts/real_use.sh`를 실행해 얻었다. 같은 커밋과 같은 입력이면 레코드 수·경보 수는 같게 나온다. 시간은 기기와 부하에 따라 다르다.

- 날짜: 2026-12-02
- 커밋: `22456b8`(코드) 위의 0.3.0 문서 커밋 (siem-bench 0.3.0)
- 환경: Apple M4 Pro, 메모리 24 GB, macOS 26.5. Python 3.12.13, uv 0.12.19
- 의존성: evtx 0.15.0, jsonschema 4.26.0, pySigma 2.2.0, pySigma-pipeline-ocsf `3a84aec8`, pySigma-pipeline-sysmon/windows 3.0.0
- 명령: `scripts/real_use.sh OUT_DIR`. 출력 디렉터리는 clone 밖에 둔다. 단계마다 `OUT_DIR/<단계>.done`을 남겨, 다시 실행하면 끝난 단계를 건너뛴다.

## 입력 (고정)

| 데이터 | 라이선스 | 고정 | 내용 |
|---|---|---|---|
| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | GPL-3.0 (재배포 안 함) | 커밋 `4ceed2f4706daf601c212a8f91c113dd85349a2c`, `specs/datasets/evtx-attack-samples.yaml` | `.evtx` 278개 전부(48.7 MB). 레지스트리를 만들 때 파일마다 git blob id를 고정 트리와 대조했다 |
| [Splunk attack_data](https://github.com/splunk/attack_data) | Apache-2.0 (재배포 안 함) | 커밋 `282ddc739c551822584515f10fc7849d1f736bba`, `specs/datasets/splunk-attack-data.yaml` | 기법 폴더 18개에서 XmlWinEventLog(Sysmon/Security/System/PowerShell) 174개(552 MB). SHA-256은 Git LFS 포인터의 oid |
| [SigmaHQ](https://github.com/SigmaHQ/sigma) 규칙 | DRL-1.1 | 릴리스 `r2026-07-01`(커밋 `552f3fee`), 파일 2,403개 SHA-256 | `rules/windows` 전체. 상태 필터 없음 |

세 입력 모두 `fetch` / `fetch-sigma`가 SHA-256을 검사하며 받았다(278/278, 174/174, 2,403/2,403).

## 1. convert

```bash
siem-bench convert data/raw/evtx-attack-samples --out-dir OUT/convert-evtx --per-file --resume --validate both --quiet
siem-bench convert data/raw/splunk-attack-data   --out-dir OUT/convert-attack-data --per-file --resume --validate both --quiet
```

| | EVTX-ATTACK-SAMPLES | attack_data |
|---|---|---|
| 입력 파일 / 형식 | 278 / evtx | 174 / XML(Splunk XmlWinEventLog) |
| 읽은 레코드 / 읽지 못한 레코드 | 37,364 / 0 | 320,165 / 0 |
| 매핑 있는 유형의 레코드 | 4,376 (11.7%) | 317,211 (99.1%) |
| Base Event (매핑 없는 유형) | 32,988 (121개 유형: RPC 5/6, BITS, MsiInstaller, RDP 등) | 2,954 (49개 유형: PowerShell 4105/4106, Security 4727, 4738, 4648 …) |
| 자체 검증기: 유효 / 무효 | 37,310 / 54 | 319,897 / 268 |
| 공식 OCSF JSON Schema: 유효 / 무효 | 37,310 / 54 | 319,897 / 268 |
| 레코드 단위 판정 일치 | 37,364 / 37,364 | 320,165 / 320,165 |
| 무효의 원인 | Sysmon 5 `actor` 46, Sysmon 6 `actor` 8 | Sysmon 6 `actor` 161, Sysmon 5 `actor` 107 |

무효로 남은 레코드는 모두 원본에 행위자 정보가 없는 Sysmon 5(프로세스 종료)와 6(드라이버 로드)이다. OCSF는 `actor`를 필수로 두지만 값을 지어내지 않았다.

출력 일부(`convert-report.md`, EVTX-ATTACK-SAMPLES, 매핑이 있는 상위 유형):

| Event type | OCSF class | Records | Mapping rate | Tier-1 mapping rate |
|---|---|---|---|---|
| sysmon:1 | 1007 | 1491 | 76.7% | 98.7% |
| security:5145 | 4006 | 958 | 61.6% | 57.1% |
| sysmon:7 | 1005 | 654 | 62.1% | 61.2% |
| sysmon:13 | 201002 | 223 | 62.8% | 75.0% |
| sysmon:11 | 1001 | 209 | 66.5% | 100.0% |
| sysmon:3 | 4001 | 164 | 70.5% | 100.0% |
| sysmon:10 | 1007 | 157 | 67.9% | 79.9% |
| security:4624 | 3002 | 87 | 68.1% | 72.2% |

매핑률은 비어 있지 않은 원본 필드 발생 가운데 `unmapped` 밖의 OCSF 속성에 들어간 비율이다. System 필드(`Keywords`, `Task`, `Opcode` 등)도 분모에 들어가서 100%가 되지 않는다. Tier-1 매핑률은 Sigma 규칙이 읽는 필드만 센다. 이 기준으로 OCSF 속성에 못 들어간 필드는 다음과 같다(어느 것도 버리지 않고 `unmapped`에 둔다).

- **5145**: `AccessList`, `AccessMask`, `ObjectType`
- **Sysmon 7**: `Signed`, `Signature`, `SignatureStatus`, `OriginalFileName`
- **Sysmon 10**: `CallTrace`
- **Sysmon 13**: `EventType`(G1 판정 drop)
- **4768/4769**: `TicketEncryptionType`, `TicketOptions`

## 2. sigma-impact

```bash
siem-bench sigma-impact --rules data/sigma/sigma-552f3fee420e/rules/windows --logs data/raw/evtx-attack-samples --out-dir OUT/impact-evtx
siem-bench sigma-impact --rules data/sigma/sigma-552f3fee420e/rules/windows --logs data/raw/splunk-attack-data   --out-dir OUT/impact-attack-data
```

규칙 파일 2,403개 가운데 2,121개를 평가했다. 제외한 규칙은 범위 밖 로그 소스 179개, 범위 밖 EventID 103개다. 평가한 규칙 중 `pySigma-pipeline-ocsf`가 깨끗하게 변환하는 비율은 90.1%다. 나머지 규칙의 사정은 다음과 같다.

- 클래스 조건이 존재하지 않는 `type_uid`(3002001): 16개
- 로그 소스 조건이 없음: 19개
- OCSF 밖 필드나 `unmapped`를 읽음: 175개

| | EVTX-ATTACK-SAMPLES | attack_data |
|---|---|---|
| 평가한 레코드 | 4,376 | 317,211 |
| 경보: native / OCSF | 1,031 / 799 | 10,273 / 9,923 |
| lost (규칙 수) | 239 (75) | 875 (52) |
| gained (규칙 수) | 7 (3) | 525 (5) |
| native에서 발화한 규칙 중 OCSF에서도 발화한 비율 | 77.5% | 83.9% |
| 단계별 Lost: schema / value / pipeline | 61 / 133 / 64 | 264 / 338 / 643 |
| 시간(벽시계, 다른 부하 있음) | 263초 | 54분(평가 52분) |
| 최대 메모리 | | 약 3.0 GiB |

EVTX-ATTACK-SAMPLES의 원인 상위(`sigma-impact.md` 발췌):

| 단계 | 원인 | 경보 |
|---|---|---|
| value | sysmon:1 `User` → `process.user.name`에서 도메인을 떼어 냄(`user_name`) | 52 |
| value | sysmon:13 `TargetObject` → `reg_value.path`는 키 부분만(`reg_key_path`) | 49 |
| schema | sysmon:10 `CallTrace` (unmapped) | 21 |
| pipeline | sysmon:7 파이프라인은 `class_name` Process Activity를 기대, 변환기는 Module Activity | 20 |
| pipeline | security:4624 파이프라인이 존재하지 않는 `type_uid` 3002001을 붙임 | 14 |
| value | sysmon:10 `GrantedAccess` → 정수 `actual_permissions` | 13 |
| value | sysmon:3 `Initiated` → `connection_info.direction_id` | 12 |
| pipeline | security:5145 파이프라인은 `ShareName`, `RelativeTargetName`을 OCSF 밖 필드로 읽음 | 11 + 11 |

lost가 큰 규칙(native → OCSF): Suspicious SYSTEM User Process Creation 25 → 0, Unsigned DLL Loaded by Windows Utility 18 → 0, Potential Credential Dumping Activity Via LSASS 16 → 0, Abused Debug Privilege by Arbitrary Parent Processes 11 → 0, Whoami.EXE Execution From Privileged Process 11 → 0.

attack_data의 원인 상위:

| 단계 | 원인 | 경보 |
|---|---|---|
| pipeline | security:4625 파이프라인이 존재하지 않는 `type_uid` 3002001을 붙임 | 303 |
| pipeline | "New PowerShell Instance Created" 등 파이프 규칙: 파이프라인이 로그 소스 조건을 붙이지 않아 OCSF 변환 실패 | 291 + 28 |
| schema | sysmon:10 `CallTrace` (unmapped) | 209 |
| value | sysmon:13 `TargetObject` 키/값 분리 | 119 |
| value | sysmon:10 `GrantedAccess` 정수화 | 97 |
| value | sysmon:3 `Initiated` → `direction_id` | 73 |
| pipeline (gained) | "DNS Server Discovery Via LDAP Query": 파이프라인이 `dns_query`의 `Image`를 `query.hostname`으로 바꿈 | +421 |
| value (gained) | security:4625 `IpAddress` `-` → 빈 값 | +303 |

4625의 303건은 두 단계가 서로 상쇄한다. 값 단계에서 얻고(`-`를 비움) 파이프라인 단계에서 잃는다(`type_uid`). 그래서 최종 lost/gained에는 다른 원인만 남는다. 원본에서 발화한 규칙과 OCSF에서 발화한 규칙을 나란히 보려면 `sigma-impact.html`의 규칙 표를 본다.

### 이 검증 중에 고친 것

실데이터로 돌려서 처음 드러난 문제다. 모두 고친 뒤 위 수치를 얻었다.

1. **제약 검사 누락**: 공식 JSON Schema와 자체 검증기의 판정이 달랐다. 자체 검증기가 OCSF `constraints`를 검사하지 않았기 때문이다. 제약을 고정하고, 매핑을 고쳤다(DESIGN §18.3).
2. **` UTC` 접미사 시각**: attack_data의 SnapAttack 데이터셋은 시각을 `2022-12-06 18:44:28.652617 UTC` 형식으로 쓴다. 이를 읽지 못해 `time`이 빠진 레코드가 37건 있었다. 이제 읽는다.
3. **캡션 속성 없음**: 변환기가 `class_name` 같은 캡션 속성을 내지 않았다. 그래서 공식 파이프라인이 `class_name`으로 고르는 `dns_query` 규칙이 OCSF에서 한 번도 발화하지 않았다. 이제 캡션을 쓴다.
4. **부모 프로세스 경로 차이**: EVTX 실행에서 lost 377건 중 161건이 부모 프로세스 때문이었다. 변환기는 부모를 `actor.process`에, 공식 파이프라인은 `process.parent_process`에서 읽는다. 변환기가 두 경로에 모두 쓰게 했다. 이후 lost는 239건, OCSF 경보는 666건에서 799건이 됐다.
5. **공백이 든 경로**: EVTX-ATTACK-SAMPLES의 경로에 공백이 있어 `fetch`가 URL 인코딩을 하도록 했다.

## 3. 처리량 (100만 건 이상)

입력 파일을 같은 디렉터리 구조로 반복 링크해 100만 건 이상을 만들고 `convert --gzip --quiet`(자체 검증기)로 돌렸다. 같은 기기에서 다른 세션의 작업(정적 분석, VM)이 함께 돌고 있었다. 그래서 벽시계 시간보다 CPU 시간이 짧다(XML 276초, EVTX 140초). 부하가 없으면 처리량이 이보다 높을 수 있다. 최대 RSS는 `/usr/bin/time -l` 값이다.

| 입력 | 반복 | 레코드 | 시간 | 처리량 | 최대 RSS | 출력(gzip) |
|---|---|---|---|---|---|---|
| attack_data XML | 4회 | 1,280,660 | 476초 | 2,696건/초 | 73 MiB | 77 MB |
| EVTX-ATTACK-SAMPLES EVTX | 27회 | 1,008,828 | 224초 | 4,528건/초 | 63 MiB | 46 MB |

## 4. 설치·컨테이너 확인

- **로컬 clone 경로로 `uv tool install`**: 새 clone에서 `uv tool install <clone>`과 `uv tool install git+file://<clone>`을 해 보고 `siem-bench --version`과 `convert`를 확인했다. 결과는 보고서 끝의 검증 기록에 있다.
- **컨테이너**: digest로 고정한 베이스(python:3.12-slim, uv 0.12.19)로 `docker build`를 하고 `docker run --network none`으로 `convert`를 실행했다. Rancher Desktop을 썼고, 확인 후 이미지를 지웠다.

## 하지 않은 것

- 실제 계정이나 원격 환경 대상 실행은 없다(이 도구는 파일만 읽는다).
- Winlogbeat/Elastic, NXLog, evtx_dump JSON 입력은 실제 공개 데이터로 돌리지 않았다. 합성 예제와 OTRF(NXLog 형식) 레코드로만 확인했다.

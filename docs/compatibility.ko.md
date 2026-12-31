# 호환성

`assay` 출력을 소비하는 쪽이 릴리스를 넘어 기댈 수 있는 것과 버전 증가가 뜻하는 것입니다.
`assay`는 1.0 이전이라 깨지는 변경이 아직 있을 수 있지만, 조용히 일어나지는 않습니다. 그런 변경에는
버전 증가, [변경 이력](../CHANGELOG.ko.md)의 **Breaking** 항목, 릴리스 노트의 "Compatibility" 절이
함께 따릅니다.

## 버전이 매겨진 계약

| 계약 | 무엇인가 | 버전 필드 | 현재 |
|---|---|---|---|
| `report` | `assay scan --output json` | `schemaVersion` | 45 |
| `provenance sidecar` | `--provenance <path>`가 쓰는 파일(D120) | `schemaVersion` | 2 |
| `status.json` | 배포 데이터베이스의 상태, `status` 브랜치(D138) | `schemaVersion` | 2 |
| `db status` | `assay db status --output json`(D147) | `schemaVersion` | 2 |
| `truthset labels` | `cmd/truthset`가 읽는 정답 라벨 `testdata/groundtruth/labels.json`(D161) | `schemaVersion` | 1 |
| `truthset report` | `truthset -out <path>`가 쓰는 파일(D161) | `schemaVersion` | 4 |
| `database` | 로컬 저장소와 OCI 태그 `ghcr.io/kun9497/assay-db:vN` | 태그 `vN`, `db status`의 `schema:` | 9 |

테스트가 이 표를 코드의 상수에 묶어 두므로, 버전이 올라도 표가 뒤처질 수 없습니다.

## JSON 리포트

**문서가 바뀔 때마다 `schemaVersion`이 오릅니다.** 선택적 필드 하나를 더할 때도 마찬가지입니다.
소비하는 쪽은 숫자만으로 "아는 형식"과 "처음 보는 것"을 가를 수 있습니다.

증가는 두 종류이며, 변경 이력이 어느 쪽인지 밝힙니다.

- **추가(Additive)**: 필드가 더해지고, 기존 필드는 이름, 타입, 의미를 모두 유지합니다. 지금까지의
  증가는 아래에 적은 예외(스키마 12, 17, 18, 22, 29, 31, 34, 37, 43, 44, 45)를 빼면 모두 이 종류였습니다.
- **깨짐(Breaking)**: 필드가 제거되거나, 이름이 바뀌거나, 타입이나 의미가 바뀝니다. 지금까지는 이렇습니다.
  스키마 12, 17, 37, 44, 45는 필드의 의미를 바꿨고, 스키마 18, 22, 31, 34, 43은 소비자가 분기할 수 있는 필드에
  값을 하나나 둘 더했으며, 스키마 29는 `inventoryScope.applicationScope[]`의 두 레코드에서 `roots`를 빼고 npm
  레코드에서 `roots`의 의미를 바꿨습니다.
  이름이 바뀐 필드는 없습니다.

안전하게 읽으려면:

- 모르는 필드는 무시하십시오. 새 필드는 마이너 릴리스에서 들어옵니다.
- `schemaVersion`이 한 숫자와 같은지가 아니라, 읽는 필드가 도입된 버전 이상인지를 확인하십시오.
  `== 12`로 고정한 소비자는 13에서 이유 없이 깨졌습니다.

**이력이 이에 못 미친 곳.** 오래 운영된 소비자가 기댄 것을 확인할 수 있도록 기록합니다.

- 스키마 12(v0.6.0. 11은 릴리스되지 않음)에서 `summary.targetIncomplete`가 세는 대상이 바뀌었습니다.
  D109 이후 읽지 못한 manifest를 포함합니다. 릴리스 노트는 `--fail-on-incomplete=target`이 통과하던
  곳에서 exit 2가 될 수 있다고 경고했지만, 의미가 바뀐 필드가 없다고도 적었고, 이 필드에 대해서는
  틀렸습니다.
- v0.10.0부터 이미지 OS 패키지의 `purl`이 채워집니다(D121). 이전에는 비어 있었습니다. 그 릴리스의
  14로의 증가는 `provenance` 때문이었습니다.
- 세 추가가 증가 없이 릴리스되어, 같은 `schemaVersion`의 두 릴리스가 서로 다릅니다.
  `crossMappedFrom`(D108, v0.5.0, 스키마 10), 그리고 `locations[].install`과
  `provenance.database.artifact.signedBy` / `unverified`(D137, v0.11.0, 스키마 14). 모두
  선택적입니다. 위의 규칙, 즉 모든 변경에 증가는 스키마 15부터 적용됩니다.
- 스키마 15(추가형)는 `ratings[].cvssV2`를 더했습니다. 평가의 등급이 NVD 의 CVSS v2 fallback 에서
  왔을 때 true 입니다(D156). 점수를 낼 수 있는 항목이 CVSS v2 기본 벡터뿐이라 전에는 `unknown` 이던 평가가
  이제 등급을 가지므로,
  `--fail-on` 이 전에 걸리지 않던 곳에서 걸릴 수 있습니다.
- 스키마 16(추가형, 새 필드 없음): `unread[]` 가 manifest 나 디렉터리뿐 아니라, layer walk 가 끝까지
  풀지 못한 이미지 안의 경로(Linux 한도 40을 넘는 심볼릭 링크 사슬, 또는 순환)도 적을 수 있고,
  `summary.unreadManifests` 가 그것도 셉니다. `reason` 이 어느 쪽인지 말합니다. 표의 개수는
  "path(s) not read" 로 읽히고, SARIF `assay/not-read` 는 manifest 가 아니라 경로를 설명합니다.
- 스키마 17(새 필드 없음; `coverage[].dataAsOf`를 provider 자신의 날짜로 읽던 소비자에게는
  **breaking**): `coverage[].dataAsOf` 는 provider 의 **그 키** 데이터가 최신이었던
  때입니다 — provider 가 기록했으면 키 자신의 아카이브 날짜(`Provenance.KeyAsOf`, D113 revised
  2026-11-09), 아니면 provider 의 `DataAsOf`, 통째로 동결된 키는 동결 날짜. 전에는 모든 키에 provider 의
  `DataAsOf` 였으므로 항상 `db status` 의 `providers[].dataAsOf` 와 같았지만, 이제 그보다 뒤일 수
  있습니다(Amazon Linux 2 옆의 Amazon Linux 2023, 가장 오래된 OSV 아카이브 옆의 Debian 12). 그
  필드 이전에 빌드된 데이터베이스는 키별 날짜가 없어 값이 이전처럼 읽힙니다.
- 스키마 18(`inventoryScope.applicationPackages`로 분기하는 소비자에게는 **breaking**, 그 외는
  추가형): 그 필드에 네 번째 값 `partial`이 생겼습니다 — 이미지 스캔이 이제 전역 `node_modules`
  루트 아래의 npm 패키지와 표준 bin 디렉터리의 Go 바이너리를 읽고(D160) Python, Java 등 다른
  애플리케이션 패키지는 여전히 읽지 않습니다 — 그리고 `inventoryScope.applicationScope[]`(신규,
  이미지 타깃만)가 ecosystem마다 `read`, `none`(프로브했으나 없음), `not-read` 중 무엇인지와 프로브가
  읽는 `roots`를 말합니다. 이 스키마부터 모든 이미지 스캔의 `applicationPackages`는 `partial`이고
  `not-read`는 더 이상 나오지 않습니다.
- 스키마 19(추가형): `findings[].package.locations[].ownedBy` — 그 위치의 경로를 파일 목록에 올린 OS
  패키지의 `{name, version}`(D162). 이미지의 프로브된 애플리케이션 패키지(D160)에서 배포판 자체 패키지가
  그 파일을 설치했을 때 붙습니다: rpm의 BASENAMES/DIRNAMES, apk의 `F:`/`R:` 줄, dpkg의 `info/*.list`,
  pacman의 `files`. 파일 단위의 정확한 소유이고 파일의 레이어가 레코드의 레이어보다 나중이 아닐 때만
  붙습니다(이미지 작성자가 패키지의 파일 위에 덮어쓴 것은 소유자 없음); 어느 OS 패키지도 그 파일을
  올리지 않았거나 이미지 밖이면 없습니다. 2026-12-24부터는 apk나 rpm 레코드가 그 파일의 다이제스트를
  명시하는데 파일의 내용이 그와 다를 때도 없습니다(D162 개정; 스키마 변경 없음).
- 스키마 20(추가형): `findings[].advisory.related` — 레코드 자체의 `related` 식별자. `aliases`와
  `upstream`이 비어 있을 때 finding이 고치는 CVE가 이름 붙는 곳입니다: Amazon ALAS, Fedora Bodhi, Oracle
  OVAL, 그리고 배포판 작성 OSV 레코드(Rocky RLSA, AlmaLinux ALSA/ALBA/ALEA, Chainguard CGA). 표와
  `--explain`은 늘 읽었지만 JSON은 아니었으므로, 스키마 20 전에는 그런 finding이 `ratings[].advisoryId`를
  통해서만, 그것도 주석 소스가 매겼을 때만 CVE에 닿았습니다. (D164)
- 스키마 21(추가형): `skipped[].cves` — 건너뛴 권고가 이름 붙인 CVE 식별자(id, aliases, upstream, 배포판 작성
  레코드는 related까지)를 중복 없이 정렬한 것입니다. `advisoryId`가 ALAS나 GHSA id일 때도 CVE를 든 소비자가 그
  skip이 그 CVE를 판정하지 못한 채 남기는지 알 수 있습니다. 패키지 전체 skip이나 CVE가 없는 권고는 생략합니다.
  (QA 2026-11-10)
- 스키마 22(`inventoryScope.applicationScope[].state`로 분기하는 소비자에게는 **호환 불가**, 그 밖에는
  추가형): 항목의 `state`에 `partial`이 생깁니다 — npm 전용: npm 루트 아래의 후보가 해석되지 않는 링크(또는
  링크된 스코프 디렉터리)였고, 그 경로가 사유와 함께 `unread[]`에 있습니다. 전에는 생태계별 상태가 `read`,
  `none`, `not-read`였고 그런 이미지는 `none`으로 읽혔습니다; `none`을 "npm 패키지 없음"으로 받던 소비자는 그때
  틀린 말을 들었고 이제 `partial`을 듣습니다. 해석되는 링크된 패키지는 `read`이고 그 finding은 루트 아래 논리
  경로에 나옵니다. 스키마 21은 먼저 병합된 `skipped[].cves`입니다. (D160 개정)
- 스키마 23 (추가; 동작 변경 하나): `findings[].waived` — 여전히 보고되는 finding에서 ignore 규칙이나
  VEX statement가 면책한 `advisory.related` 안의 CVE들이며, 각각 `reason`과 `source`(`ignore-file`
  또는 `vex`)를 가집니다. 없으면 생략됩니다. 동작 변경은 문서의 모양이 아니라 waiver가 하는 일에
  있습니다: 여러 CVE를 묶은 errata(ALAS, ELSA, RLSA, ALSA, Bodhi)의 CVE 하나를 지목한 waiver는
  전에는 finding 전체를 `suppressed[]`로 옮겼지만, 이제는 그 CVE를 여기에 적은 채 `findings[]`에
  남겨 둡니다. 묶인 CVE가 모두 waive되거나 waiver가 errata id를 지목해야 억제됩니다. 그런 finding을
  CVE 하나로 waive해 둔 파이프라인에서는 그 finding이 다시 보고됩니다. (D171)
- 스키마 24 (추가; 동작 변경 하나): `findings[].notices` — finding의 수정을 알렸고 그 CVE가 모두 이
  패키지에 대해 보고된 USN, DSA, DLA id입니다. 그런 공지는 전에는 등급 없는 별도 finding이었으므로
  Ubuntu와 Debian에서 finding 수와 unknown 수가 줄어듭니다. 보고에서 빠지는 취약점은 없습니다. (D172)
- 스키마 25 (추가): `provenance.policy.verifyDb` — `--verify-db`를 주었는지입니다. 요청을 기록합니다.
  검사에 실패한 데이터베이스는 리포트를 쓰기 전에 종료 2로 스캔을 끝내므로, `true`를 담은 리포트는
  데이터베이스가 검사를 통과한 것이고, 거부된 실행의 sidecar는 `run.error`에 원인을 적습니다.
- 스키마 26 (추가): `findings[].ratings[].assessments` — rating이 담은 CVSS 벡터 각각을 누가
  평가했는지입니다. `scorer`(NIST는 `nvd@nist.gov`, 그 밖에는 NVD가 게시한 CNA의 주소나 UUID),
  `type`(`Primary` / `Secondary`, 원문 그대로), `version`, `vector`, 그 벡터에서 도출한 `severity`와
  `score`, 피드가 게시한 점수인 `statedScore`를 담습니다. NVD의 행에만 있습니다. rating 자체의
  `severity`와 `score`는 assessment 중 가장 높은 값으로 유지되고 finding의 것도 같으므로, 그 값을
  읽는 게이트나 소비자는 스키마 25와 같은 값을 봅니다. 이 필드 이전에 빌드한 데이터베이스도
  스캔됩니다. 그 NVD 행에는 `assessments` 키가 없고, 이는 "누가 평가했는지 기록되지 않음"이지
  "아무도 평가하지 않음"이 아닙니다. seed 빌드는 NVD가 그 CVE를 다시 돌려줄 때까지 rating을
  귀속 없이 유지합니다. (QA 2026-12-04 H5, D27)
- 스키마 27 (추가, 새 필드 없음): 이미지 스캔이 표준 site 디렉터리의 Python 배포본을 읽습니다(D178).
  그래서 `inventoryScope.applicationScope`가 `PyPI`를 `not-read` 대신 `read`나 `none`으로, `roots`와
  함께 적고, `findings[]`에 `.dist-info/METADATA`나 `.egg-info` 경로(2026-12-23부터는 egg
  디렉터리인 `.egg/EGG-INFO/PKG-INFO`도)에 있는 `pypi` 패키지가 나올 수 있습니다. OS
  패키지가 설치한 배포본은 그 OS 패키지가 이미 목록에 있으므로 따로 싣지 않습니다. roots 밖의 가상 환경은 여전히 읽지 않습니다. (QA 2026-12-07)
- 스키마 28 (추가): `assessmentScope[]` (D179). 인벤토리에 `Alpine:` 키의 패키지가 있는 대상은 레코드
  하나를 싣습니다. `distribution`(`Alpine`), `ecosystems`(그 키들, 정렬됨),
  `basis`(`distribution-recorded-fixes`), `supplementary`(`none`), 그리고 실행이 stderr에 찍는 문장인
  `statement`입니다. Assay의 데이터베이스에는 Alpine이 게시한 수정이 들어 있습니다. Alpine의 자체
  데이터에는 패키지가 어떤 CVE에 처음부터 영향이 없다는 진술도 `secfixes["0"]` 아래에 있는데, 데이터베이스는
  그 진술을 싣지 않습니다. 같은 패키지와 CVE에 Alpine이 게시한 수정이 있으면 그 수정은 다른 수정과 똑같이
  실리고 판정에 쓰입니다. Alpine 3.25의 zlib `CVE-2026-22184`는 `"0"`과 `1.3.2-r0` 양쪽에 있고, zlib
  1.3.1-r0은 이 CVE로 보고됩니다. 데이터베이스에 기록이 없는 것은 게시된 수정이 없는 CVE입니다. 이 레코드는 스캔이 아니라 그
  데이터를 설명하며, 데이터베이스에 없는 릴리스에도 나옵니다. 그 패키지를 평가했는지는 `coverage[]`에서
  Alpine 키의 `evaluated`와 그 옆의 `skipped[]`로 읽으십시오. `summary.evaluated`는 대상의 모든 생태계를
  세므로, Alpine 3.99 패키지 하나와 npm 패키지 하나가 있으면 `Alpine:v3.99`에서는 0이고 summary에서는 1입니다.
  카운터와 종료 코드를 바꾸지 않고, Alpine 릴리스의 키가 없으면 생략됩니다. `supplementary`는 둘째 데이터
  출처가 생기기 전까지 `none`이며, 다른 값은 "basis 외의 것도 참조했다"로 다루십시오.
- 스키마 29 (추가, 두 레코드에서 필드 하나 제거): 이미지 스캔이 npm과 Python 패키지를 이미지 어디서든
  읽고(D180), `inventoryScope.applicationScope[]`가 그것을 말합니다. 각 레코드에 `reach`가 생깁니다.
  `image`(npm, PyPI, Go: 위치를 가리지 않고 찾음) 또는 `roots`(나열된 디렉터리만이며, 지금은
  이를 보고하는 프로브가 없음)입니다. npm, PyPI, Go 레코드에는 `osOwned`가 생깁니다. OS 패키지가
  설치한 것이라 OS 인벤토리에 맡긴 매니페스트나 바이너리의 수이며, 0이어도 나옵니다. PyPI와 Go 레코드에는
  더 이상 `roots`가 없고, Go 레코드는 상태가 `partial`일 수 있습니다. 빌드 정보를 읽지 못한 Go 바이너리는
  `unread[]`에 나열됩니다. Maven 레코드에는 `archives`가 생깁니다. 이미지 안의 jar, war, ear 파일 수이고,
  이름으로만 세며 읽지 않습니다(스키마 37부터는 D193이 이를 읽습니다). npm 레코드에는 패키지를 읽을 수 없는 Yarn Plug'n'Play 로더(`.pnp.cjs`, 2026-12-24부터는 `.pnp.js`도)가
  있을 때 `unreadable`이 생깁니다. npm 레코드의 `roots`는 더 이상 패키지를 읽는 위치가 아니라 심볼릭
  링크를 따라가는 위치입니다. PyPI와 Go 레코드에는 `roots`가 없습니다. `roots`를 스캔 범위의 한계로 읽던
  소비자는 `reach`를 먼저 읽어야 합니다. 범위가 바뀌면서 탐지 결과도 바뀝니다. 애플리케이션 패키지가
  예전 고정 위치 밖에 있던 이미지는 이제 그것들을 보고하므로, 플래그를 바꾸지 않아도 건수와 심각도
  게이트, 완료하지 못한 검사 수가 달라질 수 있습니다.
- 스키마 30 (추가): `notApplicable[]`과 `summary.notApplicable`(D181). 권고 작성자 스스로 패키지가
  있지 않은 플랫폼으로 한정한 매칭은 여기에 나열되며 finding이 아닙니다. 예를 들어 Go 취약점
  데이터베이스가 `GOOS windows`로 한정한 Go 레코드를, 빌드 정보가 `linux`라고 말하는 바이너리에
  대조한 경우입니다. 각 항목은 finding의 필드에 더해 두 플랫폼을 밝히는 `reason`과 `platform`인
  `cause`를 가집니다. 다른 `cause`는 "이 문서가 나열하지 않는 이유로 적용되지 않음"으로 다루십시오.
  배열은 항목이 없어도 존재하며 비어 있습니다. 이 안의 어떤 것도 게이트에 관여하지 않고
  `summary.findings`에 세어지지 않습니다. 이 릴리스 이후에 빌드한 데이터베이스를 쓰면 이로 인해
  finding이 달라집니다. 그런 매칭은 이전에는 finding이었습니다.
- 스키마 31 (`inventoryScope.osPackages`로 분기하는 소비자에게는 **breaking**, 그 외는 추가):
  `inventoryScope.applicationScope[]`의 Go 레코드에 `unversioned`가 생깁니다.
  OS 패키지가 소유하지 않으면서 main 모듈이 버전을 밝히지 않는 Go 바이너리이며, 각각
  `path (module)` 형태입니다. 없으면 생략됩니다. 각 항목은 요약에서 `notEvaluated` 하나와
  `targetIncomplete` 하나로도 셉니다. 이미지 스캔에서 항상 `read`였던 `inventoryScope.osPackages`는
  이제 `none`(패키지 데이터베이스가 없고 이미지에 OS의 흔적도 없음)이나 `not-read`(배포판을
  밝히는 `os-release` 같은 OS의 흔적은 있는데 스캔이 읽을 수 있는 데이터베이스가 없음. 이때 문서의
  `unread[]`에는 경로 `(OS package database)`가 이유와 함께 들어감)가 될 수 있습니다. 이런 이미지는 이전에는 exit 2였습니다(D183).
- 스키마 32 (추가): `findings[].advisedFix`(D185)는 finding에 묶인 모든 레코드를 해소하는 버전이며,
  `evidence.fixed`보다 높을 때만 있습니다. "무엇으로 올릴지"는 이것을 먼저 읽고, 없으면
  `evidence.fixed`를 읽습니다. `evidence`와 `ratings[]`는 여전히 각 레코드가 말하는 것을 말합니다.
  finding의 필드를 지니는 `suppressed[]`와 `notApplicable[]`에도 있습니다.
- 스키마 33 (추가): `inventoryScope.applicationScope`에 `RubyGems`, `Packagist`, `NuGet` 레코드가
  늘어납니다(D187부터 이미지 스캔이 읽으며, `state`와 `reach`는 npm과 PyPI 레코드와 같고,
  `osOwned`는 앞의 둘에 있으며 레코드를 셉니다). `crates.io` 레코드도 늘어나는데, 이것은 항상 `not-read`입니다. 이미지 스캔의
  `findings[]`는 이 세 생태계의 패키지를 지닐 수 있습니다. 새 필드는 없습니다. 아는 생태계를
  나열하는 리더는 모르던 넷을 보게 됩니다.
- 스키마 34 (`fixState`로 분기하는 독자에게는 깨지는 변경): 다섯 번째 값 `undetermined`(D188)가
  `findings[].fixState`와 `findings[].ratings[].fixState`에, 그리고 finding의 필드를 지니는
  `suppressed[]`와 `notApplicable[]`에 생깁니다. 배포판이 패키지에 대해 기록해 두었지만 영향을
  받는지는 말하지 않은 finding이거나(Debian의 추적기, 2026-12-28부터 Red Hat의 `under_investigation`),
  2026-12-28부터는 배포판의 데이터가 이 빌드에 대해 결정하지 못하는 finding이며(Photon OS, Oracle Linux,
  Fedora, Arch), 이것에는 `unfixable`이 true이고 `--fail-on <band>`를 건드리지
  않습니다. `summary.undetermined`(추가)가 그 개수를 세며 0일 때도 있습니다.
- 스키마 35 (추가적 변경): `inventoryScope.unpackagedRuntimes[]`(D191). OS 패키지가 설치하지 않은 채
  이미지에 있는 Node.js, PHP, Python 인터프리터이며, 각각 `name`, `path`, 실행 파일이 밝히는 경우
  `version`을 가집니다. 어떤 advisory와도 비교하지 않았습니다. 알아본 것이 없으면 없으며, 이는 이미지에
  그런 런타임이 없다는 말이 아닙니다.
- 스키마 36 (추가적 변경): `findings[].ratings[].vendorWord`(D192). 벡터가 아니라 벤더의 severity 단어가
  레이팅의 `severity`를 정했을 때 그 단어이며, 이때 `score`는 band가 서 있는 숫자로 벤더가 게시한 것이
  아닙니다. 그리고 NVD의 행만 지녔던 `ratings[].assessments[]`가 이제 레코드 자신이 각 항목을 누가
  썼는지 밝히는 곳에서는 매치된 레코드의 레이팅에도 나타납니다(Ubuntu의 경우 `scorer`는 적힌 그대로
  `NVD`, `CNA`, `SELF`이고 레코드가 라벨을 붙이지 않은 항목은 비어 있으며, `type`은 비어
  있습니다). 레코드 자신의 단어(Canonical의 priority)는 `vector`가 그 단어이고 `score`는 0입니다. 단어는
  band를 가리킬 뿐 점수가 아닙니다. 두 필드 모두 `suppressed[]`와 `notApplicable[]`에도 있습니다.
- 스키마 37 (의미가 바뀜): `inventoryScope.applicationScope[]`의 Maven 레코드에서 `state`는 늘
  `not-read`이던 것이 `read`, `none`, `partial` 가운데 하나이고, `archives`는 여전히 이미지에 있는 Java 아카이브의
  수이며(D193 이후 읽은 것, OS 인벤토리에 맡긴 것, `unread[]`에 나열한 것), `unidentified`(새로 생김)는
  Maven 신원을 주지 못한 아카이브와 항목의 수입니다: `pom.properties`가 없는 아카이브나 중첩 아카이브,
  버전이 없거나 읽을 수 없는 `pom.properties`, 깊이나 크기 한도를 넘은 중첩 아카이브이며, 각각은 `summary.notEvaluated`와 `targetIncomplete`에서 하나로
  셉니다. `reach`와 `osOwned`는 읽는 다른 생태계처럼 있습니다. 이미지 스캔의 `findings[]`는
  `archive.jar!nested.jar`처럼 위치가 적힌 Maven 패키지를 지닐 수 있습니다.
- 스키마 38 (추가): `packages[]`(D194)는 스캔을 `--list-all-pkgs`로 실행했을 때만 있으며, 매처에 넘긴
  모든 패키지를 finding의 `package`와 같은 모양으로, ecosystem, 이름, 버전, purl, 그다음 레코드의 나머지 순으로 정렬해 담습니다.
  플래그를 주었는데 카탈로그된 것이 없으면 빈 배열로 있고, 플래그가 없으면 없습니다.
- 스키마 39 (추가): `unidentifiedArchives[]`(D196)는 늘 있으며 없으면 비어 있습니다. 읽었으나 Maven
  패키지로 이름 붙이지 못한 Java 아카이브, 중첩 아카이브, `pom.properties` 각각입니다. `path`는
  아카이브이고, `entry`는 있을 때 그 안의 단위이며 중첩 단계를 `!`로 이어 붙입니다. `layerDigest`는
  이미지일 때 있습니다. `reason`은 `no-pom-properties`, `pom-properties-incomplete`,
  `pom-properties-invalid`, `pom-properties-unreadable`, `nested-archive-unreadable`,
  `nested-archive-too-deep` 중 하나이며, 소비자는 모르는 단어를 지나쳐야 합니다. 모든 레코드는 이미
  `summary.notEvaluated`에 세어져 있습니다. 아예 읽지 못한 파일은 `unread[]`에 있으며 여기에는 없습니다.
- 스키마 40 (추가): `findings[].fixUnverified`(D197)는 finding이 수정을 이름 붙였으나 레코드들이 밝힌
  어떤 버전도 취약점의 모든 레코드를 해소하지 못할 때 `true`입니다. 그 수정으로 다시 스캔해도 다른 레코드나
  같은 레코드의 다른 범위가 여전히 보고합니다. 그렇지 않으면 없습니다. `advisedFix`(스키마 32)는 이제
  그런 모든 레코드가 해소되는 가장 낮은 버전이며, 전에는 없던 곳에서 하나를 이름 붙일 수 있습니다.
- 스키마 41 (추가): `unidentifiedArchives[].entryPath`는 `entry`가 있을 때만, 그리고 그때는 늘 있습니다.
  같은 단위를 중첩 단계마다 배열 원소 하나로 적으며, 각 원소는 그 단계의 아카이브가 적은 엔트리 이름
  그대로입니다. `!`는 엔트리 이름에 쓸 수 있는 문자라서 `entry`를 단계로 다시 나눌 수 없으므로, 단계가
  중요하면 `entryPath`를 읽으세요.
- 스키마 42 (추가): `findings[]`, `suppressed[]`, `packages[]`의 `locations[].entryPath`는 중첩 Java
  아카이브에서 읽은 Maven 패키지에만 있습니다. `path`의 바깥 파일인 아카이브 안에서 패키지가 있는 곳을
  중첩 단계마다 배열 원소 하나로 적으며, 각 원소는 그 단계의 아카이브가 적은 엔트리 이름 그대로입니다.
  아카이브 파일 자체에서 읽은 패키지와 그 밖의 모든 위치에는 없습니다. `path`는 이어 붙인 표기를 그대로
  유지하므로 `a.jar!b.jar`라는 이름의 엔트리와 중첩된 `a.jar` 안의 `b.jar`는 같은 `path`를 가집니다.
  `entryPath`만 다른 두 finding은 서로 다른 두 설치입니다.
- 스키마 43 (`provenance.target.registryCredentials`로 분기하는 소비자에게는 **깨짐**, 새 필드는 없음):
  제시한 자격 증명이 `DOCKER_AUTH_CONFIG` 변수에서 왔을 때 이 필드가 새 값
  `docker-auth-config-variable`(D118 개정)을 가집니다. 지금까지는 `docker-config`로 적혔습니다.
  `environment`, `docker-config`, `podman-auth-file`, `none`의 의미는 그대로입니다.

  전환: 이 필드로 분기하는 소비자에게는 case 하나와, 모르는 출처를 받아들이는 default가 더 필요합니다.

  ```
  전: case "docker-config": usesStoredLogin()
  후: case "docker-config", "docker-auth-config-variable": usesStoredLogin()
      default: unknownSource(value)
  ```

  변경 전후의 보고서를 비교하려면 두 단어를 한 값으로 다루세요. 데이터베이스를 다시 빌드하거나 다시 스캔할
  필요는 없으며, 저장해 둔 스키마 42 이하의 보고서에는 예전 단어가 그대로 있습니다. 2026-12-28부터는 401이나
  403이 아닌 이유로 실패한 pull에서도, `none`이던 사이드카의 이 필드가 출처를 이름 댈 수 있습니다.
- 스키마 44 (Maven 위치를 아카이브로 여기는 소비자에게는 **깨짐**, 새 필드는 없음): 이미지 스캔이 이미지에
  풀려 있는 애플리케이션의 `pom.properties`, 곧
  `META-INF/maven/<groupId>/<artifactId>/pom.properties`에 있는 일반 파일을 읽습니다(D193 개정). 그래서
  Maven 패키지의 위치가 그 파일일 수 있으며, `layerDigest`는 있고 `entryPath`는 없습니다. 지금까지 Maven
  위치는 모두 아카이브이거나 아카이브 안의 엔트리였습니다. `unidentifiedArchives[]`에서는 레코드의 `path`가
  그런 파일일 수 있고, `entry`가 없으며, 이유는 `pom-properties-`로 시작하는 셋 중 하나입니다.
  `inventoryScope.applicationScope[]`의 Maven 레코드에서 `unidentified`는 그런 파일도 세며, `archives`는
  여전히 아카이브만 세므로 `archives`가 0인 채 `state`가 `read`일 수 있습니다.

  전환: 경로를 보지 않고 Maven 위치를 아카이브로 열지 마세요.

  ```
  전: openJar(location.path)
  후: if location.path ends with "/pom.properties": readFile(location.path)
      else: openJar(location.path), then follow location.entryPath
  ```

  스키마 43까지 위치는 `{"path": "opt/shop.jar"}`였습니다. 44부터는
  `{"path": "srv/shop/META-INF/maven/org.example/shop/pom.properties", "layerDigest": "sha256:..."}`일
  수도 있습니다. `unidentifiedArchives[].path`에서도 같은 검사가 일반 파일과 아카이브를 구별합니다.
  `archives`가 0이라고 아무것도 읽지 않은 것으로 보지 말고 `state`를 읽으세요. 데이터베이스를 다시 빌드할
  필요는 없으며, 풀려 있는 애플리케이션의 패키지를 보려면 이미지를 다시 스캔하세요.
- 스키마 45 (`findings[].waived[].cve`를 CVE로 읽는 소비자에게는 **깨짐**, 새 필드 하나):
  `findings[].waived[].cve`에 CVE가 아닌 권고 id가 들어갈 수 있습니다(D171 개정). Go 보고서 하나가 다루는
  GitHub 권고 둘처럼, 한 데이터베이스가 finding에 각각 둘 이상의 CVE를 이름 대는 레코드를 둘 이상 준 경우,
  그중 하나를 지목한 면제는 그 레코드만 면제하고 그 id가 여기에 나열됩니다. 지금까지는 그런 면제가 finding
  전체를 억제했으므로, `findings[]`에 다시 나타나는 finding이 있을 수 있습니다. 필드의 이름은 그대로입니다.
  `suppressed[]`와 `notApplicable[]`에서도 의미가 같습니다.

  전환: 형태를 보지 않고 값을 CVE로 조회하지 마세요.

  ```
  전: cves.add(waived.cve)
  후: if waived.cve starts with "CVE-": cves.add(waived.cve)
      else: advisories.add(waived.cve)
  ```

  스키마 44까지: `{"cve": "CVE-2025-9230", "reason": "...", "source": "ignore-file"}`. 45부터는
  `{"cve": "GHSA-49w7-5r33-jm9m", "reason": "...", "source": "vex"}`도 있습니다.

  같은 스키마의 추가적 변경: `unidentifiedArchives[].detail`(D196 개정)은 이유가
  `pom-properties-unreadable`이고 파일을 크기 때문에 거부했을 때 있으며, 파일이 손상됐을 때는 없습니다. 한도를
  이름 댑니다. `pom.properties` 하나에 1,048,576바이트, 한 스캔이 읽는 전체에 67,108,864바이트입니다. 사람을
  위한 글이므로 분기는 `reason`으로 하세요. 어느 쪽도 데이터베이스를 다시 빌드할 필요는 없습니다.

## provenance sidecar, status.json, `db status`

셋 다 자기 `schemaVersion`을 가지고 리포트와 같은 규칙을 따릅니다. 네 가지를 덧붙입니다.

- sidecar는 리포트의 `provenance` 객체를 담습니다. 그 객체는 sidecar가 아니라 리포트의
  `schemaVersion`에 따라 바뀝니다. sidecar 스키마 2부터 sidecar가 그 번호를 `reportSchemaVersion`에
  모든 실행에서 적습니다. 표, SARIF, explain 실행과 출력 전에 거부된 실행도 JSON 리포트를 쓰지
  않았지만 이 값을 담습니다. 스키마 1 sidecar에는 이 필드가 없어 provenance의 리포트 스키마를 그
  파일에서 알 수 없습니다. 같은 실행이 쓴 JSON 리포트의 `schemaVersion`이나
  `provenance.tool.version` 버전의 릴리스 노트에서 확인하십시오. `provenance.database.schema`의
  데이터베이스 스키마는 이와 무관한 세 번째 번호입니다.
- `status.json`의 `published.schemaVersion`은 태그에 있는 아티팩트의 데이터베이스 스키마이지,
  `status.json` 자체의 버전이 아닙니다.
- `status.json` 스키마 2(추가형)는 `published.held`를 더했습니다(D110 개정 2026-12-28). 아티팩트를 빌드할 때
  피드를 찾지 못한 생태계 키를 각각 `key`와, 그 데이터가 마지막으로 최신이던 날짜 `since`로, 오래된 것부터
  적습니다. `null`은 말하지 않는 아티팩트(이 필드 전에 발행된 것)이고 `[]`는 붙든 것이 없는 아티팩트입니다.
  이 필드는 생략되지 않습니다.
- `db status` 스키마 2(추가형)는 `providers[].frozen[].basis`와 `providers[].retired[]`를
  더했습니다(QA I4). 근거를 기록하기 전에 동결된 키에는 `basis`가 없습니다. 근거는 `withdrawn`(명시적
  철회, 그중 지원 종료 정리로 이월한 수가 `kept`)과 `vanished`(철회 없이 키에서 사라져 D16에 따라 철회로
  읽은 공지)를 따로 셉니다. `vanished`는 스키마 2가 어떤 릴리스에도 실리기 전에 추가됐습니다. 은퇴한 키는
  이월할 것이 남지 않은 키이며, 공급자의 제공 범위에 들지 않습니다.

## 데이터베이스

스키마는 태그의 일부입니다. `assay db update`는 바이너리가 읽는 스키마의 `assay-db:v<N>`을 받고,
`assay db ref`가 그 태그를 출력합니다. 바이너리는 정확히 자기 스키마만 읽습니다. 제자리에서
마이그레이션하지 않습니다. 다른 스키마를 만난 스캔이나 `db status`는 exit 2로 끝나며 `assay db update`를
실행하라고 알리고, `db update`는 다른 스키마의 아티팩트를 받기 전에 거부합니다. 따라서 스키마가
오르는 업그레이드에는 `db update` 한 번이 필요합니다. CI 캐시는 `assay db ref`로 키를 만들어야
합니다([데이터베이스](DESIGN.ko.md#데이터베이스) 참고).

스키마는 v0.1.0부터 9입니다.

## SARIF

출력은 SARIF 2.1.0입니다. 자체 버전이 없으므로 안정적인 부분을 여기 적습니다.

- finding 규칙 id는 `<advisory id>-<package name>`입니다.
- 규칙 `assay/not-evaluated`, `assay/not-read`, `assay/frozen-data`, `assay/inventory-scope`,
  `assay/assessment-scope`(D179, Alpine 패키지를 무엇으로 평가하는지 밝히는 note 수준 진술)는 id와
  의미를 유지합니다.
- `partialFingerprints`의 `assay/pkg-advisory/v1`은 Assay의 지문 계산 방식입니다.
  다른 결과와 값을 공유하지 않던 결과의 값이 달라지는 계산 변경에는 새 키를 사용합니다. 한 값을
  공유하던 결과들은 2026-12-23에 그랬듯이 같은 키 아래에서 더 갈라질 수 있습니다. 설치 버전은 넣지
  않으므로 업그레이드해도 경고가 유지됩니다.
  한 실행에서 같은 공지가 한 패키지의 두 설치(한 SBOM의 두 버전)에 해당하면 그 결과들은 버전과
  위치를 함께 해시하므로 서로 다른 경고가 되고, 한쪽의 면제가 다른 쪽의 면제로 읽히지 않습니다.
  그 뒤에도 지문이 같은 결과는 설치의 아키텍처가 다르면 아키텍처를, 그다음 purl이 다르면 purl을 함께
  해시합니다(2026-12-23).
- GitHub 코드 스캔은 `primaryLocationLineHash`만으로 경고를 대조하고 다른 키는 무시합니다. 업로드
  액션은 체크아웃에서 읽을 수 있는 줄에 대해서만 이 해시를 계산하는데, `/var/lib/dpkg/status` 같은
  이미지 경로나 SBOM 구성요소는 그렇지 않으므로 모든 결과가 Assay 자체 키와 같은 값의
  `primaryLocationLineHash`를 함께 담습니다. 액션은 이미 있는 값을 유지합니다. 읽을 수 있는 위치라면
  자신이 계산한 해시와 다르다는 경고를 남기고 Assay의 값을 유지합니다. [GitHub의 SARIF 지원 문서](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support)
- 파일 경로를 가리키는 결과의 `artifactLocation.uri`는 경로의 각 요소를 퍼센트 인코딩한 값입니다
  (`services/%23legacy/package-lock.json`). 따라서 원래 파일로 해석됩니다. 스캔 대상을 가리키는
  결과도 대상이 파일이나 디렉터리이면 같은 방식으로 씁니다(`clean%20Alpine%20%231.cdx.json`, Windows
  드라이브 경로와 UNC 경로는 `file` 스킴 아래에 `file:///C:/work/sbom.json`, 확장 길이 접두사 `\\?\`는
  빼고 드라이브 상대 경로와 드라이브 없는 루트 경로는 절대 경로로 풀어서 씁니다. 슬래시 두 개로 시작하는 POSIX 경로는
  `file:////tmp/sbom.json`). `sbom:`, `dir:`, `file:`,
  `jar:` 접두사는 뺍니다. 레지스트리 참조는 입력한 그대로 담고, `docker-archive:`와 `oci-dir:` 대상은
  접두사를 유지한 채 그 뒤의 경로를 인코딩합니다. (QA 2026-12-08)
  Windows에서 Java 아카이브나 Go 바이너리 대상의 finding, 건너뛴 항목, 읽지 못한 부분은 그와 같은
  대상 URI를 담고, 아카이브 안의 항목은 그 뒤에
  붙습니다(`file:///C:/work/app.jar%21BOOT-INF/lib/x.jar`). 전에는 입력한 경로를 인코딩된 요소
  하나로 담았습니다. (2026-12-23)
- Windows에서는 경로 하나가 읽는 쪽마다 다른 파일을 가리킬 수 있습니다. Win32는 이름 끝의 점과 공백을
  버리지만 `\\?\` 접두사 아래에서는 버리지 않으므로 `bill.cdx.json.`이 별개의 파일일 수 있습니다. 파일
  URI를 읽는 쪽은 그 경로를 둘 중 한 방식으로 엽니다(측정: Python과 .NET은 Win32 방식, Node는 적힌
  그대로). 그래서 파일, 디렉터리, `docker-archive:`, `oci-dir:` 대상의 위치를 쓰기 전에, 그 위치가 담을
  경로를 두 방식으로 모두 열어 스캔이 읽은 파일과 비교합니다. 입력한 경로가 통과하면 전과 같이 그 경로를
  씁니다. 통과하지 못하면 파일 자체의 최종 경로를 시도합니다. 접두사 없이 입력한 `bill.cdx.json.`이 실제로
  읽은 파일(`bill.cdx.json`)로, 볼륨 GUID 경로가 드라이브 문자 아래 경로로 쓰이는 것이 이 경우입니다. 둘 다
  통과하지 못하면(`\\?\` 접두사로만 닿는 이름, 드라이브 문자가 없는 볼륨) 대상 전체에 대한 결과는
  `locations`를 아예 싣지 않습니다. `target` 같은 자리표시자는 상대 경로라서, 그 이름의 파일이 옆에 있으면
  그 파일이 열렸습니다. 문장 자체는 결과와 알림으로 그대로 남습니다. 그런 결과가 있는 실행에서는 실행의
  `warning` 알림과 stderr 한 줄이 위치가 없다는 사실과 이유를 밝힙니다. GitHub는 `locations[]`를 필수로
  문서화하므로 이런 결과를 표시하지 않을 수 있습니다. 업로드로 시험해 보지는 않았습니다. 스캔한 파일이 아닌 다른 파일을 여는 위치는 쓰지 않습니다. `oci-dir:` 대상은
  어떤 경로를 쓰든 입력에 적힌 `@` 선택자를 그대로 유지합니다. 위치는 그 경로와 그 선택자일 뿐 그 이상이
  아니므로, 같은 선택자로 입력한 두 스캔은 서로 다른 이미지를 읽었더라도 위치가 같습니다. 멀티플랫폼
  항목의 `@app:1.0`을 `linux/amd64`와 `linux/arm64`로 스캔하면 위치는 하나이고 매니페스트는 둘입니다.
  쓰는 경로에 선택자를 붙인 이름이 실제 디렉터리로 읽히면, 위치가 그 디렉터리를 가리키게 되므로 위와 같이
  위치를 싣지 않습니다. 이 판단은 `\\?\` 접두사가 없는, 실제로 쓰는
  경로로 합니다. 거기서는 `layout@stable.`이 `layout@stable`로 읽힙니다. (QA 2026-12-08)
- 같은 이미지를 다시 스캔하기. 위치는 결과가 어떤 대상에 관한 것인지 알려 줄 뿐, 그 대상을 다시
  스캔하는 손잡이가 아닙니다. 위치는 URI이고 `assay scan`은 경로를 받습니다. 대상을 상대 경로로
  입력했다면 위치도 스캔을 실행한 디렉터리 기준의 상대 주소입니다. 그리고 위치에는 플랫폼도, 선택된
  이미지도 들어 있지 않습니다. 측정 결과는 이렇습니다. `--platform linux/arm64`로 스캔한 대상의 위치를
  다시 스캔하면 `linux/amd64`가 선택됐습니다. 상대 위치를 다른 디렉터리에서 스캔하면 이름만 같은 다른
  레이아웃이 열렸습니다. `oci-dir:QA%20images@stable`을 그대로 붙여 넣으면 `QA%20images` 디렉터리가
  열렸습니다. 세 경우 모두 다른 이미지를 스캔했고 종료 코드는 0이었습니다.

  이미지를 식별하는 값은 보고서에 있습니다. JSON 보고서에서는 `provenance.target.image`, SARIF
  보고서에서는 `runs[0].properties.provenance.target.image` 아래의 `platform`, `manifestDigest`, 그리고
  이미지를 멀티플랫폼 항목에서 읽었을 때의 `indexDigest`입니다. OCI 레이아웃을 다시 스캔하려면 세 가지를
  넘깁니다.

  ```
  assay scan "oci-dir:/srv/images/app@sha256:1c1c7e4d075a4a3fcd4b54931a38221d007766c708866a3c42f7b599bdf847d1" --platform linux/arm64 --output json
  ```

  - 레이아웃은 지금 보관된 곳의 절대 경로로 지정합니다. 보고서는 스캔을 실행한 디렉터리를 기록하지
    않습니다.
  - `@` 뒤에는 레이아웃 최상위 `index.json`에 있는 항목의 다이제스트를 씁니다. 보고서에 `indexDigest`가
    없으면 보고서의 `manifestDigest`이고, `indexDigest`가 있고 그 인덱스가 최상위 항목이면 그
    `indexDigest`입니다.
  - `--platform`에는 보고서의 `platform`을 넘깁니다.

  두 스캔이 같은 이미지를 읽었다고 확인되는 것은, 원래 보고서와 새 보고서 양쪽에서 `manifestDigest`를
  실제로 읽었고 두 값이 전체가 같을 때뿐입니다. 이 비교만이 확인입니다. 보고서를 읽지 못했거나
  보고서에 `manifestDigest`가 없으면 답은 아직 모르는 것이고, 양쪽 값이 모두 비어 있는 것은 일치가
  아닙니다. 새 스캔의 종료 코드가 무엇이었는지, 명령이 실행되기는 했는지는 그것만으로 아무것도 확인해
  주지 않습니다.

  스캔했던 이미지에 이 명령을 항상 쓸 수 있는 것은 아닙니다. 보고서의 `indexDigest`가 레이아웃 최상위
  `index.json`의 항목이 아니면 거부됩니다(종료 2, 보고서 없음). 보고서의 `platform`이 비어 있을 때도
  거부됩니다. 이미지 설정에 플랫폼이 없기 때문입니다. 앞의 경우는 이미지가 인덱스 두 단계 이상 안에 있을
  때 생깁니다. 그때 `indexDigest`는 안쪽 인덱스입니다. 레이아웃이 그 안쪽 인덱스를 최상위에도 올려 두었다면
  명령은 그 항목을 골라 정상 동작합니다.
  레이아웃의 `index.json`이 항목에 준 플랫폼이 그 이미지 설정의 플랫폼과 다를 때도 거부될 수 있습니다.
  이 경우들에서는 아무것도 확인되지 않습니다. `docker-archive:` 대상에는 고를 항목이 없습니다.
  `docker-archive:`와 파일 경로로 다시 스캔하고 같은 방식으로 `manifestDigest`를 비교하면 됩니다.
  Assay는 이미지가 정확히 하나 든 아카이브를 스캔하고 그 밖의 것은 거부합니다. (QA 2026-12-08)
- 다른 대상에는 선택할 이미지가 없고, 보고서로 비교할 수 있는 범위도 더 좁습니다. 파일 대상(SBOM, Go
  바이너리, jar)은 파일의 해시인 `provenance.target.sha256`을 담습니다. 해시가 같으면 파일 내용이
  같습니다. 디렉터리 대상은 스캔이 읽은 매니페스트마다 `path`와 `sha256`을 하나씩 가진
  `provenance.target.manifests[]`를 담습니다. 해시가 같으면 그 매니페스트들이 같다는 뜻이고, 디렉터리의
  나머지에 대해서는 아무것도 말해 주지 않습니다. (QA 2026-12-08)
- `localhost` 서버의 경로는 읽는 쪽에 따라 두 가지로 씁니다. 파일이나 디렉터리는 authority가 빈 파일
  URI `file:////localhost/share/sbom.json`으로 씁니다. 파일 URI에서 `localhost`는 공유가 아니라 이 기계
  자신의 경로를 뜻하기 때문입니다. Python과 .NET은 이것을 열고 Node는 거부합니다. 이미지는 파일 URI가
  아닙니다. `oci-dir://localhost/share/layout@stable`과 `docker-archive://localhost/share/image.tar`는
  UNC 경로처럼 서버를 제자리에 둡니다
  (`oci-dir://localhost/share/layout@stable`은 레이아웃 `\\localhost\share\layout`에 관한 위치).
  (QA 2026-12-08)
- 한 실행에서 면제된 결과가 하나라도 있으면 다른 모든 결과도 빈 `suppressions` 배열을 담습니다
  (SARIF 2.1.0 §3.27.23). 면제된 결과가 없는 실행에서는 어느 결과에도 이 속성이 없습니다.

## 메이저 버전 없이는 바뀌지 않는 것

- **종료 코드**(D11): `0` 어떤 `--fail-on*` 게이트도 걸리지 않음("finding 없음"이 아닙니다: 게이트
  없이, 모든 finding이 waive된 채로, 또는 빈 문서로 실행해도 종료는 0입니다 — `summary`를 읽으세요),
  `1` `--fail-on*` 게이트 이상인 finding, `2` 실행할 수 없었거나 결과를 믿을 수 없음. `2`가 `1`보다
  우선합니다.
- **스트림 규율**: 결과는 stdout, 진단은 stderr.
- **플래그 이름.** 플래그의 의미는 릴리스 노트와 함께 좁히거나 넓힐 수 있지만, 플래그의 이름을
  바꾸거나 없애지는 않습니다.
- **테이블 출력은 사람을 위한 것입니다.** 레이아웃은 어느 릴리스에서든 바뀔 수 있으니, JSON이나
  SARIF를 파싱하십시오.

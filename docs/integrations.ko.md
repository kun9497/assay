# CI 통합

*[English](integrations.md) · 한국어*

`assay scan`은 게이트로 삼도록 설계됐습니다: 결과는 stdout, 진단은 stderr로 나가고, 종료
코드가 계약입니다 — `0` 어떤 게이트도 걸리지 않음, `1` 임계 이상의 finding, `2` 실행 불가 또는
신뢰 불가, 우선순위는 `2` > `1` > `0`. 판정에 필요한 건 이게 전부입니다. 다만 `0`은 "취약점
없음"이 아닙니다: `--fail-on*` 플래그 없이 실행한 스캔은 finding을 나열하고도 0으로 끝나고,
finding이 모두 waive된 스캔(`summary.suppressed`)이나 컴포넌트가 없는 SBOM
(`summary.components: 0`)도 0입니다. 무엇이 발견됐는지도 봐야 하거나 빈 인벤토리를 거부해야 하는
파이프라인은 JSON `summary`를 읽습니다.

바로 복사해 쓸 수 있는 완전한 예제 두 개:

- **[GitHub Actions](ci/github-actions.yml)** — push 시 스캔, findings를 Security 탭에
  기록(SARIF), high 이상이면 빌드 실패.
- **[GitLab CI](ci/gitlab-ci.yml)** — 잡에서 스캔, 리포트를 아티팩트로 보관, 종료 코드로
  파이프라인 실패 판정.

두 예제는 서명된 CLI를 설치하고 공개 DB를 내려받아 서명을 확인한 뒤 DB 상태를 출력합니다.
`IMAGE`에는 배포할 이미지의 다이제스트를, `PLATFORM`에는 배포할 플랫폼을 지정하세요. 예제의
`--config none`은 작업 디렉터리의 면제 규칙을 적용하지 않습니다. 팀에서 면제를 관리하면
`--config <경로>`로 검토한 파일을 지정하세요.

## 이미지 스캔 정책

```sh
assay scan "$IMAGE" --platform "$PLATFORM" --config none --fail-on high --fail-on-incomplete --output json > assay.json
```

High 또는 Critical 경고가 있으면 종료 코드는 1입니다. 패키지나 권고를 평가하지 못했거나
매니페스트를 읽지 못한 경우, 또는 실행 오류가 발생한 경우는 종료 2이며 이 판정이 우선합니다.
불완전 평가 중 스캔 대상에서 비롯된 원인만 실패 처리하려면 `--fail-on-incomplete=target`을
사용하세요. 추가로 `--fail-on-kev`, `--fail-on-epss <n>`, `--fail-on-eol`,
`--fail-on-unfixable[=wont-fix]`를 정책에 포함할 수 있습니다.

## CI 보고서

[GitHub Actions](ci/github-actions.yml)의 스캔 단계는 Assay의 종료 코드를 그대로 반환합니다. SARIF가 생성되면
정책에 걸려도 다음 단계가 이를 업로드합니다. 보고서를 만들기 전 실패하면 작업 로그에서 오류를 확인하세요.

GitHub.com은 공개 저장소에서 SARIF 업로드를 지원합니다. 조직 소유 비공개 또는 내부 저장소에서는
GitHub Team 또는 Enterprise 플랜을 사용하고 해당 저장소에서 GitHub Code Security를 활성화해야 합니다.
예제의 `security-events: write` 권한은 SARIF 업로드에 필요합니다. `actions: read`와 `contents: read` 권한은
비공개 저장소에서 업로드 액션이 워크플로 실행 정보와 저장소 내용을 읽을 수 있게 합니다. [GitHub의 SARIF 업로드 요건](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file)

[GitLab CI](ci/gitlab-ci.yml) 잡은 JSON과 SARIF를 다운로드할 수 있는 아티팩트로 보관합니다.
두 형식에 같은 이미지 다이제스트·플랫폼·DB·정책을 적용하고 종료 코드 중 큰 값을 반환합니다.
스캔이 보고서를 생성하기 전에 실패하면 그 시점에 반복을 끝냅니다.

`$IMAGE`가 이 파이프라인이 온전히 신뢰하지 않는 타깃을 댈 수 있다면 — PR이 넘기는 태그,
조직 바깥의 레지스트리 — `--timeout <duration>`을 추가하십시오(D112): 읽기는 이미 크기로
상한이 걸려 있지만, 끝나지 않는 pull이나 레이어 walk를 멈춘 job 대신 exit 2로 바꾸는
것은 `--timeout`입니다.

파이프라인이 신선도 보장을 원한다면 `--db-max-age <duration>`과 `--db-max-rating-age
<duration>`을 추가하십시오(D113): 두 플래그 모두 기본값이 없으므로, 신경 쓰는 서비스나
CI 게이트가 직접 받아들이는 나이를 이름으로 대야 합니다. `--db-max-age`는 스캔의
인벤토리가 실제로 쓰는 ecosystem 키만 판단하고 등급은 의도적으로 보지 않습니다(D59);
NVD/EPSS/KEV를 다루려면 `--db-max-rating-age`를 따로 넘기십시오 — 등급은 덧붙이는
것이라 첫 번째 플래그를 넓히는 대신 자신만의 게이트를 얻습니다.

이 게이트는 이미지의 운영체제 패키지와, 이미지 어디에 있든 npm 패키지, Python 배포본, Go
바이너리(D180), 그리고 설치 기록이 이름 붙이는 Ruby gem, Composer 패키지, NuGet 패키지(D187), 그리고 Java
아카이브나 이미지에 풀려 있는 애플리케이션의 `pom.properties`가 이름 붙이는 Maven 패키지(D193)를
다룹니다. Rust crate, 심볼릭 링크로만 닿는
패키지(링크는 `usr/lib/node_modules`, `usr/local/lib/node_modules`, `opt/app-root/src/node_modules`
아래에서만 따라갑니다), Yarn Plug'n'Play 설치는
이미지 스캔이 인벤토리화하지 않으므로(D70, [미룸](deferred-decisions.ko.md)), 여기서 통과해도 그것들에 대해서는
아무것도 말해주지 않습니다 — 그런 경우에는 애플리케이션 자체의 락파일이나 소스 디렉터리
(`assay scan dir:.`), 빌드된 바이너리나 jar, 혹은 이미지의 SBOM을 게이팅하십시오. `pom.properties`가
없는 Java 아카이브는 읽히며 Maven 신원이 없습니다. 그런 아카이브가 있으면 표가 그 수를 말하고, 각각은
평가하지 않은 것으로 세며, JSON은 각각을 `unidentifiedArchives[]`에 이름 붙입니다(D196). 모든 이미지 스캔은 이것을 스스로
밝힙니다(D141): 읽은 경로와 읽지 않은 것을 적는 stderr 의 `note:` 줄과 SARIF 의
`assay/inventory-scope` 노트가 있어, 코드 스캐닝 탭에 이 문장 없는 빈 이미지 스캔이 보이는
일은 없습니다.

## 호스팅 CI 예제 검증

v0.18.3 공개 GitHub 실행에서 High 정책으로 스캔이 종료 코드 1을 반환했고 GitHub에 SARIF 경보가 등록됐습니다.
2026-11-17 기준 아래 두 시험인 GitHub 비공개 저장소 업로드와 GitLab.com 호스팅 러너 검증은 미실행입니다.
GitLab 예제의 셸 명령은 로컬에서 검증했습니다. [공개 GitHub 실행](https://github.com/kun9497/assay/actions/runs/44008452298)

### GitHub 비공개 저장소

1. 시험에 사용할 조직을 선택하세요. 개인 계정만 있다면 **GitHub.com Enterprise Cloud 체험**에서 개인 계정 방식을 선택하고 QA 조직을 만들 수 있습니다. 결제수단 없이 시작할 수 있고 Code Security와 표준 호스팅 러너 최대 3,000분이 포함되며, 구매하지 않으면 30일 뒤 만료됩니다. 이 한도 안에서 `ubuntu-latest`를 사용하세요. 개인 계정 방식의 체험에 Azure 구독을 연결하면 즉시 유료 사용이 시작됩니다. [체험 조건과 신청](https://docs.github.com/en/enterprise-cloud@latest/admin/overview/setting-up-a-trial-of-github-enterprise-cloud)
2. 사용할 조직의 비공개 QA 저장소에서 **Settings → Advanced Security → Code Security**를 활성화하세요. 예제를 `.github/workflows/assay.yml`로 복사해 QA 저장소의 `main`에 푸시하세요. 예제의 권한, 다이제스트로 고정한 공개 테스트 이미지, High 정책을 그대로 사용합니다. 실행 커밋 SHA와 잡 로그에 표시된 서명 검증 DB 다이제스트를 기록하세요. [Assay 워크플로](ci/github-actions.yml) · [GitHub 저장소 설정](https://docs.github.com/en/code-security/reference/code-scanning/troubleshoot-analysis-errors/private-repository-enablement)
3. High 탐지가 있는 실행에서 **Scan and apply policy**의 종료 코드 1, 잡 실패, **Upload report to code scanning** 단계 성공을 확인하세요. **Security → Code scanning**에서 스캔한 브랜치를 선택하고 해당 Assay 경보가 같은 커밋에서 탐지됐는지 확인하세요. 실행 URL과 경보 URL을 보관합니다. 현재 DB에서 High가 나오지 않으면 High 탐지가 확인된 이미지로 이 시험을 반복하세요.

### GitLab.com 호스팅 러너

CI/CD가 활성화되어 있고 실행 시간(compute minutes)이 남은 GitLab.com QA 프로젝트를 사용하세요. Free 플랜에서 본인 확인을 요청하면 GitLab 화면에서 완료하세요. `.gitlab-ci.yml`에 예제 잡을 서로 다른 이름으로 세 개 복사하세요. 각 잡에 `tags: [saas-linux-small-amd64]`를 지정하고 `exit "$verdict"` 바로 앞에 `echo "Assay exit $verdict"`를 추가하세요. [Assay 잡](ci/gitlab-ci.yml) · [GitLab 호스팅 Linux 러너](https://docs.gitlab.com/ci/runners/hosted_runners/linux/) · [GitLab 본인 확인](https://docs.gitlab.com/ci/debugging/#error-identity-verification-is-required-in-order-to-run-ci-jobs)

| 잡 | 예제에서 변경할 값 | 예상 로그와 아티팩트 |
|---|---|---|
| 통과 | 예제 이미지를 유지하고 `--fail-on high`를 `--fail-on critical`로 변경합니다. | 평가가 완료되고 Critical이 없으면 종료 0. JSON과 SARIF를 모두 받을 수 있습니다. |
| 정책 위반 | 예제 이미지와 High 임계값을 유지합니다. | High 또는 Critical 탐지 시 종료 1. 실패한 잡에서 두 보고서를 모두 받을 수 있습니다. |
| 입력 오류 | `IMAGE`를 `docker-archive:missing-assay-qa.tar`로 지정하고 해당 파일을 만들지 않습니다. | 종료 2, 로그에 입력 오류가 표시됩니다. 스캔 보고서는 생성되지 않습니다. |

각 잡에서 호스팅 러너 식별 정보, 종료 코드 출력, DB 다이제스트를 대조하세요. 입력 오류와 정책 위반으로 파이프라인이 실패하는 것이 이 시험의 기대 결과입니다. 파이프라인 URL과 잡별 URL을 기록하세요. 처음 두 잡의 DB 다이제스트가 다르거나 현재 이미지가 High 탐지 1건 이상·Critical 0건 조건을 충족하지 않으면 해당 조건에 맞는 이미지와 DB로 다시 실행하세요.

## 데이터베이스

`assay db update`는 발행된 데이터베이스를 `ghcr.io/kun9497/assay-db`에서 당겨옵니다 — OCI
아티팩트라 시간이 아니라 수 초이고, 2026-08-28부터 **public**이라 로그인도 packages 권한도
필요 없습니다. 파이프라인이 ghcr.io 자체에 닿을 수 없으면 대신 `assay db build`를
돌리세요 — 상류 소스에서 데이터베이스를 직접 빌드하며 외부 아티팩트가 필요 없습니다
(시간이 드는 대신).

발행된 아티팩트는 서명되어 있고(D137), `db update`는 무엇이든 설치하기 전에 바이너리에 내장된
키로 서명을 검증합니다 — 그래서 미러를 거쳐 파이프라인에 도착한 데이터베이스는 미러가 서명도
함께 복사했을 때만 설치됩니다. 서명은 아티팩트 옆의 두 번째 태그 `sha256-<digest>.sig`입니다.
pull-through 캐시는 assay 가 그 태그를 이름으로 요청하므로 필요할 때 내줍니다. 태그 하나를
복사해 채운 미러(`crane copy …:v9 <mirror>:v9`, `oras cp`)에는 없으니 서명 태그도 복사하세요
(`crane copy ghcr.io/kun9497/assay-db:sha256-<digest>.sig <mirror>/assay-db:sha256-<digest>.sig`,
또는 저장소에 `crane copy --all-tags`). 그것이 없으면 `db update --from <mirror>`는
`is not signed` 와 복사해야 할 태그 이름을 내고 멈춥니다. `--allow-unsigned`는 그래도
설치하되 stderr 에 `WARNING`을, `db status`와 모든 리포트의 provenance 에
`signed: NO (--allow-unsigned)`를 남깁니다. 서명이 있는데 검증되지 않으면 플래그와 무관하게
거부합니다 — 그것이 서명이 존재하는 이유인 경우이기 때문입니다. `db build --seed`도 같은
검사를 하며, 건너뛸 방법은 없습니다.

서명에는 만료가 없으므로 `db update`는 태그를 앞으로만 따라갑니다(D169). 이미 설치된
데이터베이스보다 먼저 빌드된 아티팩트는 exit 2로 거부합니다. 뒤처진 미러와 오래된 아티팩트를
일부러 내주는 미러는 구별할 수 없기 때문입니다. 의도적으로 되돌리려면 `--allow-older`를 주거나
아티팩트를 다이제스트로 지목하세요(`--from <mirror>/assay-db@sha256:<digest>`).

**발행된 데이터베이스가 최신인가?** 발행 잡은 매일 밤 실행 뒤 [`status.json`](https://raw.githubusercontent.com/kun9497/assay/status/status.json)을
씁니다. 런 자신의 로그가 아니라 지금 태그에 걸린 것을 읽어서 씁니다:

- `lastSuccess.finishedAt`: 마지막으로 발행에 성공한 나이틀리. 나이틀리는 24시간마다 돌므로
  약 36시간보다 오래되면 경보하세요.
- `lastRun`: 결과와 무관하게 가장 최근 나이틀리.
- `published`: **마지막으로 읽었을 때**(`published.observedAt`) 태그가 내주던 것 — `digest`,
  `builtAt`, `dataAsOf`(`dataAsOfSource` 포함), `signed`/`signedBy`. 실시간 관측이 아니라
  마지막 관측입니다: 어떤 런이 태그나 그 서명을 읽지 못하면 이전 `published`를 이전
  `observedAt`과 함께 그대로 두고 `publishedError`를 기록합니다.
- `published.held`(`schemaVersion` 2): 그 아티팩트를 빌드할 때 피드를 찾지 못한 생태계 키와, 각 데이터가
  마지막으로 최신이던 날짜 `since`(D110). 성공한 런도 붙든 데이터를 발행할 수 있으므로 `lastSuccess`만으로는
  모든 키가 최신이라고 할 수 없습니다. 그 릴리스를 스캔한다면 이 목록에도 경보를 거세요. `[]`는 붙든 것이
  없다는 뜻이고 `null`은 말하지 않는 아티팩트입니다.
- `publishedError`: 이번 런이 태그를 읽지 못한 이유. 읽기가 실패하는 동안에만 있습니다.

`signed`를 믿기 전에 두 필드를, `publishedError`부터 함께 읽으세요:

| `publishedError` | `published` | 뜻 |
|---|---|---|
| 없음 | 있음, `observedAt` ≈ `generatedAt` | 현재 관측. `signed: true`면 `db update`가 이 digest를 설치하고, `signed: false`면 발행자가 서명할 때까지 모든 `db update`가 거부됩니다. |
| 있음 | 있음, `observedAt`이 `generatedAt`보다 오래됨 | 이전 관측. 그 사이 태그가 서명 없는 digest나 다른 digest로 옮겨 갔을 수 있습니다: 현재 서명 상태를 보고하지 말고 "`observedAt` 이후 알 수 없음"으로 보고하며, 길어지면 경보하세요. |
| 있음 | 없음 | 관측 없음. 태그에 대해 알려진 것이 없습니다. |

```sh
curl -sSfL https://raw.githubusercontent.com/kun9497/assay/status/status.json | jq -r '
  if .publishedError then
    if .published then "unknown since \(.published.observedAt) (last seen signed=\(.published.signed)): \(.publishedError)"
    else "never observed: \(.publishedError)" end
  elif .published.signed then "signed \(.published.digest) at \(.published.observedAt)"
  else "UNSIGNED \(.published.digest) at \(.published.observedAt): db update refuses it" end'
```

```sh
curl -sSfL https://raw.githubusercontent.com/kun9497/assay/status/status.json |
  jq -r '.published.held[]? | "\(.key) held since \(.since)"'
```

실패한 운영 워크플로는 복구될 때까지 이 저장소에 고정 이슈 하나를 열어 둡니다. 두 번째 이슈는 나이틀리의
결과와 무관하게, 발행된 키를 붙들고 있는 동안 열려 있습니다.

`db update`는 중간에 끊긴 레이어 다운로드를 총 세 번까지 다시 시도합니다(D140). 요청 단위
실패(5xx, 429, 응답 전에 끊긴 연결)는 원래 재시도됐습니다. 모든 스캔은 데이터베이스가 빌드된 지 7일이
넘으면 stderr 에 경고를 냅니다(D139). 게이트가 아니라 알림이라 exit 코드와 stdout 은 그대로이고,
오래된 데이터로 스캔을 실패시키려면 여전히 `--db-max-age`를 쓰세요.

데이터베이스는 스캔과 직교합니다: 잡마다 한 번 갱신(또는 캐시)하면, 이후 모든 `assay
scan`은 읽기만 합니다. SBOM이나 로컬 tarball 스캔은 네트워크 호출을 전혀 하지 않습니다.

## 직접 만들지 않은 타깃에 assay 운영하기

운영자가 직접 만들지 않은 이미지나 SBOM을 스캔하는 서비스나 공용 러너를 위한 절입니다 — 2026-11-04
QA가 이름 붙인 경계입니다. 아래 모든 것은 JSON 보고서나 `assay db status --output json`에서 읽을 수
있고, stderr가 필요한 것은 없습니다.

- **ignore 파일은 고르고, 발견하게 두지 마세요.** 모든 스캔을 `--config none`으로, 또는 운영자가
  소유한 파일을 가리키는 `--config <path>`로 돌리세요. `--config`가 없으면 스캔은 작업 디렉터리의
  `.assay.yaml`을 적용하므로(그 디렉터리만, 상위는 아님) 체크아웃이 자기 finding을 스스로 waive할 수
  있습니다. provenance가 어느 쪽이었는지 기록합니다: `provenance.waivers.ignoreFile.path`가
  `"none"`이거나, `discovered: false`와 함께 그 경로입니다.
- **빈 인벤토리는 직접 거부하거나 표시하세요.** `summary.components == 0`은 설계상 exit 0입니다 —
  `--fail-on*` 게이트가 없는 스캔이 그렇듯이. "읽은 것이 없음"을 "찾은 것이 없음"으로 읽어서는 안 되는
  파이프라인은 `summary.components`를 읽고 스스로 결정합니다. assay가 대신 결정하지 않습니다.
- **`eol`이 없으면 "EOL 미상"으로 보여 주세요.** 릴리스를 맞출 수 없을 때 — 배포판 식별 없음, 모르는
  릴리스, end-of-life 행 없음 — 또는 데이터베이스에 end-of-life 데이터가 전혀 없을 때(`assay db status
  --output json`의 `eol.releases`가 0; 이 경우만 `db update`로 해결됩니다) 그 키는 생략됩니다. 이유는
  stderr에만, 그것도 `--fail-on-eol`을 줬을
  때만 나옵니다. `distro.recognized`가 릴리스를 알아봤는지는 말해 줍니다. `eol`이 있으면 `eolFrom`,
  `eolLabel`, `eoesFrom`, `eoesLabel`을 그대로 보여 주세요.
- **동결된 키는 동결된 것으로 보여 주세요.** `coverage[]`는 인벤토리가 가진 ecosystem 키마다 한
  레코드를 두고 `state`, `provider`, `dataAsOf`(그 provider의 그 키 데이터가 최신이었던 때; 통째로
  동결된 키는 동결 날짜), 동결된 키에는 `frozenSince`를 싣습니다. `summary.frozenKeys`가 그 수를 세고,
  그런 키의 모든 finding에 `frozenSince`가 붙습니다. 동결된 키의 데이터는 그 날짜 무렵에 멈췄고 그 뒤
  업스트림이 게시한 수정은 빠져 있을 수 있습니다 — 표의 각주가 그러듯 날짜 옆에 그렇게 적으세요. JSON
  문서는 날짜만 싣습니다. 동결 집합은 `db update`마다 한 번
  `assay db status --output json`(`providers[].frozen[]`)에서 읽을 수 있습니다.
- **나이 정책을 명시하고, 그것이 무엇을 거부하는지 아세요.** `--db-max-age`는 키별로 판단합니다: live
  키는 provider의 그 키 데이터가 최신이었던 때로, 동결된 키는 동결 시점으로(D113). 2026-11-09
  아티팩트에서 `--db-max-age=168h`는 모든 Debian 11 이미지(2026-08-19부터 동결)와 모든 Ubuntu 25.10
  이미지(2026-10-01부터 동결)를 거부합니다 — 두 날짜 모두 그 발행의 D110 로그 줄에서 — 거부 메시지는
  키를 이름으로 대고 `db update`가 도움이 되지 않는다고 말하며, 업스트림이 멈추는 어떤 키든 같은 식으로
  거부하게 됩니다. 그 아티팩트는 키별 날짜 이전에 빌드된 것이기도 해서, 모든 Amazon Linux 2와 Amazon
  Linux 2023 이미지를 provider의 2025-03-06(조용한 AL2 extras 토픽 하나, `ansible2`)으로 live 키
  거부 메시지 — provider를 이름으로 대고 `db update`를 돌리라고 함 — 로 거부합니다. 그 조언은 키별 날짜로
  빌드된 첫 아티팩트부터, 그것도 AL2023의 kernel-livepatch 채널이 게시한 주에만 참이 됩니다(core,
  nvidia와 함께 릴리스를 찍으며, 2026-11-09 측정 시 2026-09-30이라 livepatch가 조용한 주에는 168h
  게이트가 AL2023을 여전히 거부합니다). 그러므로 지원 종료 이미지를 스캔하는 서비스는 동결 데이터에
  대해 받아들이는 나이를 넘기거나, `--db-max-age`를 주지 않고 스캔 뒤 키마다 `coverage[].frozenSince`가
  있으면 그것으로, 없으면 `coverage[].dataAsOf`로 — 게이트 자신의 규칙 — 판단하면서 D139의 7일 경고(와
  `provenance.database.builtAt`)를 신선도 경보로 삼습니다. 등급 신선도를 약속한다면
  `--db-max-rating-age`도 넘기세요. `provenance.policy`가 두 게이트를 Go duration 표기로
  기록합니다(`--db-max-age=168h`는 `dbMaxAge: "168h0m0s"`, 설정하지 않은 게이트는 `null`).

2026-11-09 이전에는 나이 게이트와 `coverage[].dataAsOf`가 provider당 날짜 하나를 읽었습니다. 아카이브를
여러 개 받는 provider — OSV는 배포판 계열마다 하나, Amazon은 릴리스마다 하나 — 에서는 그것이 가장
오래된 아카이브의 날짜였으므로, 모든 Amazon Linux 2023 스캔이 조용한 Amazon Linux 2 extras 토픽
하나(2025-03-06) 때문에 `--db-max-age`에 거부됐고, Debian 11의 동결은 Debian이 아니라 CleanStart
아카이브의 날짜로 찍혔습니다. 그 이전에 빌드된 데이터베이스는 키별 날짜가 없어 다음 `db update`까지는
이전처럼 읽힙니다.

자기가 만들지 않은 타깃 — 다른 사람의 이미지, 체크아웃, SBOM — 에 `assay scan`을 돌리는
서비스는 [docs/operating-envelope.ko.md](operating-envelope.ko.md)를 읽으세요: assay 가 스스로
한정하는 것, 레지스트리 라이브러리가 한정하는 것, 배포 측이 제공해야 하는 것(egress, 자격 증명,
프로세스 한도, kill 처리).

## 받아들인 finding waive하기

어떤 finding은 진짜이지만 당신의 프로젝트와는 무관합니다 — CVE가 쓰지 않는
코드 경로에 있거나, 완화 조치를 했거나, 위험을 감수하기로 했을 수 있습니다.
그런 것들은 저장소의 `.assay.yaml`에 넣으세요(`--config <path>`로 다른 파일을
지정할 수 있습니다):

```yaml
ignore:
  - vulnerability: CVE-2024-58251   # CVE나 advisory id (alias도 셈)
    package: busybox                # 선택: 이 패키지에만 적용
    reason: not reachable in our build path   # 필수 — 이유 없는 waiver는 거부됨
    expires: 2026-12-31             # 선택: 이 날짜(UTC 기준 하루) 이후로는 규칙이 waive를 멈추고 경고함
```

`--config` 가 없으면 이 파일은 타깃이 아니라 **스캔을 실행한 작업 디렉터리**에서 찾아
있으면 적용합니다. 그 디렉터리가 당신 것이 아닐 때(공유 러너에 넘겨진 checkout, 받은 것을
스캔하는 서비스)는 `--config none` 을 주세요: ignore 파일을 적용하지도 찾지도 않으며,
보고서의 provenance 에는 `ignoreFile.path: "none"` 이 기록됩니다. 빈 값(`--config=`)은
"찾아라" 로 읽히지 않고 거부됩니다.

규칙은 이름 붙인 필드 '전부'가 매칭될 때만 finding을 waive합니다(`reason`은
필수입니다; 매칭 필드가 없는 규칙은 모든 것을 waive하게 되므로 거부됩니다).
`package:`만 적거나 `expires: ""`처럼 값 없이 적은 필드는 exit 2로 거부됩니다. 그 조건
없이 쓰려는 규칙이면 줄을 빼세요. 템플릿으로 파일을 채운다면 설정되지 않은 변수가 여기서
걸립니다.
waive된 finding은 **보여지지, 결코 숨겨지지 않습니다**: 리포트가 그것들을
세고("N suppressed"), 각각을 이유와 함께 이름 붙이며, `--fail-on`을 걸지
않습니다 — 하지만 출력에는 남습니다. 만료된 규칙은 waive를 멈추고 경고하므로,
waiver는 눈에 띄지 않게 자신의 정당화보다 오래 살 수 없습니다.

waiver가 무엇을, 어디서 바꾸는지:

- **CI 판정.** waive된 finding은 `--fail-on*`을 걸지 않으므로 그것만으로 잡을 실패시키지
  않습니다. 종료 코드는 활성 finding만으로 정해집니다.
- **SARIF 파일.** waive된 finding도 결과로 남습니다. 심각도에 따른 `level`(High면
  `error`)을 유지하고, 표준 SARIF `suppressions` 항목 — `kind: external`, waiver의 사유를
  담은 `justification` — 이 붙습니다. 파일에서 지워지는 것은 없습니다.
- **GitHub 경고 상태.** 업로드한 파일을 보고 GitHub가 정하는 것이지 assay가 정하는 것이
  아닙니다. GitHub는 code scanning이 `suppressions`가 붙은 결과의 경고를 dismissed로
  처리한다고 문서화하지 않았고, GitHub가 작성한 CodeQL 매뉴얼([deviation
  records](https://github.com/github/codeql-coding-standards/blob/main/docs/user_manual.md#deviation-records))은
  code scanning이 이 속성을 지원하지 않아 경고가 표시된다고 명시합니다. 자신의 저장소에서
  업로드한 결과의 경고 상태를 확인하기 전에는 waive된 finding이 **열린** 경고로 보인다고
  예상하세요. assay의 테스트는 SARIF 파일만 확인하며 Security 탭은 확인하지 않습니다.

waive된 finding을 Security 탭에서 빼려면 GitHub에서 직접 그 경고를 dismiss하거나, 그것들을
뺀 사본을 업로드하고 전체 파일은 기록으로 보관하세요:

```sh
jq 'del(.runs[].results[] | select((.suppressions // []) | length > 0))' assay.sarif > assay-active.sarif
```

finding 하나가 여러 CVE를 대표할 수 있습니다: Amazon, Oracle, Rocky, AlmaLinux, Fedora의
errata는 CVE 여러 개를 한꺼번에 고치며 errata의 id로 한 번 보고됩니다. 그중 CVE '하나'를
지목한 waiver는 — `.assay.yaml`이든 VEX 문서든 — 그 CVE만 waive합니다(D171). finding은 계속
보고되고 게이트에도 걸리며, waive된 CVE가 옆에 표시됩니다(JSON의 `waived`). 묶인 CVE가 모두
waive되면 그때 억제됩니다. 업데이트 전체를 규칙 하나로 waive하려면 errata id를 지목하세요.
마찬가지로 Go 보고서 하나가 다루는 GitHub advisory 둘은 finding 하나로 보이며, 그중 하나를
지목한 waiver는 그것만 waive합니다. 두 id를 모두 적으세요.

waiver가 당신이 아니라 소프트웨어의 '생산자'로부터 온 것이라면, 그것을
받아 적는 대신 그들의 OpenVEX 문서를 넘기세요: `--vex <path>`(반복 가능)가
그 문서의 `not_affected`와 `fixed` statement를 같은 방식으로 적용합니다 —
억제된 finding은 세어지고, statement 자신의 justification과 author를
이유로 삼아 표시되며, 이유가 없는 statement는 받아들여지는 대신 경고와
함께 건너뛰어집니다. `affected`와 `under_investigation` statement는
결코 아무것도 억제하지 않으며, 더 새로운 것은 앞선 waiver를 거둡니다. 해시, 버전,
플랫폼, 이미지가 손상됐거나 스스로 모순되는 statement는 경고와 함께 아무것도
waive하지 않습니다(D104).

```sh
assay scan registry.example.com/team/my-image:1.2.3 --vex vendor.openvex.json --fail-on high
```

이미지를 태그로 지목하는 statement에는 이것과 같은 레지스트리 참조가 필요하고, 레지스트리
다이제스트를 지목하는 statement에는 레지스트리의 manifest를 유지하는 대상이 필요합니다.
`docker-archive:` 대상은 어느 쪽과도 맞지 않습니다. 패키지를 지목하는 statement나, assay가 그
아카이브에 대해 출력하는 다이제스트를 지목하는 statement는 거기에 적용됩니다.

## 결과 확인

`pipefail`이 꺼진 셸에서 `assay scan … --output json | jq …`의 종료 코드는 `jq`가 결정하므로
스캔이 실패해도 잡이 통과할 수 있습니다. 판정 스텝에서는 스캔 출력을 `assay.json`으로 리디렉션하세요.
보고서가 생성됐다면 별도 스텝에서 `jq '.summary' assay.json`으로 요약을 읽을 수 있습니다.

SARIF를 업로드한 뒤 GitHub의 **Security → Code scanning** 경보 목록에서 스캔한 브랜치를 선택하세요.
경보는 이미지 내부의 패키지 DB를 가리킬 수 있습니다. PR에 인라인 주석이 표시되려면 보고된 줄이
해당 PR의 변경 내역에 포함돼야 합니다. [GitHub의 SARIF 지원 문서](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support)

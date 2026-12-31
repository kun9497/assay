# 미룬 결정들

여기 있는 것은 전부 **검토한 뒤 의도적으로 미룬 것**입니다. 빠뜨린 것은 하나도 없습니다.
각 항목은 왜 미뤘는지, 무엇이 재검토를 촉발해야 하는지, 나중에 착수할 때 싸게 끝나도록 미리 해둔
사전 작업이 무엇인지를 기록합니다.

*[English](deferred-decisions.md) · 한국어*

[설계 문서](DESIGN.ko.md)의 아키텍처 절과 함께 읽으십시오.

---

## 미룬 작업

### Go-생태계 레코드가 없는 Go CVE — 명시한 한계, 그리고 측정하고 만들지 않은 좁은 출처

**한계.** assay는 Go 모듈의 취약점을 그 모듈에 대한 GO-* 레코드나 Go 생태계 GHSA 레코드(OSV의 `Go`
생태계)가 있을 때만 보고합니다. CNA가 모듈을 지목했지만 두 데이터베이스가 모두 등록하지 않은 CVE는
보고하지 않습니다. 2026-12-10에 기록했습니다.

**사례.** `hashicorp/vault:2.2.2`는 `github.com/apache/thrift` v0.24.0을 링크합니다. Apache가
2026-10-02에 게시한 CVE 다섯 건(CVE-2026-63772, CVE-2026-66055, CVE-2026-82458, CVE-2026-83663,
CVE-2026-94637)이 0.25.0 미만에 영향을 줍니다. 세 건은 Go 라이브러리만의 결함이고, 수정은 두 태그
사이의 `lib/go/thrift`에서 확인할 수 있습니다. Grype는 다섯 건을 모두 보고하고, assay와 Trivy는 하나도
보고하지 않습니다. GO 레코드는 없고, 다섯 GHSA 레코드는 `unreviewed`이며 패키지가 없어서 OSV는 Go
생태계에 아무것도 제공하지 않습니다. NVD에도 이 건들의 CPE 구성이 없습니다. Grype는 Anchore가 직접
큐레이션한 데이터(`anchore/cve-data-enrichment`)로 이 건들에 도달하며, 이 데이터는 CNA의 `pkg:golang`
항목을 그대로 복사합니다. 이 사례를 "Grype의 NVD/CPE matcher"로 읽은 앞선 해석은 틀렸습니다.

**규모, 측정.** Anchore가 `go-module`로 분류한 CVE 2,391건 중 557건에는 OSV에 살아 있는 Go 생태계
레코드가 없고, 그중 519건이 2026년 것입니다. 이것은 Grype와의 거리가 아닙니다. Grype의 데이터베이스는
557건 중 12건을 Go 모듈 행으로 갖고 있고(thrift 5, consul-template 3, go-getter 2, consul-k8s 1,
anchorectl 1), 나머지 545건은 CPE로만 매칭하는데 Grype는 기본값에서 Go 모듈에 CPE를 적용하지
않습니다. 따라서 이 부류에서 assay는 Trivy와 같은 수준이고 Grype보다 12건 뒤처지며, 545건은 세 도구
모두 기본값에서 놓칩니다.

**상류에 요청하는 일은 다른 사람이 시도했고, 통하지 않았습니다.** 다섯 GHSA 레코드 각각에 Go 패키지를
추가하는 풀 리퀘스트(github/advisory-database #10156, #10159, #10164, #10165, #10167)가 2026-10-04에
열렸고, 44일 동안 관리자의 코멘트 없이 2026-11-17에 작성자가 병합하지 않고 닫았습니다. golang/vulndb의
워커는 CVE를 참조 URL로 매칭하고 `packageURL`을 읽지 않으며, 이미 Go 생태계를 가진 GHSA 레코드만
읽으므로 이 건들을 보지 못했습니다. 남은 경로는 golang/vulndb에 직접 요청하는 것입니다. 비슷한 요청은
5일에서 130일(중앙값 26일)이 걸렸고, thrift는 거기서 "possibly not Go" 이력이 있습니다. 이 프로젝트는
요청을 올리지 않았으며, 2026-12-10 소유자의 결정입니다.

**좁은 출처를 측정했고, 기준을 통과하지 못했습니다.** 제안은 CVE 레코드에서 CNA가 쓴 `pkg:golang`
항목을 읽고, 경로가 Go 프록시의 모듈과 정확히 일치하고, 모든 범위가 태그로 존재하는 배타적 상한을
가지며, Go 레코드가 없는 CVE만 받아들이는 것이었습니다. 557건 중 149건이 통과합니다(thrift 5,
VulnCheck 144, 모듈 29개). `pkg:golang`은 실제로는 한 CNA의 필드입니다(thrift를 뺀 384건 모두
VulnCheck의 것). 무엇이든 만들기 전에 기준 두 가지를 정했습니다.

| 기준 | 결과 |
|---|---|
| 받아들인 VulnCheck 범위 24개를 각 프로젝트의 소스로 판정하고, "틀림"은 각각 독립적으로 재확인. 3개가 틀리면 실패 | 15개 맞음, **9개 틀림**, 모두 하한 |
| 149건만 담은 데이터베이스로 실제 matcher를 대상 101개에 적용 | 수정 릴리스에서 오탐 15건, 모두 pseudo-version이 찍힌 메인 모듈. "pseudo-version 메인 모듈은 판정하지 않음"을 적용하면 0건이지만 진짜 finding 8건도 함께 사라짐 |

틀린 아홉 개는 다음과 같습니다. 다섯 개는 범위가 0에서 시작하지만 결함 있는 코드는 나중에 들어왔고
(filebrowser의 TUS 엔드포인트는 v2.24.0부터 있는데 범위에는 그 이전 버전 59개가 들어 있음. kyverno,
coder), 이것들은 오탐입니다. 네 개는 영향받는 버전을 빠뜨리며(WeKnora v0.3.2부터 v0.5.1까지, traefik과
openbao의 사전 릴리스), 독자가 "판정했고 깨끗함"으로 읽을 미탐입니다. 모든 상한은 맞았습니다. 그 밖에
영향받는 릴리스 26개 중 12개는 메인 모듈이 `(devel)`이거나 없어서 아무것도 만들어 내지 못했고,
애플리케이션의 CVE가 그것을 라이브러리로 링크하는 모든 프로그램에 붙었습니다(coder는 hugo를 링크해서
자신의 수정 릴리스에서 hugo CVE 12건을 받음). 영향받는 이미지로 고르지 않은 29개 이미지에서 이 출처는
finding 11건을 더했고, 그중 열 건은 vault 태그 두 개의 thrift 다섯 건입니다.

**thrift 다섯 건만 하지 않는 이유.** CNA 자신의 프로젝트 항목만 받아들이는 출처(Apache가 Apache
Thrift에 대해 쓴 것)는 확인한 모든 검사를 통과했고, 다섯 건입니다. 만들지 않았습니다. 상류 등록으로도
닫힐 레코드 다섯 건을 위해 provider, CVE 목록의 야간 다운로드, 프록시 조회를 들일 이유가 없습니다.

**다시 볼 때.** GitHub가 여러 언어 프로젝트의 Go 권고를 Maven 권고만큼의 속도로 검토하게 되거나(중앙값
38.5일 대비 1.1~1.4일), Go 데이터베이스의 워커가 `packageURL`을 읽기 시작하거나, 스캐너 벤더 한
곳의 것이 아닌 큐레이션된 Go 모듈 매핑이 생길 때입니다. 그때까지 한계는 이 항목입니다.

### GHSA의 Go 범위를 Go 데이터베이스의 모듈 버전으로 읽기 — **측정 후 철회**

2026-12-10에 D182로 시도했고(PR #463, 병합하지 않고 닫음), 같은 날 측정 결과를 보고 되돌렸습니다.
새 정보 없이 다시 시도하지 않도록 기록합니다.

**사례.** `grafana/grafana:13.4.0`에는 `github.com/grafana/tempo`가
`v1.5.1-0.20260910130453-bcfe9f230c1d`로 들어 있고, assay는 여기에 CVE-2026-21728과 CVE-2026-28377을
둘 다 high로 보고합니다. Tempo는 v1.5인 모듈에서 2.10으로 출시됩니다. GHSA 레코드는 `[1.3.0, 2.8.4)`와
`[0, 2.10.3)`을 적는데, 이는 제품의 버전이고 v1 모듈 빌드를 모두 포함합니다. 같은 CVE에 대한 Go
데이터베이스의 레코드는 그 구간들을 `ecosystem_specific.custom_ranges`에 두고, 각 수정을 모듈
pseudo-version으로 다시 적습니다. 설치된 빌드는 그 수정을 지났습니다. Trivy와 Grype는 둘 다 이 두
건을 보고하지 않습니다. 이 두 건은 오탐이고, 지금도 보고됩니다.

**만든 것.** 다른 레코드의 구간이 Go 레코드의 `custom_ranges` 구간 중 하나가 끝나는 곳에서 끝나면,
Go 레코드의 모듈 범위가 모두 닫혀 있을 때 그 모듈 범위로 판정했습니다. tempo 두 건은 사라졌습니다.
변이 19개가 모두 잡혔고 단위 테스트에는 문제가 없었습니다.

**철회한 이유.** 이 규칙은 `custom_ranges`를 "제품 버전"으로 읽었습니다. 이 필드의 뜻은 "모듈 프록시가
모르는 버전"이고, 여기에는 모듈 자신의 버전 줄에 있으면서 끝 버전만 프록시가 제공하지 않는 구간도
들어갑니다. 공개되지 않은 패치 태그, `+incompatible` 없이 적힌 pseudo-version, `/vN` 경로 이전에
끊긴 릴리스 라인이 그런 경우입니다. 이때 Go 레코드의 모듈 범위는 그 구간에 대해 아무 말도 하지
않는데, 규칙은 그 구간을 모듈 범위로 바꿔 버렸고, 영향받는 버전이 어느 레코드에도 걸리지 않게
되었습니다. 실제 코퍼스에 돌린 결과입니다(2026-12-10의 OSV `Go/all.zip`: `custom_ranges`가 있는 모듈
166개, 탐침 버전 17,872개, 변환이 일어나는 쌍 87개).

| | |
|---|---|
| finding을 잃는 (모듈, 취약점) 그룹 | 56개, 모듈 21개 |
| ...모듈 수정을 지난 버전이나 프록시가 제공할 수 없는 버전만 잃음 (의도한 것) | 37 |
| ...그 모듈의 버전이 아닌 문자열만 잃음 | 2 |
| ...프록시가 제공하는, 영향받는 버전을 잃음 (조용한 미탐) | **17** |
| finding이 아니던 것이 finding이 된 경우 | 0 |

17개는 다음과 같습니다. `go.etcd.io/etcd/v3` 3.4.x (CVE-2026-33343, CVE-2026-33413, 검토된 Go 레코드),
`github.com/fleetdm/fleet/v4` 4.73.3과 4.43.4 (검토됨), `github.com/mattermost/mattermost-server`
4.0.0과 2017년 CVE 8건, `github.com/mattermost/mattermost` 10.11.5, `go.temporal.io/server`
1.29.0-135.0, `github.com/grafana/grafana` 6.1.6 (CVE-2025-1088), `github.com/zitadel/zitadel` 1.83.4
(CVE-2024-28855). 이들에 대해서는 건너뜀도, 제외 표시도 남지 않았습니다. 같은 종류의 누락이 하나 더
있습니다. SBOM이 메인 모듈을 제품 버전으로 적으면(릴리스 태그를 읽는 생성기가 쓰는
`github.com/grafana/tempo` v2.8.3) GHSA 범위가 옳게 내던 finding을 잃었습니다.

**더 좁은 형태도 같은 사례로 확인했습니다.** "설치된 버전이 pseudo-version일 때만"은 etcd의 2020년
pseudo-version을 여전히 놓칩니다. "설치된 버전이 Go 레코드의 마지막 모듈 수정을 지났을 때만"은
grafana 6.1.6과 zitadel 1.83.4를 여전히 놓칩니다. 레코드는 어느 `custom_ranges` 구간이 제품의 것이고
어느 것이 모듈 자신의 것인지 말하지 않으므로, 레코드만 보는 규칙으로는 둘을 구분할 수 없습니다.

**그대로 두는 것.** 매처는 레코드를 하나씩 판정하고, 어느 한 레코드의 범위에 들면 보고합니다. tempo 두
건에 대해서는 사용자가 면제할 수 있는 오탐 두 개이고(`.assay.yaml`, 이유는 Go 레코드의 수정 버전), 17개
그룹에 대해서는 그것이 finding입니다. 함께 측정하고 건드리지 않은 것도 있습니다. 같은 모듈을 가리키는
(GO, GHSA) 쌍 5,145개 중 1,557개가 범위가 다르고, 그중 1,333개는 Go 범위가 더 넓어서 합집합이면 어느
쪽이든 보고됩니다. "검토된 Go 레코드가 모듈의 범위를 결정한다"는 규칙은 검토된 쌍 78개의 판정을 바꾸고,
GHSA 레코드에는 있고 더 오래된 Go 레코드에는 없는 구간을 버립니다(cometbft `[0.34.28, 0.34.29)`,
docker/docker `[0, 23.0.11)`).

**다시 볼 때.** Go 데이터베이스가 `custom_ranges` 구간이 제품 버전임을 별도 필드로 표시하거나, 모듈의
제품 버전을 모듈 버전으로 대응시키는 출처가 생길 때입니다. 그때까지는 누락보다 finding이 쌉니다.

### Go main 모듈의 버전을 링커 플래그에서 읽기 — **측정 후 보류, 만들지 않음**

D183은 main 모듈이 `(devel)`이라고 하는, OS 패키지가 소유하지 않은 Go 바이너리를 `unversioned`로
이름 붙이고, Trivy처럼 빌드가 기록한 `-ldflags -X ...=` 설정에서 버전을 읽을지는 열어 두었습니다.
2026-12-11에 측정했고, 지금은 읽지 않는 것이 답입니다.

**측정.** 공개 이미지 40개의 `linux/amd64` Go ELF 실행 파일입니다(참조 44개를 시도했고, minio
3개와 OpenTelemetry collector 1개는 받지 못했습니다). 실행 비트가 있는 4 KiB에서 600 MiB 사이의
일반 파일 가운데 `debug/buildinfo`가 빌드 정보를 파싱하는 것을 읽었습니다. 단순한 규칙과 함께
Trivy v0.74.0 자체의 파서를 링크해 나란히 돌렸습니다. 규칙은 마지막 요소가 `version` 또는
`ver`인 `-X` 키이며, 값이 버전 모양인 것입니다.

| | 바이너리 |
|---|---|
| 읽은 Go 바이너리 | 82 |
| main 모듈 버전이 `(devel)` | 43 |
| 그중 `-ldflags`가 기록됨 | 23 |
| 그중 단순 규칙이 정확히 하나의 버전을 이름 붙임 | 16 |
| 그중 그 버전이 제품의 릴리스 버전임 | 16 |
| `-ldflags`가 기록되지 않은 `(devel)` (20개 모두 `-trimpath` 빌드) | 20 |

Trivy의 파서는 같은 16개에 대해 플래그에서 버전을 이름 붙이며, 43개 중 18개에 대해 모두 이름을
붙입니다. 따라서 이 규칙이 닿는 것은 표본의 `(devel)` 바이너리의 37%이고, 링커 플래그를 아예
기록하지 않는 `-trimpath` 빌드는 구조상 닿지 않습니다. 43개 중 어느 것을 OS 패키지가 소유하는지,
따라서 `unversioned`가 어느 것을 나열할지는 확인하지 않았습니다.

**16개 중 16개가 정밀도가 아닌 이유.** 16개의 값은 맞는 제품 버전입니다. matcher가 묻는 것은 다른
질문, 곧 그 문자열이 advisory가 가리키는 Go 모듈의 버전인가입니다. 16개 모듈이 각각 그 버전으로
태그되어 있는지는 확인하지 않았고, 표본에는 둘이 갈라지는 경우가 세 가지 있습니다.

- **제품의 버전은 모듈의 버전이 아닙니다.** prometheus 3.5.0은 v0.305.0으로 태그된 모듈에서
  릴리스됩니다(그 태그의 커밋이 바이너리의 `vcs.revision`입니다). 여기서 이것의 main 버전은
  pseudo-version이라 43개 밖에 있고, `(devel)`만 채우는 규칙은 이것을 건드리지 않습니다. 거기서도
  플래그를 읽는 Trivy는 3.5.0으로 보고합니다. 모듈 버전으로 쓰인 범위는 어떤 v0.3xx에서 수정되고
  그 버전은 모두 3.5.0보다 아래이므로, 3.5.0으로 읽힌 빌드는 모든 수정을 지난 것이 되어 finding이
  조용한 누락으로 바뀝니다. 이것은 D182를 철회하게 한 제품 버전 문제를 반대편에서 본
  것입니다(위의 항목).
- **하나의 플래그 문자열에 여러 구성요소의 버전이 들어 있습니다.** k3s는 하나의 `-ldflags`에
  `Version` 키 여섯 개(k3s, cri-tools, containerd, flannel 플러그인, kube-router, cri-dockerd)를
  기록하고, 세 바이너리 모두 같은 문자열을 가집니다. 키 이름으로 고르면 바이너리가 다른 구성요소의
  버전을 받고, main 모듈의 경로로 고르면 세 개 중 둘에는 맞지만 main 모듈을 밝히지 않는 셋째에는
  근거가 없습니다.
- **포크의 접미사는 pre-release로 정렬됩니다.** `v2.0.5-k3s1`은 semver에서 2.0.5보다 앞이므로,
  2.0.5에서 수정된 레코드는 수정이 들어간 빌드에 대해서도 보고합니다.

또한 이 표본은 버전을 의도적으로 새기는, 운영이 잘 되는 프로젝트들입니다. 손으로 빌드한
바이너리에 대해서는 아무것도 말해 주지 않으며, Go 취약점 데이터베이스가 이 모듈들을 각각 어떻게
키로 쓰는지는 확인하지 않았습니다.

**남기는 것.** 바이너리는 `unversioned` 아래에 이름이 나열되고 `targetIncomplete` 하나로 셉니다.
그 의존성은 전과 같이 대조합니다. 사용자가 조치할 수 있는 진술(빌드 때 버전을 새기거나 프로젝트의
`go.mod`를 스캔)이며, 플래그에서 가져온 버전은 아무도 확인하지 않은 등식에 기대는 판정이고,
prometheus는 그 등식이 조용히 깨지는 것을 보여 줍니다.

**다시 볼 때.** 제품의 버전을 모듈의 버전으로 대응시키는 출처가 생길 때(위 항목과 같은 조건)이거나,
main 모듈이 제품 버전으로 태그된 바이너리를 가진 사용자가 요청할 때입니다. 그 경우 좁은 형태는
main 모듈 자신의 경로 아래 키로 한정하고, 후보가 둘 이상이거나 접미사가 붙은 값은 거부하는
규칙이며, 여기서는 43개 중 9개를 이름 붙였을 것입니다. 기반: Go 바이너리 카탈로거는 이미 빌드
설정을 파싱하며, 거기서 `GOOS`와 `GOARCH`를 읽습니다(D181).

### 카탈로거가 건너뛴 구성요소별 SARIF 결과

D158 은 카탈로거 카운터마다 `assay/not-evaluated` 집계 결과 하나를 SARIF 에 넣습니다("3 package(s) with no
version to compare"). 구성요소의 이름은 적지 않습니다. 건너뛴 구성요소마다 이름, 경로, 이유를 담은 결과를
내려면 모든 카탈로거가 건너뛴 것을 세기만 하지 말고 기록해야 합니다. 약 스무 개의 카탈로거와 `cyclonedx.Stats`
필드가 바뀌고, JSON 보고서에도 그 목록을 싣는다면 스키마 증가가 필요합니다.

**다시 볼 조건:** 사용자가 어느 구성요소가 건너뛰어졌는지 묻거나, 어떤 카탈로거가 다른 이유로 이미 그
정체를 기록하게 될 때.

### ~~D136 이전에 철회된 NVD rating 이 아직 게시된 아티팩트에 있다 — 정합성 복구 빌드 한 번~~ — 2026-10-27 해결

**2026-10-27 해결.** 정합성 복구 빌드를 `db-backfill.yml`(`since_days=120`, `until_days=0`), 실행
40448217168 로 돌렸다. NVD 가 그 창에서 점수 없이 돌려준 CVE 는 11,050 개였고, 저장된 rating
**90 개**가 철회되었다(`NVD: 90 stored rating(s) withdrawn on the source's word (D136)`). `db push` 는
정확히 그만큼의 감소를 받아들였고, 아티팩트(`sha256:b0920583c562…`)는 서명된 뒤 `9b71ca8e11cf3bcf` 로
자체 검증되었다. rating 은 이제 NVD 391,806, EPSS 395,492, KEV 1,758 이다. 아래 항목은 왜 이 빌드가
필요했는지의 기록으로 남긴다.

**시기: 누군가 지켜볼 수 있는 다음 빌드.** D136(2026-10-22)은 NVD 가 점수 없이 돌려주는 CVE 가 자기
seed 된 rating 을 철회하게 했다. 그 *이전에* NVD 가 철회한 rating 에는 닿지 못한다: 나이틀리 창은 seed
의 체크포인트 이후 수정된 CVE 만 다시 요청하는데, 9월에 reject 된 CVE 는 다시 수정되지 않으므로 그
CVSS 9.8 은 누군가 NVD 에 물어볼 때까지 모든 아티팩트 아래 이월된다. 몇 건인지는 모른다 — 오프라인에서는
철회된 점수와 철회된 적 없는 점수를 구분할 수 없다 — 그리고 첫 측정은 그것을 고치는 바로 그 런이다.

**처방.** `NVD_SINCE_DAYS=120` — API 최대 창이고 seed 체인이 시작된 2026-08-14 보다 뒤로 닿는다 — 으로
빌드 한 번 하면 그 이후 수정된 모든 CVE 가 다시 돌아와 낡은 것이 철회된다. 실행 경로는 이미 있다:
`.github/workflows/db-backfill.yml`(`since_days=120`, `until_days=0`)이 정확히 그 변수로
`db build --seed <published> --ratings-only` 를 돌리고 같은 게이트를 거쳐 push 한다. 진행줄에
`N returned without a score (rating withdrawn)` 이 찍히고 빌드는 `NVD: N stored rating(s) withdrawn`
을 — 0 일 때도 — 찍으므로, 낡은 것을 하나도 못 찾은 런도 침묵이 아니라 측정이다; `db push` 는 정확히 그 수
(`RatingWithdrawals`)만큼의 감소를 허용하고 더 큰 감소는 거부하므로, 이 런이 잃어버린 seed 와 혼동될 수
없다. ratings-only 빌드(`--ratings-only`, D66)면 충분하다: advisory 는 어차피 seed 의 것이다. 비용: 키
없는 속도의 120일 NVD 창, 수십 분, D58 의 재시도 포함; 2026-10-22 재실행은 그렇게 `INTERNAL_ERROR`
페이지 다섯 개를 넘겼다.

**재검토 계기.** 그 런 자체이며, 두 번 필요할 것으로 보지 않는다. NVD 를 끄고 도는 나이틀리는 seed 의
체크포인트를 손대지 않고 이월하고, 다음에 NVD 를 켜면 resume 경로가 그 체크포인트 이후 전부를 ≤120일
창으로 이어 붙여 요청하므로(`ResumeFrom`; `resume_test.go` 가 250일 공백에 창 3개를 단언) 공백은 통째로
다시 요청되고 철회도 그때 적용된다. 코드가 닿지 못하는 것은 기록된 체크포인트가 실제로 가진 rating 보다
나중인 seed — D60 이 개수를 지키는 손으로 bootstrap 한 모양 — 뿐이고, 그 경우에만 이 런이 한 번 더
필요하다.

### ~~발행된 데이터베이스가 NVD 등급 352,000건을 잃었고 스스로 회복하지 않는다~~ — 2026-08-14 전량 복구 (D65, D66)

**종결.** 아티팩트가 `:v7`의 355,030건 대비 **357,678건**을 담고 있습니다 — 부분 복구가 아니라
회수 가능한 최대치입니다. 남은 `lastModified` 밴드를 피드 끝까지 걸어 17,476건을 더 가져왔는데
**단 한 건도 점수가 없었습니다**(NVD의 미분석 적체와 rejected 레코드). 복구는 우연한 51분짜리
전체-창 실행 한 번(D65/D48 상한 합성 — 운)과, 꼬리가 비었음을 입증한 의도적인 ratings-only 조각
일곱 번(각 ~2.5분)이었습니다. 커버리지 주장은 `modified 2023-08-30..now`이고, 밴드 측정이 그것이
피드 전체임을 보여줍니다. 원래 항목은 메커니즘 기록용으로 아래에 남깁니다.

**시점: 곧.** 불분명해서 미룬 것이 아닙니다. 해법이 알려진 열린 결함이고, 그 해법이 코드 변경이
아니라 운영 작업이라 다른 어디에도 흔적을 남기지 않기 때문에 여기 적습니다.

발행된 `:v8` 아티팩트는 NVD 등급 **3,081건**을 담고 있습니다. `:v7`은 **355,030건**이었습니다.
2026-08-13에 둘 다 내려받아 ratings 버킷을 세어 측정했습니다.

**어쩌다 이렇게 됐나.** D52가 스키마를 올렸고, 그래서 일일 작업이 씨앗으로 삼을 `:v8`이 없었기에
제가 `NVD_ENABLE` 없이 만든 로컬 빌드로 손수 부트스트랩했습니다. `refuseCoverageRegression`은
*같은 태그*의 아티팩트와 비교하는데 `:v8`은 아직 존재하지 않았고, 그래서 모든 검사가 건너뛰어졌습니다
— 손으로 만든 아티팩트에 뭔가 빠져 있을 확률이 가장 높은 바로 그 순간에. D60이 다음 번 스키마
상승에 대해 이 구멍을 막습니다. 새 스키마 태그로의 첫 push는 이제 이전 스키마의 태그와 비교합니다.

**왜 저절로 낫지 않나.** 일일 작업은 NVD를 *증분* 창으로 가져옵니다. API가 어떤 범위든 120일로
제한하고 2026-08-12 실행은 약 30일을 덮었으므로, 2023년에 마지막으로 수정된 CVE의 등급은 다시
요청되지 않습니다. 개수는 하루치 수정분만큼 하루에 늘고, 352,000건은 사라진 채로 남습니다.

**왜 필드 하나 빠진 것보다 나쁜가.** 등급이 사라진 발견은 심각도를 `unknown`으로 보고하고, D17은
`unknown`을 `low < medium < high < critical` 순서 **바깥**에 의도적으로 둡니다 — 그래서
`--fail-on critical`을 건드리지 않습니다. 빌드를 실패시켰어야 할 발견이 이제 통과하고, 그동안
리포트는 계속 정직합니다. 등급이 없다고 말하고, 그건 사실입니다. 예전엔 critical이었다는 사실을
말해주는 곳은 어디에도 없습니다. 이 프로젝트 전체가 피하려고 만들어진 조용한 누락의 방향이,
매처가 아니라 데이터베이스를 통해 도착한 것입니다.

**해법.** ~~무제한 NVD 동기화 한 번~~ — 재봤고, README의 부트스트랩 절이 이미 내린 결론대로
기각했습니다: 일곱 시간, 재개 지점 없음, 기록된 실패 네 번. D65가 이를 거꾸로 걷는 유한 조각들로
대체합니다(`NVD_UNTIL_DAYS`가 창의 늦은 끝을 닫고, 발행된 아티팩트가 조각 사이의 체크포인트이며,
조각이 이미 덮인 범위에 닿을 때만 커버리지가 확장됩니다). `docs/DESIGN.ko.md`의 "오래된 등급 백필"
절이 실행 절차입니다(2026-08-27에 README가 랜딩 페이지가 되기 전까지는 README에 있었습니다). 그다음 등급 수를 `:v7`의 355,030과 대조해 확인합니다.

**아래 항목을 막습니다.** *미평가 출처는 이견으로 치는가?* 는 NVD가 켜진 완전한 데이터베이스에
대고 잰 측정을 요구합니다. 오늘의 실행 — ubi9, 783건 중 9건 표시, 미평가 출처가 이견으로
쳐졌다는 이유만으로 표시된 건은 0건 — 은 이 3,081건에 대고 잰 것입니다. 그 숫자는 마커가
조용하다는 뜻이 아니라 NVD가 거의 없다는 뜻입니다.

### ~~pnpm 락파일 읽기 — 세 번째 의존성으로서의 YAML 파서~~ — D103에서 해소

**2026-08-28에 해소.** 두 번째 검토 트리거가 모두 발동했습니다: yaml.v3가 D102의 ignore
파일을 위해 직접 의존성이 되면서 한계비용이 정확히 이 항목이 예측한 대로 0이 됐고, trivy
비교(docs/comparison.md)는 이름으로 거부하던 두 락파일이 assay만 읽지 않는 유일한 두
락파일이라는 사실을 드러냈습니다. D103은 pnpm 5.4/6.0/9.0과 yarn berry를 한 슬라이스에서
읽으며, 실제 항목 약 11,000개에 대고 기계 검증한 규칙에서 출발했습니다 — 거짓 음성을 막는
다섯 가지 규칙과 일부러 베끼지 않은 syft의 동작 세 가지는 로드맵 항목을 보십시오. 아래
문단들은 이 유예가 당시 어떤 모습이었는지를 남긴 기록입니다.

`pnpm-lock.yaml`은 인식하고, 이름을 부르고, exit 2를 냈습니다(D61). 읽는 것은 질문 하나에 달려
미뤘습니다. 이 프로젝트가 세 번째 직접 의존성을 받을 것인가.

**이 항목은 처음 쓸 때 "과 uv"라고 했고, 그건 틀렸습니다.** 아래 항목을 보십시오 — `uv.lock`은
라이브러리가 필요 없고, 둘을 묶은 탓에 측정이 제약처럼 들렸습니다.

**왜 미뤘나.** YAML도 TOML도 표준 라이브러리에 없고, 이 저장소의 직접 의존성 두 개는 의도된
것입니다(저장소용 `bbolt`, 레지스트리·tarball·OCI 레이아웃 읽기용 `go-containerregistry`). pnpm의
형식은 진짜 YAML입니다 — 앵커, 중첩된 importers, `snapshots` 절 — 그래서 손으로 파싱하는 것은
픽스처에서는 되고 실제 파일은 조용히 잘못 읽는 그 '제한된 부분집합' 부류가 됩니다. 버전을 조용히
틀리는 파서는 거부하는 파서보다 나쁩니다.

**추측 대신 거부로 두었습니다.** 거부는 시끄럽고 정확합니다. exit 2는 이 스캔이 트리를 하나도 보지
않았다고 말하고, 실제로 그랬습니다. 대가는 pnpm·uv 저장소를 아예 스캔할 수 없다는 것이지, 잘못
스캔한다는 것이 아닙니다.

**언제 다시 볼까.** pnpm·uv 저장소가 실제로 이 도구를 겨누는 대상이 되거나, 다른 이유로 세 번째
의존성을 받게 되어 한계비용이 0이 될 때. `gopkg.in/yaml.v3`와 `github.com/BurntSushi/toml`은 둘 다
순수 Go이므로 `CGO_ENABLED=0` 제약은 이 결정에 관여하지 않습니다. 의존성 개수만이 결정합니다.

**해둔 대비.** Kind, walk 항목, 디스패치 arm이 전부 있습니다. 읽는 데 필요한 건 파서와 `case` 하나씩
입니다. `dirscan.go`의 `markupOf`가 각 형식에 어떤 리더가 필요한지 이미 말합니다.

**yarn berry도 같은 결정에 얹혀 있습니다.** berry는 `yarn.lock` 파일명을 쓰는 YAML이고, 지금은
`yarnlock.isBerry`가 감지해서 거부합니다. 같은 YAML 파서가 이것도 덮습니다.

### ~~`uv.lock` — 읽을 수 있다고 측정됨, 카탈로거만 없음~~ — 같은 날 해결 (D63)

D63부터 읽습니다. 바로 위 항목을 틀리게 썼기 때문에 남겨둡니다. 그 기록이 항목 자체보다
가치 있습니다.

**2026-08-13 측정**, `astral-sh/uv` 자신의 1,650줄짜리 `uv.lock` 대상: `Cargo.lock`용으로 쓴 줄
스캐너가 **`[[package]]` 블록 77개 중 77개를 스킵 0개로** 파싱합니다. 파일은 `poetry.lock`·
`Cargo.lock`과 같은 평평한 모양이고 — 각 블록 위쪽에 name과 version이 그냥 따옴표 스칼라 —
첫 할당 우선 규칙이 `dependencies` 안의 인라인 테이블을 별도 처리 없이 지나갑니다.

**들어간 것.** `cargolock`과 같은 모양의 `uvlock` 패키지, Kind 하나, 디스패치 arm 하나 — 그리고
둘이 어긋나지 않도록 스캐너를 `internal/cataloger/tomlblock`으로 옮겼습니다. uv 자신의 저장소를
스캔하면 77개 패키지 전부에서 finding 23건이 나오고 평가 불가는 0건입니다. PyPI는 이미 수집 중이라
데이터베이스 재빌드가 필요 없었습니다.

**이 항목을 남기는 이유인 교훈.** D61은 이 파일에 TOML 리더가 필요하다고 단언했고, 그건 파일이 아니라
형식의 *이름*에서 추론한 것이었습니다. 틀린 제약을 적은 미룬 결정은 아무 제약도 안 적은 것보다
나쁩니다. "세 번째 의존성이 필요하다"는 결론처럼 읽혀서 아무도 다시 안 보게 만들지만, "아무도 안
썼다"는 실제로 걸린 20분을 부릅니다. 제약을 근거로 미루기 전에 그 제약을 측정하십시오.

### 2026-08-24 grype 차등 — 타깃 13개, 진짜 버그 하나

**D93에서 제도화됨(2026-08-26)**: 같은 타깃 13개가 digest로 고정되어 CI에서 매주
돌고, 발행된 아티팩트에 대고 커밋된 floor로 판정받습니다
(당시 `.github/grype-diff-targets.json`; D105가 `scanner-diff-targets.json`으로
이름을 바꾸고 23개 타깃으로 늘림) — 왜 스냅샷이 아니라 floor인지는 로드맵 항목
참조. D93의 시드 작업은 또한 ALSA/ELSA finding이 CVE를 JSON 문서 안의 NVD/EPSS
annotation의 `advisoryId`를 통해서'만' 적는다는 것을 찾아냈습니다(D71이 읽는 OSV
`related` 필드는 `AdvisoryRecord`가 노출하지 않습니다); `grypediff`(현
`cmd/scandiff`, D105)가 ratings 컬럼을 읽는 이유가 그것입니다. JSON 문서 자체에 `related`를 노출하는 것은 ratings
컬럼을 쓸 수 없는 소비자가 나타날 때까지 미룹니다 — annotation은 발행된-아티팩트
스캔마다 함께 실려 오므로, 오늘은 CVE가 항상 문서 어딘가에 있습니다.

D89 뒤에 동등성 재점검으로 실행했습니다; D90의 CSAF ID 충돌을 찾아냈습니다(로드맵
참조). 계열별 동등성: alpine은 distro 데이터가 10/10 동일합니다(grype의 나머지 4건은
자신의 CPE-fallback이고, assay가 의도적으로 갖지 않은 matcher입니다); debian은
167건이 일치하고 assay 전용 튜플 6건은 grype DB의 구멍이며 assay의 오탐이라고 주장할
만한 것 하나가 있습니다(zlib1g/CVE-2023-45853 — grype의 DB 행은 존재하지만 anchore는
MiniZip이 Debian의 zlib1g에 빌드되어 있지 않다는 이유로 제외를 큐레이션합니다; 더
쌓이면 match-exclusion을 고민해 볼 값이 있습니다); ubuntu는 wont-fix 15/15를 포함해
96/96입니다(D85와 정확히 동등); rocky는 fixable 기준 99.4%이고 assay 전용 튜플 2건은
결함 있는 업스트림 레코드로 거슬러 올라갑니다(RLSA-2023:6699는 지나치게 넓은 fixed
이벤트를 담고 있습니다 — matcher가 아니라 업스트림 데이터 문제입니다; 2026-08-27에
조사함, 아래 "Rocky's regenerated erratum" 참조); alma는 fixable
집합이 정확히 일치합니다; oracle의 grype 전용 튜플은 grype가 FIPS 계보 ELSA를
메인라인에 대고 매칭한 것입니다 — D79의 거부가 옳은 쪽입니다; fedora는 advisory
수준에서 30/30이고 양방향 CVE-추출 구멍이 있습니다(우리 Bodhi 산문이 놓치는 것을
grype가 잡고, 그 반대도 있습니다 — D75의 한계이고, 당시 측정으로 81.7%이며, 이제 비교점이 생겼습니다);
amazonlinux와 wolfi는 진짜 0=0입니다(downgrade probe로 공허하지 않음을 검증); leap은
완승입니다 — grype v6는 openSUSE Leap 데이터를 아예 담지 않습니다; bci-base는 데이터
모델 때문에 양쪽 방향 모두로 갈립니다: assay는 grype가 표현할 수 없는
affected-no-fix 항목 108개를 담고 있고, grype는 우리 아카이브 슬라이스가 포함하지
않는 post-EOL LTSS 채널을 거쳐 나온 SP6 fix를 담고 있습니다 — LTSS 문제는 D91에서
조사되고 해결되었습니다(그 항목들은 같은 아카이브 안에 `-LTSS` 제품 이름으로 살아
있습니다; mainline-wins 동점 처리로 접었습니다) — bci-base의 오해 소지 있는 no-fix
행이 실제 fixed 버전이 되었습니다.

**2026-08-28 재감사** — 23개 타깃 전체 캡처 세트를 대상으로, SUSE-SU 오독(D105의
정정)이 더 많은 어휘 불일치가 숨어 있는지에 대한 의문을 불러일으킨 뒤 수행했습니다.
각 결과는 join을 독립 구현으로 재구성해 실행 결과 표를 그대로 재현함으로써
검증했습니다:

- **어휘 불일치 사례가 하나 더 있었고, 지금은 고쳤습니다**: Fedora와 Debian은
  한쪽에만 있는 튜플을 갖고 있었는데, 그 advisory ID를 상대 쪽이 join이 읽지 않는
  컬럼에 담고 있었습니다(grype의 `vulnerability.advisories[]`, assay의 advisory
  id/aliases/upstream). scandiff의 `bridgeBareIDs`가 이를 닫습니다 — fedora 일치
  49→60, bitnami-legacy-pg 488→489, 나머지 모든 타깃은 바이트 단위로 동일합니다.
  무조건 enrichment는 측정 후 기각했습니다(같은 십여 건의 튜플을 회수하려고
  ubi8n18의 onlyAssay를 4,531에서 10,152로 부풀립니다).
- **bridge는 비교 도구 자체의 성장도 `ASSAY`에 셉니다**(2026-10-13 wolfi에서 관찰: grype
  데이터베이스가 glibc 계열 튜플 56개를 얻고 그중 33개가 bridge되어, assay 고유 튜플은 45→41로
  줄었는데 `ASSAY`는 46→74로 올랐습니다). 따라서 assay 레코드가 GHSA upstream을 가진 bare
  CGA/advisory id인 타깃(wolfi, alma9)의 `maxFindings` 위반은 assay가 아니라 grype의 데이터
  성장일 수 있습니다. 2026-11-02부터 scandiff가 그 분리를 `A_BRIDGED` / `G_BRIDGED`로 찍으므로,
  월요일 리뷰는 손으로 재는 대신 표에서 native = `ASSAY` − `A_BRIDGED`를 읽습니다. **유예:**
  ceiling이 native 수만으로 판정해야 하는지. 오늘 `maxFindings`는 타깃당 숫자 하나라서
  native 전용 판정은 자체 floors 의미론과 bridge되는 모든 타깃의 이력 재밴딩이 필요하기에
  정하지 않았습니다. **재검토 트리거:** `A_BRIDGED` 증가가 native 증가를 두 주 연속 넘는
  `maxFindings` 위반, 또는 bridge 성장만이 원인인 재밴딩. **D177 이후 해당 없음**(2026-11-30):
  `maxFindings`는 더 이상 판정하지 않으므로 bridge로 인한 위반도 실행을 실패시키지 않고, 분리 수치와 함께
  `info:` 줄로 출력됩니다.
- **위 문단들은 수치가 흘러갔고**, 08-24 기록 그대로 남겨 둡니다: Ubuntu는 이제
  98건 일치에 assay-only 5건입니다(더 이상 집합 동등이 아니라 assay 우세; wont-fix는
  CVE 10건 기준 17/17), Debian은 171건 일치(6-구멍+1-논쟁 FP 구성은 변동 없음),
  Fedora는 어드바이저리 수준에서 16/16이고 한쪽에만 있는 튜플은 100% 공유
  어드바이저리 안에 있습니다. 현재 수치는 docs/comparison.md가 담고 있습니다.
- **Rocky의 "fixable 기준 99.4%"는 한 방향입니다**: grype-only FIXABLE 튜플이
  68건 존재하며, 전부 grype가 Rocky 대신 `redhat:distro:redhat:9` 데이터를 대입한
  것이고 trivy는 이 중 0건을 확인합니다 — assay와 trivy가 grype에 맞서 일치합니다.
  Alma의 grype-only 512건은 전부 not-fixed/wont-fix입니다("fixable 집합 동등"
  주장은 정확히 재검증됐습니다).
- **ubi8n18의 onlyAssay 4,531건 중 98%는 `kernel-headers`입니다** — Red Hat의 CSAF
  product tree가 커널 CVE에 대해 kernel-headers를 명시하지만 grype는 이 패키지를
  전혀 내지 않고, trivy는 assay 튜플 중 4,078건을 확인합니다: 예외 쪽은 grype이지
  assay가 아닙니다. 이 finding 중 273건은 fixed 상태이며 실제 조치 대상입니다.
- **cleanstart의 floor는 공허했습니다**(minAgree/minFindings 0은 클린 이미지에
  아무것도 강제하지 않습니다): 이제 `minComponents` floor가 인벤토리 자체를
  검증합니다 — finding은 정직하게 0일 수 있어도, 실제 이미지의 인벤토리는 그럴 수
  없습니다. az2023과 wolfi도 같은 가드를 받았습니다.
- alpaquita/liberica/cleanstart의 grype 출력은 100% 자신의 CPE 폴백입니다(뒤에
  provider가 없습니다), leap156의 grype 0건은 재검증됐고, trivy가 누락한 non-CVE
  항목은 각각 확인했습니다: 진짜로 CVE가 없습니다(BDSA-*, TEMP-*, DLA 갱신 1건).
  캡처 세트에 더 이상 남은 어휘 불일치 사례는 없습니다.

감사가 드러낸 진짜로 열려 있는 유일한 항목은 Azure Linux 3.0이며, 다음 항목에서
다룹니다.

---

### ~~Azure Linux 3.0 — 다른 두 스캐너는 보는데 assay는 못 보는 140개 advisory~~ — D106에서 해소

**같은 날(2026-08-28) 해소됐습니다.** 이 항목이 요청한 조사가 곧바로
실행되어 세 당사자로 이어지는 사슬을 찾아냈고, 그 어느 쪽도 assay의
matcher가 아니었습니다: Microsoft 자신의 OSV export bot이 `osv/`
디렉터리를 정확히 한 번(2026-03-10) 쓰고 멈춘 반면, 그 OVAL export는
계속 매일 갱신됐습니다; OSV.dev는 그 죽은 디렉터리를 3주 뒤 production
source로 온보딩했고(google/osv.dev#5175) 그 이후로 그 얼어붙은
스냅샷을 계속 서빙해왔습니다; assay는 OSV.dev를 소비했고 그 freeze를
그대로 물려받았습니다. D106은 이 계열을 Microsoft의 OVAL을 직접
파싱하는 전용 provider로 옮깁니다 — 라이브로 검증됨: 140개 튜플 전부
회복(83건 정확한 이름 일치, 57건 D8의 source-package 다리를 통해,
0건 없음). 두 upstream 모두에게 증거 사슬과 함께 알렸습니다:
microsoft/AzureLinuxVulnerabilityData#4(export bot이 멈췄다는 것),
google/osv.dev#5935(그들의 source가 죽어 있고 그 실패가 자신들 쪽에서는
조용하다는 것). 둘 다 하루 만에 해소됐습니다(2026-08-29 확인): Microsoft의 Azure
Linux 담당자가 원인을 확인해 주었고 — osv/ 디렉토리가 2026-03-10부터 **실수로
gitignore되어 있었음** — 발행을 재개했으며(b6b529c), OSV.dev는 즉시
재임포트했습니다(curl의 Azure Linux:3 레코드가 14→32건, 최신 타임스탬프로 실측
확인). D106의 OVAL 직수집 선택은 그와 무관하게 유효합니다: assay는 그 2단
파이프라인에 더는 전혀 의존하지 않습니다. 아래 문단들은 이 항목이
처음 열렸을 때의 본문입니다.

2026-08-28 감사에서 나온 유일한 진짜 위양성(false-negative) 후보 부류입니다:
azl3 타깃에서 grype와 trivy 둘 다 assay에 없는 (패키지, CVE) 튜플 140건을
보고합니다 — 140/140 전부 trivy가 확인했고, 전부 fix state가 fixed이며 실제
`.azl3` fixed 버전을 갖고 있습니다(예: curl 8.8.0→8.11.1-10.azl3). 140건 중
135건이 2026년 CVE인 반면, assay 자신의 azl3 세트는 2026년 CVE를 12건만 담고
있습니다. ecosystem key와 matcher는 문제가 없습니다 — 106건은 일치하고,
mariner2(같은 provider, 더 오래된 이미지)는 grype보다 오히려 66건 앞섭니다 —
따라서 이는 라우팅이 아니라 provider의 fetch window나 Azure Linux 3.0 최신
advisory에 대한 레코드 필터링 쪽을 가리킵니다. 독립된 두 스캐너가 assay에
맞서 일치하는 것은 이 차등 테스트가 낼 수 있는 가장 강한 위양성 신호입니다.

**조사할 것**: 2026-08-28 시점에 Azure Linux OSV/vulnerability feed가 그 140개
CVE에 대해 무엇을 담고 있었는지, provider의 fetch가 이를 봤는지, ingestion이
이를 걸러냈는지. 그때까지 azl3 floor는 시드된 값 그대로 둡니다 — floor는 assay가
실제로 보고하는 것을 측정하므로, 고쳐지면 breach가 아니라 agree 상승으로 나타날
것입니다.

---

### 심각도: 출처 전체의 최고값 대 벤더 자신의 단어

**열려 있음, 2026-12-11 소유자의 지시로 기록.** finding의 band는 어느 출처든 준 것 가운데 가장 높은
것입니다(D25). Trivy와 Grype는 배포판 패키지에 대해 배포판 자신의 말을 따릅니다. 2026-12-10의 비교가 그
차이가 무엇인지 측정했습니다.

- 세 도구가 모두 보고하는 4,207개 튜플에서 assay의 band는 1,130개(27%)에서 두 경쟁 도구보다 높고 43개에서
  둘보다 낮습니다.
- `ubi9-minimal`: assay에서는 critical finding 43개, 경쟁 도구는 각각 1개. 그 43개에 대한 Red Hat의 말은
  moderate 21개, important 12개, low 10개입니다.
- 그 1,130개에서 assay의 band를 정하는 것: NIST 자신의 점수 416개, CISA-ADP 단독 275개, CNA 단독
  162개, Red Hat 자신의 벡터 117개, GHSA 6개, PYSEC 사본 1개, 그리고 153개는 같은 Ubuntu notice의 다른 CVE(D172의 개정이
  닫았습니다).
- CISA-ADP가 정하는 275개 가운데 248개는 NIST 점수가 아예 없습니다.

**왜 바꾸지 않는가.** D25는 반대편 실패를 두고 결정되었습니다. 한 출처의 침묵이나 낮은 레이팅이 다른
출처의 높은 레이팅을 가리고, 그것이 도착 순서로 정해지는 것입니다. 벤더의 말을 따르면 1,130개 중
1,061개가 내려가고, 그 가운데 739개가 `--fail-on high`에서, 183개가 `--fail-on critical`에서
빠집니다. 벤더의 말은 자기 빌드와 기본 설정에 대한 것이며(Debian의 `unimportant`, Canonical의
priority는 Canonical 스스로 severity가 아니라 수정 일정을 정하는 것이라고 말합니다),
CVE-2026-31789는 NIST의 9.8에서 low로 갈 것입니다. NVD가 배포만 하는 점수를 빼면 감사한 이미지의 464개 finding이
unrated로 가며, 어떤 band 게이트도 이를 세지 않습니다(D17).

**대신 한 것.** 벤더의 말이 버려졌던 곳에서는 이제 최댓값에 들어갑니다(D189). 그래서 assay는 더 이상
벤더보다 아래에 있지 않습니다. 모든 레이팅은 누구의 점수를 보여 주는지 말하므로(D192), 독자는 critical이
CISA의 것이고 배포판은 low라고 말한다는 것을 볼 수 있습니다.

**재검토 조건:** 사용자가 배포판 자신의 레이팅으로 게이트하기를 요청할 때. 또는 그 차이가 지키는 것보다 더
많이 든다고 보일 때, 예를 들어 배포판, NIST, CNA가 모두 더 낮게 매기는데 critical에서 게이트된 finding의
측정된 비율이 있을 때. 맡을 사람을 위해 측정한 선택지: 그 벤더의 패키지에 대해서는 band를 벤더의 말로
상한한다(1,130개 중 1,061개 하락), NVD 레이팅 안에서 NIST의 점수가 CNA나 ADP의 것보다 우선하게 한다(1,130개 중
24개 하락), CISA-ADP를 NVD 레이팅에서 뺀다(1,130개 중 177개 하락. 배포판의 같은 벡터 사본이 여전히
세므로 CISA-ADP가 정하는 275개보다 적습니다. 공유하는 4,207개 튜플 전체로는 187개 하락, 181개는
unrated로), 또는 게이트는 두고 첫째에 대해 옵트인
플래그를 더한다.

### grype 대비 생태계 커버리지 — 격차, 재측정

**D191로 좁아짐 (2026-12-11).** 소스에서 빌드한 언어 런타임(`node`, `php`, `python` 이미지의 인터프리터)은
이제 모든 이미지 스캔이 이름을 대지만 여전히 아무것도 판단하지 않습니다. 2026-12-10의 비교는 Grype의 CPE
매칭의 두 절반을 모두 측정했습니다. OS 패키지가 소유하지 않은 런타임에서는 벤더의 레코드가 174행 가운데
122행을 확인하고 하나도 반박하지 않으며, OS 패키지가 소유한 바이너리에서는 374행 가운데 214행이 취약하다고
보고된 백포트입니다. 그래서 아래에 이름 붙인 오탐 부류는 앞의 절반이 아니라 뒤의 절반입니다. 앞의 절반을
맞추기 위한 재검토 조건: upstream 빌드에 대해 말하는 출처, 또는 OS 패키지가 소유하지 않은 파일에
데이터베이스의 Bitnami 레코드나 NVD의 범위를 쓰겠다는 결정.

grype는 **provider 26개**를 싣고, assay는 이 항목을 쓴 시점(2026-08-13)에는 **4개**였다가
D97 이후로는 **10개**입니다(OSV, Red Hat CSAF, Amazon ALAS, Oracle ELSA
OVAL, Fedora Bodhi, SUSE CSAF, Photon, Arch AVG, NVD 등급, KISA 보강). 참고로 grype의 목록: alma, alpine,
amazon, arch, bitnami, chainguard, chainguard-libraries, debian, echo, eol, epss, fedora,
github, govulndb, hummingbird, kev, mariner, minimos, nvd, oracle, photon, rhel, secureos,
sles, ubuntu, wolfi.

**이 항목이 남아 있는 이유.** 이 저장소의 차분 실행은 전부 assay가 다루는 생태계에서 잰
것입니다 — 선택된 표본입니다. 이 항목의 2026-08-13판은 Amazon Linux, Oracle, SLES, 또는
Java/Ruby/Rust/.NET/PHP 애플리케이션에서 assay가 아무것도 찾지 못한다고 말했습니다; D68–D79가
그 전부를 닫았습니다(언어 생태계는 D68–D70, RPM 계열은 D71–D79). Wolfi와
Chainguard는 D88에서 이 목록을 벗어났습니다(이 항목 자신의 주장도 함께 정정했습니다:
그 이미지들은 "카탈로그되고 평가되지 않음으로 보고됨"이었던 적이 결코 없습니다 —
apk 데이터베이스가 usr/lib 심볼릭 링크 뒤에 숨어 있어서 D88의 경로 probe가 나오기
전까지는 스캔이 하드 exit 2로 에러났습니다). MinimOS와 Echo는 D92에서 이 목록을
벗어났습니다(D88 템플릿이 그대로 통했습니다; Echo는 공개 레지스트리가 없어 라우팅이
미검증입니다). Azure Linux/CBL-Mariner는 D94에서 이 목록을 벗어났습니다(D71/D72
모양이 그대로 통했습니다; 오래된 이미지 둘이 같은 날 주간 차등에 합류했습니다), 그리고
Alpaquita/BellSoft Hardened Containers는 D95에서 벗어났습니다(apk provides 다리도
함께 가져왔습니다), 그리고 Photon은 D96에서 벗어났습니다(새 provider이고, 첫 차등이
정확한 동등성이었습니다), 그리고 Arch가 D97로 이 라운드를 닫았습니다(새
comparer, 새 cataloger, 릴리스 없는 키). **이 항목이 추적하려고 존재했던
배포판 목록은 이제 비었습니다**: grype가 provider를 싣는 배포판 계열은 전부
assay에서 끝에서 끝까지 스캔되거나, 기록된 트리거를 달고 미뤄져 있습니다
(CleanStart, 다음 항목 — 그 OSV 피드는 측정됐고 템플릿에 낄 준비가 됐으며,
라우팅 탐지만이 그것을 막고 있습니다). **D99 기준(2026-08-27)으로 피드 격차는
닫혔습니다**: grype가 provider를 싣는 모든 advisory 피드는 assay에서 수집되거나
기록된 트리거를 달고 미뤄져 있습니다(CleanStart). Bitnami는 D99로, hummingbird는
D98로 이 목록을 벗어났습니다(Red Hat의 강화 라인이 assay가 이미 받아오던 CSAF
피드 안에 숨어 있었습니다 — 같은 날 측정하고 출하했습니다). grype가 여전히
갖고 있지만 assay는 의도적으로 갖지 않은 것: grype의 CPE/NVD fallback
matcher(차등은 그 출력을 주된 오탐 부류로 분류합니다)와 binary
classifier(syft 쪽이라 범위 밖). 2026-08-13에 "grype provider 26개, assay
4개"로 열렸던 이 항목은 이제 끝났습니다. grype는 또한 assay에
대응물이 없던 보강 피드도 싣습니다; D86이 EPSS와 KEV를 수집했고(typed rating
필드, 게이트 둘) D87이 EOL 데이터를 수집했습니다 — grype 대비 보강 피드 격차가
닫혔습니다.

**각각에 무엇이 드는가.** 남은 배포판들은 각자 자기만의 형식으로 된 자기만의 advisory
피드를 갖습니다(Wolfi/Chainguard는 OSV 모양의 advisory를 발행합니다 — 아마 싼 쪽일
것입니다; Photon과 Mariner는 자체 JSON/OVAL을 발행합니다). EPSS/KEV는 바로 앞 문장이
예측한 그대로 들어왔습니다(D86 — D27 모양 그대로, typed 필드와 게이트 둘을 달고서).
EOL 데이터는 D87에서 들어왔습니다(Meta에 실리고, phase로 라벨 붙고,
--fail-on-eol) — 정말로 쌌습니다.

**언제 다시 볼까.** 커버리지 숫자가 아니라 특정 생태계에 존재 이유가 생겼을 때. 뒤에 provider가 없는
comparer는 D46이 RPM에 대해 거부한 모양이고, 측정된 수요 없는 provider는 값 없이 치르는 코퍼스
비용입니다 — 우분투 아카이브 하나가 6 GB와 빌드 36분을 더했습니다(D53, D56).

---

### ~~CleanStart 라우팅~~ — D101에서 해결

트리거의 탐지-메커니즘 절반이 발동했습니다: 2026-08-27의 트리거-감사가
`clnstrt-baselayout` 마커 패키지를 다양한 이미지 11/11에 걸쳐
검증했습니다(postgres, kafka, nginx, node, redis, ...), 전부 base 레이어
하나를 공유합니다. os-release는 여전히 모든 이미지에서 없습니다 — 그래서
"os-release를 발행하기 시작한다"는 절반을 기다리는 대신, D101이 마커 경로를
구축했습니다: os-release가 없을 때만 도달하는 apk-설치-db 패키지 probe가
`Distro.ID`를 세팅하고 보통의 ecosystem 해석이 맨 "CleanStart" 키를 만들어
내도록 둡니다. 원래 보류가 인용했던 "1,200개 넘는 이미지"라는 수치는 태그
수였습니다; 카탈로그는 base 하나를 공유하는 앱 계열 ~100개입니다. GCS 버킷이
내는 피드는 레코드 1,988개입니다(실전 트리는 더 큽니다; db build는 버킷을
받습니다).

---

### Rocky의 재생성된 erratum — fix보다 3년 더 새로운 fixed 버전

**2026-08-27에 조사함**(캐시된 차등 캡처가 아니라 실전 재-fetch). RLSA-2023:6699의
OSV 레코드는 krb5 `0:1.21.1-10.el9_8`을 요구하는데, AlmaLinux의 동시대 ALSA-2023:6699와
Red Hat 자신의 CSAF VEX는 두 CVE(CVE-2023-36054/39975) 모두에서 진짜 fix가
`1.21.1-1.el9`라는 데 동의합니다. 단서는 Rocky 자신의 Apollo API에 있습니다: 그
레코드는 `created_at` 2026-05-28을 달고 있습니다 — 2023년 erratum 이후 2년 반이
지나 '재생성'된 것이고, 그 77-NEVRA 패키지 목록은 한결같이 그날 저장소에 있던
krb5 빌드입니다. Apollo는 advisory의 패키지 목록을 fix가 나온 빌드가 아니라
(재)생성 시점의 현재 저장소 상태에 묶습니다. 주간 차등의 rocky9 타깃에 있는
assay 전용 튜플 두 개는 바로 이 레코드가 이미 고쳐진 `1.21.1-1.el9`를 취약하다고
판정하는 것입니다 — assay의 comparer와 D8 연결 둘 다 잘못된 입력에 대해서는
올바릅니다.

**assay 쪽 변경 없음.** 나쁜 레코드 하나로는 override 메커니즘을 정당화할 수
없습니다(부류가 나타나면 D16의 모양이 맞을 것입니다 — 그것이 재방문 트리거입니다:
재생성된-fixed-버전 패턴을 가진 두 번째 Rocky 레코드). 신고 채널:
github.com/rocky-linux/peridot issues(Apollo가 거기 있습니다; 선례 이슈
#79/#82; 관련 검색 어디에서도 기존 신고를 찾지 못함) — 준비된 초안으로 2026-08-27에
rocky-linux/peridot#204로 보고했습니다.

---

### SUSE의 뒤엉킨 purl — libglib 하나가 아니라 패키지 계열 82개짜리 부류

**2026-08-27에 조사함**(실전 csaf-vex 아카이브의 처음 12.65%, 문서 8,073개).
D91의 로드맵 항목은 `pkg:rpm/suse/libglib@2_0-0`을 작성 특이점으로 기록했습니다;
전수 조사는 그것이 하나의 '부류'임을 보여줍니다: 서로 다른 뒤엉킨 (name, version)
쌍 102개가 **패키지 계열 82개**에 걸쳐 있습니다 — GNOME/WebKit/GStreamer 공유
라이브러리 스택(libjavascriptcoregtk 138회, libwebkit2gtk 90회, libgst* module
약 40개)과 도구(ca-certificates, permissions, chkstat)입니다. 근본 원인: SUSE의
생성기(`generate-csaf-vex.pl`, 모든 문서 자신의 메타데이터에 이름이 있습니다)가
맨, 릴리스 없는 product_version 계열 이름을 숫자 앞의 마지막 하이픈에서 쪼개서,
soname 접미사(`-2_0-0`)를 버전으로 착각합니다. 모든 계열은 진짜 릴리스가 붙으면
올바르게 철자된 형제 노드도 함께 담습니다.

**오늘 assay를 바꾸지 않는 이유.** 전체 표본에서, 뒤엉킨 id를 참조하는
`product_status`나 remediation은 0건입니다 — resolver 입장에서는 무해한 카탈로그
비계일 뿐이고, 차등이 봤던 유일한 실전 사례(libglib)는 D91의 접기에서
올바르게 작성된 LTSS leaf로 대체됐습니다. 위험한 것은 그 메커니즘 자체가
손대지 않은 채 남아 있다는 점입니다: 앞으로 나올 문서가 뒤엉킨 id를 직접
참조하면 아무 공개 없이 잘못된 (name, version)을 계산하게 됩니다. **다시 볼
때는** 스캔 쪽 증상이 다시 뒤엉킨 id로 거슬러 올라갈 때(D91의 추적이
템플릿입니다), 또는 SUSE가 생성기를 고칠 때입니다. 어디에서도(vunnel/trustify/
vuln-list-update 소비자 포함) 기존 업스트림 신고를 찾지 못했습니다; SUSE
보안 담당 연락처로 보낼 초안은 준비되었으나, 사용자가 2026-08-27에 기록만 하고 보내지
않기로 결정했습니다.

---

### ~~SLE → openSUSE Leap union (D108의 미뤄둔 절반)~~ — D128로 좁게 해결(2026-10-21)

**2026-09-15에 D108과 함께 미뤄짐.** D108은 접힌 SLE codestream advisory를 같은
codestream을 공유하는 openSUSE Leap 키로 미러링하되, gap-fill 방식이다: 해당
패키지에 native Leap entry가 없는 문서에만 적용된다. 문서가 둘 다 가지고
있으면 — 전이(transitional) 문서 — native가 이기고 SLE entry는 병합되지
않는다. census는 전이 집합의 크기를 18,769개 문서로 쟀다(67,110개 아카이브
중 native Leap 15.x entry를 갖는 24,091개 중에서), 즉 이는 드문 경우가 아니라
흔한 경우다.

**Native-wins가 그저 값싸서가 아니라 옳은 이유.** 전이 문서에서 native Leap
entry가 "affected, no fix"라고 말하는데 SLE SP entry는 fixed라면, 이는 SUSE가
Leap 자신의 저장소는 아직 fix를 내놓지 않았다고(SLE는 냈어도) 말하는 것이다.
여기에 SLE의 fixed range를 Leap 키로 union하면, 무료 Leap 사용자에게 자신의
`zypper up`으로는 닿을 수 없는 fix가 있다고 말하게 된다 — native entry가
정직하게 보고하는 no-fix보다 더 나쁜 오류다. 그러므로 이 union은 단순히
비용 때문에 미뤄진 게 아니다; no-fix-native 케이스에서는 애초에 틀린
접근이다.

**Native-wins에는 native "not affected"도 포함된다 (D125, 2026-10-21).** 위의
gap-fill은 "native"를 native *affected* entry로만 읽었다; `known_not_affected`는
읽지 않았으므로, SUSE가 "Leap 15.6의 libtiff6는 영향 없음"이라고 말한 것이
SUSE가 아무 말도 하지 않은 것처럼 보였고, 미러가 그 자리를 SLE SP6의
"affected, no fix"로 채웠다(cve-2025-61144, 2026-10-20 외부 검토가 발견). 이제
미러는 그 릴리스의 그 패키지에 대한 no-fix range를 내보내지 않는다;
not-affected bucket에서 저장되는 것은 없으며(store에는 그런 모양이 없고(D1),
이 tie-break만 소비하는 주장을 위해 모양을 늘려서는 안 된다), 개수는
progress 줄에 나온다. *fixed*인 SLE 출처는 그대로 미러링된다: SUSE는
"Already fixed"와 "Released"에도 bare id를 `known_not_affected`에 쓰므로(출하된
빌드는 `recommended`로 감), SLE `fixed@V` 옆의 Leap not-affected는 미러와
일치한다 — 2026-10-21에 잰 겹침 4,463건 중 4,363건이 이 모양이고, 이것까지
거부했다면 더 오래된 Leap 빌드를 잡는 유일한 range를 버렸을 것이다. 이것은
union 질문을 다시 열지 않는다: 끌어온 주장을 하나 제거할 뿐, 병합하는 일은
없다.

**실제로 미뤄진 것**은 union이 실질적인 정보를 더해줄 단 하나의 하위
사례다: native Leap entry가 no-fix이면서 SLE entry는 fixed이고 그 fix가
실제로 Leap의 저장소에도 도달한 경우(SUSE가 그저 Leap entry를 재생성하지
않았을 뿐인 경우)다. 당시에는 이 부분집합의 크기를 따로 재지 않았다 — 위의 전이
집합 개수는 이를 나누어 보여주지 않는다. **2026-10-21에 Leap 16.1에 대해 쟀고, 아래의
재검토 계기가 그 범위에서 충족됐다:** `SLES:16.1`→Leap 16.1 native-wins 2,323건 중 25건이
SLE fixed / Leap bare `known_affected`(`glibc-2.40-160100.3.1`, `gdb-16.3-160100.3.1`,
`NetworkManager-1.54.3-160100.3.1`, `wget-1.25.0-160100.4.1`, `util-linux`, `coreutils`,
`buildah` ×4, `sdbootutil` ×7, …)이고, 실제 `distribution/leap/16.1/repo/oss` 목록이 바로 그
빌드를 출하한다. 출하 빌드를 설치한 Leap 16.1 이미지는 `glibc`에서 fix 없는 affected로
보고되고 같은 문서의 `glibc-devel`은 깨끗하게 미러링된다. **같은 날 D128이 더 좁은 규칙으로
해결했다:** bare `known_affected`인 native Leap 항목은 같은 codestream의 SLE 쌍이 가진 fixed
range를 `CrossMappedFrom`으로 공개하며 자기 no-fix range 대신 갖는다 — range별 provenance도,
일반 union도 아니다. 15.x 부분집합도 이제 쟀고(15.3: 6, 15.5: 4, 15.6: 659, 16.0: 10;
15.0–15.2와 15.4: 0), 그 안의 모든 SLE fix는 이전 SP 것까지 포함해 공유 codestream release
마커를 갖는다. **남는 것 — 유보가 아니라 함정:** SLE의 fix보다 *높은* upstream 버전의 Leap
자체 빌드(`lp15x`/`bp` release)는 패치 없이도 깨끗으로 비교될 수 있다. 실제 15.5·15.6·16.0
저장소에 대조한 171개 패키지 중 Leap 자체 빌드는 정확히 하나, 15.6의
`perl-Text-CSV_XS-1.34-1.19`였고 upstream 버전이 *같아서* rpm은 fix 아래로 정렬한다 — 안전한
방향. 나쁜 방향이 언젠가 나오면 해결책은 빌드 시점 규칙이 아니라
매칭 시점의 계열 검사(codestream 마커 없는 설치 release는 `CrossMappedFrom` range에 대해 "평가
안 함")다. union을 구현한다는 것은 range별
provenance(하나의 `Affected` 위에 SLE에서 온 fixed range와 Leap에서 온
no-fix range를 각각 자신의 `CrossMappedFrom`과 함께 두는 것)와 이를
조정하는 matcher를 뜻한다; D108의 gap-fill은 이미 만들어진 목적—설치된
패키지의 finding이 사라지지 않는 것—을 충족하고 있다. **다시 볼 때는**
같은 codestream의 SLE가 고친 패키지에 대해 실제 Leap 이미지가 no-fix를
보고하는 것이 발견되고, 그 fix가 Leap 저장소에 실재함이 확인될 때다; 먼저
그 부분집합을 재되, D91 census를 템플릿으로 삼는다.

**관련되었지만 미뤄지지 않은 것: LTSS-channel remediation의 뉘앙스.** 미러링된
fix 버전은 SLE 빌드이며, 종종 LTSS(유료) channel에서 나온 것이라 무료 Leap
사용자가 직접 얻지 못할 수 있다. 이것은 숨겨지지도, 미뤄지지도 않았다:
`Affected.CrossMappedFrom`이 출처를 실어 나르고 모든 renderer가 이를
공개한다. finding 자체는 참이다 — 설치된 바이너리는 취약하다 — 그리고 이
공개가 독자로 하여금 remediation을 스스로 판단하게 해준다.

**Allowlist를 다시 볼 계기.** D108의 `leapReleases`는 하드코딩된 집합
{15.0–15.6, 16.0}이며, 2026-09-15 census로 확인되었다(아카이브는 `openSUSE
Leap X.Y NonFree`와 `openSUSE Leap Micro 5.x` 이름도 함께 발행하는데, 둘 다
이미 fold에서 거부되고 있고 미러 대상이 된 적이 없다). census가 새로운
mainline Leap 릴리스(16.1 이상)를 보여줄 때 다시 본다; 이 집합에 없는
릴리스로 키가 잡힌 Leap 이미지가 조용히 과소 보고하는 것이 그 흔적이다.
**2026-10-21에 계기가 발동했고**(D125 검토) **같은 날 처리했다.** 피드는 2026-10-19
아카이브의 3,165개 문서에서 `openSUSE Leap 16.1`을 product로 올린다(`cve-2026-7168`
포함). native 항목은 `known_affected`(3,059)와 `known_not_affected`(1,487)뿐이고
`recommended`는 없다 — 아직 만들어지고 있는 릴리스다(endoflife.date에 아직 없음;
`distribution/leap/16.1/` 트리는 존재). `SUSE Linux Enterprise Server 16.1`은 25,387개
문서에 나온다. `leapReleases`에 16.1을 넣으면 22,078개 문서의 `SLES:16.1` 항목 fixed
279,603건과 no-fix 19,459건이 공유 `160100` codestream 위에서 `openSUSE Leap:16.1`로
미러링된다(native-wins 2,323). 다음 재검토는 16.2이며, 테스트 표가 그것을 거부 행으로
들고 있다.

---

### 정상적인 은퇴와 배포 가드

**2026-09-29, D110으로 해결됨.** 아래 분석 뒤에 이어진 census(ghcr 일일 스냅샷 세 개)는 그
손실이 이미 벌어지고 있음을 발견했다 — bullseye의 LTS가 끝나며 `Debian:11`이 46,365건에서
2,562건으로 떨어졌는데 키는 그대로 남았다 — 그리고 erosion이 상류가 여전히 발행 중인
레코드에서의 항목 삭제이며, 이는 D16이 이월을 금지하는 대상이 아님을 보여줬다. D110은
provider가 더 이상 내지 않는 키 전체를 동결하고, EOL을 지난 뒤로는 seed에서 빠진 항목을
복원한다; 살아 있는 키는 결코 복원하지 않으며(Canonical의 fix-state narrowing은 정당하다),
돌지 않은 provider는 아무것도 동결하지 않고, 키가 결코 사라지지 않으므로 가드는 엄격함을
유지한다. 아래의 `force` 입력과 retirement 목록은 이걸로 대체되며, 왜 그것들이 답이 아니었는지
기록으로 남겨 둔다.

**2026-09-23, #135 가드가 들어온 뒤에 미뤄짐.** `refuseCoverageRegression`
(`internal/dbcmd/push.go:330`)은 자신의 기준선을 오직 이미 발행된 것에서만 가져옵니다 — 대상
태그의 `dev.assay.advisory-coverage`와 `dev.assay.rating-counts` manifest annotation, 혹은 그
annotation이 생기기 전의 아티팩트라면 그 레이어를 한 번 scratch 파일로 풀어 실제 바이트에서 센
값(`push.go:372`–`push.go:396`)입니다. 그래서 기준선은 항상 "어제의 커버리지"이고, 정당하게
**줄어드는** 코퍼스는 그것을 말할 방법이 없습니다. `advisoryRegression`(`push.go:554`)은 들어온
총합이 0이거나 기준선의 80% 이하일 때, 기준선에 있던 provider나 ecosystem이 들어온 아티팩트에서
사라졌을 때(`published ecosystem %q is missing`), 그리고 ecosystem별 건수가 0이거나 그 기준선의
80% 이하일 때 거부합니다. `ratingCountRegression`(`push.go:528`)은 기준선이 0건이었던 출처는
건너뛰고, 소모성 스냅샷인 EPSS와 KEV(`perishableRatingSources`, `internal/dbcmd/dbcmd.go:1125`)는
**존재하는 동안에만** 줄어드는 것을 허용하며, 소모성 출처가 아예 사라지는 것과 NVD 같은 비-소모성
출처의 감소는 무엇이든 거부합니다.

**그래서 진짜 은퇴는 운영자가 개입할 때까지 매일 밤 거부됩니다.** 배포판이 EOL이 되어 피드에서
그 키가 사라지는 것처럼, 상류가 어느 릴리스의 발행을 멈추면 그 뒤 모든 nightly 아티팩트는 이미
발행된 것에 있는 ecosystem 하나를 잃게 되고, 이는 정확히 `advisoryRegression`의 "ecosystem 누락"
거부입니다: exit 2, 그리고 다음날 또 exit 2. 2026-09-21 리뷰 때 실제 레지스트리로 4단계로
확인했습니다: 발행 → exit 0; ecosystem 하나를 제거하고 다시 발행 → exit 2, `published ecosystem
"retired" is missing`; 같은 push를 `--force`로 → exit 0; `--force` 없이 같은 push를 다시 → exit
0, 강제로 발행된 아티팩트가 이제 기준선이 되었기 때문입니다.

**어떤 workflow도 대신할 수 없기에 필요한 운영 절차.** (2026-09-23에 쓴 그대로입니다. 지금의
workflow와는 다릅니다. 2026-11-05부터 `db-publish.yml`의 `workflow_dispatch`에 `force` 입력이 있어
그 한 번의 실행에서 `db push`에 `--force`를 넘깁니다. 정기 실행은 넘기지 않습니다. `docs/DESIGN.md`가
이를 설명합니다.) `.github/workflows` 아래 어디에도
`--force`를 넘기는 곳이 없습니다: `db-publish.yml`과 `db-backfill.yml` 둘 다 `assay db push
<ref>`를 맨몸으로 실행하고, `db-publish.yml`의 `workflow_dispatch`는 D110의 `seed` 입력
하나만 선언할 뿐 force 스위치는 선언하지 않습니다. 그래서 이 한 번뿐인 전환은 **사람이 손으로
하는** 조치입니다. (1) 은퇴가 진짜인지
확인합니다 — 달력상 EOL 날짜를 지난 것이 아니라 그 키가 실제로 상류 피드에서 사라졌는지. (2)
ghcr 쓰기 권한이 있는 머신에서 전체 로컬 데이터베이스를 빌드합니다; nightly와 동급인 빌드는 한
시간 이상 걸립니다. (3) `assay db push <ref> --force`를 한 번 실행합니다. (4) 그 강제 아티팩트가
새 기준선이 되고, 다음 평범한 nightly는 플래그 없이 통과합니다. 3단계가 일어나기 전까지는 예약된
발행이 매일 거부되며, 그때마다 사라진 키의 이름이 메시지에 담깁니다.

**`--force`가 하지 않는 일.** 아무것도 검사하지 않습니다. `dbartifact.Pack`은 가드가 돌기 전에
스테이징된 데이터베이스로부터 커버리지 annotation을 씁니다(`push.go:104`와 `push.go:125`를 비교)
그리고 force 파라미터를 받지 않으므로, 강제 발행된 아티팩트도 자신이 계산한 숫자를 그대로
발행합니다; force는 오직 `coverageCheckFailed`와 함수 끝의 거부를 `warning:` 한 줄로 바꿀
뿐입니다(`push.go:486`, `push.go:460`). 그래서 한 번의 강제 발행은 그 로컬 빌드가 우연히 만들어낸
숫자를 이후 모든 빌드가 비교당하는 바닥으로 그대로 채택합니다 — 그러므로 이것은 **다른 숫자들을
먼저 살펴본** 아티팩트에만 실행해야 합니다. 다른 provider를 함께 잃은 빌드나 `NVD_ENABLE`을
설정하지 않고 돌린 빌드도, 은퇴와 똑같이 조용히 새로운 정상이 됩니다.

**은퇴는 날짜가 아니라 데이터로 판단되며, 바로 그 점이 오경보를 그럴듯하게 만듭니다.** Fedora와
Photon provider는 자신이 가져올 릴리스를 코드에 명시적으로 나열하므로(`fedora.DefaultReleases`,
`photon.DefaultMajors`), 상류의 EOL 날짜 하나만으로는 아무것도 사라지지 않습니다 — 이미 저장된
것은 그대로 남습니다. Red Hat과 SUSE는 실행할 때마다 피드에서 자신이 커버하는 집합을 다시
계산하므로(`Ecosystems: sortedKeys(covered)`, `internal/provider/redhat/redhat.go:212`,
`internal/provider/suse/suse.go:240`, D20), 두 아카이브 스냅샷 사이에서 흔들리는 키 하나가 진짜
은퇴와 똑같은 거부를 만들어냅니다. 어느 한 번의 실행에서만 꺼진 provider(`REDHAT_ENABLE`,
`SUSE_ENABLE`, `FEDORA_ENABLE` 등은 `cmd/assay/main.go`에서 기본으로 켜져 있습니다)도, 우연히
평소보다 적게 가져온 fetch도 마찬가지입니다. 가드는 이들을 진짜 은퇴와 구별하지 못합니다;
구별할 수 있는 것은 운영자뿐이고, 그래서 위 1단계가 중요한 단계입니다.

**D108의 특수 사정.** 미러링된 openSUSE Leap 키(`leapReleases`와
`internal/provider/suse/csaf.go`의 gap-fill)는 같은 SLE codestream이 그 문서에서 그 패키지
항목을 여전히 담고 있는 동안에만 살아남으므로, SLE codestream이 잠잠해진 Leap 릴리스는 상류에서
아무것도 은퇴하지 않았는데도 미러링된 키를 잃습니다. native entry를 가진 Leap 릴리스는 자신의
몫으로 키를 지킵니다. 다른 배포판에는 이런 보호막이 없습니다.

**`db-publish.yml`에 `force` 입력을 추가하는 것은 임시방편이지 해결책이 아닙니다 — 이 질문이
다시 열리지 않도록 2026-09-28에 기록해 둡니다.** `workflow_dispatch`에 `inputs.force`를
추가하고 Publish 단계까지 `--force`를 전달하면 위의 2–3단계가 사라집니다: 그 전환은 운영자의
머신이 아니라 nightly 자신의 러너, 환경, 토큰에서 실행되고, 입력값이 항상 비어 있는 예약 실행은
결코 그 플래그를 달고 가지 않습니다. 그것이 이것이 없애는 전부입니다. 1단계의 판단에는 아무런
도움도 되지 않습니다 — 가드는 은퇴와, 평소보다 적게 가져온 provider나 스냅샷 사이에서 흔들리는
키를 구별하지 못하고, 원클릭 override는 오늘은 한 시간짜리 로컬 빌드가 우연히 제동을 걸어주던
잘못된 판단을 더 값싸게 만들 뿐입니다. `--force`는 여전히 아무것도 검사하지 않으므로, 무관한
provider도 함께 부족했던 밤이 똑같이 조용히 기준선이 됩니다. 거부된 nightly는 누군가 실패한
실행을 읽어볼 때만 여전히 알아차려집니다. 그리고 흔들리는 키는 사라질 때마다 매번 force가
필요하고, 그때마다 기준선이 다시 설정되어 그 사이에 잃어버린 다른 것들을 가려버립니다.

**그리고 가드를 강제로 열어두는 것은 어차피 잘못된 해결책입니다 — 가드는 증상일 뿐이기
때문입니다.** scan은 어떤 이미지를 가리키게 될지 미리 알지 못하며, 상류가 더 이상 발행하지
않는 릴리스의 이미지도 여전히 돌아갑니다 — 이것이 D108이 존재하는 이유입니다. 오늘날 seed를
가진 nightly는 RATINGS만을 이월합니다; advisory는 그날 각 provider가 내놓는 것으로부터 다시
만들어집니다(`dbcmd.go:42`, 상류가 철회한 advisory가 남아있지 않도록 하기 위함이며, D16). 그래서
상류가 어느 릴리스 키에 대한 제공을 멈추는 날, 다음 빌드는 그 키에 대한 advisory를 전혀 갖지
않게 되고, 그 이후 그 릴리스를 스캔할 때마다 전날보다 적은 finding을 보고하게 됩니다 — 더
조용해지는 것이며, 이는 잘못된 방향입니다. 키가 없어도 되도록만 허용하는 은퇴 목록는 가드는
통과시키면서 바로 그 손실은 그대로 남겨둘 것입니다. 그 원칙을 지키는 형태는 키 단위 전체
carry-forward입니다: provider의 실행이 seed가 가진 어느 키에 대해 아무것도 내놓지 않을 때, 그
키의 advisory는 seed로부터 그대로 이월되어 동결됩니다. D16의 우려는 여전히 살아있는 키에 관한
것입니다 — 어느 릴리스에 대해 아무것도 발행하지 않는 상류는 그것에 대해 아무것도 철회하지도
않습니다 — 그래서 개별 레코드를 이월하는 것은 옳지 않은 반면, 완전히 사라진 키 하나를 통째로
동결하는 것은 타당합니다. 동결된 키는 자신의 provenance에 "frozen as of"를 기록하며(D12: 신선도는
상류의 것이고, 여기서는 그 상류가 멈췄습니다), 모든 renderer는 그로부터 나오는 finding에 그
사실을 표시합니다 — D108이 미러링된 출처를 밝히고 D87이 EOL 릴리스를 밝히는 것과 같은
방식으로. 그러면 가드는 예외가 필요 없습니다 — 키가 결코 사라지지 않기 때문입니다 — 그리고
`--force`는 원래 그대로, 비상용 override로 남습니다. D108은 더 나은 대체 출처가 존재하는 이
방식의 특수한 경우가 되고, 동결이 일반적인 경우입니다. 이것은 D-번호를 받을 사안이지만 아직
설계되지 않았습니다: 아직 은퇴가 한 번도 일어나지 않았고, 첫 실제 사례(EOL 날짜가 이미 지났고
ALAS2 피드가 그냥 멈춰버릴 수 있는 종류인 Amazon Linux 2가 가장 유력합니다)가 세분성 — 키,
provider, 릴리스 — 그리고 동결된 키가 나중에 완전히 은퇴되는 방식을 결정해야 합니다.

**다시 볼 때는** 첫 진짜 은퇴가 일어날 때이며, 그때 그로부터 carry-forward를 설계합니다. 그 전에
추가된 `force` `workflow_dispatch` 입력은 위에서 말한 비상 스위치일 뿐, 이 항목의 해결책이
아닙니다. 이 가드가 평상시 운영에서 오작동한다고 의심되지는 않습니다: #135의 코드에서,
run 35597572338(2026-09-21)은 `ghcr.io/kun9497/assay-db:v9 carries no advisory-coverage
annotation; comparing against a baseline unpacked from its layer (1508914 advisories, 3
rating source(s))`를 찍은 뒤 발행되었고, run 35719130610(2026-09-22)은 그런 줄 없이
발행되었는데, 그 기준선을 앞선 실행이 써둔 annotation에서 읽었기 때문입니다.

---

### 2026-09-01 성능 감사 — 취한 것, 반박된 것, 기다리는 것

스캔·빌드 경로의 프로파일 기반 감사(실제 3.75 GB 아티팩트, finding 12,742건을 내는
4,656-컴포넌트 스트레스 SBOM; pprof CPU+alloc). 기준선: 스트레스 스캔당 Match 660 ms /
449 MB / 4.94M allocs; 빌드 24m47s의 98.8%는 provider 다섯 개. 무위험 항목 넷을 같은 날
채택: severity.Highest의 Match별 memo(33,305회 CVSS 채점의 89.9%가 이미 채점된 vector
집합의 재파싱 — Match의 ~7%, 할당 ~200 MB 절감, 쓰레기 vector가 cache key를 공유할 수
없도록 구분자-앨리어싱 우회 포함), SARIF rule help를 두 번 대신 한 번 계산(실측 렌더
−7.7% / 할당 −20%, 바이트 동일), pep440의 SubexpIndex 선형 탐색을 init 시점 map으로
호이스팅, OSV 아카이브를 RAM 대신 임시 파일로 스풀(Ubuntu의 601 MB 압축 아카이브가 빌드
최대 단일 RSS 항목이었음; D64 스풀 형태는 이미 저장소에 세 번 존재).

**숫자로 반박됨, 재논의 방지를 위해 기록:** Match 전체에 bbolt View 하나를 공유하는 것은
1.4%의 가치(트랜잭션 28,063 × ~330 ns)에 freelist 고정 위험 — 불채택; json.Unmarshal을
Decoder로 바꾸는 것은 실측상 더 느림(+10% 시간, +71% 할당); `GOEXPERIMENT=jsonv2`는 판
위에서 가장 큰 지렛대(Match −25%)이나 Fedora의 body 중단 재시도 분류를 깨므로 —
2026-08-24/25 nightly를 죽인 바로 그 실패 — **거부**; jsonv2가 기본값이 되고 재시도
분류를 다시 도출하면 재검토; 렌더러 들여쓰기 제거는 렌더러 할당을 반으로 줄이지만 계약인
바이트를 바꿈(jq, code scanning); 빈 enrichment 버킷 가드는 3.9 ms 절약 — 불채택.

**트리거와 함께 보류, 불변식 사전 기록:** Bodhi 페이지 병렬 fetch(2,158 레코드에 6m02s,
빌드 벽시계의 ~20% — 비동기화 공유 `*stats`와 페이지별 재시도 분류가 불변식); serial
emit을 유지한 provider 아카이브 prefetch(emit 순서가 중복-ID 승자를 결정 —
osv/record.go 자체 이력의 실측된 clobbering 버그); KISA enrichment 쓰기 배칭(~30 s,
로컬 빌드만 해당, 배칭은 중도 실패 시 살아남는 레코드를 바꿈). **재검토 시점**: 빌드
벽시계가 실제로 아플 때 — 오늘의 nightly에는 수 분의 여유가 있음. 정직한 스캔 천장:
Match의 59%는 advisory blob의 encoding/json 디코딩이고, 무버그 지렛대로는 닿지 않음;
스키마 쪽 해법(패키지별 affected slice)은 D6/D13 영역이고 전체 재빌드임.

---

### KEV mirror fallback — nightly가 실제로 그것 때문에 실패할 때까지 보류

KEV provider는 CISA 카탈로그를 cisa.gov 한 곳에서만 받습니다. 다른 곳의 운영
경험(사용자 자신의 CWPP 파이프라인이 curl로 같은 endpoint를 치는 환경)에서는 그
CDN이 간헐적으로 403을 냅니다 — 맨몸 라이브러리 User-Agent에 대한 봇 필터링 —
그리고 CISA의 공식 GitHub mirror(`cisagov/kev-data`,
`jsonFiles/knownExploitedVulnerabilitiesCatalog.json`)를 우선으로 두고 cisa.gov를
fallback으로 삼아 우회합니다. assay는 그 경험에서 값싼 예방 절반만
취했습니다(요청에 이름 있는 User-Agent, 2026-08-31). mirror-fallback 절반은
의도적으로 취하지 않았습니다: 이 프로젝트의 nightly에서 KEV fetch 실패는 관측
0건이고(nightly를 실제로 문 provider는 Fedora Bodhi의 connection reset,
2026-08-24), kev.go에는 이미 D58 retry/backoff가 있으며, fallback 경로는 한 번도
본 적 없는 실패를 위해 두 번째 URL seam, 순서 테스트, 은폐 방지 경고까지
치러야 합니다. 만약 만든다면 cisa.gov 1차, mirror 2차 순서로 — mirror는
카탈로그가 바뀔 때만 커밋되어 뒤처질 수 있음 — 그리고 fallback을 쓸 때마다
크게 경고해서 오래 죽은 primary가 그 뒤에 숨지 못하게 해야 합니다.

**재검토 시점**: nightly db-publish가 KEV fetch로 처음 실패하는 날.

---

### 신선도 한 줄 요약과 죽은 Amazon extras topic 6개

**2026-10-02에 D113으로 해결함.** Amazon provider의 `DataAsOf`는 이제 그 *활성(active)*
저장소들 중 가장 오래된 것입니다: updateinfo가 2년 넘게 아무것도 발행하지 않은 extras
topic은 closed로 치고 하한을 정하지 않으며, core 저장소는 결코 closed되지 않으므로
core가 조용해지면 여전히 날짜를 끌어내립니다 — 이 stalest-wins 규칙이 애초에 잡으려는
바로 그 실패입니다. `db status`는 어느 topic이 closed인지 나열합니다. 아래의
2023-09-25 날짜는 `selinux-ng` 자신의 closed topic이었던 것이고, 죽은 extras topic
여섯 개가 더 이상 하한을 정하지 않게 된 지금, 다음 nightly 빌드에서 아티팩트의
`data-as-of`는 core 자신의 날짜로 옮겨갑니다.

**2026-08-27에 조사함.** `assay db update`가 "upstream data as of 2023-09-25"를
찍는 것은 결함이 아니라 '진짜' 데이터입니다: AL2 extras topic 6개(selinux-ng,
ruby2.6, postgresql11, mono, httpd_modules, golang1.19)는 정확히 그 날짜 이후로
ALAS advisory를 하나도 발행하지 않았습니다 — selinux-ng의 평생 단 한 번뿐인
업데이트, 2023-09-25T22:00:00Z가 코퍼스의 최솟값입니다 — 그동안 다른 모든
피드는 며칠 이내로 최신입니다(Amazon 하위 피드 75개, OSV zip 18개, Red Hat,
Oracle, SUSE 전부에 걸쳐 실전 확인함). D12의 stalest-wins 규칙이
`amazon.Fetch`의 fold 안에서 한 번, 그리고 ~20개 provider에 걸쳐 다시 한 번
적용되어, 거의 죽은 부가 채널 하나가 다른 곳에서는 며칠 단위로 신선한
~427,000-레코드 아티팩트 전체의 숫자 하나를 정하게 둡니다. `db status`는
이미 provider별 진실을 공개하고 있습니다.

**2026-08-27에 완료**(트리거-감사 라운드 — "pull.go가 다음에 열릴 때"가 쓰인 바로
그날 발동했습니다): `db push`는 이제 어느 출처가 그 하한을 정했는지를
`dev.assay.data-as-of-source` annotation에 기록하고, `db update`의 줄은 "upstream
data as of 2023-09-25 (stalest source: amazon; per-source dates: assay db status)"로
읽힙니다. 날짜 자체는 바뀌지 않았습니다 — D12의 하한은 여전히 하한입니다 — 그리고
이 annotation 이전에 발행된 아티팩트는 빈 귀속 대신 맨 줄을 그대로 유지합니다.

---

### ~~우분투 finding에는 fix state가 없다~~ — D85에서 해결

D52가 "벤더가 영영 안 고침"과 "아직 안 고쳐짐"을 가르고 D53이 우분투를 들였지만, 우분투 finding은
전부 `unknown`으로 나옵니다. 실제 ubuntu:22.04 스캔에서 104건 전부이고, 같은 이미지에서 grype는
**15건을 wont-fix로** 표시합니다.

**이유.** matcher 버그가 아닙니다. OSV의 우분투 export에는 fix state 필드가 아예 없습니다. grype는
vunnel을 통해 Canonical의 Launchpad CVE 트래커에서 받는데, 거기서 상태는 OSV가 표현하지 않는
패키지별 pocket 주석입니다. finding이 추측 대신 `unknown`이라고 말하는 것은 D17의 규율이고 그
데이터에 대해서는 옳은 답입니다 — 다만 정보는 존재하고 assay가 그걸 안 읽고 있습니다.

**2026-08-21에 해결(D85)했고, D1 질문은 물었던 것보다 작게 스스로 답했습니다.**
이 항목이 저울질했던 두 선택지 중 어느 쪽도 택하지 않았습니다: 두 번째 provider도
아니고(Ubuntu의 OSV 레코드는 alias가 없어서 D25 그룹핑이 조인할 것이 없었습니다),
교체도 아닙니다. OSV provider 자신이 변환 시점에 tracker를 참조해 fix 없는 메인라인
range에 `Range.FixState`를 찍습니다 — Red Hat과 SUSE가 이미 쓰는 D52 이음매이고, 새
render/gate 코드는 0줄입니다. tracker는 `git`을 셸아웃해 받아옵니다(Launchpad의
cgit는 스냅샷을 거부합니다; Security API는 대량 동기화에 ~33시간이 걸리고 부트스트랩할
수 없습니다) — 프로젝트의 첫 빌드 시점 도구 의존성이고, db build에만 해당하며, D14는
그대로입니다. 결과: ubuntu:22.04에서 grype와 정확히 일치(같은 wont-fix 쌍 15개, CVE
8개).

---

### ~~무엇도 끝났다고 하기 전의 전체 QA 패스~~ — 1차 실행 2026-08-19

**아키텍처 표가 다 채워진 시점에**(D70으로 전 칸 굵음) 실행했습니다. 이 항목이 이름 붙인 네 결함
부류를 감사자 다섯이 병렬 수색하고, 발견마다 그것을 입증할 정확한 1줄 변이를 첨부하게 했으며,
격리된 워크트리에서 **전체 스위트**로 검증 — 교차-슬라이스 요구를 기계화한 것입니다.

**결과: 발견 25건, 변이 검증 9건, 검증된 전부가 진짜(오경보 0).** 확정 구멍은 같은 날 그 변이를
red로 만드는 테스트로 전부 닫았습니다: jar arm의 `Unread.Failed` 미보증(손상 .jar가
`--fail-on-incomplete`에도 exit 0), OSV 0-레코드 가드가 Alpine만 보증, NVD의 emit 오류 삼킴
(`db update` 중 store 쓰기 실패가 성공 보고), D68 comparer 4종의 **레지스트리** 배선 미검증
(헬퍼-덮임-호출-없음의 일곱 번째 사례 — `"RubyGems": SemVer{}`가 생존), `--db-max-age` 파싱 후
버려짐, knvd URL 타이브레이크, D3 `upstream` 식별자와 D41 source-버전 비교의 소비측 미보증,
그리고 부분문자열-단언 부류를 잡으려 쓴 테스트 안의 부분문자열 단언 하나.

**라운드 2(2026-08-20)가 라운드 1에 남았던 14건 전부를 테스트만으로 닫았습니다(#65).**
라운드 3(2026-08-22)은 D77–D87 표면을 훑었습니다: 발견 24건, 그중 high/medium 12건을
격리된 워크트리에서 뮤테이션으로 적대적으로 검증했고 — **12건 중 12건이 생존**했습니다,
전부 진짜 미보증 가드였습니다(EOL slug 테이블, D52의 fixless-only 찍기 불변식, Oracle의
스트림 unescape, D12의 stalest-wins, D20 커버리지 쓰기 두 곳, lookupEOL의 DistroID
쪽 절반이 그중에 있습니다); 12건 전부 테스트만으로 닫았습니다(#76). **라운드
4(2026-08-26)가 남은 12건 전부를 테스트만으로 닫았습니다(#83)** — 그리고 라운드 3의
저널이 자기 검증을 잘못 기록했다는 것을 찾아냈습니다: matcher finding 두 건(그중
D80의 streamMatched empty-vs-empty, high 하나)이 검증됨으로 기록됐지만 실제로는
#76으로 닫힌 적이 없었습니다; 라운드 4 에이전트는 저널 대신 #76의 실제 diff에서
작업 집합을 뽑아냈고, 이것이 이제 앞으로의 라운드를 위한 기록된 규칙입니다.
라운드 5(2026-08-27)는 D93-D101을 훑었습니다(차등 제도화, 다섯 개의 소규모
배포판, Hummingbird, Bitnami, extras/marker 슬라이스 둘, 그리고
DataAsOf-귀속 수정) — 그리고 미보증 가드 **17건**을 테스트만으로
닫았습니다(#98) — 지금까지 가장 큰 라운드였고, 읽기 전용 분석 에이전트들이
후보 mutation을 병렬로 제안하는 동안 main loop가 모든 테스트를 단독으로
적용하고 검증하고 작성했습니다(한 번에 한 writer만이라는 규칙). 17건 전부가
라운드가 끝나기 전에 자기 자신의 mutation에서 red로 확인됐습니다; 초안
픽스처 두 개는 잡아내지 못한 채 통과했다가(1+1로 대칭이었던 arch 카운터
교체, APK와 RPM 둘 다에서 우연히 일치했던 버전 쌍을 쓴 BellSoft comparer
테스트) 진짜로 잡아낼 때까지 수리했습니다 — 라운드 3의 "이름은 맞게
붙였지만 그것으로는 실패할 수 없었던" 함정이고, 모두에 대해 delete하면
red가 되는지 검증해서 피했습니다. 하이라이트: 배포판 계열 하나
전체(BellSoft Hardened Containers)가 한 번도 Match를 거치지 않아서 그
comparer 타입이 검사되지 않았습니다; PullSeed는 신선도-귀속 줄의 테스트되지
않은 자기만의 복사본을 갖고 있었습니다; 코드 주석이 약속했던 DataAsOf
동점-처리 결정성에는 실제 동점 상황을 담은 픽스처가 없었습니다. QA
백로그: 비어 있음. 원래 항목은 아래에 이어집니다.

**왜 가정하지 않고 적어두나.** 이 프로젝트의 모든 슬라이스가 자기 테스트와 자기 뮤테이션 라운드를
갖고 출하됐는데도, 뮤테이션이 그중 넷에서 진짜 결함을 찾았습니다 — 헬퍼는 덮이고 그것을 부르는
배선은 안 덮인 두 건을 포함해서요. 슬라이스별 검토가 못 잡은 이유는 각 슬라이스의 테스트가 그것만
놓고 보면 완전해 보였기 때문입니다.

**여기서 실제로 깨진 것을 근거로, 무엇을 봐야 하나:**

- **헬퍼가 아니라 배선.** 반복된 결함입니다. 함수는 따로 테스트되는데 그걸 누가 부른다는 단언이
  없습니다. 지금까지 네 건(실패 경로의 타이밍 보고, store 분해 값이 표에 도달하는지, SARIF의
  not-evaluated 규칙 선언, `Ecosystems` 항목).
- **substring 단언.** CLAUDE.md에 두 번 기록됐고 그 뒤로 두 번 더 나왔습니다. 한 번은 바로 그
  종류를 잡으려고 쓴 테스트 안에서.
- **슬라이스 간 상호작용.** 지금까지 모든 뮤테이션 라운드가 한 패키지에 갇혀 있었습니다. 한
  슬라이스의 코드를 변형하고 다른 슬라이스의 테스트를 돌려본 적이 없습니다.
- **exit code 계약 전체.** D11이 2 > 1 > 0을 고정하는데, 각 게이트는 자기 플래그에 대해서만
  테스트됐지 서로에 대해서는 아닙니다.

**언제 할까.** 기능 추가가 멈췄을 때. 슬라이스 중간에 하면 곧 바뀔 모양을 재는 것이고, 값은 훑기가
통째일 때 나옵니다.

---

### Docker 데몬을 이미지 소스로 쓰기

`assay`는 레지스트리, `docker save` tarball, OCI layout 디렉터리에서 이미지를 읽습니다.
Docker 데몬과는 대화하지 않습니다.

**왜 미뤘나.** 측정 결과, `go-containerregistry/pkg/v1/daemon`을 import하면 링크되는 의존성이
**모듈 9개·패키지 46개에서 27개·114개로** 늘어납니다. moby 클라이언트와 그 전이 의존성이
딸려오기 때문입니다. 자기 의존성 그래프 자체가 사용자에게 신뢰를 요구하는 대상인 취약점
스캐너에게 이는 큰 증가이고, 그 대가로 얻는 것은 네 소스 중 **유일하게 우회로가 있는** 것입니다 —
로컬에 이미 있는 이미지는 `docker save`로 넘기면 tarball 소스가 읽습니다.

**언제 다시 볼까.** `docker save`가 불가능한 이미지가 생겼을 때. 디스크를 거치는 왕복이 병목이
될 만큼 큰 이미지가 현실적인 경우입니다. 또는 daemon 패키지의 의존성 트리가 줄었을 때.

**해둔 대비.** `source.Open`이 스킴 접두사로 분기하므로 `docker:` 접두사와 case 하나가 변경의
전부입니다. `source.Image` 아래쪽은 레이어가 어디서 왔는지 알지 못합니다.

### ~~커버가 부분적일 때 스캔을 실패시킬 것인가~~ — 슬라이스 4에서 해소

`--fail-on-incomplete`는 평가되지 않은 패키지가 있거나 끝내지 못한 검사가 있으면 **2**를
반환합니다. 1이 아니라 2인 이유는 D11이 이미 "신뢰할 수 없는 결과"에 2를 할당해 두었고 부분
커버가 만들어내는 것이 정확히 그것이기 때문입니다. 따라서 `--fail-on`과 함께 걸리면 2가 이깁니다.

발동 조건은 첫 번째 카운트 하나가 아니라 `NotEvaluated > 0 || IncompleteChecks > 0`입니다.
좁은 해석은 실제 사례로 검증해 기각했습니다 — 모든 패키지를 검사했지만 권고 하나를 판정하지 못한
스캔은 "this is NOT a clean result"를 찍는데, 좁게 잡으면 플래그를 켠 채로 0을 반환합니다.
리포트가 판정과 모순되는 상태이고, 이는 `Summary`의 주석이 스스로 금지한 것입니다.

게이트는 opt-in이므로 기본 동작은 그대로입니다. 미커버 패키지는 여전히 "Not evaluated"에 개수와
함께 표시되고, 게이트를 요청하지 않은 스캔은 여전히 finding만으로 종료 코드를 정합니다. 이 항목을
미루게 했던 반론 — 버전 하나 파싱 실패로 빌드가 깨진다 — 은 기본값이 아니라 플래그로 만드는 것으로
답했습니다.

---

### KISA/KNVD를 독립 매칭 소스로 쓰기

현재 범위는 **보강 전용**입니다. OSV로 이미 매칭된 finding이 CVE ID 조인을 통해 한국어 설명,
KISA 심각도, KNVD 링크를 가져옵니다. KVE 항목이 자체적으로 finding을 만들지는 않습니다.

**왜 미뤘나.** KNVD 권고 상당수가 국산 상용 소프트웨어를 산문으로 기술합니다("한글 2020 버전 x
이하"). 생태계도, purl도, 패키지 이름도 없습니다. 이걸 매칭하려면 패키지 매칭이 아니라 CPE식
*제품* 식별이 필요합니다 — 두 번째 매처에 더해, 패키지가 아니라 설치된 제품을 보고할 수 있는
cataloger가 있어야 합니다. 현재 타깃과도 잘 맞지 않습니다. 컨테이너 이미지와 소스 트리에
한컴오피스는 들어 있지 않으니까요.

**언제 다시 볼까.** 타깃이 호스트나 워크스테이션으로 확장될 때, 또는 KNVD의 서버 사이드·오픈소스
소프트웨어 커버리지가 그 자체로 의미 있을 만큼 두터워질 때.

**해둔 대비.** `Advisory.Source`가 어느 provider가 준 레코드인지 기록하고,
`Advisory.Aliases`와 `Advisory.Upstream`을 함께 읽습니다. **둘 다**인 이유는 OSV 1.7이 CVE 링크를
`upstream`에 두기 때문이며, 한쪽만 읽으면 조인이 조용히 실패합니다(D3).

이 한 쌍은 원래 "CVE↔KVE 매핑을 담는다"는 이유로 정당화됐습니다. 그렇지 않습니다. 2026-08-02
측정 결과, KNVD 공개 검색은 `KVE-2024-0771`은 물론 `KVE`라는 문자열 자체에 대해서도 0건을
반환하는 반면 같은 검색이 CVE는 찾습니다(대조군). KVE 번호는 실재하고 제3자가 인용하지만 그것으로
조회되는 공개 레코드가 없으므로, 매핑할 KVE 쪽이 없습니다. D3은 영향받지 않습니다 — 두 필드를 모두
읽어야 한다는 것은 OSV 안에서 독립적으로 확인됐고, Go 레코드는 `aliases`에, Alpine 레코드는
`upstream`에 CVE를 담습니다.

---

### 악성 패키지 신고(`MAL-*`)

OSV에는 `MAL-*` 레코드가 있습니다 — 패키지가 취약점을 **포함한다**가 아니라 패키지 자체가
**악성코드다**라는 신고입니다. 수집 단계에서 버립니다(D15).

**왜 미뤘나.** 덜 중요해서가 아닙니다 — 실제로 악성인 의존성은 대부분의 CVE보다 급합니다 —
**성격이 다른 finding 클래스**이고, 슬라이스 1은 두 번째 클래스를 설계할 자리가 아니기
때문입니다. 4,000건 표본 측정 결과:

- **심각도가 단 하나도 없음.** 4,000건 중 0건이 `severity` 필드를 가졌습니다. `--fail-on high`가
  비교할 대상 자체가 없습니다.
- **수정 버전도 사실상 없음.** 4,000건 중 1건만 `fixed` 이벤트가 있었고, 나머지는 상한 없는
  `{"introduced": "0"}` 입니다. 즉 *모든* 버전이 악성이라는 뜻이고, "1.2.4로 올리세요"라고 할
  대상이 없습니다.
- **용량.** npm 223,869건 중 216,865건입니다. 이걸 수집하면 슬라이스 1 데이터베이스가 약 86 MB에서
  약 430 MB로 늘어납니다.

**제대로 지원한다면 무엇이 필요한가.** 판정의 성격이 근본적으로 다릅니다 — "취약한 버전이
설치되어 있으니 올리세요"가 아니라 "이 패키지는 악성코드다, 제거하고 침해를 가정하라"입니다.
따라서:

- CVE 표의 심각도 한 줄이 아니라, 자체 표현 방식을 가진 **별도 finding 클래스**
- 심각도 기반 `--fail-on`으로는 표현할 수 없으므로 **자체 게이팅**. 악성 패키지는 무조건 빌드
  실패가 타당하다고 볼 여지가 큽니다
- 존재하는 경우 `database_specific.iocs` 노출 — 공격자가 통제하는 도메인 같은 침해지표입니다.
  CVE finding에는 대응물이 없는 **침해대응 데이터**로, 이그레스 로그에서 무엇을 찾아야 하는지를
  알려줍니다. 다만 희소합니다. `MAL-2024-*` 표본에는 하나도 없었습니다
- `withdrawn` 레코드 처리. 여기서는 취약점 데이터보다 비율이 높습니다(표본 4,000건 중 52건)

**언제 다시 볼까.** 슬라이스 4에서 finding 보고 방식이 확립된 뒤. 그래야 두 번째 클래스가 들어갈
자리가 생깁니다. 나중에 덧붙이기보다 그 설계 작업과 함께 가는 편이 낫습니다.

**해둔 대비.** `Advisory.Kind`를 슬라이스 1부터 저장하므로, 활성화는 스키마 변경이 아니라
provider 필터 변경입니다. `withdrawn` 필터링(D16)은 이미 두 클래스 모두에 적용됩니다.

*참고: 업스트림 소스는 `ossf/malicious-packages`로, Checkmarx 같은 벤더들의 탐지 결과를
취합합니다. 출처는 `credits`에 있습니다.*

---

### ~~Debian 패키지 지원~~ — 슬라이스 ⑪에서 해소 (D40–D42)

첫 컨테이너 슬라이스는 Alpine만 다뤘습니다.

**왜 미뤘나.** 배포판마다 `Comparer` 하나와 생태계 매핑이 듭니다. Alpine의 버전 체계(`-rN`
접미사)가 셋 중 가장 단순해서, OS 패키지 경로 전체 — purl → 배포판 릴리스 → `Alpine:vX.Y` 조회 →
apk 비교 → finding — 를 **가장 싸게 증명합니다.** Debian의 `epoch:upstream-revision` 체계와
Ubuntu의 ESM/백포트 표현은, 이미 동작이 확인된 경로 위에 얹는 추가 작업입니다.

**2026-08-07에 D40–D42로 해소.** 방아쇠가 당겨졌고, 결정적 질문 — Debian에 Red Hat의 백포트
문제가 있는가 — 은 측정으로 답이 났습니다. 없습니다. Debian은 백포트를 버전에 적고
(`7.74.0-1.3+deb11u10`), Debian 자체 트래커와 대조한 (CVE, 소스, 릴리스) 삼중항 169,282개가 하나도
엇갈리지 않습니다.

해둔 대비가 유효했습니다. `Package.Source`에 이미 `Version` 필드가 있었고, 그것이 정확히 D41이
필요로 한 것이었습니다 — binNMU는 소스를 건드리지 않고 바이너리만 다시 빌드하므로 Debian 패키지의
13–15%가 바이너리와 다른 소스 버전을 달고 있고, OSV의 권고는 소스 기준으로 쓰여 있습니다.

**Ubuntu는 함께 오지 않았고**, 아래에 자기 항목이 생겼습니다.

---

### ~~Ubuntu 패키지 지원~~ — 슬라이스 ⓲에서 해결(D53)

**왜 미뤘나.** 버전 체계가 아닙니다 — D40이 추가한 dpkg comparer가 Ubuntu 리비전
(`2.4.4-2ubuntu17.10`)을 그대로 처리합니다. 다른 두 가지입니다.

OSV는 Ubuntu를 `Ubuntu:24.04:LTS`로 키를 잡고, Pro와 FIPS 계보 —
`Ubuntu:Pro:FIPS-updates:18.04:LTS`, `Ubuntu:Pro:20.04:LTS` — 가 **같은 릴리스**를 서술합니다.
릴리스만으로 된 생태계 키는 그 둘을 분리하지 못하므로, ESM으로 패치된 시스템을 스캔하면 비-ESM
계보의 fixed 버전에 매칭되어 취약하다고 보고합니다. 체계적 오탐이고, D6의 "릴리스가 키에
들어간다"만으로는 부족합니다. 키가 계보까지 담아야 하는데, 이것은 배포판 매핑에 줄 하나를 더하는
문제가 아니라 생태계 키가 무엇을 뜻하는지에 대한 결정입니다.

코퍼스도 압축 해제 6.03 GB로 Debian의 254 MB와 다르므로, provider가 레코드를 통째로 파싱하는
대신 스트리밍해야 합니다.

이 글을 쓸 당시 두 숫자가 다 틀렸고, 정정하면 해야 할 일이 바떌니다. Debian을 383 MB로 적었는데
내용이 실제로 나가는 254 MB가 아니라 4 KB 할당 블록 때문에 부풀려진 디스크 수치였습니다
(레코드 평균이 4 KB라 블록 하나와 비슷합니다). 그리고 비용의 원인은 `versions[]`가 아닙니다.
그것은 우분투 바이트의 23.2%이고 Debian은 49.5%라, 오히려 우분투 쪽이 비율상 **작습니다.**
배수를 만드는 것은 레코드당 affected 항목 수입니다 — 38.9 대 3.4 — 각 레코드가
(계보 × 릴리스 × 바이너리 패키지)마다 하나씩 싣기 때문입니다. 그래서 계보 항목을 버리는 것이
정확성 결정이면서 동시에 크기 결정입니다 — D53을 보십시오.

**2026-08-10 해결.** 이 항목이 요청한 측정을 해서 풀었고, 그 측정이 이 항목이 예측한 방향을
뒤집었습니다.

항목은 오탐을 예상했습니다. 같은 릴리스에서 메인라인과 계보의 fixed 버전을 둘 다 가진 (CVE, 패키지)
쌍 중 **67개 전부가 다르고, 67개 전부에서 계보 쪽이 더 높게 정렬됩니다.** Canonical이 같은 베이스
버전에 `+FipsN`을 붙이고, dpkg는 `+` 접미사가 붙은 문자열을 그것이 확장한 문자열보다 위로
정렬합니다. 그래서 메인라인이 항상 더 낮은 기준선이고, 오류는 FIPS 호스트에서의 **조용한 미탐**이지
헛경보가 아닙니다 — 실제 22.04 이미지에서 136개 중 72개, 24.04에서 23개 중 14개이며 전부 그 방향이고
반대 방향은 하나도 없습니다. 항목이 기술한 오탐 경우는 아예 시험할 수 없었습니다. 22.04가 아직 표준
지원을 벗어나지 않아 대조할 ESM-infra 레코드가 없습니다.

D53은 메인라인만 키를 잡고, 계보로 빌드된 패키지는 그 자신의 버전 접미사로 탐지해 평가 불가로
보고합니다 — 살아남는 유일한 신호입니다. Canonical이 문서로 권장하는 FIPS/ESM 이미지 빌드 방법이
자격 설정 파일을 전부 지우면서 패치된 바이너리만 남기기 때문입니다. 그것이 왜 우분투의 탐지
가능성을 RHEL보다 나은 게 아니라 나쁘게 만드는지, 그리고 6.03 GB 사쇼를 수집 시점에 어떻게
줄이는지는 D53을 보십시오.

**남은 공백 둘은 닫지 않고 기록합니다:**

- **Realtime과 Nvidia-BlueField.** 이 계보들은 버전 접미사가 아니라 패키지 **이름**
  (`linux-realtime`, `linux-bluefield`)으로 갈려서 D53의 탐지기가 볼 수 없습니다. 컨테이너
  이미지에는 커널이 없으니 호스트 스캔의 공백입니다. assay가 실행 중인 호스트의 `/proc`을
  읽게 되거나, 이름 기반 규칙이 측정을 얻으면 다시 봅니다.
- **계보 이미지를 한 번도 시험하지 못했습니다.** 위의 모든 숫자는 메인라인임이 확인된 이미지의
  버전을 계보 임계값과 비교한 것입니다. 익명으로 받을 수 있는 Pro/FIPS 이미지가 없기 때문입니다 —
  유료 마켓플레이스 구독 뒤에만 있습니다. 탐지기는 Canonical의 advisory 데이터와 syft의 정규식에
  기대고 있고, 실제 설치된 패키지를 관찰한 것은 아닙니다. 그런 이미지가 닿게 되면 다시 봅니다.
---

### ~~RHEL 계열 패키지 지원~~ — 슬라이스 ⓫–⓭에 걸쳐 해결(D43–D50)

**왜 미뤘나.** 서로 독립적인 장애물이 둘로 기록되어 있었습니다. 패키지 목록을 읽으려면
`/var/lib/rpm/*` 를 파싱해야 하는데 이건 바이너리 데이터베이스입니다 — 구버전은 BerkeleyDB,
RHEL 9+ 는 SQLite — 순수 Go rpmdb 파서가 필요합니다. 별개로, Red Hat은 수정을 백포트하므로
Red Hat 자체의 수정 버전 데이터 없이 업스트림 버전만 비교하면 오탐이 납니다.

**두 번째 장애물은 서술이 틀렸습니다. 2026-08-07 측정.** Red Hat의 OSV 내보내기는 업스트림
버전이 아니라 네이티브 NEVRA를 담고 있습니다. 21,851개 레코드의 fixed 이벤트 588,150개가 전부
epoch와 release를 달고 있고, 95.8%가 `.elN`을 달며, 나머지는 대문자 형태를 쓰던 RHEL 3–5 시절
레코드인데 이들도 둘 다 답니다. 업스트림 모양의 fixed 버전은 아카이브 어디에도 없습니다.

```
RHSA-2024:4312  CVE-2024-6387 (regreSSHion, 업스트림은 9.8p1에서 수정)
  ecosystem "Red Hat:enterprise_linux:9::baseos"  package "openssh"
  fixed: "0:8.7p1-38.el9_4.1"
```

수정이 업스트림 버전을 건드리지 않고 백포트 전체가 release 필드에 들어 있습니다 — Debian이 자기
관문을 통과한 것과 같은 메커니즘입니다. 실제 `ubi9` 이미지로 확인하면 패치된 패키지가 전부 fixed로
읽힙니다. 설치된 `openssl-libs 1:3.5.5-6.el9_8` 대 advisory의 최대 fixed `1:3.5.5-4.el9_8`,
`glibc`·`systemd-libs`·`libxml2`도 마찬가지입니다. 장애물이 예측한 체계적 오탐은 재현되지 않습니다.

**첫 번째 장애물은 실재하지만 가정보다 쌉니다.** 그래서 인벤토리 절반이 먼저 나갔습니다. D44 참조 —
스캐너는 데이터베이스를 열거만 하므로, rpm 자신의 읽기 전용 BerkeleyDB 백엔드를 850줄짜리 C로
만드는 해시 인덱스가 전부 사표(死票)입니다.

**틀린 장애물 하나를 다른 셋이 대신하고, 이들은 여전히 매칭을 막습니다:**

- **OSV Red Hat 피드는 errata 전용입니다.** affected 항목 588,150개 중 fixed 버전이 없는 것이
  0개라서, "affected, will not fix", "fix deferred", "out of support scope"를 아예 표현할 수
  없습니다. Red Hat의 CSAF VEX 피드에는 CVE가 62,983개, OSV에는 23,668개 —
  **39,372개가 VEX에만 있고 그중 19,341개가 2023년 이후**이며, 독립된 두 표본에서 그중 37–43%가
  fix 없이 base OS RPM을 `known_affected`로 지목합니다. 이 피드만으로 만든 스캐너는 그 전부를
  clean으로 보고합니다. 이 프로젝트가 피하려고 존재하는 바로 그 조용한 미탐이고, D43이 RHEL
  finding을 내지 않는 이유입니다.
- **ecosystem 키를 이미지에서 유도할 수 없습니다.** mainline, `rhel_eus`, `rhel_aus`,
  `rhel_tus`, `rhel_e4s`, 마이너 단위 변종에 걸쳐 키가 903개이고, 그 아래로 저장소 단위
  (`::baseos`, `::appstream`, `::crb`, `::realtime`, `::nfv`)까지 갈립니다. (CVE, 패키지, major)
  그룹의 53.1%가 키를 넘나들고, 29.7%는 어느 키를 고르느냐에 따라 fixed 버전이 *달라집니다*.
  `/etc/os-release`는 마이너 버전을 주지만 지원 채널은 구독 속성이라 파일시스템에 표현이 없습니다.
  키 모양도 다섯 가지이고, RHEL 10은 흔한 모양으로 쓴 파서가 조용히 버리는 3부 형태
  (`Red Hat:enterprise_linux:10.2`)를 씁니다. 무관한 제품이 같은 이름공간을 씁니다
  (`Red Hat:openstack:10::el7`, `Red Hat:jboss_enterprise_application_platform:6` 9,118건).
  `Red Hat:` 접두사 매칭은 이들을 함께 끌어옵니다.
- **modularity 라벨이 아카이브에 없습니다.** purl 588,150개가 전부 qualifier 없이 비어 있고,
  스트림 이름은 버전 문자열에서 복구할 수 없습니다. 버전이 담는 건 플랫폼 빌드와 컨텍스트 해시뿐입니다
  (`1:20.20.2-2.module+el9.6.0+24220+c44c288d`). mainline 그룹의 19.1%가 module 태그이고,
  mainline 키로 좁힌 뒤에도 남는 fixed 버전 모호성의 69%가 module 때문입니다.
  `('CVE-2021-20291', 'buildah', '8')`은 `container-tools`의 두 스트림에서 온 fixed 버전 둘로
  풀립니다. 높은 쪽을 고르면 체계적 오탐이고 낮은 쪽을 고르면 미탐입니다.

**~~AlmaLinux와 Rocky Linux는 더 쉬운 길이 아닙니다~~ — RPM 계열 전체가 해결됐습니다: Rocky는
D71에서, AlmaLinux는 D72에서, Amazon Linux 2/2023은 D73에서, Oracle Linux 5–10은 D74에서,
Fedora는 D75에서, SLES와 openSUSE Leap은 D77에서(D76의 ndb 백엔드 위에서). Tumbleweed는
이름으로 거부합니다 — 롤링 릴리스라 키로 잡을 릴리스 축이 없습니다.** 둘 다 major 버전만으로
키를 잡아 — 각 3개, `/etc/os-release`에서 유도 가능 — 실제로 더 단순했습니다. 당시에는 Alma도
Rocky도 나머지를 못 넘겼습니다:

- ~~**AlmaLinux는 `aliases`도 `upstream`도 0개**입니다. 레코드 5,494개 전부에 대해서. 모든 CVE
  참조가 `related`에 있는데, OSV는 `related`를 alias가 *아니라고* 명시적으로 정의합니다. D3을
  쓰인 그대로 적용하면 AlmaLinux는 **CVE를 0개** 산출하고 D25 rating 조인도 0건입니다. 심각도
  데이터도 전혀 없어서(CVSS 커버리지 0%, Red Hat은 약 84%) D17 하에서 모든 Alma finding이
  `unknown`에 떨어지고 `--fail-on`을 절대 건드리지 못합니다. `related`를 읽는 것은 조인의 의미를
  바꾸는 일이므로 그 자체가 별도 결정입니다.~~ **D72에서 해결됐습니다**, 바로 이것을 위해 D71의
  조사가 미리 마련해 둔 두 결정 위에서입니다: `related`이 CVE 읽기에 합류하되 배포판이 직접 쓴
  레코드로 범위를 좁히고(2026-08-19 측정 5,606건, 전부 `related`을 통해 CVE에 닿음), 요약문의
  맨 앞 심각도 단어("Important: openssh security update")를 `VENDOR_WORD` 심각도 항목으로
  무손실 저장하고 `internal/severity`로 밴드화합니다 — Critical/Important/Moderate/Low, Alma
  자신의 ALSA 요약문이 바이트 단위로 물려받은 RHSA 관례입니다. 둘 다 Alma 이전이 아니라 Alma와
  함께 구현했습니다; Alma는 둘 중 하나라도 없이는 나갈 수 없었던 바로 그 레코드입니다.
- ~~**Rocky Linux의 내보내기는 출시하기엔 너무 불완전합니다.**~~ Red Hat 런타임 패키지 집합 대비
  커버리지 중앙값 0.29, 공유 (CVE, major) 그룹의 83%가 런타임 패키지를 최소 하나 빠뜨리며,
  CVE-2023-38545에 `curl` 하나만 지목합니다(Red Hat과 Alma는 `curl`, `curl-minimal`,
  `libcurl`, `libcurl-minimal`을 모두 지목). 그리고 **CVE-2024-6387은 레코드가 아예 없습니다.**
  **D71에서 그래도 출시했습니다**: 같은 간극이 그대로 있고, 닫는 대신 공개합니다 —
  `rockylinux:` 타깃은 이제 exit 2가 아니라 exit 0이지만, 그 판정은 "Rocky가 발행한 것에 한해
  깨끗함"으로 문서화되어 있지 그냥 깨끗함이 아닙니다.
- Alma는 module 빌드를 `module_el8.5.0+119+9a9ec082`로 쓰고 Red Hat과 Rocky는
  `module+el8.5.0+12582+56d94c81`로 씁니다. AlmaLinux 자신을 매칭하는 데는 이제 더 이상
  문제가 되지 않습니다 — D72는 `almalinux`를 Red Hat도 Rocky도 아닌 Alma 자신의 아카이브
  (`AlmaLinux:N`)로 경로 잡으므로, 어떤 것도 Alma 버전을 다른 배포판의 advisory 버전과
  비교하지 않습니다 — 다만 경로를 공유되는 `elN` 릴리스 문자열이 아니라 `/etc/os-release`의
  `ID`(`rhel` / `almalinux` / `rocky`)로 가르는 이유는 여전히 그것이고, D71의 module-build
  매치 시점 가드(RPM comparer로 게이트되지, ecosystem으로 게이트되지 않습니다)가 처음부터
  두 철자를 모두 인식해야 했던 이유이기도 합니다: AlmaLinux 자신의 피드는 Rocky가
  `module+el` 빌드를 담는 것과 똑같이 `module_el` 빌드를 담습니다.

**해결됐습니다. 인벤토리는 ⓫(D43–D46), advisory 데이터는 ⓬(D47–D49), 매칭은 ⓭(D48, D50)에서
났습니다** — `assay scan ubi9`이 이제 finding을 내고, `--fail-on-unfixable`이 아무것도 고칠 수
없는 것들을 게이트합니다.

**advisory 절반은 슬라이스 ⑬에서 해결됐습니다(D47–D49).** Red Hat의 CSAF VEX 피드를 넣습니다.
문서 67,261개가 advisory 28,907개와 affected 항목 1,918,779개를 내고, 그중 1,278,384개가 fix가
없습니다. 새 의존성은 들지 않았습니다. 매칭까지 끝난 지금, 남은 것은 아래입니다 — 로드맵의 D47–D49와
README의 슬라이스 ⑬ 참조.

아래 *VEX와 무시 규칙* 항목의 "VEX"는 다른 것입니다. 그쪽은 소비자가 VEX를 제공해 finding을
억제하는 이야기이고, 이쪽은 벤더가 영향 여부를 발행하는 이야기입니다.

**여전히 보류.** 제2의 의견으로서의 OVAL v2뿐입니다(RHEL 5–9만 다루고 RHEL 10이 없어서 주
출처가 될 수 없습니다), 그리고 EUS/AUS/E4S 발산을 공개하는 데서 끝내지 않고 닫는 것 — 마지막
것은 어떤 이미지도 담고 있지 않은 채널 신호가 필요합니다. 이 항목이 원래 이름 붙였던 배포판은
전부 이 목록에서 빠졌습니다 — D71부터 D77까지 참조 — 그리고 openSUSE Tumbleweed는 애초에 이
목록에 오른 적이 없습니다: 롤링 릴리스는 키로 잡을 릴리스 축이 없으므로, 미룬 것이 아니라
이름으로 거부합니다.

**~~Oracle Linux 자신은 아직 결정 하나를 빚지고 있습니다~~ — 계보 절반은 D79에서
해결됩니다.** Ksplice 계보와 FIPS 계보 fixed EVR은 수집 시점에 떨어뜨리고(측정값 12,174건,
통계 줄에 셉니다), 설치된 계보 패키지는 matcher가 평가되지 않음으로 보고합니다. Ubuntu
D53과 같은 모양이고 Oracle 자신의 마커 두 개를 씁니다(release 안의 `.ksplice<N>.`, 끝에
오는 `_fips` — 둘 다 전체 코퍼스에 걸쳐 측정했고, provider와 matcher의 마커 사본은 서로
어긋나면 안 되므로 서로 참조하는 주석을 답니다).

남은 것은 트레인 질문이고, 이제 3분의 1만큼 작아졌고 더 잘 규명됐습니다. D74의 첫 수집은
affected 항목 43,123개(모호 (CVE, major, package) 그룹 169,585개)를 떨어뜨렸습니다; D79의
계보 필터가 그중 10,502건을 되찾았습니다 — 24.4%이고, openssl의 모호성 전부가 그 안에
있었는데, 계보 EVR이 메인라인 fix와 충돌해 D74의 가드가 둘 다 버리게 만들었기 때문입니다.
D79 이후 가드는 그룹 158,119개에 걸쳐 항목 32,621건을 떨어뜨리고, 그 구성을
측정했습니다(2026-08-20): kernel* 패키지가 그룹의 83.4%이지만 항목의 40.7%뿐입니다;
perf/bpftool/python-perf(~790건)는 다른 이름의 kernel-트레인 산물입니다; 그리고 가장 큰
비-kernel 이름들 — nodejs(106), postgresql(87), qemu(90) — 은 아예 UEK 문제가 아니라
스트림마다 같은 CVE를 재수정하는 MODULE STREAM입니다, 즉 D71 결정 3이 이미 기록해 둔
MODULARITYLABEL 미룸입니다. 진짜로 열려 있는 질문은 보였던 것보다 좁습니다: kernel과 그
친척들 나머지에 대한 트레인 인지 매칭(또는 최초 fix 유지)이고, 이는 host/rootfs 스캔에서만
득이 됩니다 — 컨테이너 이미지는 kernel을 담지 않으니까요. 그동안 보수적인 방향(잘못된 트레인
매칭 없음)은 그대로입니다.

**D144(2026-10-26)가 kernel 계열 밖의 전부를 가져갔습니다.** fix 가 여럿인 비-kernel 그룹은 더
이상 버리지 않습니다: 그 fix 들을 트레인(`epoch:version` 과 release 의 앞자리 숫자)으로 나누고, 각
레코드는 자신이 가장 낮은 fix 인 트레인마다 구간을 하나씩 담습니다(2026-10-26 아카이브에서 그룹
9,090개, openssh, glibc, 389-ds-base 포함). 여전히 버리는 것은 kernel 계열입니다: `kernel*`, kernel
자체의 소스에서 빌드되는 일곱 이름(bpftool, perf, python-perf, python3-perf, libperf, rtla, rv), 그리고
fix 중에 UEK 빌드가 있는 그룹(그룹 179,104개). 같은 구간이 UEK 의
트레인에도 통하겠지만, host 스캔이 읽는 모든 Oracle kernel 의 판정을 바꾸므로 아래 계기를
기다립니다.

**다시 볼 계기:** host/rootfs 스캔 사용자가 나타날 때 — 이제 kernel-트레인 나머지만
남았습니다. 나머지의 module-stream 조각은 MODULARITYLABEL 매칭이 시작되면서 그리로
넘어갔고(D80; Oracle의 스트림 부착은 D81에서 들어옵니다), 이는 두 번째 계기가 발동한
것입니다.

**이 조사가 만들어낸 다섯 결정은 이제 D71에 있습니다**, 여기가 아니라 — 다음 배포판 슬라이스들이
그것들을 재사용하기 때문입니다: 배포판이 직접 쓴 레코드로 범위를 좁혀 CVE 조인에 `related`를
읽는 것, 무손실로 저장한 벤더 심각도 단어를 NVD 조인과 나란히 두는 것, module 빌드를
stream-match하는 대신 세어서 버리는 것, OSV가 있는 곳에서는 OSV를 주 출처로 삼는 것, 그리고
SLES는 여전히 `ndb` 뒤에 남는 것입니다. D72(AlmaLinux)가 이 다섯 중 앞의 둘을 실제로 쓴 첫
슬라이스입니다 — 로드맵의 D72를 참조하십시오.

**그 목록의 `ndb` 절반이 먼저 해결됐습니다 — D76이 그 포맷을 읽습니다.** 최신 SLES/BCI 이미지는
advisory 문제와 무관하게 독립적으로 측정해도 아예 카탈로그할 수 없었습니다; `ndb`를 미룬 그
근거는 측정해 보니 더 이상 유효하지 않았고, 그래서 백엔드를 만들어 실제
`registry.suse.com/bci/bci-base` 이미지로 검증했습니다(패키지 138개, skip 0건 — 전체 검증은
로드맵의 D76 항목 참조). D76은 의도적으로 카탈로징만 했습니다; advisory 절반 — SUSE 자신의
CSAF VEX 피드, 그리고 그것이 필요로 하는 `sles`/`opensuse-*` 생태계 키와 comparer 라우팅 —
은 D77에서 해결되어, RPM 계열을 완전히 닫습니다.

---

### ~~발행되는 아티팩트가 Red Hat 데이터를 실을 것인가~~ — 슬라이스 ⓰에서 해결(D51)

**싣습니다.** `db push`는 데이터베이스가 담고 있는 것을 그대로 발행하고, 더할 것이 없었습니다. 피드가
67,261개 문서 전부 TLP:WHITE라 KISA(D29)와 달리 벗겨낼 단계가 없습니다.

동시 델타를 넣은 상태로 2026-08-07 같은 기계에서 측정:

| | Red Hat 없이 | 있게 |
|---|---|---|
| 아티팩트 다운로드 | 20.9 MB | **28.7 MB** |
| 디스크상 데이터베이스 | 512 MiB | 1.07 GB |
| `db build` 벽시계 | 약 10분 | 약 28분 |

사용자가 체감하는 것은 다운로드이고, 패키지가 취약하고 수정되지 않을 것이라고 말할 수 있는 유일한
출처에 8 MB를 더 내는 것이 결정 근거였습니다. `REDHAT_ENABLE`도 이에 맞춰 기본 켜짐이 됩니다. 기본값이
아티팩트와 어긋나면 `db build`와 `db update`가 서로 다른 데이터베이스를 내고 `db push`가 더 좁은 쪽을
거절하기 때문입니다. D51 참조.

---

### ~~VEX 아카이브가 자기 변경 피드보다 뒤처짐~~ — 슬라이스 ⓯에서 해결

**왜 미뤘나.** provider는 `archive_latest.txt`가 대는 전체 아카이브 하나만 읽고 그 외에는 아무것도
읽지 않습니다. Red Hat은 그 아카이브를 자기 일정으로 다시 만들고 개별 문서는 그 사이에 바뀌므로,
아카이브만으로 만든 데이터베이스는 최대 하루, 때로는 그 이상 뒤처집니다.

ubi9 차분에서 측정(2026-08-07): grype가 assay에 없는 finding 3건을 찾았고, 전부 CVE 둘에서
왔는데 그 문서들이 `csaf_vex_2026-08-05.tar.zst`가 만들어진 다음 날인 **2026-08-06**에 생겼습니다.
`changes.csv`가 `2026-08-06T03:46:10`과 `2026-08-06T12:51:52`로 기록하고, `index.txt`가 나열하고,
개별 문서 엔드포인트가 서빙하는데 — 아카이브에는 둘 다 없습니다. grype finding 418건 중 3건, 0.7%이고,
그 이미지에서 두 도구가 갈리는 것의 전부입니다.

**닫을 메커니즘은 이미 상류에 있습니다.** `changes.csv`는 3.4 MB이고 모든 문서를 마지막 수정 시각과
함께 나열하며, `index.txt`는 모든 경로를 나열합니다. 아카이브 자체 날짜 이후에 수정된 문서만 받아오면
한정된 추가 요청으로 이 간극이 닫힙니다. provider는 D12를 위해 이미 파일명에서 아카이브 날짜를
뽑아내므로 비교 기준점은 손에 있습니다.

**2026-08-07에 해결.** 아카이브 뒤에 `changes.csv`를 읽었고(D129가 순서를 뒤집기 전까지),
아카이브 자체 날짜보다 새 문서를 개별로 받습니다. 살아남는 실패는 404뿿입니다 — `changes.csv`와 `deletions.csv`가 따로 쓰이므로 그
사이에 철회된 문서는 경합이고, 나머지는 빌드를 실패시킵니다. 간극을 절반만 닫고서 완전해 보이는 것이
더 나쁘기 때문입니다. **D129(2026-10-21)부터 delta가 먼저 돌고** 아카이브 walk는 delta가 받아온
모든 문서를 건너뜁니다: 아무것도 affected 아닌 것으로 정정된 문서는 레코드를 남기지 않습니다 —
아카이브 위의 last-write-wins는 낡은 레코드를 그대로 남겼었습니다(2026-10-20 외부 검토, #5).
올라 있지만 사라진 문서는 여전히 아카이브 사본을 유지합니다.

**처리하지 않는 것과 그 근거.** 아카이브에 있고 그 뒤에 **삭제**된 문서는 여전히 들어옵니다.
삭제된 경로는 `changes.csv`에서 빠지므로 `deletions.csv`만 그것을 대는데, 그 파일은 15 MB에
280,953행입니다. 2026-08-05 아카이브 기준으로 그런 삭제가 **정확히 1건**이었고, 월 약 30건입니다.
노출도 저절로 닫힙니다 — 다음 아카이브 재빌드에서 그 문서가 사라집니다 — 그래서 창은 레코드 한
개에 아카이브 주기 하나입니다. 그 비율이 바뀌거나, 스토어가 다른 이유로 `deletions.csv`를 받게 되면
다시 봅니다.

*긴 동기화의 체크포인트*와의 상호작용에 주의: 재개하고 싶은 것은 델타 패스이지 아카이브 읽기가
아닙니다.

---

### ~~Red Hat의 fix 상태를 "fix 없음" 하나로 접음~~ — 슬라이스 ⓱에서 해결(D52)

**왜 미뤘나.** CSAF는 이 provider가 보관하지 않는 조치 범주를 구별합니다. 아카이브 전체로
`no_fix_planned`가 22,289건, `none_available`이 16,935건이고, grype는 같은 구별을 `wont-fix` 대
`not-fixed`로 노출합니다. ubi9 차분에서 grype의 공유 415건은 **`not-fixed` 404 / `wont-fix` 11**로
갈리는데, assay는 415건 전부를 "fix 없음"으로 보고합니다.

둘은 읽는 사람에게 다른 뜻입니다. "Red Hat이 고치지 않기로 했다"는 최종적이고 남은 수는 완화나 제거뿐인
반면, "아직 fix가 없다"는 그 CVE를 지켜볼 이유입니다. 접는 것은 라벨이 아니라 행동 하나를 잃는
것입니다.

**왜 미뤄놓았나.** D48이 OSV range 모양 — `introduced` 이벤트만 있고 `fixed`가 없는 — 을 고른
이유가 정확히 스키마 변경이 필요 없다는 것이었고, 그 모양에는 이유를 담을 자리가 없었습니다. 그걸
싣는다는 것은 D5가 스키마 버전 상승과 재빌드로 바꾸는 스토어 변경이었고, 다시 볼 방아쇠는 "다른
이유로 스토어 모양이 다음에 바뀔 때"였습니다.

**2026-08-10 해결.** 그 방아쇠로 풀린 것은 아닙니다 — 스키마 변경을 원하는 다른 항목은 없었습니다.
남겨둔 비용과 움직이는 비용을 재어 본 뒤 그 자체의 가치로 했습니다. 모두에게 재빌드를 지우는 대신,
일부가 아니라 **모든** 픽스 불가 Red Hat finding에 적용되는 구분을 얻습니다.

결정을 내린 숫자는 비율이 아니라 커버리지였습니다. 2026-08-09 아카이브에서 픽스 버전이 없는 메인라인
(CVE, ecosystem, package) 튜플 1,282,093건 중 단 하나의 예외도 없이 `no_fix_planned` 또는
`none_available` remediation이 이름을 대고 있습니다 — 어느 쪽도 없는 것은 0건입니다. 상당수가
분류되지 않았다면 스키마가 무엇을 하든 대부분의 finding은 "fix 없음"에 머물렀을 것이고, 재빌드는
소수를 위한 라벨을 산 셔이 됩니다. `stats.UnfixableUnstated`가 매 동기화마다 그 몷을 세므로, 0이
아니게 되는 날은 추론이 아니라 눈에 보입니다.

필드는 advisory가 아니라 `advisory.Range`에 들어갔습니다. 한 패키지가 어느 릴리스에서는 고쳤고
다른 릴리스에서는 영구히 취약할 수 있고, 두 range가 나란히 나오기 때문입니다. 게이트는 기존
플래그의 스코프입니다 — D36의 `--fail-on-incomplete=target`을 따른 `--fail-on-unfixable=wont-fix`
— 따라서 기존 CI의 동작은 바뀌지 않았습니다. Red Hat이 양쪽으로 태그한 179개 패키지의
타이브레이크와 `fixed`를 저장하지 않고 파생시키는 이유는 D52를 보십시오.

---

### ~~BerkeleyDB rpm 백엔드~~ — 슬라이스 ⓮에서 해결(D44)

**왜 미뤘었나.** RHEL 8, Amazon Linux 2와 그 리빌드들은 데이터베이스를 SQLite가 아니라 BerkeleyDB
해시 파일(`Packages`, 매직 `0x00061561`)로 둡니다. 그 이미지들은 백엔드를 이름으로 밝히며 exit
2였는데, 정직하긴 했지만 지원은 아니었습니다.

**2026-08-07에 해결.** 약 300줄, 의존성 없음, D44의 논거를 두 번째로 적용한 것입니다. 스캐너는
열거만 하므로 해시 함수를 계산할 일이 없고, 버킷 배열을 볼 일도 없으며, 옆에 있는 btree 인덱스
열아홉 개를 열 일도 없습니다.

닫기 전에 그 비용을 먼저 쟀습니다 — 실제 ubi8 이미지에서 **grype는 504건을 찾고 assay는 0건**이었고,
포맷 거절이 매칭보다 먼저 왔기 때문입니다. 그 다음 같은 이미지로 리더를 검증했습니다. 183 패키지,
183건 전부 syft와 공유, syft에만 있는 것은 이 빌드가 거르는 `gpg-pubkey` 키링 항목 둘뿐, 소스 이름
불일치 0건.

인라인(`H_KEYDATA`)과 off-page(`H_OFFPAGE`) 값을 둘 다 읽습니다. anchore/go-rpmdb는 뒤의 것만
처리하고, 측정한 모든 이미지에서 인라인 데이터 항목은 예약된 key-0 카운터 하나뿐이었습니다 — 오늘은
안전하지만 포맷이 보장하는 것은 아니고, 페이지에 들어갈 만큼 작은 패키지는 조용히 사라졌을 겁니다.

**빅엔디언 데이터베이스도 읽습니다.** BerkeleyDB는 정수를 호스트 순서로 쓰고 s390x는 지원되는 RHEL
플랫폼이므로, 리틀엔디언을 가정하는 대신 매직이 바이트 순서 탐지도 겸합니다.

**세 번째 포맷 ndb(openSUSE와 SLES 전용)도 이제 읽습니다 — D76부터.** 여기서 안 읽힌 채로 남아
있던 이유는 ndb가 D44의 목록에서 빠졌던 이유와 같습니다: 그것이 봉사할 SUSE advisory 출처가
없었기 때문입니다. 그 근거는 측정해 보니 카탈로징 절반은 더 이상 감당하지 못했습니다 — 최신
SLES/BCI 이미지는 advisory 문제와 무관하게 아예 카탈로그조차 할 수 없었습니다 — 그래서 D76이
백엔드를 만들었고, 그 이미지들은 이제 패키지 데이터베이스조차 열지 못해 exit 2 하는 대신 끝까지
스캔되어 경로가 없는 다른 모든 RPM 계열과 똑같이 평가되지 않음으로 보고됩니다. SUSE advisory
출처는 여전히 없습니다; 그 절반은 바뀌지 않았습니다.

---

### RHEL EUS/AUS/E4S 호스트를 패키지 버전으로 탐지하기 — **측정 후 기각**

**발상.** D53은 우분투의 계보 문제를 자격이 아니라 **빌드**를 탐지해 풀었습니다. 설치된
`+esmN`이나 `+FipsN`은 패키지 데이터베이스에 새겨져 지워지지 않습니다. RHEL에도 같은 손잡이가
있어 보입니다 — EUS 빌드는 `.el8_6`처럼 마이너가 붙은 release 문자열을, 메인라인은 맨 `.el8`을
달아서, D47의 알려진 구멍(EUS 호스트에 메인라인 fixed 버전을 인용함)을 닫을 수 있어 보였습니다.

**안 됩니다. 그 접미사가 다른 것을 뜻하기 때문입니다.** 2026-08-09 CSAF 아카이브를 provider 자신의
파싱 규칙으로 재보니, `.elN_M`은 이미 나온 마이너에 대한 z-stream 재빌드를 뜻합니다 — 메인라인이
늘 하는 일입니다.

| 채널 | 맨 `.elN` | 마이너 `.elN_M` |
|---|---:|---:|
| 메인라인 (4,519,290건) | 31.3% | **61.7%** |
| EUS 계열 (1,468,830건) | **10.0%** | 89.9% |

메인라인 비율은 major가 올라갈수록 높아져 **RHEL 9에서 92.6%, RHEL 10에서 97.8%**입니다. 접미사로
판단하는 탐지기는 현재 RHEL 9와 10의 거의 모든 패키지를 평가 거부할 것이고, 메인라인임이 분명한
UBI 이미지도 이미 RPM의 24–30%가 그 모양입니다(ubi8:8.9에서 185개 중 55개, ubi9:9.3에서 183개 중 44개).

그러면서 정작 잡아야 할 것은 놓칩니다. **진짜 EUS 계열 빌드의 10.0%가 맨 접미사를 달고 있고**,
측정한 모든 채널에 있으며 오래된 데이터만의 일도 아닙니다 — CVE-2025-53057이
`rhel_eus_long_life:8.4`에서 `java-1.8.0-openjdk-1:1.8.0.472.b08-1.el8`을 냅니다.

즉 양쪽 방향으로 동시에 실패합니다. 표식이 메인라인과 67개 중 0번 충돌했던 D53의 우분투 결과와
정확히 대칭입니다. 기법은 이전되지 않으며, 그 이유를 남길 가치가 있습니다. 우분투의 표식은
**제품 계열**을 가리키고, RHEL의 것은 모든 계열이 공유하는 **재빌드 계기**를 가리킵니다.

**그 구멍이 실제로 얼마짜리인지도 재봤습니다.** 메인라인과 채널이 다른 fixed 버전을 주는
(CVE, 패키지, major) 그룹 155,549개 중 **149,726개(96.3%)에서 메인라인이 더 높게 정렬**됩니다.
즉 지금의 메인라인 전용 매칭은 EUS 호스트를 대체로 **과대 경보**합니다 — 그 채널이 도달할 필요가
없던 버전을 요구하니까요. 이 프로젝트가 선호하는 시끄러운 방향이고, D47의 stderr 경고가 올바른 처리입니다.

**정리되지 않은 것은 나머지 1.3%입니다.** 2,001개 그룹에서는 채널 쪽이 더 높게 정렬되어, 메인라인의
낮은 임계값이 그런 호스트를 clean으로 읽는데 정작 그 채널은 픽스를 내지 않았습니다 — 이 프로젝트가 가장
나쁘게 치는 조용한 미탐입니다. RHEL 7에 몰려 있고(방향성 그룹 7,658개 중 392개, 5.1%) 9에서는 0.8%로
얇습니다. 여기서 그걸 닫는 것은 없습니다. 접미사로는 불가능하고, 다른 파일시스템 신호는 알려진 것이 없습니다.

**언제 다시 볼까.** release 문자열이 아닌 채널 신호가 생기면 — 이미지 안의 subscription-manager
산출물, EUS 레포지토리를 명시하는 `/etc/yum.repos.d` 항목, 또는 설치 패키지별 채널을 말해주는
Red Hat 피드. EUS CPE를 자체 생태계 키로 수집하는 것만으로는 길이 아닙니다. 호스트가 어느 채널인지
모르는 채 키만 늘리면 아무도 조회할 수 없는 키가 됩니다. 접미사 발상은 다시 끄지 마십시오. 측정됐고
죽은 안입니다.

---

### Red Hat의 ELS fixed 빌드 — 진술은 읽고 fix는 읽지 않는다

**무슨 일이 있었나.** Red Hat의 2026-11-05 코퍼스 재생성은 whole-product id
`red_hat_enterprise_linux_4..7`에 `enterprise_linux:N` 대신 `cpe:/o:redhat:rhel_els:N`(Extended
Life-cycle Support)을 붙입니다. 2026-11-06의 D47 개정은 ELS CPE를 **진술**에 대해 major로 풉니다 —
RHEL 4~7에 대한 모든 no-fix·will-not-fix 레코드가 매달리는 bare `known_affected` id로, 2026-11-06
게시가 그중 4,085건을 잃었습니다 — 그리고 ELS 플랫폼(`6Server-ELS`, `6Server-ELS.EXTENSION`,
`6Server-optional-ELS`, `6Server-optional-ELS.EXTENSION`, `7Server-ELS`, `7Server-optional-ELS`) 아래의
버전 있는 `fixed` id는 계속 버리되 이제 따로 셉니다("fixed builds on an ELS channel". product_status id
하나당 1이므로 아키텍처 수만큼 곱해집니다).

**계속 읽지 않는 것, 2026-11-06 라이브 문서로 측정.** `cve-2021-3156`은 RHEL 6의 `sudo`를
`6Server-ELS`와 `6Server-optional-ELS`에서만 고칩니다(3개 패키지, 15 id). `cve-2021-4034`는 6의
`polkit`(5개 패키지), `cve-2026-9999`는 7의 `webkitgtk4`(6), `cve-2026-99999`는 6의 `kernel`(19)과 7의
`kernel`/`bpftool`(26) — 그 한 문서에 ELS 전용 패키지 45개, (패키지, 버전) 튜플 71건, id 242건. 열 문서
전체에서 **메인라인 fix와 ELS fix를 함께 가진 (major, 패키지) 쌍은 없어서** D47의 채널 모호성 논거는
표본에서 0건이지만, `cve-2026-99999`의 ELS fixed 패키지 45개 중 26개(튜플 71건 중 52건)는 **한 채널
안에** fixed 버전이 둘이고(`7Server-ELS` kernel `0:3.10.0-1160.167.2.el7`와 `1160.169.1.el7`),
`rangeeval`은 range를 합집합으로 보므로 이를 읽으면 167.2의 호스트를 169.1까지 affected로 판정합니다.
D47이 25.1% → 6.1%로 측정한 포인트 릴리스 붕괴가 ELS 안에서 되돌아옵니다.

**지금의 비용, 그리고 그것은 조용한 쪽입니다.** ELS 전용 fix는 major에 대한 레코드를 전혀 만들지 않으므로,
그 빌드보다 낮은 RHEL 6/7 호스트는 그 CVE에 대해 **깨끗하다**고 보고됩니다. 측정하면 표본의 ELS 전용
(major, 패키지) 튜플 85건 중 같은 패키지에 bare `known_affected` 진술이 있는 것은 하나도 없어서 전부
조용합니다(`kernel-3.10.0-1160.160.el7`의 RHEL 7 호스트는 `cve-2026-99999`에 대해 finding을 받지
않습니다). "affected, fix 없음"으로 읽히는 것은 bare 진술도 함께 있을 때뿐이고, 표본에서는 0건입니다. 개정
전의 리더도 똑같았으므로 — ELS fixed 빌드는 원래 읽지 않았습니다 — 회귀는 아니지만, EOL 릴리스에서의 조용한
미탐이고, 이 항목이 D47의 한 줄이 아니라 따로 존재하는 이유입니다. 두 릴리스 모두 메인라인 EOL이 지났고
게시된 아티팩트에서 D110으로 동결돼 있었는데, 개정 뒤에는 Red Hat의 진술이 계속 도착하므로 다시 살아 있는
키로 읽힙니다. 그게 정직한 상태입니다.

**재검토 시점:** RHEL 8이 ELS에 들어갈 때(2029-05-31). 그때 8의 fixed 빌드는 `rhel_els:8` 채널 id로
도착해 여기서 버려지는 반면 whole-product 진술은 키에 레코드를 계속 더하므로, D110은 `Red Hat:8`을 동결하지
않고 그 키는 조용히 fix를 얻지 못하게 됩니다. 그 전에 위의 채널 질문에 답하거나(ELS 자격의 파일시스템 신호 —
EUS 측정은 릴리스 문자열에는 없다고 말합니다), 메인라인 EOL이 지난 major에 한해 위의 한 채널 안 모호성을
측정하고 받아들인 뒤 ELS fixed 빌드를 들입니다. 그 측정 없이 살아 있는 major에 들이지 마십시오.

---

### LTS 이후의 Debian 11 — 두 번째 Debian 소스, 측정하고 미룸

`Debian:11`은 통째로 carry되는 키(D110)로 2026-08-19에 동결됐다 — 키가 동결될 때 provider의 가장
오래된 아카이브 날짜이고, seed는 2026-08-30에 빌드됐다. OSV의 Debian 소스인 Debian security
tracker는 2026-08-31 LTS 종료와 함께 bullseye를 내렸으므로, 어떤 재빌드도 bullseye 수정을 되살리지
못하고 두 번째 소스만이 할 수 있다. 2026-11-04 QA(§8, P-6)는 이 간극을 고지하거나 DLA 목록 top-up
또는 Debian fix-state 사유로 닫으라고 했다. 2026-11-09 기준 고지했다: 모든 렌더러가 찍는 동결 문장이
그 뒤 게시된 수정이 빠져 있을 수 있다고 말하고, README와 DESIGN이 Debian 11을 이름으로 대며 그렇게
말하고, `docs/integrations.md`의 운영자 절이 `--db-max-age`가 그것에 무엇을 하는지 적는다. 닫는 것은
측정하고 미뤘다.

**2026-11-09 측정** — QA 이미지(`mirror.gcr.io/library/debian@sha256:6f519a81…`, finding 216건,
distinct source/CVE 쌍 113개, 전부 `fixState: unknown`에 fixed 버전 없음; 증거는 QA 폴더의
`p6-spike-2026-11-09/`):

- **Debian security tracker JSON**(88 MB)은 sid, bookworm, trixie, forky만 싣는다. 216쌍 중 212쌍이
  거기 있지만 bullseye 행은 하나도 없다. 그것만으로는 Debian 11에 아무것도 바꾸지 못한다. live 키에는
  fix-state 사유를 줄 수 있다(git 없는 D85의 모양).
- **Freexian ELTS tracker JSON**(138 MB, 익명으로 제공)에는 216건 전부 bullseye 행이 있다. 사라질
  finding 0건(설치 버전 이하의 수정 없음); 설치 버전 위의 수정을 얻는 것 13건 — 전부 ELA-1856-1의
  perl-base 5.32.1-4+deb11u6, 비구독자는 설치할 수 없는 ELTS 전용 빌드; fix-state 사유를 얻는 것
  81건(postponed 43, ignored 20, no-dsa 7, not-affected 7, undetermined 4); 변함없는 것 122건.
  not-affected 행 7건(libssl1.1의 openssl ×3, systemd ×2, perl, zlib)이 오늘의 오탐이고, **7건 중
  6건은 Freexian이 덧붙인 주석**이다 — Debian 자신의 CVE별 페이지에는 그 bullseye 메모가 없다. JSON의
  필드 이름은 내용과 반대이고(`nodsa`가 자유 텍스트, `nodsa_reason`이 태그), not-affected는
  `resolved`에 `fixed_version "0"`이며, `repositories.bullseye`는 Debian의 suite가 아니라 Freexian의
  아카이브를 설명한다.
- **grype**(DB 2026-11-08, 주간 캡처)는 같은 지점에서 동결돼 있다: 211 매치, not-fixed 145 /
  wont-fix 66 / fixed 0, ELA 수정 13건과 not-affected 6건을 하나도 모른다.
- **약관**: tracker JSON의 라이선스나 약관은 tracker, ELTS 제품 페이지, FAQ 어디서도 찾지 못했다. 옆의
  CSAF/VEX 피드는 구독 혜택이다(익명 401). tracker 자신의 색인은 데이터가 Debian의 security-tracker
  저장소에서 "solely" 온다고 하는데, Freexian 전용 주석 6건이 그것과 모순된다.

**왜 미루는가.** 세 가지 이유 중 하나면 충분하다. (1) carry-forward 상호작용: `Debian:11`에 새로운
레코드는 D110의 `newUnder`를 live로 뒤집어 carry를 끝내므로 두 번째 소스는 첫 실행부터 키 전체를
소유해야 한다 — 그리고 carry된 키가 갖지 않은, 설치된 소스에 대한 bullseye 행 42개(CVE 36 + TEMP id
6)가 Freexian 데이터에 더 있어 첫 실행이 키의 모양도 바꾼다. bullseye 옆에 bookworm이나 trixie를
함께 내는 provider는 `sharedKeys`가 거부한다. (2) 데이터의 약관을 모르고, D29는 바로 그런 질문
때문에 KISA를 뺐다. (3) ELTS 구독자가 아닌 고객에게 얻는 것은 수정이 아니라 사유다: 81건이 다르게
읽히고 7건이 마땅히 사라지지만, 조치 가능해지는 것은 없다. 파일럿에 Debian 11 고객이 있다면 위의 첫
조항을 대신 고지한다.

**언제 다시 볼까.** Debian 11 파일럿 고객이 ELTS 구독자일 때(13건이 설치 가능한 수정이 된다), 또는
Freexian이 JSON의 약관을 공개할 때, 또는 Debian 12가 같은 절벽에 이를 때(bookworm LTS는 2028-06-30에
끝나고 같은 tracker 하차가 뒤따른다). **미리 해 둔 것:** 스파이크의 조인 스크립트와 28쌍으로 자체
검증한 dpkg 비교기가 증거 폴더에 있다. D85의 fix-state 스탬프 지점이 사유가 들어올 자리다.
`Provenance.KeyAsOf`(D113 revised)로 두 번째 소스의 날짜는 키 자신의 것이 된다.

---

### rpmdb write-ahead log 재생

**왜 미뤘나.** 32바이트 헤더보다 큰 `rpmdb.sqlite-wal`은 현재 스캔을 실패시킵니다(D45). 대신
재생하면 안전한 데 그치지 않고 정확해집니다. 로그의 프레임이 각 페이지의 최신 버전을 담고 있어서,
그것을 읽으면 실제 SQLite가 주는 답과 같아집니다.

거절을 택한 이유는 실패 양상이 비대칭이기 때문입니다. 거절은 시끄럽고 exit 2입니다. 체크섬이나
commit 프레임 처리에 미묘한 버그가 있는 재생은 조용히 틀린 패키지 목록이고, 그것이 D45가 막으려는
부류입니다. 측정한 이미지 열 개가 전부 0바이트 로그를 갖고 있어서 이 거절은 실제 입력에서 한 번도
발화하지 않았습니다.

**언제 다시 볼까.** 실제 이미지에서 발화하거나, 이미지가 아니라 살아있는 호스트를 스캔하는 것이
목표가 될 때. 동작 중인 시스템은 자기 일정으로 체크포인트하므로 이 상황을 일상적으로 만납니다.

**해둔 대비.** `ReadSQLite`가 이미 로그 크기를 필수 인자로 받으므로 호출부가 이미 sibling 파일에
닿아 있습니다. 없는 것은 32바이트 로그 헤더, 24바이트 프레임 헤더, 어느 프레임이 커밋됐는지 말해
주는 salt와 체크섬 검증, 그리고 페이지 오버레이입니다.

---

### ~~평가하지 않은 출처를 '이견'으로 볼 것인가~~ — 2026-08-14 측정: 그렇다, 그리고 거의 무의미하다

**종결, 변경 없음.** 완전한 NVD 데이터베이스(등급 357,678건)로 세 타깃을 측정:

| 타깃 | 다중 출처 | 현행 표시 | 미평가 제외 시 | 차이 |
|---|---:|---:|---:|---:|
| ubi9 | 415 | 140 (33.7%) | 139 | **1** |
| ubuntu:22.04 | 85 | 1 | 0 | **1** |
| python:3.9-slim | 271 | 11 | 11 | **0** |

예측했던 홍수는 오지 않았습니다. 미평가 출처를 제외해도 스캔당 많아야 finding **하나**가
달라집니다 — NVD가 이제 두 번째 출처가 함께 기술하는 거의 모든 것에 등급을 붙이므로, 이견은 평가된
출처 **둘 사이**에서 납니다. 하나 차이를 위해 리포트의 계약을 바꾸는 것은 그 발산의 값을 못 합니다.

ubi9은 이 항목이 스스로 정한 ~30% "마커 고장" 문턱을 넘습니다(33.7%) — 그러나 항목이 예측한 것과
반대의 이유로요. NVD와 Red Hat이 공유 finding의 3분의 1에서 **진짜로** 다른 밴드에 도달합니다(인접
111, 두 밴드 이상 28). Red Hat은 자기 제품 맥락에서, NVD는 추상적으로 평가합니다. 그건 소음이
아니라 신호입니다: 게이트가 최고 밴드를 취하므로(D25) 독자는 집계된 출처들이 갈릴 때 그 사실을 알
자격이 있습니다. 마커는 제 일을 하고 있습니다. 원래 질문은 추론 기록용으로 아래에 남깁니다.

표는 출처들이 서로 다른 밴드에 도달하면 finding에 `*`를 붙이고 "sources disagree on severity"를
각주로 답니다. 현재는 **평가하지 않은** 출처도 그 밴드 중 하나로 셉니다.

**왜 미뤘나.** D17은 `unknown`이 순서 밖에 있다고 말합니다. 아무도 평가하지 않았다는 뜻이므로,
의견이 없는 출처가 의견이 있는 출처와 이견을 보였다고 하기는 어렵습니다. 드물 때는 무해했습니다.
D27이 그것을 일반적인 상황으로 만듭니다 — NVD는 CVE의 약 93%를 평가하는 반면 OSV 레코드의 절반
가량은 심각도가 아예 없어서, 이제 보강된 finding 대부분에 표시가 붙습니다. 거의 모든 것에 붙는
표시는 정보를 담지 못합니다.

그래도 그대로 두었습니다. 안전한 방향으로 틀리기 때문입니다. 덜 표시하는 것이 아니라 더 표시하고,
대가는 놓친 취약점이 아니라 소음입니다. 그리고 표시의 의미를 좁히는 것은 리포트의 계약 — 독자가
`*`를 봤을 때 무엇을 들은 것인가 — 을 바꾸는 일이고, 그것은 리뷰 도중 조용히 고칠 결함이 아니라
결정입니다.

**언제 다시 볼까.** NVD를 활성화한 전체 데이터베이스로 처음 스캔할 때. 표시된 finding과 그렇지
않은 finding의 실제 비율이 추정이 아니라 눈에 보입니다. 거의 모든 행에 `*`가 붙는다면 표시는 이미
동작하지 않는 것이고, 결정은 저절로 내려집니다.

**2026-08-13에 시도했고, 답이 되지 않았습니다.** ubi9은 783건 중 9건에 표시가 붙었고, 그중
미평가 출처가 이견으로 쳐졌다는 이유 *만으로* 붙은 건은 하나도 없었습니다 — 마커가 건강해 보이지만
아무것도 입증하지 않습니다. 쓴 데이터베이스가 NVD 등급 355,030건이 아니라 3,081건을 담고 있었기
때문입니다(위 첫 항목 참조). 이 조건이 요구하는 'NVD를 활성화한 전체 데이터베이스'가 아니라 사실상
D27 이전의 데이터베이스였습니다. 등급 코퍼스를 복구한 뒤 다시 재고, 783분의 9를 기준선으로 삼지
마십시오.

**해둔 대비.** `sourcesDisagree`는 `internal/report/table.go`의 함수 하나이고 테스트가 의도된
의미를 명시적으로 적어두었으므로, 어느 쪽으로든 변경은 작습니다.

---

### ~~데이터베이스를 OCI 아티팩트로 배포~~ — 슬라이스 8에서 해소

`assay db update`가 `ghcr.io/kun9497/assay-db`에서 배포된 데이터베이스를 받아옵니다. 태그는
스키마 버전이고, `assay db ref`가 주어진 바이너리가 읽는 태그를 정확히 출력합니다. `assay db
build`는 이제 배포자의 명령입니다. 여전히 업스트림 provider들로부터 빌드하며, 새로 생긴
`--seed <ref>`는 예약 실행이 전체 패스를 반복하는 대신 이전에 배포된 아티팩트 위에 쌓게 해줍니다.
이 항목의 재검토 조건이 측정한 7시간짜리 NVD 동기화를 GitHub Actions의 6시간 잡 상한 안에 넣을
유일한 방법이 그것입니다. `assay db push <ref>`가 배포합니다. 스캔은 여전히 아무것도 받아오지
않습니다(D14). 자세한 근거는 D28에 있습니다.

전달된 모양은 여기서 정한 그대로입니다. grype와 trivy의 것 — 빌더가 만들고 나머지는 받는 구조 —
를 `ghcr.io` 위에서, 새 의존성 비용 없이 구현했습니다. `go-containerregistry`가 registry
`Source`를 위해 이미 모듈 그래프에 있었기 때문입니다.

첫 아티팩트는 스케줄이 만들지 않습니다. 로컬에서 사람이 한 번 하는 부트스트랩입니다
(`NVD_ENABLE=1 assay db build`를 로컬에서 실행한 뒤 `assay db push`). 매일 도는 워크플로는
이미 존재하는 아티팩트에서 seed하기 때문입니다. README의 "첫 아티팩트 부트스트랩하기"를
참고하세요.

---

### 긴 동기화의 체크포인트

`db build`는 임시 데이터베이스를 만들어 마지막에만 설치하므로, 어디서 실패하든 그 실행이 한 일을
전부 버립니다.

**왜 미뤘나.** OSV가 유일한 소스일 때는 보이지 않았습니다. 아카이브 다운로드는 몇 분이고, 잃어도 몇
분입니다. NVD가 그 셈을 바꿨습니다 — 첫 실제 부트스트랩이 서로 다른 실패 세 번으로 42분, 116분,
352분을 잃은 뒤에야 범위를 제한한 실행이 성공했습니다. 재시도는 페이지 하나를 살릴 뿐 실행을 재개
가능하게 만들지 않습니다. 다른 문제이고, 해결된 것은 앞의 것뿐입니다.

만들지 않고 미룬 이유는 범위 제한으로 오늘은 피할 수 있기 때문입니다. 30일 패스는 27분이라 그냥 다시
돌리면 되고, 배포 아티팩트 덕분에 대부분은 애초에 빌드하지 않습니다. 체크포인트는 이 프로젝트가 아직
내리지 않아도 됐던 결정들도 필요로 합니다 — 부분 데이터베이스가 어디 사는지, 재개한 실행이 그
체크포인트가 지금 창과 맞는지 어떻게 증명하는지, 그 사이 스키마가 바뀌면 어떻게 되는지.

**언제 다시 볼까.** 제한 없는 전체 패스가 필요해질 때. 30일 seed의 커버리지가 부족하거나, 시작점이
될 배포 아티팩트 없이 처음부터 다시 빌드해야 할 때입니다. 재개 지점 없는 7시간짜리는 완료를 기대할
수 있는 작업이 아닙니다.

**해둔 대비.** `Provenance.Window`가 이미 실행이 무엇을 커버했는지 기록하고, 재개한 실행은 바로 그
값과 대조해야 합니다. 임시 파일 후 rename 방식도 그 위에 쌓기 좋은 모양입니다 — 체크포인트는 프로세스
하나보다 오래 사는 임시 데이터베이스이지 새로운 장치가 아닙니다.

---

### ~~배포된 데이터베이스 아티팩트의 서명과 출처 증명~~ — D137 에서 해결 (2026-10-22; 서명이 먼저 나갔고, 검증은 D137 의 둘째 절반인 PR #181 로 뒤따라 머지됨)

**키 옆에서 도는 것 (감사 A18, 2026-10-30).** 서명을 넣은 뒤에도, 키를 가진 job 은 태그 이상으로 고정되지
않은 서드파티 코드를 실행하고 있었습니다. nightly publish job 은 cosign 키와 `packages: write` 를 가진 채
grype 를 `curl https://get.anchore.io/grype | sh` 로, trivy 를 `aquasecurity/setup-trivy@v0.3.1` 로
설치했습니다. 릴리스 job 은 움직이는 메이저 태그인 `goreleaser/goreleaser-action@v6` 로 checksum 에
서명했습니다. 이제는 다음과 같습니다.
- grype 는 릴리스 tarball 을 받아, 버전 옆에 커밋된 sha256 으로 확인합니다(`setup-scanners` 의
  `grype-sha256` 입력).
- 두 서드파티 action 은 커밋으로 고정합니다.
- cosign 설치기는 이미 그렇게 되어 있었습니다.

QA 2026-11-20 부터 릴리스 job 은 GoReleaser 버전도 정확히 지정합니다. `~> v2` 는 여기서 아무것도 바꾸지
않아도 최신 v2 바이너리가 키 옆에서 돌게 했습니다.

남은 것은 각자 다시 볼 조건이 있습니다.
- **GoReleaser 와 trivy 의 바이너리는 grype 처럼 커밋된 체크섬이 아니라 버전으로만 고정합니다.** 어느
  프로젝트든 릴리스 파일이 제자리에서 교체된 사례가 나오면 다시 봅니다.
- **GitHub 자체의 `actions/*`** 는 태그 고정으로 둡니다. SHA 고정을 최신으로 유지해 줄 도구를 저장소에
  들이거나, GitHub 의 태그가 움직인 사례가 나오면 다시 봅니다.
- **게이트 job 과 서명 job 은 하나로 둡니다.** 나누면 비교 스캐너를 키에서 완전히 떼어 놓을 수 있지만,
  1-2 GB 후보 DB 가 job 경계를 넘어야 합니다. 게이트가 돌리는 스캐너가 오염된 사례가 나오거나, DB 를 artifact
  로 싸게 올릴 수 있게 되면 다시 봅니다.

**두 절반으로 닫힘.** 서명(워크플로, 릴리스, 설치기, 검증기 패키지와 기록 필드)이 첫 PR 이고, 서명 없는
아티팩트를 *거부하는* `db update` / `db build --seed` 호출 지점은 둘째 PR 로, 게시된 digest 가 서명을 가진 뒤
머지했다(PR #181). 그 뒤로 태그 위의 서명 없는 digest 는 장애이며, 복구 방법은 `docs/DESIGN.md` 의 "태그 위의
서명 없는 digest 는 장애입니다" 가 말한다. 아래의 재검토 계기는 2026-08-28 패키지가 공개되고 `dbcmd.DefaultRef` 가 기본으로 그것을
신뢰하기 시작한 때 발화했고, 2026-10-22 준비도 평가가 첫 번째 틈으로 꼽았다. D137 은 모든 `db push` 뒤에
push 된 아티팩트의 digest 에 프로젝트가 보유한 ECDSA P-256 키로 서명하고(cosign v2.4, 키 기반, 투명성 로그
없음), `db update` / `db build --seed` 는 바이너리에 내장된 키로 Go 표준 라이브러리만으로
`sha256-<digest>.sig` 태그를 검증한다 — *서명 없음*, *불일치*, 전송 실패 각각 다른 메시지로 exit 2;
`--allow-unsigned` 는 명시적이고 기록된다. keyless/Sigstore 는 시제품으로 측정한 뒤 기각했다(새 모듈 둘,
2.8배 바이너리, `sigstore-go` v1.3.0 에서 오프라인에 동작하지 않는 TUF 신뢰 루트, 워크플로 파일 경로에 묶인
identity). 릴리스 바이너리는 같은 키로 체크섬에 서명하고 GitHub 빌드 provenance 를 받으며, 설치기는 키를
내장하고 커밋 SHA 로 고정된다. 설계: `docs/superpowers/specs/2026-10-22-artifact-signing-design.md`. 스캔
attestation(마지막 문단)은 미결로 남아 이 항목의 근거를 유지한다. 원래 항목은 아래와 같다.

`assay db push`가 배포하고 `assay db update` / `assay db build --seed`가 받아오는 아티팩트는
서명되어 있지 않고 빌드 출처 증명(SLSA 등)도 없습니다.

**왜 미뤘나.** pull은 이미 `go-containerregistry`가 다이제스트로 검증합니다 — 손상되거나 변조된
blob은 디스크에 닿기 전에 거부됩니다 — 하지만 그것이 증명하는 것은 바이트가 매니페스트가 주장하는
것과 일치한다는 사실일 뿐, *누가* 만들었는지가 아닙니다. 배포 슬라이스(D28)에서 빠진 이유는 이것이
독립된 결정이기 때문입니다. 어떤 서명 방식을 쓸지(`ghcr.io`에 자연스럽게 맞는 것은 cosign/Sigstore
keyless입니다), 무엇이 그것을 검증할지(`Pull`이 단순한 fetch가 아니라 검증 단계를 하나 더 가져야
합니다), 검증에 실패하면 무엇을 해야 할지 — D14와 D16이 다른 신뢰 경계에 대해 이미 답해 둔 "2로
종료하고 절대 조용히 계속하지 않는다"는 질문을 아직 여기에는 묻지 않았습니다.

**언제 다시 볼까.** 이 아티팩트를 만드는 CI 바깥의 누군가가 그것을 소비하게 될 때. 지금은 같은
GitHub Actions ID가 빌드하고 push하므로 아직 공격할 공급망이 없습니다. 제3자의 `assay db update`가
기본값으로 이 레지스트리를 신뢰하는 순간 상황이 달라집니다.

**해둔 대비.** `dbcmd.Push`와 `dbcmd.Pull`이 이미 모든 레지스트리 작업을
`go-containerregistry`의 `remote` 패키지 하나로 통과시키므로, 나중에 `cosign.Verify` 모양의
단계를 추가하는 것은 `Pull`에 덧붙이는 일이지 다시 쓰는 일이 아닙니다.

**스캔 attestation도 같은 결정에 속합니다.** D120(2026-10-13)부터 스캔은 서명되지 않은
provenance 레코드를 씁니다 — 도구, 데이터베이스 아티팩트 digest, 타깃 콘텐츠 식별, 게이트,
waiver, 그리고 `--provenance` sidecar에는 실행 시각과 종료 코드. in-toto / cosign 취약점 스캔
attestation은 그 레코드를 고정된 predicate에 담고 서명을 더한 것이므로, 이 항목이 기다리고 있는
것과 같은 답(방식, 신원, 무엇이 검증하는가)이 필요하며 따로가 아니라 함께 결정합니다.

---

### 표시 없는 소스 패키지 이름에 대해 쓰인 VEX 문장 적용

Docker Hardened Images의 OpenVEX는 문장의 버전을 **소스** 이름
(`pkg:deb/debian/glibc@2.41-12+deb13u4+dhi1`, `pkg:apk/alpine/openssl@3.5.9-r1`) 아래 붙이고,
바이너리 이름(`libc6`, `libssl3`)은 버전 없이만 나열합니다. D121은 소스 문장이 스스로를
표시할 때(`arch=src`, `arch=source`)만 적용하므로, 이 버전 붙은 문장들은 어떤 바이너리에도
닿지 않고 finding은 계속 보고됩니다.

**왜 미뤘나.** 표시 없는 이름은 소스가 같은 이름의 바이너리도 제공하는 곳 — Rocky의
`openssl`, Alpine의 `busybox`, Debian 전반의 `openssl`, `perl`, `bash` — 어디서나 모호하며,
잘못 읽으면 실제 finding이 가려집니다(`openssl` 명령에 대한 문장이 `libssl3`를 억제함). 현재
오류의 방향은 너무 많이 보고하는 쪽이고 이는 사용자가 waive할 수 있지만, 반대 방향은
조용합니다.

**언제 다시 볼까.** 사용자가 DHI(또는 다른 생산자)의 표시 없는 소스 문장에 의존하게 될 때.
2026-10-13에 측정한 보호 규칙은 이렇습니다: 문서 purl이 패키지의 소스 버전과 같은 버전을 담고,
그 이름이 `Package.Source.Name`과 같으면서 패키지 자신의 이름과는 다르고, **타깃에 설치된
패키지 중 그 소스의 이름을 가진 것이 없을 때만** 적용합니다 — 그렇지 않으면 그 바이너리 하나에만
적용하고, 억제되지 않은 형제 패키지를 이름으로 밝히는 경고를 냅니다. 이미지 범위(D121)가 이미
DHI의 문장을 DHI 이미지로 한정합니다.

---

### KISA 데이터를 별도 아티팩트로 분리

**왜 미뤘나.** 더 이상 아티팩트가 존재하는지에 막혀 있지 않습니다 — 이제 존재합니다(D28) — KISA
보강 자체에도 더 이상 막혀 있지 않습니다. 이제 나왔으니까요(D29, 슬라이스 ⑤). 오늘 막고 있는
것은 그 데이터를 **어떤** 아티팩트로도 배포할 수 없다는 사실입니다. KISA 약관이 재배포를
제한하므로, `db push`는 어느 아티팩트가 그것을 담을지 고르는 대신 배포 전에 `enrichment` 버킷
자체를 벗겨냅니다. 분리한다고 해도 이 결정이 아직 갖고 있지 않은 배포-용량 문제를 푸는 셈입니다 —
그 버킷은 요청 약 41번으로 받아오는 `CVE → 제목/요약/URL` 매핑이고, 함께 묶는 것이 실질적인
비용이 될 만한 크기 근처에도 있지 않습니다.

**언제 다시 볼까.** 구체적인 트리거의 두 절반이 함께 발동할 때입니다. D29가 미룬 라이선스 문제가
풀리는 것 — 공공누리 표시가 붙거나 KISA가 재배포를 허용한다고 직접 답하는 것 — 그리고 그것과는
별개로, 그때쯤 보강 데이터가 충분히 커져서 그것을 원하지 않는 사용자에게도 건너뛸 수 없는 다운로드
비용을 지우는 것. 라이선스가 풀리기 전까지는 이 항목이 발동할 대상 자체가 없습니다. 트리거는 그
조합이지 어느 한쪽만으로는 아닙니다.

**해둔 대비.** `Advisory.Source` 덕분에 provider별 분할이 간단하고, `enrichment` 버킷은 이미
rating과 똑같이 `(CVE, Source)`로 키를 잡은 자신만의 bbolt 버킷입니다 — 나중에 두 번째
아티팩트로 쪼개는 것은 스키마 변경이 아니라 `dbartifact.Pack`이 무엇을 읽어 들일지의 선택일
뿐입니다.

*trivy의 별도 `trivy-java-db`에서 가져온 것.*

---

### 수집한 업스트림 데이터를 git에 커밋

**왜 미뤘나.** 가치는 **조용히 바뀌는 데이터에 대한 감사 추적**이고, 이는 공공 데이터 소스에서
가장 중요합니다. 그런데 KISA가 보강 전용인 동안에는 조용한 변경이 표시 문구를 바꿀 뿐 판정을
바꾸지 않습니다. 별도 리포지터리와 커밋 자동화도 필요합니다.

**언제 다시 볼까.** KISA가 독립 매칭 소스가 될 때. 그때부터 업스트림의 조용한 변경이 판정을
움직이기 시작합니다.

*`aquasecurity/vuln-list`에서 가져온 것.*

---

### ~~데이터베이스 나이 강제~~ — D59에서 해결, D113에서 개정

**D59로 해결되고, D113(2026-10-02)에서 개정되었습니다.** `--db-max-age <duration>`은 스캔된
인벤토리가 가진 키를 선언한 provider들 중 가장 오래된 `DataAsOf`가 그 기간보다 오래되면
종료 코드 2를 반환합니다; 동결된 키(D110)는 동결 시점만큼 오래된 것으로 칩니다;
`--db-max-rating-age`는 NVD/EPSS/KEV의 나이를 따로 게이트합니다. D59가 등급을 첫 플래그에서
뺀 이유가 여전히 유효하기 때문입니다. 두 플래그 모두 기본값이 없습니다 — 아래의 임계값
질문은 호출자에게 맡기는 것으로 답했고, 그것이 서비스 리뷰가 요구한 바입니다. 아래의
사전 대비가 재빌드 대신 플래그 하나로 끝나게 한 것입니다. 원래 항목은 쓰인 그대로 둡니다.

`assay db status`가 provider별 `DataAsOf`를 사실 그대로 보고합니다. 경고도, 실패도 없습니다.

**왜 미뤘나.** 임계값 — 얼마나 오래되어야 오래된 것인가 — 은 사용 데이터 없이는 임의적입니다.
지금 30일이라고 정하는 건 정책의 탈을 쓴 추측입니다.

**언제 다시 볼까.** 실제로 오래된 상태가 어떤 모습인지 알 만큼 써본 뒤. `--db-max-age`가 종료
코드 2를 반환하는 형태로 계획되어 있습니다.

**해둔 대비.** **가장 준비가 많이 된 항목**입니다. 나중에 추가하면 비싼 부분들이 이미 들어가
있기 때문입니다:

- `Provenance.DataAsOf`를 빌드 시점에 provider별로 기록합니다. 나이는 로컬 빌드 시각이 아니라
  **업스트림 데이터 시각**으로 판단합니다 — 3개월 된 스냅샷을 서빙하는 미러가 오늘 받았다는
  이유로 최신처럼 보여서는 안 됩니다.
- 종료 코드 우선순위를 계약으로 고정했습니다: **2 > 1 > 0**. 신뢰할 수 없는 결과가 결과의
  내용보다 우선합니다.

둘 다 나중에 소급 적용하려면 데이터베이스 재빌드나 CLI 파괴적 변경이 필요합니다.

---

### JSON 이외의 값 인코딩

권고는 bbolt에 JSON blob으로 저장됩니다.

**왜 미뤘나.** 스캔당 수백 번 조회 기준으로 bbolt 읽기는 마이크로초 단위이고 JSON 언마샬이
지배적인데, 그래도 전체 수십 밀리초입니다. 측정 전에 최적화하는 건 이릅니다.

**언제 다시 볼까.** 레코드 수가 현재 추정치보다 한 자릿수 커지거나, 프로파일링에서 디코딩이 스캔
시간을 지배할 때. `Store`가 메서드 하나짜리 인터페이스라 인코딩은 그 뒤에 완전히 가려집니다.

---

### ~~SPDX 수용~~ — D84에서 해결

CycloneDX가 먼저, SPDX가 둘째 — 실제로 그렇게 됐습니다: D84는 D83이 만든 공유
purl→Package core에 대고 SPDX 2.2/2.3 JSON을 파싱하며, 새 아키텍처도 새 의존성도
더하지 않습니다. 여전히 미룬 것: SPDX tag-value와 SPDX 3.0, 둘 다 실측한 실물에서는
관측되지 않았습니다(syft 두 세대와 Red Hat이 발행한 SBOM 319개가 전부 2.3 JSON입니다);
계기는 둘 중 어느 모양이든 실제 문서 하나가 나타나는 것입니다.

---

### ~~CycloneDX는 `rpm` purl 타입을 매핑하지 않는다~~ — D83에서 해결, deb도 포함

D78의 E2E가 찾아냈지, 읽다가 찾은 게 아닙니다: `purlTypeToEcosystem`에 `rpm` 항목이 없어서,
RPM 계열 패키지를 이름으로 담은 SBOM(`pkg:rpm/amzn/containerd@...`)은 matcher에 결코 닿지
못합니다 — 데이터베이스의 distro 쪽 전체가 SBOM 경로에서는 닿을 수 없습니다. 한 줄짜리 수정이
아니라서 여기 적어 둡니다: `rpm` purl은 자신의 distro를 타입이 아니라 qualifier에
담습니다(`distro=amzn-2`, `distro=rhel-9.4`), 그리고 그것을 릴리스 한정 ecosystem
키(D6)로 매핑하려면 이미지 경로가 `internal/pkgmeta`에서 받는 것과 같은 os-release 정규화가
필요합니다 — 게다가 distro qualifier가 아예 없는 purl을 어떻게 할지도 정해야 합니다(아마도
평가되지 않음으로 보고, D17의 등록부). 그때까지 RPM 계열 스캔은 이미지와 디렉터리 전용입니다;
D78은 대신 matcher 이음매에서 extras finding을 검증했습니다.

**2026-08-21에 해결(D83).** 계기는 사용자 자신의 요청으로 발동했습니다. rpm과 deb
둘 다 apk 패턴을 통해 매핑됩니다(OS 컴포넌트 우선, distro qualifier가 대체 수단, 그마저
없으면 키 없음), epoch는 자신의 qualifier에서 복원되고, Source는 공유되는 SOURCERPM
core를 거쳐 `upstream`에서 옵니다. SPDX 관련 언급은 그대로 유효합니다: SPDX 수용이
들어오면 이 매핑을 재사용합니다.

---

### ~~AL2023의 NVIDIA와 livepatch 저장소~~ — D100에서 해결

D78은 AL2의 extras 구멍을 닫았고 AL2023의 것은 나중에 틀린 것으로 드러난 전제
위에 열어 뒀습니다. 2026-08-27의 트리거-감사("AL2023 저장소 레이아웃이
측정될 때")가 발동해 그 근거를 뒤집었습니다: NVIDIA와 kernel-livepatch
저장소는 다른 레이아웃의 DNF module이 '아닙니다' — provider가 이미 core에
대해 파싱하는 것과 동일한 mirror.list → repomd.xml → updateinfo.xml.gz
체인을 씁니다. AL2023이 열거 가능한 extras 카탈로그를 발행하지 않는다는 것
자체는 '사실입니다'(403은 진짜였습니다), 하지만 그것이 필요 없습니다: AWS는
이름 붙은 extra 저장소를 정확히 두 개만 내므로, D100은 기존 체인을 100%
재사용하는 고정 `DefaultRepos` 항목 둘로 그것들을 추가했습니다. 실전: advisory
+592건, 서로소인 순증 CVE +58건(NVIDIA의 cuda/driver 스택), core advisory
변경 0건. "DNF module, 조사 안 됨"이라는 틀은 보류 자신의 추측이었을 뿐 결코
측정이 아니었습니다 — 2주 동안 그대로 앉아 있던 틀린 진술 전제는 정직한
"미측정"보다 나쁘므로, 그 정정을 여기 기록해 둡니다.

---

### ~~`db` 서브커맨드의 플래그~~ — D147에서 해결

`db status --output json` 은 버전이 있는 문서 하나를 쓰고, 모든 `db` 서브커맨드는 받지 않는 인자를
거부한다. 아래는 당시의 항목이다.

`assay db status --output json`은 0을 반환하고 사람이 읽는 표를 그대로 출력합니다. `assay db
status --bogus`도 마찬가지입니다. `db` 쪽은 플래그를 파싱한 적이 없어서 서브커맨드 뒤의 인자는
전부 무시됩니다.

**왜 미뤘나.** 새로 생긴 문제가 아니라 원래 있던 것이지만, 이제 `--output json`이 `scan`에 실재하는
개념이 되었으므로 그것을 전역 플래그로 짐작한 사람에게 "플래그를 쳤는데 무시됨"이 도달 가능해졌습니다
— `parseScanArgs`가 scan 쪽에서 막는 바로 그 형태입니다. 고칠 때 필요한 것은 모르는 인자를 거부하는
것만이 아닙니다. `--output json`이 `db status`에서 의미를 가져야 하는지(커버리지와 신선도를 기계가
읽을 수 있게 내보내는 건 CI에서 쓸모가 있습니다)를 먼저 정해야, 그걸 요청하는 게 오류인지가 정해집니다.

**언제 다시 볼까.** `db status` 출력을 파이프라인에서 써야 할 때, 또는 두 번째 서브커맨드가 플래그를
갖게 될 때 — 두 갈래가 조용히 인자를 무시하면 그건 실수가 아니라 패턴입니다.

**해둔 대비.** `parseScanArgs`가 형태를 이미 보여줍니다. 모르는 것은 건너뛰지 말고 거부하고, 반복은
마지막 것을 취하지 말고 거부합니다.

---

### 컨테이너 이미지 안의 애플리케이션 패키지

**D193(2026-12-11)로 Java 아카이브를 읽습니다.** 이미지의 jar를 레이어 스트림에서, 붙들지 않고
`pom.properties`로 읽으며, 이것이 아래에 적힌 D112의 반론에 답합니다. 계속 미루는 것은 그것이 없는
아카이브에 이름을 붙이는 일로, 이미지 세 개의 튜플 408개 가운데 80개이며 평가하지 않은 것으로 셉니다.
옛 글이 기다리던 측정은 D193에 있습니다. Maven Central에 대해 채점하면 Trivy는 그런 아카이브 50개 중
47개를, Grype는 24개를 맞게 이름 붙였습니다.

**D187(2026-12-11)로 확장되었습니다.** Ruby gem, Composer 패키지, NuGet 패키지를 각 생태계가 설치를
적어 두는 기록에서 읽습니다. 셋 중 어느 것도 여기나 범위 노트에 이름이 오른 적이 없었고, 2026-12-10의
비교는 그 위에서 튜플 78개를 찾았습니다. Rust crate는 이제 읽지 않는 것으로 이름이 오릅니다. Java
아카이브는 아래에 적힌 대로 계속 미룹니다. (D193 이후 읽습니다, 2026-12-11. 위 문단을 보십시오.)

**D180(2026-12-09)으로 일부 해소되었습니다.** 이제 이미지 스캔은 이미지 어디에 있든 npm
패키지와 Python 배포본을 읽고, 애플리케이션 자신의 `package.json`도 읽습니다. 재검토 조건이
적힌 그대로 충족되었습니다. 프로브 밖의 애플리케이션 CVE가 측정되었는데, `ghost:5`(Trivy와
Grype가 보고한 npm 튜플 470개 중 112개)와 `apache/airflow:3.4.0`(읽은 Python 패키지 없음)에서입니다.
이미지 어디에 있든 Go 바이너리는 2026-12-10에 D180 2단계의 전반부로 뒤따랐습니다. 빌드 정보를
레이어 스트림에서 읽으므로 파일 전체를 들고 있지 않습니다. 계속 미루는 것은 Java 아카이브입니다.
(D193 이후 레이어 스트림에서 읽습니다, 2026-12-11. 계속 미루는 것은 `pom.properties`가 없는
아카이브에 이름을 붙이는 일입니다.) jar는 통째로 들고 있어야 하고(D112), `pom.properties`가 없는 jar는 이 프로젝트가 추측하지 않을
신원을 가집니다. 측정한 애플리케이션 이미지 다섯 개 중 넷에서 `pom.properties`가 이름을 알려 주는
아카이브는 55~62퍼센트이고(`jenkins/jenkins`는 85퍼센트), `guacamole/guacamole`에서는 Trivy가
보고하는 Java 튜플 78개 중 49개가 `pom.properties`가 없는 아카이브에 있습니다. 동종 도구들처럼
파일 이름과 매니페스트로 이름을 붙일지는 그 추측이 얼마나 자주 맞는지 측정한 뒤로 미룹니다. 읽지
않는 것은 그 밖에도 있으며 모든 스캔이 밝힙니다. npm 루트 세 곳 밖에서 심볼릭 링크로만 닿는 패키지, Yarn
Plug'n'Play 설치, pip가 번들로 담은 라이브러리입니다. 아래 본문은 D180 이전의 기록입니다.

이미지 스캔은 운영체제를 인벤토리화할 뿐, 그 위에 설치된 것은 인벤토리화하지 않습니다.
`catalogFromImage`(`internal/scancmd/scancmd.go:980`)는 `etc/os-release`를 읽고; `lib/`,
`usr/lib/`(D88) 또는 `var/lib/`(D95) 아래의 apk 데이터베이스를 읽으며, os-release가 없을
때는 CleanStart의 마커 패키지를 탐지합니다(D101); dpkg의 `status` 파일이나 그 `status.d/`
디렉터리(D54); 세 가지 백엔드 중 어느 것이든 rpmdb(D44, D76); pacman의 `local/*/desc`(D97);
그리고 Bitnami의 `opt/bitnami/**/.spdx-*.spdx` 마커와 `.bitnami_components.json`(D99) —
탐지 지점은 `scancmd.go:982`, `:1000`, `:1017`, `:1051`, `:1228`입니다.
`node_modules/*/package.json`, Python `*.dist-info`, jar, 또는 이미지 안의 Go 바이너리는
아무것도 읽지 않습니다. Bitnami의 마커가 유일한 애플리케이션 인벤토리이며, `pkg:bitnami` 패키지만
남기고 같은 문서가 담고 있는 Maven purl은 버립니다
(`internal/cataloger/bitnamidb/bitnamidb.go:42`–`:46`). 같은 파일들은 그것들이 바로
대상일 때는 읽힙니다: `dir:`, `jar:`, `file:`는 `internal/cataloger/dirscan`, `jar`,
`gobinary`에 도달합니다.

**왜 만들지 않았나.** D70이 이 공백을 기록하고 멈췄습니다: "jars inside container images
need a whole-tree walk the Source interface does not expose yet — the image path still
catalogs OS packages only"(로드맵, D70). 그 뒤 D99가 Bitnami의 마커를 추가했지만 그 이유는
여전히 유효합니다. 이미지가 제공하는 세 가지 탐색 원시 함수는 자신의 루트를 거부합니다 —
`FilesUnder`, `FilesNamed`, `FilesMatching`은 `""`나 `"."`에 대해 오류를 반환하므로
(`internal/source/under.go:42`, `:148`, `:257`) 미리 이름 붙여두지 않은 경로의
`node_modules`나 jar는 찾을 수 없고, Go 바이너리는 애초에 매칭할 이름 자체가 없습니다.
모든 lockfile·jar·바이너리 cataloger는 바이트가 아니라 OS 경로를 받습니다(`npmlock.go:56`의
`os.ReadFile`, `jar.go:85`의 `os.Open`, `gobinary.go:29`의 `buildinfo.ReadFile`).
그리고 *설치된* 패키지를 위한 cataloger는 어떤 대상 종류에도 존재하지 않습니다: `npmlock`은
lockfile의 `node_modules/...` 키를 읽을 뿐 설치된 `package.json`은 절대 읽지 않고,
`*.dist-info`는 아무것도 읽지 않습니다. 이 미룸은 로드맵에만 존재했고, 이 항목이 생기기
전까지는 여기에 기록도 재방문 트리거도 없었습니다.

**왜 중요한가: 조용하기 때문입니다.** 2026-09-30 검토에서의 한 탐침은 `app/package-lock.json`과
`app/node_modules/demo/package.json`을 패키지 하나짜리 OS 데이터베이스 옆에 담은 이미지를
만들어, `demo`와 일치하는 npm 권고가 있는 데이터베이스로 스캔했습니다. 스캔은 finding 0건,
`targetIncomplete` 0, `unreadManifests` 0으로 종료 코드 0을 반환합니다 — table, JSON, SARIF
모두에서, `--fail-on-incomplete`와 `=target`을 걸어도 — 그리고 table은 "No known
vulnerabilities found in 1 package(s)."라고 말합니다. 출력 어디에도 npm 트리가 있었다는
말은 없습니다. CI는 "found nothing"과 "was broken"을 절대 혼동해서는 안 되며(CLAUDE.md),
이는 D26의 모양이 대상 종류 하나만 건너뛴 것입니다 — 아래 "npm과 PyPI 디렉터리 스캔" 항목의
말대로: "신고를 기다리는 조건은 조용한 실패에 맞지 않는 모양입니다." D109가 마련한, 스캔이
읽지 못한 매니페스트를 위한 채널은 이미지에 닿지 않습니다: `manifests`는 "디렉터리가 아닌
모든 대상에 대해 0으로 남고"(`scancmd.go:412`–`:414`) 디렉터리 경로에서만 값이 채워집니다
(`scancmd.go:493`). 패키지 데이터베이스가 아예 없는 이미지는 조용하지 않습니다 —
`catalogFromImage`는 빈 인벤토리를 "no supported package database found"로 거부하고 2를
반환합니다(`scancmd.go:1191`) — 그래서 그 조용함은 아래의 두 실제 이미지처럼 distro도 함께
가진 이미지에만 떨어집니다. (D183, 2026-12-10부터 이
거부는 아무것도 읽지 못한 이미지에 대한 것입니다. 애플리케이션 패키지는 있고 OS 데이터베이스가 없는
이미지는 스캔하고, OS 쪽이 없다고 밝힙니다.)

**실제 이미지에서 측정.** 2026-09-27 주간 차등 비교(실행 36359686086, 아티팩트
`scanner-diff-capture` 10945426619)는 이 잔여물을 두 대상에서 보여줍니다. `ubi8n18`
(`ubi8/nodejs-18`)에서는 grype-only 튜플 22건 전부가 npm입니다:
`/usr/lib/node_modules/{npm,nodemon}/node_modules` 아래의 패키지 11개, 전부
`exact-direct-match`이며, Critical인 `tar` 6.2.1을 포함합니다. `bci156`(SLE BCI 15.6)에서는
grype-only 튜플 33건 전부가 `/usr/bin/container-suseconnect`에 컴파일된 Go 표준
라이브러리 go1.24.11이며, Critical(GO-2026-4337)을 포함합니다. assay 자신의 요약은
누락을 전혀 보고하지 않습니다: 첫 번째는 컴포넌트 289개, 평가 289개, `targetIncomplete`
0; 두 번째는 138, 138, 0입니다. 같은 패키지를 CycloneDX SBOM으로 넣으면 assay는 grype의
권고 ID를 하나도 빠짐없이 매칭했습니다 — 데이터는 있고, 인벤토리가 없을 뿐입니다.
`scandiff`는 이를 보지 못했습니다: `judge`는 컴포넌트 수, 일치, finding 범위, not-evaluated에
바닥값(floor)을 두었지만 grype-only 튜플에는 상한이 없었어서
(`cmd/scandiff/judge.go:26`–`:44`) 그 실행에서 두 대상 모두 `ok`로 판정됐습니다. trivy도
아무것도 뒷받침하지 않습니다: `scandiff`가 실행하는 방식(`image --format json --quiet`)으로
호출하면 둘 다 `os-pkgs` 결과만 반환했습니다. D117(2026-10-12) 이후 차등은 이를 봅니다:
`maxGrypeOnlyApp`이 애플리케이션 artifact 타입별로 grype-only 튜플에 상한을 두며, 씨앗은
2026-10-12 측정값의 두 배(`ubi8n18` `npm` 82, `bci156` `go-module` 92,
`cleanstart-postgres` `go-module` 2)이고 이름 없는 모든 타입과 타깃은 0이므로, 아래의 두 번째
재검토 조건이 무장되었습니다.

**SBOM 경로가 지키는 것과 잃는 것.** 대신 이미지의 SBOM을 스캔하는 것이 오늘의 우회로이며,
공짜가 아닙니다. 같은 검토에서 syft 0.84.1로 합성 이미지를 측정한 결과: CycloneDX는 distro를
유지하고(`syft:distro:*`, `internal/cataloger/cyclonedx/cyclonedx.go:272`) 그와 함께 EOL,
purl의 `upstream` qualifier를 통한 `Package.Source`, 모듈 스트림
(`syft:metadata:modularityLabel`, `cyclonedx.go:237`)도 유지합니다. SPDX는 `Target.Distro`를
전혀 설정하지 않으므로(`internal/cataloger/spdx/spdx.go:72`, D84) EOL을 잃습니다. 두 형식
모두 이미지 경로가 가진 세 가지를 잃습니다: apk provides 브리지 — `Package.Provides`는 apk
cataloger만 채우기 때문(`internal/pkgmeta/package.go:43`, D95); 빈 인벤토리 거부 — 컴포넌트
0개짜리 SBOM은 `Trustworthy`이고(`internal/report/table.go:96`) 패키지 데이터베이스가 없는
이미지는 2를 반환하는 것과 달리 0을 반환하기 때문(RPM 사례에 대한 D43의 규칙); 그리고 D36의
읽지 못한 패키지 레코드 수 — 이미지 경로는 이를 `SkippedNoVersion`에 더하지만
(`scancmd.go:1243`) SBOM은 이를 담을 수 없습니다 — 생성기가 읽지 못한 레코드는 그냥
존재하지 않는 셈이기 때문입니다. 아키텍처는 중요한 손실에 들지 않습니다: 매칭 입력이
아니기 때문입니다(`pkgmeta.Package`에는 아키텍처 필드가 없습니다).

**규모별 옵션.** 앞의 둘은 구현됨(D141, D111); 공백은 뒤의 둘 중 하나를 고를 때까지 열려 있고, 그
선택은 D-결정입니다.

- **스캔 시점 공개 문구(S, 스키마 변경 없음).** 모든 이미지 스캔에서 stderr에 한 줄로 범위를
  밝힙니다 — OS 패키지와 Bitnami 마커는 읽었고 이미지 안의 애플리케이션 패키지는 읽지
  않았다고 — `Run`이 이미 찍는 `scanned … as an image` 줄 옆에(`scancmd.go:436`). 사람이
  읽기에는 정직하지만 `--output json`과 SARIF에는 보이지 않습니다.
  **2026-10-23 D141 로 구현**, SARIF 도 포함: GitHub code scanning 은 결과만 보여주므로 note
  수준의 `assay/inventory-scope` 결과와 알림. 공백을 밝힌 것이지 메운 것은 아니며, 메우는 것은
  아래 선택지들입니다.
- **JSON과 SARIF의 기계 판독 가능한 `inventoryScope`(M, 스키마 변경).** 2026-10-01에 D111로
  완료: JSON은(SARIF는 아님) 이미지 타깃에 `inventoryScope`(`osPackages`, `bitnami`,
  `applicationPackages`)를 얻었고, 이 옵션이 함께 설계하자고 제안한 대상 수준 `coverage[]`
  객체와 나란히 하나의 `schemaVersion` 12 변경으로 들어왔습니다 — 스캔이 커버한 것의
  절반씩을 기술하는 두 번의 변경이 아니라 한 번의 변경으로.
- **고정된 SBOM 생성기를 쓰는 서비스 쪽 하이브리드(CycloneDX 한정).** 애플리케이션 패키지는
  고정된 생성기가 같은 이미지로 만든 SBOM에서 가져옵니다; CycloneDX 한정인 이유는 SPDX가
  distro를 잃기 때문입니다. 이것이 기여하는 부분은 생성기가 읽지 못한 레코드에 대한 D36
  카운트를 전혀 담지 않습니다.
- **네이티브 in-image cataloger(L/XL).** 루트를 거부하지 않는 전체 트리 원시 함수, lockfile·
  jar·Go-바이너리 cataloger를 위한 바이트 기반 진입점, 그리고 오늘날 어떤 대상 종류에도
  존재하지 않는 설치된 패키지용 cataloger(`node_modules/*/package.json`, `*.dist-info`).

**언제 다시 볼까.** 이미지 범위에 대한 첫 스캔 시점 공개가 들어오거나 — 2026-10-23 D141 로 들어왔고,
그 재검토는 공개를 먼저 하고 아래의 고정 위치 탐침을 다음 결정으로 남겼다 — `scandiff`의 타입별
grype-only 상한(`maxGrypeOnlyApp`, D117 — 2026-10-12 추가)이 걸리거나, 사용자가 이미지 스캔이 놓친
애플리케이션 CVE를 보고할 때. 세 번째 조건 하나만으로는 D26의 실수 — 신고를 기다리는
조건 — 를 반복하는 셈이라, 그것만이 유일한 조건이 아닙니다.

**해둔 대비.** `FilesMatching`은 이름 붙은 디렉터리 아래 어떤 깊이에서든 이미 매칭되고
레이어와 함께 바이트를 돌려주므로(`under.go:222`–`:223`, D99), 위의 두 npm 트리가 모두
자리한 고정 위치 — `usr/lib/node_modules` — 를 탐지하는 데는 새 원시 함수가 필요 없습니다.
할 수 없는 것은 아무도 이름 붙이지 않은 경로의 트리를 찾는 일이며, 이것이 D70이 요구한
전체 트리 walk입니다.

**2026-11-09에 다시 봄 — 고정 위치 프로브가 D160으로 들어갔다.** 새 정보: 2026-11-04 QA가 이 간극을
서비스의 차단 요인으로 지목했고(§8, S-1), scanner-diff 타깃 26개의 모든 레이어를 프로브해 간극이 어디
있는지 봤다 — 모든 설치된 `package.json`은 `usr/lib/node_modules` 아래(ubi8n18의 236개, npm 자신의
번들 트리), 모든 Go 바이너리는 표준 bin 디렉터리 바로 아래, 다른 곳에는 아무것도 없음, lockfile 0,
jar 4개에 grype 전용 튜플 0, dist-info 21개는 전부 OS 소유. D160은 두 모양을 한 레이어 패스로 읽고
나머지를 ecosystem별로 공개한다. 이 항목이 여전히 열어 두는 것: 이미지 안의 Python과 Java(dist-info
파일이 RPM 소유라 파일 소유권 없이 읽으면 OS 패키지를 두 번 보고한다), 이미지 안의 jar, 이름 대지 않은
경로의 트리와 바이너리 — 위의 D112 충돌을 가진 전체 트리 walk. (그 뒤 읽는다: Python은 D178과
D180, 어떤 경로의 npm 트리와 Go 바이너리는 D180, jar는 D193, 2026-12-11.) rpmdb와 dpkg 카탈로거가 파일 목록을
읽지 않는다는 것이 드러나 미뤘던 `locations[].ownedBy`는 같은 날 D162로 들어갔다(네 OS 데이터베이스의
파일 목록 전부; 파일 단위의 정확한 소유). 프로브가 덮지 않는 것은 서비스 측
하이브리드가 계속 덮는다. **언제 다시 볼까.** `python`이나 `java-archive`의 `maxGrypeOnlyApp`
ceiling이 트립할 때, 또는 사용자가 프로브 위치 밖의 이미지 내 애플리케이션 CVE를 보고할 때.

**2026-11-10에 다시 봄 — 프로브 위치 안의 링크 (D160 개정, PR #271과 #267).** QA 후속 검토에서
프로브가 자기 루트에서 놓친 링크 모양 셋을 찾았다: 심볼릭 링크나 하드링크인 `package.json`, 심볼릭
링크인 패키지 디렉터리, 그리고 자체가 심볼릭 링크인 전역 `node_modules` 루트. 앞의 둘은 이제 이미지의
해석기로 논리 경로에서 읽는다 — 후보마다 매니페스트 하나. 경계 셋은 일부러 정했고 여기 열어 둔다:

- **링크된 패키지 디렉터리 자신의 중첩 의존성**(`x -> /opt/x`, 그 아래 `/opt/x/node_modules/*`)은
  읽지 않는다: 대상이 모든 루트 밖에 있고, 그것을 걷는 것은 위의 전체 트리 walk이며 D112 충돌을 가진다.
  범위 문장에서 "다른 곳의 node_modules"로 공개하고, `partial`로는 표시하지 않는다.
- **링크된 전역 루트**(`usr/lib/node_modules -> /opt/npm-global`)와 **링크된 스코프 디렉터리**
  (`@s -> ...`)는 열거하지 않는다. 둘 다 사유와 함께 `unread[]`에 나열되고, npm 범위는 `partial`이며,
  `--fail-on-incomplete=target`은 종료 2다 — 스캔은 루트 너머를 읽는 대신 읽지 않은 것을 말한다.
- **기록되지 않은 링크를 거치는 링크**(경로가 npm 루트 링크도 최상위 배치 링크도 아닌 심볼릭 링크를
  지나는 대상)는 해석하지 않는다; 공개는 위와 같다.

- **해석되는 경로의 중간 구성 요소에 있는 링크** — 2026-11-11 릴리스 점검으로 해결(D160 개정): `source.Files`가
  질의 경로의 엄격한 조상에 있는 심볼릭 링크를 따라 그 대상에서 질의를 다시 시작한다; 같은 레이어의 이름 일치가
  이긴다. 어휘적으로 남아 있던 `..` — 프로브가 기록하지 않은 링크 대상 안의 심볼릭 링크 구성 요소 뒤의 것
  (`/opt/route/../x`) — 도 main 5197df4 릴리스 점검 이후 지연 적용한다(`source.lazyDotDot`): 해석기가 그 구성 요소를
  먼저 보고, 거기의 링크를 따르며, 어느 레이어에도 항목이 없을 때만 `..`를 접는다. 이 항목에 남은 것은 없다.

**언제 다시 볼까.** 사용자가 이 모양들 중 하나로만 닿는 패키지의 CVE를 보고할 때, 또는 scanner-diff
타깃의 npm `applicationScope`가 다이제스트 고정 이미지에서 `partial`로 읽힐 때 — 야간 게이트의
`minApplicationPackages` floor(D167)가 먼저 움직일 것이다. 기초 작업: 프로브 패스가 이미 루트 아래의
모든 링크를 기록하므로(`source.FilesProbedLinks`), 모양 하나를 더 따르는 것은 새 패스가 아니라
`resolveNpmLinks`의 규칙 후보다.

**2026-12-07 재검토 — 표준 site 디렉터리의 Python(D178).** 새 정보: 2026-12-07 교차검증의 requests
wheel이 `usr/lib/python3.11/site-packages`에 있었고(Grype·Trivy는 CVE 4건, 여기서는 0건,
`--fail-on-incomplete=any`에서 종료 0), D162의 파일 소유 정보가 이 항목이 Python을 뺀 이유였던 이중 보고를
없앤다. 프로브는 이제 고정 site 디렉터리 바로 아래의 dist-info·egg-info 메타데이터를 읽고 OS가 소유한 것은
뺀다. 여기 남은 것: 그 디렉터리 밖의 가상 환경과 나머지, 그리고 Java.
(가상 환경과 어떤 python3 site-packages나 dist-packages 디렉터리는 D180 이후, Java 아카이브는 D193
이후 읽습니다, 2026-12-11.) **언제 다시 볼까.** Python이 site
디렉터리 밖에 있는 타깃에서 `python` `maxGrypeOnlyApp` 상한이 넘칠 때, 또는 사용자가 스캔이 읽지 않은
venv의 CVE를 보고할 때.

---

### 외부에서 공급된 타깃의 안전한 처리

D112는 스캔이 이미 손에 쥔 타깃에서 읽는 것에 상한을 둡니다: 이미지 레이어나 SBOM에서
읽는 파일이 512 MiB를 넘거나, 스캔 전체에서 2 GiB 넘게 읽거나, `--timeout <duration>`을
설정했을 때 레이어 walk가 데드라인을 넘겨서도 돌고 있으면, 모두 exit 2입니다. 세 가지
모두 의도적으로 저장소 쪽에 있습니다: 멈춰야 할 때 어떤 파일을 읽고 있었는지는 그 읽기를
수행하는 코드만이 알며, 밖에서 거는 프로세스 수준의 제한은 그것을 알 수 없기
때문입니다(로드맵, D112, "Why now").

**배포 쪽에 남는 것.** D112는 첫 바이트를 읽기 이전의 어떤 것에 대해서도 할 말이 없습니다.
타깃이 어떤 호스트를 댈 수 있는지 — host allow-list는 없습니다; `assay`는 주어진 레지스트리
참조가 무엇이든 그대로 해석하고 스캔합니다. 사설 대역으로의 DNS 해석 — `169.254.169.254`나
`10.0.0.0/8` 주소로 풀리는 이름도 다른 것과 똑같이 가져옵니다. 그리고 redirect 체인의 첫
요청: `go-containerregistry` v0.21.7은 `checkRedirectSSRF`(`remote/fetcher.go`)를 포함하며,
이는 공개 호스트에서 사설 또는 link-local IP 리터럴로의 *redirect*는 거부하지만, 각 홉을
`via[0]` — 호출자가 이미 댄 바로 그 호스트 — 와 비교할 뿐입니다. 그래서 자신의 호스트
자체가 내부 인프라로 바로 풀리거나 그곳에서 응답하는 타깃은 이것으로 막히지 않으며,
같은 호스트로의 redirect와 (IP 리터럴이 아닌) 평범한 DNS 이름은 명시적으로 통과됩니다.
프로세스나 컨테이너 격리, CPU/메모리/디스크 쿼터, 동시 스캔 수 상한, 고객별 레지스트리
자격증명도 같은 이유로 범위 밖입니다: 각각은 배포만이 가진 "이 배포의 네트워크" 또는
"이 고객의 예산"이라는 개념을 필요로 하며 — 이는 D112 자신의 "빠지는 것"이 `--timeout`
둘레에 그은 것과 같은 경계입니다. `--timeout`은 스캔 한 번의 wall clock을 제한할 뿐,
그것을 돌리는 프로세스에 대해서는 아무것도 제한하지 않습니다. D118(2026-10-13)부터 스캔은
레지스트리 자격증명을 실제로 읽으며, `ASSAY_REGISTRY_AUTH_*`, `DOCKER_AUTH_CONFIG`, docker 로그인,
podman 로그인 순입니다. 이는 자격증명 경계를 옮기는 것이 아니라 구체적으로 만듭니다: 자신만의
`DOCKER_AUTH_CONFIG`, `DOCKER_CONFIG`, `REGISTRY_AUTH_FILE`/`XDG_RUNTIME_DIR`,
`ASSAY_REGISTRY_AUTH_*`를 받지 못한 작업은 호스트 사용자가 쥔 로그인으로 스캔합니다. 작업별 빈
`DOCKER_CONFIG`는 `~/.docker`로 되돌아가지 않는 것으로 측정되었고(`DOCKER_AUTH_CONFIG`는 그보다 먼저
읽히므로 이것도 설정하지 않거나 비워 두어야 합니다), 스캔의 stderr는 자격증명이 어느 출처에서 왔는지
밝힙니다.

**작업 디렉터리도 입력입니다(QA 2026-11-02).** `--config` 가 없으면 스캔은 자신이 실행된
디렉터리에서 `.assay.yaml` 을 찾아 그 waiver 를 적용합니다 — 그래서 직접 작성하지 않은 checkout
을 스캔하는 서비스는 그 checkout 이 들고 있는 ignore 파일 아래서 실행되고, 심어진 파일 하나가
모든 finding 을 waive 할 수 있습니다. `--config none` 이 탈출구입니다: ignore 파일을 적용하지도
찾지도 않으며, provenance 에는 `ignoreFile.path: "none"` 이 기록됩니다. 그 전까지 유일한 탈출구는
어디에도 문서화되지 않은 `ignore: []` 파일이었고, 빈 `--config` 값은 "찾아라" 로 읽혔습니다.
이제 parse 단계에서 거부됩니다. 그 밖의 위험은 배포 쪽에 남습니다: 작업이 어느 디렉터리에서
실행되는지는 스캐너가 아니라 러너가 정하는 것입니다.

**저장소 쪽의 작은 도우미가 될 수 있는 것.** `Classify`(`internal/source/classify.go`)는
무엇이든 열기 전에 타깃의 종류 — 이미지, 디렉터리, Go 바이너리, jar, SBOM — 를 이미
결정하며, 맨 문자열에 대해서는 `os.Stat`으로 로컬 경로와 레지스트리 참조를
구분합니다(`classify.go:72`). 어떤 종류의 타깃을 통째로 거부하고 싶은 서비스 wrapper —
맨 로컬 경로 금지, `docker-archive:`/`oci-dir:` 읽기 금지, 레지스트리 참조만 허용, 또는
그 반대 — 는 원시 인자로부터 다시 유도할 필요 없이 `Classify`가 이미 돌려주는
`TargetKind`를 그대로 쓸 수 있습니다. 아직 이런 것은 없습니다; 여기 적어두는 건 그것이
올라탈 원시 함수가 다른 이유로 이미 지어져 있기 때문일 뿐입니다.

**언제 다시 볼까.** 이 정책을 실어 나를 서비스 wrapper가 생기거나, `assay`를 돌리는
operator 본인이 직접 입력하지 않은 첫 번째 외부 공급 타깃이 받아들여질 때.

**2026-11-09에 다시 봄** (QA 2026-11-04, P-5 "운영 경계"). wrapper가 만들어지고 있으므로 그것이
실어 나를 정책을 한 곳에 적었다: docs/integrations.md의 "직접 만들지 않은 타깃에 assay 운영하기"
— `--config none` 또는 operator 소유 경로, `summary.components == 0`의 결정, `eol` 부재를
"EOL 미상"으로, 동결 키를 `frozenSince`와 동결이 치르는 비용과 함께, 그리고 오늘 무엇을 거부하는지와
함께 적은 `--db-max-age` 정책. 위의 것은 아무것도 움직이지 않았다: 호스트 allow-list, 사설 대역 DNS,
격리, 할당량, 고객별 자격증명은 배포 쪽에 남고 `TargetKind` 헬퍼는 여전히 만들지 않았다. 이 검토가
강제한 도구 변경 하나는 다른 곳에 있었다 — provider의 가장 오래된 아카이브로 키를 판단하던 나이
게이트가 조용한 Amazon Linux 2 extras 토픽 하나 때문에 모든 Amazon Linux 2023 스캔을 거부하고 있었다(D113
revised).

---

### SPDX SBOM 이 CONTAINS 로만 닿는 rpm 의 source

컨테이너 이미지를 내장한 Red Hat SPDX SBOM 은 그 rpm 일부를 `IMAGE CONTAINS BIN` 로만 닿게 둔다: `upstream`
한정자도 없고 `GENERATES` 나 `GENERATED_FROM` 간선도 없다. D143 은 그들에게 source 를 주지 않으므로, source
이름으로 키가 걸린 Red Hat advisory 가 닿지 않는다. `rhel-9.6.z.json.bz2` 측정: 그런 rpm 항목 645 개(glibc-common,
libnghttp2, sssd-krb5, nspr, keyutils-libs 등). 그중 185 개는 문서 다른 곳에 D143 이 source 를 풀어낸, NEVR 이
같은 쌍둥이가 있다.

**보류 이유.** 쌍둥이의 source 를 빌려오는 것은 SBOM 이 연결하지 않은 두 패키지 항목에 걸친 추론이고, 틀린
쌍둥이는 틀린 source 다. 내보낼 만한 규칙에는 이번 측정이 덮지 않은 Red Hat 의 이미지별 SBOM 이 필요하다.
제품 SBOM 에 내장된 이미지만으로는 부족하다.

**다시 볼 때.** Red Hat 의 이미지별 SBOM 을 측정했을 때, 또는 이미지 스캔은 내는 finding 을 그 이미지의 SBOM 은
내지 않는다는 사용자 보고가 들어올 때.

---

### assay 가 읽는 어떤 표기로도 source 를 적지 않은 SBOM 의 deb·apk source 패키지

Debian 과 Alpine 의 advisory 는 source 이름으로 키가 걸린다(D8). SBOM 입력에서 source 는 syft 의
표기(purl 의 `upstream` 한정자, `syft:metadata:originPackage`)에서 읽고, QA 2026-11-20 부터는 Trivy 의
CycloneDX property(`aquasecurity:trivy:SrcName` 과 그 버전 조각들)에서도 읽는다. 2026-12-23 부터는 Trivy
SPDX 의 `sourceInfo` 문장(`built package from: <name> <version>`)에서도 읽는다(D84 개정: Trivy 0.74.0
으로 측정했고, Debian 12 이미지는 SPDX 문서에서 finding 40건, CycloneDX 문서에서 370건이었다). 아직
읽지 않는 모양이 하나 있다:

- **source 를 아예 적지 않는 생성기.** source 진술이 없는 deb·apk 컴포넌트는 source 이름이 자기 이름과
  같은 컴포넌트와 구별할 수 없다. 후자가 흔한 경우이고 올바르게 판정된다.

읽기는 하지만 아직 판정하지 못하는 것도 하나 있다. Trivy SPDX 문서의 apk 패키지다. 그 purl 은 배포판
이름 없이 릴리스만 있는 `distro=3.18.2` 를 적고, SPDX 에는 배포판을 이름 지어 줄 operating-system
컴포넌트가 없다. 그래서 그 패키지는 키가 없고 not evaluated 로 보고된다.

**보류 이유.** source 가 없는 모양은 문서 안에 정직한 신호가 없다: source 없는 deb 를 모두 not
evaluated 로 보고하면 올바른 syft SBOM 의 대부분이 미평가로 표시된다. syft 는 이름이 같을 때 `upstream`
을 생략하기 때문이다. 이름 없는 릴리스를 Alpine 의 키로 삼는 것은 문서가 뒷받침하지 않는 추측이다.

**다시 볼 때.** 이미지 스캔은 내는 finding 을 그 이미지의 SBOM 은 내지 않는다는 사용자 보고가 들어올 때,
또는 이름 없는 릴리스가 어느 배포판의 것인지 적은 문서가 나올 때.

---

### 멀티 플랫폼 이미지의 모든 플랫폼을 한 번에 스캔하기

일부 스캐너가 제공하는 `--platform all`: 인덱스가 담은 모든 플랫폼을 해석해 각각 보고합니다.
D119는 한 번의 실행에서 정확히 한 플랫폼만 스캔하고 어느 것인지 기록하며, 여러 아키텍처를
배포하는 파이프라인은 `--platform`마다 스캔을 한 번씩 돌립니다.

**왜 미뤘나.** 모든 렌더러, 판정, 종료 코드는 실행당 타깃 하나를 전제로 만들어져 있습니다.
"all"은 보고서 하나를 N개로 만들고, D11과 D21이 한 번씩만 답했던 질문 — 어느 플랫폼의
finding이 종료 코드를 정하는가, 닿을 수 없는 플랫폼 하나가 실행 전체를 불완전하게 만드는가
— 마다 두 번째 답이 필요해집니다. 호출자가 오늘 쓰는 플랫폼별 루프는 셸 한 줄이면 되고, 그런
결정 없이도 같은 정보를 줍니다.

**언제 다시 볼까.** 사용자가 플랫폼 전체에 걸친 하나의 통합 판정을 요청할 때, 또는 차등이
호스트가 아닌 플랫폼을 매주 비교해야 할 때(그 경우 루프는 `assay scan`이 아니라 `scandiff`
안에 있어야 합니다).

---

### 디렉터리 스캔이 읽지 않는 것

`vendor/`, `go.sum`, 그리고 모듈 캐시. 디렉터리 스캔은 `go.mod`을 읽고 거기서 멈춥니다(D23).

**왜 미뤘나.** 셋은 각기 다른 질문에 답하고 어느 것도 공짜가 아닙니다. `vendor/`가 가장
솔깃합니다 — `vendor/modules.txt`는 vendored 빌드가 실제로 쓰는 모듈을 정확히 나열하므로
`go.mod`보다 진실에 가깝습니다. 그러나 vendored 저장소에만 존재하므로, 디렉터리 스캔의 정확도가
사용자가 우리를 위해 고른 것이 아닌 프로젝트 레이아웃에 좌우되게 됩니다. `go.sum`은 *고려된* 모든
버전을 담고 선택된 버전만 담지 않으므로 크게 과보고합니다. 모듈 캐시를 읽어 진짜 빌드 리스트를
계산하는 것은 최소 버전 선택을 다시 구현하는 일이고, 그건 다른 프로젝트입니다.

**언제 다시 볼까.** `vendor/modules.txt`가 값싼 쪽입니다. 있을 때는 정확하고, 정직한 형태는
"있으면 쓰고, 없으면 없다고 말한다"입니다. 누군가 vendored 저장소를 스캔하고 답이 기대보다
빈약하다는 것을 발견하는 날 할 가치가 있습니다.

**해둔 대비.** `gomod.Parse`는 파일이 아니라 디렉터리를 받으므로, 그 디렉터리 안의 두 번째 소스는
시그니처 변경이 아니라 추가입니다.

**2026-11-23 추가 (QA 2026-11-20).** 알아보되 읽지 않는 매니페스트가 셋 더 있고, 이 날짜부터 스캔은
그것들을 지나치는 대신 stderr 에 이름을 적습니다: `pom.xml`(빌드가 해소한 버전이 아니라 의존성 선언),
`gradle.lockfile`(리더 없음), 그리고 옆이나 위에 lockfile 이 없는 `package.json`(버전이 아니라 범위).
`gradle.lockfile` 을 읽는 것은 싼 편입니다 — `group:artifact:version=configurations` 의 평평한
목록입니다 — 그러나 요청한 사용자가 없고 빌드된 jar 가 이미 답하므로 만들지 않았습니다. `pom.xml` 을
해소하려면 Maven 의 상속·속성·BOM 해소를 다시 구현해야 하고, 그것은 다른 프로젝트입니다. **다시 볼
때.** jar 를 내놓지 않는 Gradle 프로젝트를 누군가 스캔할 때.

**2026-12-14 추가 (D200, 두 번째 Codex 리뷰).** NuGet.Client의 개발 라인이 각 대상 프레임워크를
`dependencies` 아래가 아니라 최상위에 두고 쓰는 NuGet 버전 3 `packages.lock.json`은 읽지 않습니다.
D200 전에는 그런 파일을 빈 것으로 읽었고, 실제 패키지가 들어 있어도 스캔은 깨끗한 exit 0이었습니다.
이제는 버전을 밝히는 이유와 함께 `unread[]`에 나열하므로 `--fail-on-incomplete`는 exit 2입니다. 그것을
읽는 것은 수정이 아니라 새 배치이며, 어느 NuGet 릴리스부터 그것을 쓰는지는 확인하지 않았습니다. **다시
볼 때.** 사용자가 그런 파일이 있는 프로젝트를 스캔할 때.

---

### 디렉터리 스캔의 의도적인 가지치기(prune)를 공개하기

**2026-12-07에 일부 해결.** 깊이 한도는 더 이상 조용하지 않습니다. 여섯 단계 아래에서 발견된
lockfile 은 사유와 함께 `not read`로 이름이 나오고 불완전성으로 집계됩니다(stderr, `unread[]`, SARIF
`assay/not-read`, 두 범위의 `--fail-on-incomplete`). 2026-12-23부터는 `requirements.txt`와
`uv.lock`도 포함합니다. 첫 구현은 이 둘을 읽지 않는 파일이라고 적힌 주석을 근거로 빼놓았습니다.
아래의 가지치기되는 디렉터리 이름 셋은 여전히 공개되지 않으며, 이어지는 글은 그것들과 당시의 깊이
한도를 설명합니다.

디렉터리 스캔은 루트 아래의 모든 것을 훑지 않으며, 무엇을 빼놓았는지도 전혀 말하지 않습니다.
`internal/cataloger/dirscan/walk.go`는 이름이 정확히 일치하는 디렉터리 셋 — `node_modules`,
`vendor`, `.git`(`excludedDirs`, `walk.go:82`) — 을 가지치기하고, 루트에서 여섯 단계 아래로는
더 내려가지 않으며(`maxDepth`, `walk.go:117`), 둘 다 walk 콜백에서 `fs.SkipDir`를 반환하는
방식으로 이루어집니다(`walk.go:173`, `walk.go:182`). 이 둘을 아래쪽 어디에서도 언급하지
않습니다: `internal/scancmd`는 찾았지만 쓸 수 없었던 매니페스트에 대해 `not pinned:`와
`not read:` 줄을 찍고(`scancmd.go:559`–`scancmd.go:564`), `internal/report`는 미평가 건수를
렌더링하지만, 어떤 renderer도 가지치기된 디렉터리나 깊이 제한 자체는 전혀 찍지 않습니다.
`docs/DESIGN.md`는 이 두 제한을 산문으로 서술할 뿐이며, 오늘 존재하는 공개는 그것이 전부이고,
그것은 스캔 출력이 아니라 문서입니다.

**이 가지치기는 의도적으로 불완전성(incompleteness)이 아닙니다.** #136은 `ReadDir`이 실패하는
하위 트리를 `not read:` 줄과 `--fail-on-incomplete`에 닿는 `Unread{Failed: true}`로 만들었고,
가지치기는 구조적으로 그 채널 밖에 두었습니다: `excludedDirs`와 `maxDepth`는 어떤 디렉터리에
대한 **첫** 콜백에서 바로 `fs.SkipDir`를 반환하므로 `ReadDir`은 아예 시도되지 않고 오류 분기는
발화할 수 없습니다. 각 가지치기 테스트는 이제 unread 목록이 비어 있음을 단언해서 이것이 계속
유지되게 합니다. "우리가 보지 않기로 했다"와 "우리가 봤지만 볼 수 없었다"는 exit code에서 같은
것으로 합쳐져서는 안 됩니다 — 의존성을 설치한 저장소는 거의 전부 `node_modules`를 갖고
있으므로, 이를 `Unread`로 보내면 사실상 모든 스캔이 `--fail-on-incomplete`에 걸리게 됩니다.

**세 번째 누락은 아직 결정조차 아닙니다.** `filepath.WalkDir`는 심볼릭 링크로 된 디렉터리를
따라가지 않으므로, 심볼릭 링크를 통해서만 닿을 수 있는 매니페스트는 가지치기도, 오류도, 어떤
항목도 없이 그냥 보이지 않게 됩니다.

**열려 있는 것은 공개할지, 한다면 어떻게 할지입니다.** 내려가지 않은 디렉터리의 이름을 알려주는
stderr 한 줄은 구조적으로 공짜지만 `--output json`이나 SARIF에는 자리가 없습니다; 기계
판독기에 정직한 형태는 `Summary` 필드이고, 이는 스키마 변경입니다. `--output json`은 버전이
매겨져 있고 golden 파일로 테스트되기 때문입니다. 이는 #136이 읽지 않은 매니페스트에 대해
명시적으로 미뤄두었던 것과 같은 질문이었습니다("읽지 않은 매니페스트를 위한 Summary/JSON/SARIF
필드 … 별도 결정"); D109가 그 이후로 답을 냈습니다 — `unread[]`, `summary.unreadManifests`,
`assay/not-read` SARIF rule, 그리고 테이블의 `not read:` 목록이 바로 그 채널입니다 — 다만 위
문단에서 보듯, 이 채널은 의도적으로 `Unread{Failed: true}`만 실어 나르고 가지치기는 싣지
않습니다. 가지치기에 대해 무엇을 고르든, 평범한 `node_modules` 스킵이 스캔이 갖지 못한
커버리지처럼 읽혀서는 안 됩니다. **다시 볼 때는** 사용자가 디렉터리 스캔에서 매니페스트가
빠졌다고 신고했는데 그것이 `node_modules`/`vendor` 아래나 여섯 단계 아래에 있던 것으로 드러날
때입니다.

---

### npm과 PyPI 디렉터리 스캔

`package-lock.json`과 `poetry.lock` / `requirements.txt`를, 지금 `go.mod`을 읽는 것과 같은
방식으로.

**더 이상 유예 아님 — 2026-08-03에 슬라이스 ⑥으로 승격, 그리고 이것은 기능 공백이 아니었습니다.**
측정 결과, `go.mod`과 `package-lock.json`이 있는 디렉터리가 finding 3건과 `0 not evaluated`를
보고하는 반면 같은 패키지를 SBOM으로 넣으면 27건이 나옵니다. 위의 유예 사유는 두 번째 `Cataloger`가
"첫 번째만큼 증명하지 못한다"고 했는데, cataloger에 대해서는 맞고 스캔에 대해서는 틀렸습니다. 다른
매니페스트가 존재한다는 것을 아무것도 밝히지 않았으므로, 누락을 드러내려고 D20이 만든 skip 카운터에
그 누락이 보이지 않았습니다. D26으로 기록했습니다.

재검토 조건("누군가 JavaScript나 Python 프로젝트를 스캔할 때")은 잘못된 조건이었습니다. 결함이
`scancmd.go`의 분기를 읽는 것만으로 도달 가능한데도 사용자가 나타나기를 요구했습니다. 신고를
기다리는 조건은 조용한 실패에 맞지 않는 모양입니다.

`requirements.txt`는 당시에는 빠졌고, **2026-08-06에 D38이 그것을 들여왔습니다.** 논거를 뒤집지
않고서입니다. 정확히 한 버전을 지목하는 줄만 패키지가 되고, 나머지 줄은 전부 세고 이름을
밝힙니다. 일부 줄을 추측하지 않으려고 파일 전체를 거부하면, 추측이 필요 없는 줄까지 버리게
됩니다.

---

### ~~SARIF 출력~~ — 슬라이스 ⓴에서 해결(D55)

`--output json`은 assay 자체 스키마로, 버전이 붙어 있고 골든 파일로 테스트합니다. SARIF는 GitHub
code scanning과 대부분의 CI 대시보드가 받아들이는 형식이라, finding이 로그가 아니라 코드 옆에
나타나게 하는 것이 바로 이것입니다.

**왜 미뤘나.** SARIF는 큰 명세이고 여기서 필요한 부분은 좁습니다 — 권고마다 규칙 하나, 패키지마다
물리적 위치 하나를 가진 `runs[].results[]`. 어려운 것은 매핑이 아니라 컨테이너 레이어에서 나온
패키지의 "위치"가 무엇이냐입니다. purl은 파일 범위가 아니고, 자연스러운 답(패키지 데이터베이스
경로 + 레이어 다이제스트)은 이미 JSON 출력에 들어 있지만 code scanning UI가 강조하려는 것과는
다릅니다. 이걸 틀리면 엉뚱한 파일의 엉뚱한 줄에 finding이 박히는데, 그건 SARIF가 아예 없는 것보다
나쁩니다.

**재검토 조건이 발동했고, 기대만큼 도움이 되지 않았습니다.** 슬라이스 ③가 들어와 디렉터리
스캔이 가능해졌지만, 그것은 `go.mod`을 읽고 모듈을 보고할 뿐 소스 위치를 보고하지 않습니다.
finding의 위치는 여전히 파일 하나인 `<dir>/go.mod`이고, 바이너리 스캔은 바이너리 그 자체입니다.
둘 다 code scanning UI가 강조하려는 "이 의존성을 들여온 코드 줄"이 아닙니다. 장애물을 실제로
없애는 것은 의존성이 트리 어느 지점에서 선언되는지 아는 카탈로거이고, 아직 그것을 필요로 하는
것이 없습니다.

**언제 다시 볼까.** 누군가 assay 결과를 GitHub code scanning에 넣고 싶어질 때. 이제 그것만이
조건입니다 — 파일시스템 쪽 조건은 해소되었습니다.

**해둔 대비.** `internal/report/json.go`가 SARIF에 필요한 모든 필드(권고 ID, alias, 심각도 밴드와
점수, 패키지 이름과 버전, purl, 소스 패키지, 각 위치의 레이어 다이제스트와 경로)를 이미 `Summarize`
호출 하나에서 조립하므로, SARIF 렌더러는 새 순회가 아니라 같은 데이터 위의 세 번째 `Reporter`입니다.


**2026-08-11 해결.** 매핑은 애초에 어려운 부분이 아니었고, 항목이 짚은 질문 — location이 무엇을
뜻하는가, finding이 없는 패키지는 어떻게 되는가 — 은 더 날카로운 형태를 드러냈습니다. GitHub code
scanning은 `invocations[]`를 지원하지 않아서, "이 실행이 못 한 것"을 위한 스펙의 채널이 정작 중요한
소비자에서는 보이지 않습니다. D55는 스킵을 거기에도 넣고 결과로도 내서, 부분 스캔이 온전한
것으로 읽힐 수 없게 합니다 — matcher 자체의 스킵은 note 수준이고, D109 와 D158 이후 읽지 못한
manifest 와 버전이나 purl 이 없는 컴포넌트는 대상 쪽에서 고칠 수 있으므로 warning 수준입니다.
미평가 finding에 `security-severity`를 안 넣는 이유와 지문이 버전을 무시하는 이유는 D55를
보십시오.

---

### ~~NVD를 평가 출처로 수용~~ — 슬라이스 ⑦에서 해결 (D27)

D25는 finding이 승자 하나가 아니라 모든 출처의 평가를 담게 만들었습니다. 다음 출처로 자연스러운
것은 NVD입니다. NVD는 거의 모든 것에 평가를 매기고, D25가 드러낸 공백이 바로 그것입니다. 실제
Django 스캔의 finding 19건 중 14건을 GHSA 혼자 평가하고 PYSEC는 심각도를 전혀 주지 않습니다.

**밑작업.** 새 provider가 `Advisory.Database = "NVD"`를 쓰기만 하면 매처와
게이트와 세 렌더러가 아무 변경 없이 받아들입니다. 두 출처 이름을 특수 처리하는 대신 D25를
메커니즘으로 지은 이유가 그것입니다. NVD 추가는 provider 작업이지 재설계가 아닙니다.

**왜 미뤘나.** 비용은 코드가 아니라 데이터에 있습니다. NVD는 OSV와 모양이 다릅니다(purl로 키를
잡은 `affected[]`가 아니라 CPE 매치 범위). 그래서 D1이 요구하는 OSV 모양으로 정규화하는 작업이
따로 필요하고, CPE와 purl을 맞추는 것은 그 자체로 알려진 난제입니다. grype가 복잡도의 상당 부분을
쓰는 지점이기도 합니다. 피드에는 요청 빈도 정책과 API 키 체계도 있는데, 지금의 "HTTPS로 아카이브를
받아온다"는 provider 모양은 그것을 담지 못합니다.

먼저 정리해야 할 정확성 문제도 있습니다. Django 비교에서 grype는 assay의 GHSA 평가와 19건 중
19건이 일치하고 PYSEC 평가와는 15건 중 1건이 일치했습니다. 이는 grype가 가장 높은 것을 취한다는
설명과도, GHSA를 따른다는 설명과도 모두 들어맞습니다. PYSEC가 어느 것에도 평가를 매기지 않으므로
이 표본으로는 둘을 가를 수 없습니다. NVD는 그 둘을 가를 세 번째 의견이 되겠지만, 동시에 지금
평가가 없는 다수의 finding에 대해 `--fail-on`이 걸리는 지점을 바꿉니다. 그것은 보강이 아니라 판정
변경입니다.

**언제 다시 볼까.** 평가 없는 finding이 판단을 막는 실제 병목이 될 때입니다. 구체적으로는
`--fail-on-unknown`을 켰다가 곧바로 소음이 될 때 — "아무도 평가하지 않았다"가 더 이상 정보가
되지 못한다는 신호입니다. 그때는 먼저 측정하십시오. 평가 없는 finding 중 NVD가 실제로 몇 건에
평가를 매기는지, 그리고 판정이 몇 건이나 뒤집히는지.

---

**2026-08-03 측정.** 위 항목이 "먼저 측정하라"고 적어둔 그 측정입니다. 권고 32,046건의 스키마 5
데이터베이스와 NVD 2.0 API를 대상으로 했습니다.

*심각도 출처로서 NVD가 더해주는 것:*

| | |
|---|---|
| assay가 `unknown`으로 보고하는 권고 | **8,029 (25%)** |
| 그중 NVD에 물어볼 CVE가 있는 것 | 7,021 |
| 그중 **CVE가 아예 없는 것** | **1,008 (13%)** |
| 무평가 CVE 무작위 표본 | 60 |
| NVD가 알고 있음 | 57 (95%) |
| CVSS 점수를 가짐 | **56 (93%)**, 95% CI 84–97% |
| **high 이상** | **29 (48%)**, 95% CI 36–61% |

assay가 `unknown`이라고 말하는 것의 절반 가까이를 NVD는 high 이상으로 평가합니다. assay 자기
바이너리 스캔이 이를 구체적으로 보여줍니다. finding 3건이 전부 무평가라 존재하는 가장 낮은 임계값인
`--fail-on low`조차 0을 반환합니다. NVD는 그중 둘을 7.8(high)과 5.3(medium)으로 매기고, 나머지 하나는
CVE가 없어 그대로 unknown으로 남습니다. 13%가 finding 3건짜리 스캔에서 실물로 나타난 것입니다.

*독립 매칭 소스로서 NVD — 성립하지 않는 쪽:*

NVD는 `vendor:product`로 키를 잡는데, 언어 패키지의 경우 그 쌍은 어떤 purl로도 유도할 수 없는
큐레이션된 문자열입니다. `pkg:golang/gopkg.in/yaml.v3`는 `cpe:2.3:a:yaml_project:yaml:...`이고,
`django`는 벤더가 `djangoproject`와 `django_project` 둘로 갈립니다. 따라서 완전한 provider에는
purl→CPE 사전이 필요하고, 그것이 grype가 복잡도의 상당 부분을 쓰는 지점입니다.

그 사전은 원리상 쓰는 대신 *배울* 수 있습니다. OSV와 NVD가 공유하는 CVE로 조인하면 되고, 그렇게
도달 가능한 (생태계, 패키지) 쌍이 10,596개입니다. 그중 50개를 표본으로 NVD에 맞춰본 결과:

| 생태계 | 신뢰할 매핑을 가르치는 행 |
|---|---|
| Alpine | 20건 중 17 (85%) |
| PyPI | 7건 중 5 (71%) |
| npm | 14건 중 7 (50%) |
| **Go** | **9건 중 1 (11%)** |

표본 CVE의 24%는 CPE를 아예 달고 있지 않은데, **그 행들은 분석 대기가 아니라 `Deferred`입니다** —
NVD가 보강하지 않기로 결정한 상태입니다(12건 중 9건, `Awaiting Analysis`는 2건). Go의 CPE 없는 6건
중 5건이 여기 해당합니다. 이 공백은 밀린 작업이 아니라 결정이므로 기다린다고 닫히지 않습니다.

**숫자가 강제하는 결론.** NVD는 강한 *심각도* 출처이고 약한 *매칭* 출처이며, 하필 assay의 무평가
인구가 가장 큰 곳에서 가장 약합니다. Go는 무평가 권고 8,029건 중 4,125건을 공급하는데 CPE를 배울 수
없는 유일한 생태계입니다. Alpine이 가장 잘 매핑되지만, 배포판이 수정을 백포트하므로 NVD의 업스트림
버전 범위가 어차피 틀리는 바로 그곳입니다 — RHEL 계열 지원 항목에 이미 기록된 함정입니다.

**2026-08-04에 D27로 해결.** 측정이 가리킨 모양이 그대로 배포됐습니다. NVD를 CVE로 조인하는
*평가* 출처로만 쓰고 매칭 출처로는 결코 쓰지 않으며, D25의 메커니즘을 그대로 재사용합니다.
2026-08-05 전체 코퍼스 실행이 CVE **354,067**건을 평가했습니다. 이 항목이 저울질했던 독립 CPE
매처는 만들어지지 않았고 같은 근거에 여전히 반박됩니다 — 그 이유인 backport 위험은 *데비안과
우분투 패키지 지원*, *RHEL 계열 패키지 지원* 항목에 기록되어 있습니다.

---

### ~~VEX와 무시 규칙~~ — D102와 D104에 걸쳐 해결

이미 무관하다고 확인된 finding을 억제하는 것. ignore-규칙 절반은 D102에서
출하됐습니다: waiver를 담은 `.assay.yaml`이 `Matcher`와 `Reporter` 사이의
기록된 필터로 적용됩니다(Match 뒤에 오는 scancmd 단계이고, 그래서 matcher는
순수하게 남습니다), 이 프로젝트 자신의 규율을 그 위에 얹었습니다 — 모든
waiver는 이유를 밝히고, 만료될 수 있고, 조용히 사라지는 대신 세어지고
보여집니다. OpenVEX 문서-입력 절반은 D104(2026-08-28)에서 출하됐습니다:
반복 가능한 `--vex <path>`가 생산자의 `not_affected`/`fixed` statement를
같은 suppressed-finding 배관을 거쳐 적용하며, 이 항목이 예측한 그대로입니다
("아키텍처가 아니라 범위 때문에 미뤘다"). *입력 문서로서의* CSAF VEX와
CycloneDX VEX는 여전히 미구현입니다 — assay는 이미 Red Hat과 SUSE의
CSAF VEX를 *데이터베이스 provider*로서 소비하고 있고, 이것이 실제 세계에서
그것들이 등장하는 주된 경로를 이미 덮습니다; 사용자가 스캔에 적용할 독립된
CSAF/CycloneDX VEX 문서를 갖게 되면 그때 다시 보되, 그 시점의 목표는
D104의 statement 모델로 정규화하는 것입니다.

---

### Go 이외의 바이너리 지원

Go가 먼저입니다. 표준 라이브러리 `debug/buildinfo`가 모듈 목록을 그대로 돌려줍니다. 그다음은
자연스럽게 Java입니다(`MANIFEST.MF`, `pom.properties`).

**왜 미뤘나.** 바이너리 지원은 기능 하나가 아니라 **언어당 기능 하나**이고, 언어마다 난이도가
극단적으로 다릅니다. Rust는 `cargo-auditable`로 빌드된 경우에만 됩니다. 스트립된 C/C++는 신뢰할
만한 것을 남기지 않습니다. 의존성 복원이 문자열 휴리스틱과 심볼 매칭이 되는데, 오탐률이 높아서
작업이라기보다 연구 주제입니다.

지원 여부는 카테고리로 약속하지 않고 언어별로 판단합니다.

---

### Alpine 트래커 후보 (D179의 둘째 단계)

**D190으로 좁아짐 (2026-12-11).** OSV가 secdb를 변환하며 버리는 수정 행은 이제 secdb 자체에서 읽습니다.
여전히 읽지 않으며 이 항목이 다루는 것도 아닌 것은 CVE가 아닌 secdb 식별자와, apk 비교기가 읽지 못하는
버전의 행입니다.

D179는 모든 Alpine 결과가 평가 범위는 Alpine이 기록한 수정이라고 밝히고, Alpine 보안 트래커의
`fixed=false` 상태를 나중에 배포판이 확인하지 않은 후보의 별도 목록으로 보여 줄 수 있다고 정했습니다.
표시가 첫 단계이고 2026-12-07에 구현했으며(보고서 스키마 28), 후보는 미룹니다.

**미룬 이유.** 트래커가 집계한 데이터의 재배포 조건을 찾지 못했습니다(secdb는 CC BY-SA 4.0, 트래커
프로그램은 ISC). 손에 있는 출처는 공개 security.alpinelinux.org뿐인데, 이것을 `db build`의 운영 의존성으로
둘 수 없습니다. 트래커의 공개 브랜치 목록은 현재 게시됐고 대체되지 않은 잠재 취약 버전을 중심으로 만들어지므로, CVE 상세에
과거 빌드의 상태가 남아 있더라도 목록만으로는 과거 설치 빌드의 조회 범위를 보증할 수 없습니다.
내부 스키마는 1.0 전까지 불안정하다고 밝혀져 있습니다. 공개 브랜치 목록으로는 어떤 빌드를 조회해 아무것도
찾지 못했다는 것을 보일 수 없으므로, 0건인 `searched`에는 공개 페이지가 주지 않는 빌드 단위 조회 범위
증거가 필요합니다. 또 Alpine의 영향 없음 기록으로 후보를 닫으려면 secdb의 `secfixes["0"]`을 새 입력으로
받아야 합니다. 수집한 OSV Alpine에는 그 기록이 없습니다. 3.19의 해당 항목 34개는 철회 레코드에 있어 D16에
따라 버려지고 3.25에는 없으며, 철회는 영향 없음 진술이 아닙니다.

**다시 볼 때.** 데이터의 재배포 조건을 확인하고, 프로젝트가 직접 운영하는 트래커 인스턴스나 이용이 허가된
스냅샷을 `db build`에서 재현 가능하게 다시 만들 수 있을 때. 또는 고객이 지원 중인 Alpine 릴리스에서
CVE-2026-38753 형태의 누락을 보고할 때.

**기반 작업.** 2026-12-07 main b335890의 측정(D179)이 회귀 입력을 고정합니다. 다이제스트로 고정한 레이아웃
세 개, origin–CVE별 정적 판정, 백포트(38754), 하위 패키지 중복(`busybox-binsh`, `ssl_client`, `libssl3`),
브랜치 사례(3.25의 `1.3.2-r0`에 대한 3.19 zlib), 같은 키 사례(3.25-main zlib `CVE-2026-22184`가 `secfixes["0"]`와 `1.3.2-r0` 양쪽에 있음)입니다. 공개 트래커에는 그 키에도 busybox `CVE-2021-42373`에도 열린 상태가 없어서,
부정 기록으로 후보를 닫는 동작에는 아직 실제 입력이 없고 구성 fixture가 필요합니다(D179 기준 12). 같은 때 측정한 apk의 NVD CPE 직접 매칭(Grype 방식)도
함께 미룹니다. 그 표본에서 트래커가 찾지 못한 것을 찾지 못했고, 도입하면 D27의 개정입니다.

---

### push하지 않는 `db build`에서 사라진 secdb 파일

`db build`는 읽은 Alpine secdb 파일마다 기록하지만(D190, 2026-12-14 개정) 그 기록과 아무것도 비교하지
않습니다. 파일을 잃은 후보는 `db push`가 거부합니다. 미러 운영자가 직접 만든 빌드처럼 `db push` 없이
만들어 쓰는 데이터베이스는 secdb 파일이 더 제공되지 않으면 그 릴리스의 보충분이 빠질 수 있고, 빌드는 그
파일이 게시되지 않았다고만 말합니다.

**미룬 이유.** 시드와 비교하는 빌드 시점 검사를 만들었다가 같은 날 뺐습니다. 그 검사에서 실패한 빌드에
남는 방법은 보충 레코드를 모두 버리는 `ALPINE_SECDB_ENABLE=0` 하나였습니다. push 가드에는 `--force`가
있습니다(D157의 분담: 빌드는 읽을 수 없는 것에서 실패하고, push는 손실을 거부합니다).

**다시 볼 때.** 누군가 `db push` 없이 데이터베이스를 만들어 제공할 때, 또는 나머지 보충분을 지키는 빌드
시점의 우회 수단이 필요해질 때.

---

### 패키지는 그대로 두고 그 수정 일부를 잃는 secdb 파일 — 작은 손실을 빼고 2026-12-28 해결

**2026-12-28 해결 (D190 개정, Codex 교차검증, 항목 6), 아래에 적은 것은 제외.** 단위는 패키지도 수정 쌍도 아닙니다.
seed의 보충분이 지녔던 행을 새 데이터베이스에서 하나하나 찾으며, OSV가 넘겨받은 행은 유지된 것으로 셉니다. `db push`는 한 릴리스의 행을
두 패키지 이상에 걸쳐 5% 넘게 잃은 후보를 거부하고, `db build`는 수정 버전이 읽히지 않게 된 파일을 거부합니다. 남은 것: 비율과 무관하게
패키지 하나에만 걸친 손실이나 5% 이내의 손실은 빌드 로그의 한 줄입니다. seed가 없는 빌드는 아무것도 비교하지 않습니다. 그리고 secdb가
거두어들인 수정과 잃은 수정은 secdb 자신의 파일로 가릅니다("0"으로 옮겼거나, 그 버전이나 그보다 뒤에서 그 패키지의 CVE 수정을 여전히 이름 대는
경우). 그래서 작은 릴리스에서 Alpine이 두 패키지의 가장 새로운 수정을 아무 말 없이 한꺼번에 철회하면 강제 발행이 한 번 필요합니다. 아래 항목은
적힌 그대로 둡니다.

`db push`는 Alpine secdb 파일마다 그 파일이 이름 대는 패키지로 붙들고(D190, 2026-12-14 개정), 2026-12-16부터는
그 파일에서 CVE 수정을 이름 대는 패키지로도 붙듭니다. `db build`는 null이거나 비었거나 공백이 붙은 이름, 버전
키, 식별자를 거부합니다(2026-12-15 개정). 이제 보이는 것: CVE 수정을 이름 대는 패키지의 ceil(5%)보다 많은
패키지가 CVE 수정을 모두 잃는 파일(행이 다른 식별자로 바뀌거나, 버전이 "0"이 되거나 지워짐). 보이지 않는 것:
모든 패키지가 CVE 수정을 하나씩 남긴 채 수정을 줄이는 파일은 어느 개수도 움직이지 않으며, 허용 오차 이내의
손실도 그렇습니다. 어느 쪽으로 게시한 데이터베이스든 그 보충 레코드가 빠집니다.

**미룬 이유.** 수정 쌍의 개수는 secdb 자신의 이력 정리를 거부하게 됩니다. 파일에서 가장 긴 이력 하나 또는
셋을 잘라 내면 정상 데이터에서도 쌍의 2.11%~18.38%가 없어지는 반면, CVE 수정을 이름 대는 패키지의 개수는
많아야 0.39% 움직였습니다. 이력 정리와 패키지가 수정 일부를 잃는 것을 구별하는 측정은 아직 없습니다.

**다시 볼 때.** 게시된 데이터베이스가 이렇게 보충 레코드를 잃은 것이 드러날 때, 또는 수정 쌍을 붙들 만큼 secdb의
이력 정리를 알게 될 때.

---

### 잘라 내지 않는 형식에서 공백이 붙은 이름이나 버전

**일부 해결 2026-12-28 (D200 개정, Codex 교차검증, 항목 4와 12).** 공백이 붙은 이름을 포함해 그 생태계가 가질 수 없는
이름은 npm, pnpm, yarn, Pipfile, Poetry, uv, Cargo 리더에서 평가하지 않은 것으로 셉니다. 공백이 붙은 버전과 다른
형식의 이름은 아래에 적은 그대로입니다.

비었거나 공백이 붙은 Composer, npm, NuGet 이름은 평가하지 않은 것으로 세고, 공백이 붙은 Composer나 npm 버전은
그 도구들이 읽듯 잘라 내어 읽습니다(D200, 2026-12-15 개정). 다른 형식에서 공백뿐인 버전은 버전이 없는 것이고,
공백이 붙은 이름이나 버전은 적힌 대로 둡니다. 각 형식의 조회와 비교기가 그런 값을 어떻게 받는지는 측정하지
않았으므로, 거기서 공백이 붙은 이름은 Composer의 것이 그랬듯 아무것과도 맞지 않을 수 있습니다.

**미룬 이유.** Composer, node-semver, NuGet에 대해 그랬듯 각 형식의 도구를 읽어 잘라 내는지 보아야 하며, 이번
회차는 그 셋만 읽었습니다.

**다시 볼 때.** 공백이 붙은 이름이나 버전을 지닌 실제 매니페스트나 SBOM이 나올 때.

---

### 운영체제인 CycloneDX 주체는 최상위 패키지의 키가 되지 않는다

`operating-system` 유형의 `metadata.component`는 리포트의 대상 이름이 되고 자기 자식의 키가 됩니다(D166).
`components[]` 최상위의 패키지는 곁에 있는 operating-system 컴포넌트나 자신의 `distro` qualifier로
키를 얻고, 주체로는 얻지 않습니다. Trivy는 같은 문서를 주체를 패키지의 OS로 삼아 읽습니다. 2026-12-17에
main 2c89e2e3에서 측정했습니다(CycloneDX 문서 2,660개). 도구가 쓴 154개 가운데 그런 주체를 가진 것은
없습니다. Syft, Trivy, Grype는 주체를 `container`, `file`, `application`으로 쓰고 OS를 `components[]`에
둡니다. OS 주체를 가진 54개는 손으로 쓴 QA 입력입니다.

주체를 최상위에 준 실험 빌드는 그 형태를 가진 손으로 쓴 문서 24개 중 17개를 바꿨습니다. 3개가 키를
얻었고, 그중 하나는 purl이 소스 패키지를 말하지 않아(D8) exit 2에서 발견 없는 exit 0이 됐습니다.
10개는 자기 qualifier가 준 키를 D198로 잃었습니다.
`TestRun_CDXBareListingJoinsItsQualifierOnlyUncoveredTwin`의 하위 테스트 3개가 실패했습니다. 주체 곁에 있는
다른 릴리스의 목록이 주체의 릴리스로 판정됐습니다.

**미룬 이유.** 측정한 도구 중 이 형태를 쓰는 것이 없고, 지금은 그 패키지가 통과가 아니라 미평가로
보고되며, 바꾸면 드러나던 결과 하나가 조용한 결과가 됩니다.

**나머지 생산 도구, 2026-12-17 main 2050eecc.** Microsoft sbom-tool은 SPDX만 씁니다. `trivy vm`(0.74.0)은
주체를 `container`로 씁니다. Debian 12 클라우드 이미지(2026-12-18)에서 운영체제는 최상위 컴포넌트이고 deb
패키지 324개가 모두 `distro=debian-12.15`를 지녀, 지금도 324개 전부 키를 얻습니다. rpm과 apk 이미지는
여기서 trivy가 읽지 못했습니다. Red Hat은 SPDX만 게시합니다. 지침 저장소의
CycloneDX 예시에는 operating-system 주체가 있지만 최상위에 operating-system 컴포넌트도 함께 있습니다.
Docker Scout는 실행하지 못했습니다(Docker와 로그인이 필요합니다). cdxgen도 실행하지 못했습니다.
`-t os` 모드는 실행한 호스트를 조사하며, 아래 내용은 관찰이 아니라 소스와 cdxgen 자신의
`docs/OBOM_LESSONS.md`에서 읽은 것입니다. 그렇게 읽으면 cdxgen은 operating-system 주체를 쓰고 패키지를
최상위에 둡니다. 13.4.0까지는(12.9.3이 아직 `@cyclonedx/cdxgen`의 `latest`입니다) deb와 rpm purl에
네임스페이스도 `distro` qualifier도 없어 바로 이 형태이고, 13.5부터는 purl마다
`distro=<ID>-<VERSION_ID>`가 있어 그것으로 키를 얻습니다. cdxgen 자신의 osquery 테스트 행을 옛 표기로
옮겨 만든 문서에서는 모든 패키지가 키를 얻지 못했습니다(deb 14개 중 14개, rpm 13개 중 13개). 그것만
있으면 exit 2이고, 평가된 패키지 하나가 곁에 있으면 게이트 없이도 `--fail-on-incomplete=target`에서도
exit 0이며(원인이 `coverage`입니다), 값 없는 플래그에서는 exit 2입니다. Grype는 같은 문서에서 아무것도
보고하지 않고 exit 0입니다. 그 purl은 소스 패키지도 말하지 않으므로, 주체의 키만 주면 바이너리를
바이너리 이름으로 판정하게 됩니다(D8).

**cdxgen 관찰(2026-12-18)과 구현한 것(2026-12-21).** cdxgen 12.9.3과 13.10.1을 Debian 12와 RHEL 9 UBI
컨테이너 안에서 `-t os`로 실행했습니다. 둘 다 operating-system 주체를 표시 이름으로 쓰고(`Debian
GNU/Linux`, 버전 `12 (bookworm)`), 패키지를 최상위에 두며, 그 곁에 배포판이 아닌 operating-system
컴포넌트를 하나 둡니다. 실행 중인 커널 이미지인 `os-image`, 버전 `5.15.0-203-generic`입니다. `trivy
vm`은 Rocky 9 클라우드 이미지에서 주체를 `container`로 쓰고 rpm 패키지 421개에 모두
`distro=rocky-9.9`를 적어, 전부 키를 얻습니다. Alpine 클라우드 이미지에서는 운영체제를 인식하지
못해 apk는 관찰하지 못했습니다.

- 13.10.1은 이 형태가 아닙니다. purl마다 `distro=`가 있습니다. 그 패키지들이 키를 얻지 못한 것은 다른
  이유였고(커널 이미지를 문서의 운영체제로 읽었습니다), 2026-12-21부터 평가합니다. 바뀐 읽기 네 가지와
  이미지 스캔과의 비교는 CHANGELOG 항목에 있습니다.
- 12.9.3은 소스에서 읽은 대로 이 형태입니다. `pkg:deb/adduser@3.134`, `pkg:rpm/acl@2.4.0`처럼
  네임스페이스도, `distro` qualifier도, 소스도 없고, rpm은 버전에 릴리스도 없습니다. deb 413개와 rpm
  301개가 미평가로 보고되며 원인은 `coverage`입니다. 평가된 다른 패키지가 곁에 있으면 게이트 없이는
  exit 0이고, `--fail-on-incomplete=target`은 이 패키지들로는 걸리지 않습니다(실제 문서는 purl 없는
  컴포넌트 때문에 그 게이트에서 exit 2입니다). 값 없는 플래그에서는 exit 2입니다. 주체만으로 키를 주면 rpm을 릴리스 없는
  버전으로 판정하게 됩니다. 2026-12-21 소유자 결정으로 이 표기는 읽지 않습니다.

**다시 볼 때.** 13.4.0까지의 cdxgen이 아닌 도구가 이 형태를 쓰는 것이 확인될 때, 또는 옛 cdxgen
표기를 읽어야 하는 사용자가 나올 때(purl에 없는 릴리스, epoch, 소스는 그 문서의 속성에 있습니다).

---

### 두 rpm 데이터베이스 중 어느 것이 이미지의 것인가

패키지를 가진 rpm 데이터베이스가 둘이면 우선순위의 첫 번째를 읽고 다른 하나를 `unread[]`에
올리며(D170 개정 2026-12-16), `--fail-on-incomplete`가 이를 exit 2로 만듭니다. rpm 자신은 `%_dbpath`가
가리키는 것을 읽지만 assay는 이미지의 rpm 매크로를 읽지 않습니다. 측정한 공식 이미지 25개 가운데
패키지를 가진 데이터베이스를 둘 가진 것은 없습니다. Docker Hub의 `oraclelinux:9`는 진짜 옆에 빈 것을
가집니다. 그래서 이 경우는 만든 이미지로만 확인했습니다.

**미룬 이유.** `%_dbpath`는 `/usr/lib/rpm/macros`, `/usr/lib/rpm/macros.d`, `/etc/rpm`, 벤더 디렉터리에
걸쳐 매크로 확장과 함께 정해집니다. 이를 읽는 것은 두 번째 파서이고, 그 실수는 틀린 인벤토리를 조용히
고릅니다. 지금 규칙은 읽지 않은 쪽을 보고합니다.

**다시 볼 때.** 패키지를 가진 rpm 데이터베이스를 둘 가진 실제 이미지가 나오면.

---

### zip 파일인 Python egg

이미지 스캔은 디렉터리로 설치된 egg를 읽습니다(`<name>.egg/EGG-INFO/PKG-INFO`, D178 개정 2026-12-23).
`easy_install`은 egg를 같은 이름의 zip 파일 하나로 남길 수도 있으며, 그 안에 같은 메타데이터가
있습니다. 그 파일은 열지 않습니다. 배포본은 카탈로그하지도 세지도 않습니다.

**미룬 이유.** setuptools가 여러 해 전에 기본으로 만들기를 그만둔 형식을 위해 레이어 스트림 위의 zip
리더가 필요하고, 측정한 이미지 중 그것을 담은 것은 없습니다.

**다시 볼 때.** zip으로 묶인 egg가 든 이미지가 나오거나, Java 아카이브 리더의 앞에서 뒤로 읽는 zip
패스(D193)가 다른 이유로 일반화될 때.

---

### `db push`는 후보를 스테이징한 뒤에 검사한다

`db push`는 데이터베이스를 복사하고, 지우고, 압축(compact)한 다음에 후보를 게시된 아티팩트와 비교합니다.
그래서 거부되는 push도 compaction에 드는 시간을 씁니다(7.5 GB 데이터베이스에서 4~7분, 2026-12-17).
비교에 필요한 것은 원본 파일이 이미 가진 메타데이터뿐이며, 측정 결과 스테이징 전후 값이 같습니다.

**미룬 이유.** `db push`는 writer 잠금(D116)을 잡지 않으므로, 원본 파일에서 한 검사는 실제로 담기는
바이트와 다른 것을 본 것일 수 있습니다. 주석은 담긴 스냅샷에서 쓰므로 앞서 본 값과 맞춰야 합니다. 거부되는
push는 드물고, Pack이 파일을 메모리에 들지 않게 된 뒤로 그 비용은 시간뿐입니다.

**다시 볼 때.** 거부되는 push가 일상이 되거나 `db push`가 writer 잠금을 잡게 되면.

---

### ~~Red Hat의 `under_investigation` 제품 상태는 읽지 않는다~~ — D188의 2026-12-28 개정으로 해결

**2026-12-28 해결 (Codex 교차검증, 결정 C2).** 문서가 그 패키지에 확정 상태를 주지 않는 곳에서 `undetermined`로
저장합니다. 남긴 것은 알려진 함정에 있습니다. RHEL과 UBI 타깃의 assay 전용 상한은 이것으로 측정하지 않았습니다.

Red Hat의 CSAF VEX는 제품이 영향을 받는지 아직 확정하지 못한 동안 그 제품을 `under_investigation`
아래에 나열합니다. provider는 `known_affected`와 `fixed`를 읽습니다. `known_not_affected`는 일부러
뺍니다. 저장소는 영향받는 것을 기록하기 때문입니다. `under_investigation`도 지나칩니다. 그래서 그런
패키지는 Red Hat이 읽는 두 상태 중 하나로 옮길 때까지 그 CVE에 대해 보고되지 않습니다.

2026-12-20 아카이브(문서 82,994개)에서 2026-12-23에 측정했습니다. 이 상태를 쓰는 문서는 928개이고,
대상 제품 id는 11,092개입니다. 그 id 가운데 6,980개가 assay가 저장하는 키로 풀리며, (문서, 키,
패키지, 모듈 스트림) 쌍으로는 6,156개입니다. 그중 6,150개는 자기 문서에 다른 진술이 없습니다. 이
쌍들은 문서 393개에 있고, 그중 73개는 assay가 레코드를 전혀 저장하지 않는 CVE입니다. 키별로는
RHEL 6이 2,141, RHEL 9가 1,215, RHEL 8이 1,081, RHEL 10이 979, RHEL 7이 612, RHEL 5가 95,
Hummingbird가 23, RHEL 4가 4입니다. RHEL 8, 9, 10을 합치면 CVE 133개에 3,275쌍입니다. 오래된 적체가
아닙니다. 3,697쌍이 2026년 CVE에, 525쌍이 2025년 CVE에 있습니다. SUSE의 2026-12-23 아카이브(문서
81,880개)는 이 상태를 전혀 쓰지 않습니다.

**미룬 이유.** 이것을 읽는 것은 수리가 아니라 Red Hat 키에 새로운 보고 상태를 들이는 일입니다.
후보는 D188의 `undetermined`이며, Debian 추적기의 단어가 이미 여기에 대응합니다. 보고하고, 세고,
`--fail-on <band>`만은 지나칩니다. 그러면 차등이 한 번도 세지 않은 finding이 모든 RHEL 스캔에
더해지므로, assay 전용 상한을 측정한 실행으로 다시 시딩해야 합니다. 또 일부 쌍은 어떤 rpm
데이터베이스에도 없는 것을 가리킵니다(`rhel10/firefox-flatpak`). 이것은 RHEL 보고서가 무엇을 보여
주는지에 대한 결정이며, 이 숫자들과 측정한 차등을 놓고 내려야 합니다. 리뷰의 수정 라운드 안에서는
내리지 않았습니다.

**다시 볼 때.** 이것들을 보고하기로 결정하거나, RHEL 8, 9, 10 패키지에 대해 조사 중이던 CVE가 실제로
영향을 주는 것으로 드러났는데 그 사이의 스캔이 아무 말도 하지 않았으면.

---

## 알려진 함정

미룬 결정이 아니라, 해당 코드를 쓸 때 처리해야 할 덫입니다.

**실제 도구로 돌린 실행이 남긴 것 (2026-12-31).** 손으로 쓴 입력만 본 수정들을 npm 10.9, Poetry 1.0.0·1.0.5·1.0.10,
실제 Debian·Ubuntu 이미지 일곱 개, 실제 레지스트리(CNCF distribution, htpasswd, 컴파일한 credential helper)로
돌렸습니다. 결함 하나가 나와 고쳤습니다(오래된 Poetry의 빈 lock, D200). 본 것 가운데 둘은 그대로 두었습니다.
- npm: 스캔은 lockfile만 읽습니다. `package.json`이 요구하는 패키지가 lock의 루트 항목에 없어도 알아채지 못합니다.
  패키지 하나, exit 0이고, `npm ci`는 그 쌍을 거부합니다. 잃어버린 의존성 검사는 결정에 따라 lock을 lock 자신과
  견줍니다. `package.json`과 견주는 것은 두 번째 약속입니다.
- 레지스트리 자격 증명: 환경 변수의 자격 증명이 거부되면 오류는 여전히 `docker login <registry>`를 먼저 권합니다.
  환경 변수는 그 로그인보다 먼저 읽히므로 그 조언만으로는 달라지는 것이 없습니다. `DOCKER_AUTH_CONFIG`에는 이
  이유로 따로 조언을 주었습니다. 환경 변수에는 주지 않았습니다. 기존 테스트 둘이 그 문장을 붙들고 있고, 이
  영역은 이미 두 번 보완했기 때문입니다.

그래도 실행하지 않은 것: 호스팅된 사설 레지스트리와 실제 계정, 토큰 서버, wincred나 ecr-login 같은 helper 제품,
Poetry 1.0.1~1.0.4와 1.0.6~1.0.9, 그리고 `dpkg-query` 자체(기준은 status 파일이었습니다).

**교차검증 수정의 세 번째 검토가 남긴 것 (2026-12-28).** 모두 보완을 독립적으로 읽다가 나왔고, 해당
영역이 이미 두 번 보완됐으므로 규칙을 하나 더 얹지 않고 여기에 적는다.
- npm: 루트 프로젝트가 요구하는 의존성은 잠금 파일이 그 이름을 어느 디렉터리 아래에서도 풀지 않을 때만
  없어진 것으로 보고한다. workspace 멤버에게만 풀렸거나 다른 패키지 아래에만 중첩된 이름은 풀린 것으로
  본다. `npm ci`는 다른 경로로 키가 적힌 잠금 파일(링크를 거쳐 닿은 프로젝트)로도 설치하는데, 루트
  자신의 키만 찾으면 그런 파일을 불완전하다고 했다.
- SBOM의 rpm 소스: epoch 없이 나열된 본 패키지는 epoch를 밝힌 것이 아니므로 `arch=src` 패키지가 밝힌
  epoch를 쓴다. epoch 0을 적은 나열도 똑같이 읽히고 똑같이 다루므로, 밝힌 0과 밝힌 N의 충돌은
  모순으로 보고하지 않는다. 본 패키지와 edge 사이의 다툼은 하위 패키지가 소스 rpm을 밝힌 경우에만
  묻는다. 버전 부분에 슬래시가 든 소스 rpm 파일명은 여전히 읽는다.
- 입력한 대상: `@`가 든 쿼리(`app:1?user=me@corp.example&sig=...`)는 `@`에서 먼저 잘리고, 그 뒤의
  내용이 오류에 출력되고 sidecar에 기록된다. 참조에는 쿼리가 있을 수 없다. 가리는 형태는 레지스트리
  앞의 로그인과 `@`가 없는 쿼리다.
- Fedora epoch: 한 밤에 Koji가 패키지의 일부 빌드에만 답하면 전에 배운 "epoch 없음" 확인이 빠질 수
  있고, 다음 밤 장애 때 그 수정이 다른 업데이트가 밝힌 epoch로 읽힌다.
- Alpine secdb 가드: secdb가 "0"(영향 없음)으로 옮긴 수정이나, 뒤의 수정을 여전히 가진 패키지에서
  철회한 수정은 손실로 세지 않는다. 잃은 행이 모두 그렇게 보이는 손상 파일은 이 가드를 통과하고
  패키지 수 가드와 파일 가드에 맡겨진다. 뒤에 아무것도 없이 패키지의 가장 새 수정이 철회되면
  거부되며, 운영자의 override가 해법이다.

**Photon 피드를 찾지 못하는 동안 그 키들은 마지막으로 발행된 밤의 상태로 붙들려 있다
(D110 개정 2026-12-28).** `photon_cve_metadata/`가 2026-12-23에 Broadcom 호스트에서 사라졌다. 야간
발행은 `PHOTON_HOLD_MISSING=1`을 켜 두므로, 세 파일이 모두 모든 요청에 `404 Not Found`로 답하는
동안에는 seed의 `Photon OS:3`, `:4`, `:5` 키를 동결해 넘기고 발행은 계속된다. 파일 일부만 돌아오면
사람이 정할 때까지 빌드는 다시 실패한다. 그사이 Photon이 고치거나 철회한 것은
데이터베이스에 없고, Photon 스캔에는 동결 날짜만 보인다. 붙든 동안에는 실패 이슈가 다시 열리지
않는다. 실행 페이지에 경고 주석이 붙고 `db status`가 동결 키를 나열할 뿐이다. 붙드는 것은 "찾을 수
없음"일 때뿐이고 모든 파일이 답하는 밤에 저절로 끝난다. 재검토: 파일이 돌아오지 않으면 Photon 권고를
다른 소스에서 읽거나(같은 호스트의 `photon_oval_definitions/`는 이 글을 적을 때 2026-10-30 이후
갱신되지 않았다), 세 키를 퇴역시켜 Photon 스캔이 낡아 가는 답 대신 미평가로 읽히게 한다.

**개정 2026-12-28 (Codex 교차검증): 붙들기에 이제 자기 이슈가 있다.** 위의 두 문장, "Photon 스캔에는 동결 날짜만 보인다"와
"붙든 동안에는 실패 이슈가 다시 열리지 않는다"는 더 이상 전부가 아니다. 발행된 아티팩트가 붙든 키마다 그 데이터가 마지막으로 최신이던 날짜를 이름
대고(`dev.assay.held`, `status.json`의 `published.held`), 야간 발행은 아티팩트가 붙든 것이 없어질 때까지 고정
이슈 `ops: published data is held from an earlier build`를 열어 둔다. 단계는 7일, 14일, 30일이며, 처음
붙든 밤이 아니라 seed 데이터의 날짜부터 센다. 소유자에게 알리고, 붙든 데이터 옆에서 대체 출처를 검증하고, 지원을 다시 판정한다. 절차는
`docs/DESIGN.ko.md`에 있다. `photon_oval_definitions/`는 그 비교를 기록하고 검토할 때까지 읽지 않으며, 키를
자동으로 퇴역시키지 않는다. 남은 것: 그사이 Photon이 내는 수정과 철회는 데이터베이스에 없다. 이슈는 가장 오래된 키의 단계만 알리며, 이것은 두
번째 provider를 붙들 수 있게 되면 문제가 된다. 이 변경 전에 발행된 아티팩트는 무엇을 붙들고 있는지 말하지 않는다. GitHub 쪽은 아직
실제로 돌아 본 적이 없다.

**Windows에서 담은 레이어는 같은 데이터베이스를 Linux에서 담은 것과 다이제스트가 다르다.** Windows의
bbolt는 파일을 메모리 맵 크기까지 늘리므로, 압축한 데이터베이스 끝에 Linux 파일에는 없는 0이 붙는다
(2026-12-17 데이터베이스에서 938 MB). 내용은 같다. 모든 버킷의 해시가 같고, 앞 6,577,635,328바이트는
게시된 파일과 바이트 단위로 같으며, 그 바이트만 gzip하면 게시된 레이어 다이제스트 `8f003686…`가 나온다.
2026-12-18에 게시된 아티팩트를 받아 Windows에서 로컬 레지스트리로 push해 측정했다. nightly는 Linux에서
게시하므로 게시된 다이제스트는 하나다. Windows 장비에서 게시하면 같은 내용에 두 번째 다이제스트가 생기고
서명도 따로 필요하다. 다시 볼 때: 게시가 Windows에서 돌게 되면 bbolt의 high-water 페이지까지만 담는다.

**한 OSV 아카이브의 철회가 다른 아카이브의 더 오래된 살아 있는 사본을 거두지 못한다.**
`revisions`(QA 2026-12-03)는 생태계 아카이브들에 걸쳐 레코드의 가장 새 개정을 `modified`로 고르지만,
철회된 레코드는 그 표에 닿기 전에 집계되고 버려진다(D16). 두 아카이브가 서로 다른 시점에 내보내졌고
더 새 개정이 철회이면, 어느 아카이브를 먼저 읽든 다른 아카이브의 더 오래된 살아 있는 사본이 저장되고,
철회 뒤의 두 아카이브를 읽는 다음 빌드까지 그 레코드가 이름 붙인 모든 생태계에 쓰인다. 2026-12-23에
테스트 아카이브 둘로 `Fetch`를 통해 재현했다. npm은 2026-12-01에 수정된 레코드를, PyPI는 같은 id를
2026-12-02에 수정·철회된 것으로 가졌고, 두 순서 모두 그 id가 살아 있는 채 저장됐으며 빌드 줄은
`0 older revision(s) not stored over a newer one`이었다. 실제 아카이브가 이렇게 어긋나는 빈도는 재지
않았다. 막으려면 provider가 이미 내보낸 레코드를 거두는 수단이 필요한데 `Fetch`의 emit 콜백에는 없고,
아니면 모든 아카이브에서 id와 날짜만 읽는 선행 패스가 필요하다. 다시 볼 때: 철회된 권고가 게시된
데이터베이스에서 발견되거나, store가 다른 이유로 레코드 단위 삭제를 갖게 될 때.

**Fedora 릴리스 목록은 손으로 관리된다.** `fedora.DefaultReleases` 는 한 해에 두 번쯤 바뀌는데
Bodhi 와 비교하는 것이 없다. QA 2026-11-20 까지 Fedora 45 를 놓쳤다. Fedora 릴리스가 나오거나 수명이
끝날 때(F43 은 2026-12-02) `https://bodhi.fedoraproject.org/releases/` 와 대조할 것. 재검토: 목록을 또
놓치면 빌드 시점에 Bodhi 에서 현행 릴리스를 읽는다.

**이름으로 모으는 디렉터리는 링크를 따라가지 않는다.** dpkg의 `status.d`와 journal, pacman의 local
데이터베이스, Bitnami의 marker 디렉터리는 레이어가 그 이름으로 적은 곳에서 모읍니다. 위쪽 레이어가
그런 디렉터리나 그 위의 디렉터리를 링크로 바꾸면, 아래 레이어에서는 더 이상 읽지 않고(D54 개정
2026-12-23: 오래된 사본을 읽고 있었습니다) 링크 뒤에 있는 것도 모으지 않습니다. `status` 같은 단일
파일은 링크를 거쳐 해석하는데도 그렇습니다. 그때 스캔이 하는 말은 경우마다 다릅니다. pacman 이미지는
`no supported package database found`와 함께 exit 2로 끝납니다. 링크 뒤의 `status.d`는 읽지도 보고하지도
않습니다. Bitnami 패키지는 찾지 못하고 scope는 `none`이라고 합니다. 링크 뒤의 journal은 적용하지
않습니다. 뒤의 셋은 아무 말도 하지 않습니다. dpkg의 파일 목록(`var/lib/dpkg/info`)도 이름으로
모읍니다. `/var/lib/dpkg`가 링크이면 어떤 dpkg 패키지도 파일을 소유하지 않게 되고, Debian 패키지가
설치한 Python 배포본이 PyPI 패키지로도 보고됩니다(2026-12-23 측정: `python3-requests`와 PyPI
`requests`, finding 네 건 증가). 모으는 디렉터리 안쪽의 링크, 예를 들어 pacman
데이터베이스에서 패키지 하나의 디렉터리가 링크로 바뀐 경우에는, 아래 레이어의 그 이름 파일을 여전히
읽습니다. 측정한 이미지 중 이런 형태를 가진 것은 없고(distroless 이미지는 실제 디렉터리를 담고
있습니다), 디렉터리 자리나 그 위에 놓인 링크의 형태는 끝이 없습니다. 다시 볼 때: 게시된 이미지가
이런 디렉터리 중 하나를 링크 뒤에 두면.

**디렉터리 링크의 이름을 통해 apk 데이터베이스를 쓰는 레이어는 이름으로는 사본 둘을 남긴다.** 레이어의
항목은 그것이 쓰인 이름으로 읽습니다. 베이스 레이어에서 `lib`가 `usr/lib`로 가는 링크이고
데이터베이스가 `usr/lib/apk/db/installed`에 있는데, 나중 레이어가 그 파일을 `lib/apk/db/installed`라고
적으면 스캔은 파일 둘을 봅니다. 새로운 쪽을 읽습니다. 오래된 쪽은 그 모든 레코드가 새로운 쪽에 있는
동안은 나열하지 않습니다(D170 개정 2026-12-23). 나중 레이어가 버전 하나를 바꾸면 두 번째
데이터베이스로 나열되고, 완전한 인벤토리에서 `--fail-on-incomplete`가 exit 2로 끝납니다. Docker,
BuildKit, kaniko는 해석된 경로를 쓰므로, 이렇게 되려면 손으로 만든 tar나 링크를 해석하지 않는 도구로
조립한 레이어여야 합니다. 다시 볼 때: 게시된 이미지가 이 형태를 가지면.

**링크 사슬이 해석에 몇 분이 걸리는 경로를 만들 수 있다.** 링크 대상은 4,095바이트, 사슬은 링크 40개로
제한되지만(D112), 홉마다 대상을 해석 중인 경로에 끼워 넣고, 패스 하나의 비용은 그 경로 길이의 제곱으로
늘어납니다. `--timeout` 없이 측정했을 때 그런 홉 8개는 6초, 20개는 65초가 걸렸습니다. `--timeout`이
있으면 레이어 패스는 제시간에 끝납니다. npm 루트 아래의 링크는 패스 사이에 해석하므로 그것으로 끝나지
않습니다(아래의 데드라인에 관한 항목). Linux는 그런 사슬을 문제없이 해석하므로, 길이로 거부하면 적법한
경로를 거부하게 됩니다. 다시 볼 때: `--timeout` 없는 스캔의 시간을 제한해야 하게 되면, 리졸버의 항목당
작업을 경로 길이에 선형이 되게 만듭니다.

**한 디렉터리에 있는 한 형식의 lockfile 이름 둘은 모두 읽는다.** `gems.locked` 옆의 `Gemfile.lock`이나
`packages.<project>.lock.json` 옆의 `packages.lock.json`은 각각 카탈로그합니다(D69 개정 2026-12-23).
Bundler는 자기 Gemfile의 이름이 고르는 것 하나만 읽으므로, 낡은 쌍둥이는 자기 패키지를 인벤토리에
더합니다. 적용되지 않을 수도 있는 finding이 생길 뿐, 패키지를 놓치는 일은 없습니다.

**Windows x64 빌드가 AhnLab V3 Lite에 격리된 적이 있다 (2026-11-18).** `3222370`에서 빌드한
릴리스 후보가 개발자 PC에서 `Trojan/Win.Generic.C5860390`으로 탐지됐습니다. 두 번째 호스팅 러너에서
독립적으로 다시 빌드한 결과가 같은 SHA-256이었으므로, 후보의 바이트는 그 커밋과
도구체인에서 재현됩니다. 격리된 파일 자체의 해시는 계산하지 않았고, 탐지가 오진인지는
확정되지 않았습니다. v0.18.5는 이 때문에 Windows 바이너리
없이 배포됐고, v0.18.6은 벤더에 분석을 아직 요청하지 않은 상태에서 결정에 따라 다시 포함합니다.
Windows 바이너리는 Authenticode 서명이 없습니다. 서명되는 것은 체크섬 파일이고 `install.ps1`이 그것을
검증합니다. 사용자가 바이너리가 격리됐다고 알려 오면, 파일이 서명된 체크섬과 일치하는지와 그
릴리스의 해시에 대해 벤더에 재분석을 요청했는지를 확인합니다.

**~~GHSA id 하나를 지목한 면제가 OSV가 그것의 별칭으로 적은 GHSA 레코드까지 가져간다.~~ — 2026-12-28 D171 개정으로 해결
(Codex 교차검증, 결정 C1).** OSV는 별칭을 폐포로 내보냅니다. 상위 보고서 하나가 권고 둘을 다루면(GHSA id 둘을 이름 짓는 Go
취약점 보고서), GHSA 레코드 각각이 두 CVE와 상대 레코드의 id를 모두 가지고, 둘은 한 finding으로 합쳐지며(D25), 각각 두 CVE를
묶는 레코드로 읽힙니다(D171). 그러면 어느 쪽의 id든 finding 전체의 이름입니다. `github.com/swaggo/http-swagger`
v1.2.5에서 moderate인 GHSA-49w7-5r33-jm9m에 대한 무시 규칙이나 VEX 진술이, 표시 레코드가 high인
GHSA-xg75-q3q5-cqmv인 finding을 억제해 exit 1이 exit 0이 됩니다. argo-cd의 GHSA-2vgg-9h6w-m454도
같은 방식으로 critical인 GHSA-x32m-mvfj-52xv를 가져갑니다. 2026-12-23 측정으로 Go, PyPI, crates.io,
RubyGems, Packagist, Maven 보관본에서 살아 있는 GHSA 레코드 175쌍이 패키지 하나와 여러 CVE를 공유합니다. CVE를 지목하면
그 CVE만 면제되고 finding은 남으므로(D171 개정), 지목할 것은 CVE입니다. 이것을 닫으려면 한 데이터베이스의 두 레코드를 두
finding으로 남기거나, 레코드를 면제의 단위로 해야 합니다. 둘 다 finding을 묶는 방식을 바꿉니다. 재검토: D25의 묶는 방식을 결정할 때,
또는 이 형태의 면제가 실제 사용 중에 finding을 숨긴 것이 확인되면 그 전에.

**2026-12-28 해결.** 한 데이터베이스가 finding에 각각 둘 이상의 CVE를 이름 대는 레코드를 둘 이상 준 경우, 그중 하나를 지목한
면제는 그 레코드만 면제하며(`findings[].waived[]`, 스키마 45), 모두 면제되면 finding이 억제됩니다. finding을 묶는
방식은 바뀌지 않았습니다. 남은 것: 면제된 레코드가 심각도를 정한 것이었어도 finding은 표시 레코드의 심각도를 유지하므로, 다른 것도 면제될 때까지
그 등급으로 게이트에 걸립니다.

**~~Azure Linux 와 Photon 피드에는 쓸 수 있는 epoch 가 없습니다~~ — D153 으로 해결, 2026-10-27 측정
(같은 날 발견).** Azure Linux 의 OVAL 은 spec 에 Epoch 가 있는 패키지(perl 은 4)까지 포함해 모든 수정
버전을 epoch `0:` 으로 쓰고, Photon 의 피드는 epoch 를 전혀 쓰지 않습니다(nginx 의 spec 은 Epoch: 1).
epoch 를 가진 설치된 바이너리는 그런 수정보다 항상 높게 정렬됩니다. D153 이 이 키들에서 source 버전의
epoch 를 빼므로, source 를 통해 조회되는 패키지는 모두 version-release 만으로 판정됩니다.

남아 있던 경우는 자기 이름으로 조회되면서 epoch 를 가진 바이너리였습니다. 공개 데이터베이스, 실제 base
이미지, 그리고 Photon 의 모든 spec 에서 측정했고, 그런 경우는 하나도 없었습니다:
- Azure Linux 2 와 3 은 source 패키지 이름만 씁니다(439 개와 465 개). 그래서 서브패키지는 source 를
  통해서만 닿습니다. base 이미지에서 epoch 를 가진 바이너리는 ca-certificates 에서 빌드된
  ca-certificates-base, -shared, -tools 뿐입니다.
- Photon 은 서브패키지 이름도 씁니다(5 에서 674 개). Photon 5.0 spec 파일 1,864 개, 4.0 의 1,034 개,
  3.0 의 920 개 가운데 0 이 아닌 Epoch 를 가지면서 피드에 이름이 오르는 것은 두 개입니다. 3.0 의
  ImageMagick(Epoch 1)은 자기 이름, 곧 source 의 이름으로만 올라 있어서 source 조회가 epoch 없이
  판정합니다. 다른 하나는 5.0 의 nginx(Epoch 1, 두 버전 계열)입니다. 자기 이름으로
  오른 서브패키지 여섯 개(nginx-mod-njs 등)는 nginx 의 advisory 23 개에 nginx 와 같은 수정 버전으로 정확히
  함께 나옵니다. 자기 이름 조회는 epoch 때문에 빗나가지만, source 조회가 같은 advisory 에 닿고, matcher 는
  맞았을 때만 advisory 를 본 것으로 표시합니다. Photon base 이미지에는 epoch 를 가진 패키지가 없습니다.

`TestRun_D153_PhotonEpochSubpackageFoundThroughItsSource` 와
`TestRun_D153_AzureLinuxEpochSubpackageFoundThroughItsSource` 가 두 모양을 `Run` 을 통해 지킵니다.
변이 여섯 개가 모두 잡혔습니다: 호출 지점, 두 접두사 각각, 규칙, source 버전, 그리고 advisory 를 처음
이름으로만 판정하는 것. 단위 테스트가 Azure Linux 와 Photon 의 모든 릴리스를 나열하므로, 한 릴리스로
좁힌 접두사도 잡힙니다(리뷰 wf_d60bfbd2-23b).

**다시 볼 조건:** Photon 이나 Azure Linux 레코드가 source 의 레코드에 없는 CVE 를 epoch 를 가진
서브패키지 이름으로 쓸 때, 또는 이 키들의 패키지가 파싱되는 SOURCERPM 없이 들어올 때. 그때는 이
ecosystem 들에서 version-release 만 비교하는 것이 후보입니다.

**~~SUSE의 bare product purl은 버전 비슷한 조각으로 끝나는 이름을 잘못 쪼갭니다.~~ — D126으로
해결(2026-10-21, 발견한 그날).** SUSE의 생성기는 bare product `libwmf-0_2-7`을
`pkg:rpm/suse/libwmf@0_2-7`로 내고, 그래서 `packageOf`가 그 `known_affected`/`known_not_affected`
항목을 `libwmf` 아래에 넣었습니다: 문서·패키지 쌍 11,753개, 항목 39,215개, 그중 31,494개는 그
패키지의 유일한 항목 — `libwebkit2gtk-4_0-37`, `libglib-2_0-0` 등 404개에 대한 조용한 false negative.
D126은 bare id(상태·no-fix remediation bucket)의 이름을 product_id로 정하고 `recommended`
빌드는 purl 분할을 유지합니다; 문법 규칙은 모두 실패한 반면 bucket은 양방향으로 예외 없이
측정됐습니다.

**~~purl 이름에 NEVR 전체를 담은 SUSE `recommended` id.~~ — D131로 해결(2026-10-21).**
D126 조사가 발견. recommended id 4,396,450개 중 108,440개가 `pkg:rpm/suse/<name-ver-rel>@` —
빌드의 NEVR이 purl *이름*에 있고 버전은 비어 있음(`kernel-default-2.6.32.54-0.155.TDC.1@`,
`httpd-2.4.37-51.module+el8…@`): Liberty Linux 7/8/9(45,996), Confidential Computing TP 15
SP6(16,736), SLES 11/12 Teradata(29,084), HPC 12 SP3(16,597), SUSE Linux Micro 6.1(27). (이
항목은 처음에 "89,598"이라고 적었는데, 같은 부분들을 잘못 더한 것입니다; D131이 기록한 키별
측정이 총계를 줍니다.) fold는 Confidential Computing을 빼고 모두 거부합니다; 그 16,736개
id(문서 2,077건)는 `SLES:15.SP6`로 fold되어 NEVR 모양 이름으로 unfixed 저장되고 아무것도 닿지
않았습니다 — 틀린 finding이 아니라 finding 없는 누락. D131은 purl의 이름이 product_id 그대로이고
결과가 빌드로 읽힐 때 그런 product_id를 rpm 규칙으로 쪼개고, 그 밖의 것은 전처럼 두고 세며,
쪼갠 빌드의 범위가 Leap으로 건너가지 않게 합니다. 이 항목이 이름의 출처로 제안한 형제 bare
leaf와 `upstream` qualifier는 재어 보니 없었습니다: 16,736개 purl 중 `upstream`을 가진 것 0,
문서에 bare leaf가 있는 것 147(qemu 빌드).

**아카이브가 조립된 뒤 파일의 `Last-Modified` 전에 바뀐 CSAF 문서.** D135 는 아카이브를 먼저
내려받고 delta 를 GET 자신의 `Last-Modified` 에서 자르므로, 2026-10-22 리뷰가 재현한 경쟁(사전 HEAD 와
GET 사이에 다시 만들어진 아카이브)은 닫힌다. 남는 창은 업스트림 자신의 것이다: tarball 이 조립된 뒤
파일의 mtime 전에 쓰인 문서는 다음 재생성 전까지 아카이브에도 delta 에도 없다 — SUSE 는 하루, Red Hat 은
이틀 — 정확히 D129 가 원래 갖고 있던 지연이다. 그리고 아카이브 사본이 더 새로운 쪽이면서 *동시에*
아무것도 아닌 것으로 변환될 때(캐시가 낡은 채 내준 not-affected 정정)는 delta 의 레코드가 다음 빌드까지
남는다: D129 구멍의 역방향으로, 피드 앞의 낡은 캐시를 통해서만 닿을 수 있다. 나이틀리 진행줄의
`ArchiveNewerThanDelta` 가 두 번째 경로가 발화했다는 신호다.

**Windows에서의 원자적 데이터베이스 교체.** `db update`는 임시 파일에 빌드한 뒤 실행 중인
데이터베이스 위로 rename합니다. 그래야 동시에 도는 스캔이 부분 기록을 보지 않습니다. 그런데
**Windows에서는 대상이 열려 있으면 rename이 실패합니다.** 명시적 처리가 필요하며, POSIX rename
의미론을 가정해서는 안 됩니다.

**서드파티 SBOM에 배포판 릴리스가 없음.** OS 패키지를 매칭하려면 배포판 릴리스(`Alpine:v3.19`)가
필요한데 purl은 이를 담지 않습니다. syft는 CycloneDX 속성(`syft:distro:id`,
`syft:distro:versionID`)에 기록하지만 **이건 syft 확장이지 CycloneDX 표준이 아닙니다.** 다른
도구가 만든 SBOM에는 아예 없을 수 있고, 그러면 OS 패키지를 매칭할 수 없습니다. 이미지를 직접
스캔하면 `/etc/os-release`를 직접 읽으므로 이 문제를 피하지만, **SBOM 수용 경로는 정직하게
degrade해야 합니다** — 해당 패키지를 건너뛴 것으로 보고할 것, 조용히 클린으로 취급하지 말 것.

**심각도 정규화.** OSV는 심각도를 CVSS 벡터로 담고 — Go 덤프에는 `CVSS_V3`와 `CVSS_V4`가 모두
있습니다 — **전체 레코드의 절반에는 아예 없습니다**(8,617건 중 4,335건). `--fail-on`은 여기서
단일 밴드를 뽑아야 하고, 없는 심각도가 "low"가 되어서는 절대 안 됩니다. D17 참조. 이건 예외
처리가 아니라 주 경로로 다뤄야 할 만큼 흔합니다.

**중복된 `versions[]` 배열.** OSV 레코드는 `ranges`가 이미 기술하는 내용을 영향 버전 전체 나열로
한 번 더 담는 경우가 많고, 배포판 릴리스마다 반복됩니다. 표본 Alpine 레코드는 4 KB 대부분을
약 90개짜리 버전 목록 4벌에 썼습니다. 무손실 저장(D13)이 기본이지만, 배포판 데이터가 들어오면
데이터베이스 크기를 지배할 수 있습니다. `ranges`가 있으면 나열은 파생 가능하지만, 없으면 그것이
유일한 매칭 데이터이므로 **어떤 정리든 조건부여야 합니다.** 슬라이스 2에서 측정 후 결정.

**2026-10-07에 D116으로 해결됨.** `<dbPath>.lock`의 OS 파일 락이 이제 두 writer를 직렬화한다:
`db build`와 `db update`는 `<dbPath>.tmp`를 건드리기 전에 락을 잡고 rename이 끝날 때까지
쥐며, 두 번째 writer는 기다리지 않고 즉시 종료 코드 2로 끝난다. `PullSeed`는 private 임시
디렉터리에 쓰므로 락 없이 그대로이다. 아래 항목은 수정 전에 추적한 내용의 기록으로 남겨 둔다;
끝부분의 "수정 모양" — 프로세스별 고유 임시 이름 더하기 writer 락 — 은 대체되었다. D116은
락만 택했고 락 아래에서는 고유 이름이 보태는 것이 없다고 말한다.

**동시에 실행되는 `db build`와 `db update` writer가 `<dbPath>.tmp`를 공유한다.** 하나의
`ASSAY_DB_DIR`를 가리키는 두 데이터베이스 writer가 똑같은 임시 파일 이름을 씁니다.
`dbcmd.Update`(`internal/dbcmd/dbcmd.go:139`, `assay db build` 뒤에 있음)와 `dbcmd.Pull`
(`internal/dbcmd/pull.go:83`, `assay db update` 뒤에 있음)은 각각 `tmp := dbPath + ".tmp"`를
계산하고, 각각 `_ = os.Remove(tmp)`로 열면서 오류를 버립니다. 이 경로 어디에도 lock 파일도,
flock도, mutex도, 고유한 임시 이름도 없습니다; bbolt 자신의 lock은 파일을 연 뒤에야, 그리고
오직 그 파일에 대해서만 걸리므로 다른 프로세스를 전혀 보지 못합니다; `replace`는 짧은
`os.Rename` 재시도(`replaceWaits`, 총 850 ms 정도)일 뿐이고, 이는 Windows에서 실행 중인
데이터베이스를 열어 둔 동시 **리더**를 겨냥한 것이지 동시 writer를 겨냥한 것이 아닙니다.

추적된 결과는 모두 조용합니다. 어느 쪽 writer가 마지막에 rename하든 그쪽이 이기므로, 한
프로세스의 빌드 전체가 버려지면서도 그 프로세스 자신은 자기 exit-0 성공 줄을 찍을 수 있습니다;
또는 두 번째 writer의 `os.Remove`가 첫 번째가 아직 채우고 있는 임시 파일을 지워 버려서, 첫
번째가 자기 발밑에서 사라진 파일을 두고 실패합니다. 어느 쪽이든 스캔은 fail-closed로 남습니다
— `store.Open`은 메타데이터 레코드가 없는 데이터베이스에 대해 `ErrIncomplete`를
돌려주므로(`internal/store/bolt.go:72`), 부분적으로 쓰인 파일은 clean으로 읽히지 않고
거부됩니다. 두 데이터베이스 워크플로가 함께 쓰는 `concurrency: db-artifact-writer` 그룹은
워크플로 **실행**끼리는 서로 보호하지만, 한 머신 위의 두 CLI 프로세스와는 아무 상관이 없습니다.

`PullSeed`(`internal/dbcmd/pull.go:227`)도 똑같은 `".tmp"` 이름을 만들지만 충돌할 수 없습니다:
유일한 호출자가 갓 만든 `os.MkdirTemp("", "assay-seed-")` 디렉터리 안의 경로를 넘기기
때문입니다(`cmd/assay/main.go:396`).

세 지점 모두 #135 publish guard보다 앞서 있습니다 — `git blame`은 2026-07-30, 2026-08-04,
2026-08-18로 날짜를 매깁니다 — 그래서 이것은 회귀가 아니라 원래부터 있던 것이고, 실제로 재현된
적은 아직 없습니다: 오늘은 운영자 한 명이 머신 한 대에서 빌드하고 CI가 스스로를 직렬화합니다.
고쳐야 할 모양은 더 긴 rename 재시도가 아니라 프로세스별 고유 임시 이름과 데이터베이스 옆의
명시적 writer lock입니다. **다시 볼 때는** 두 번째 운영자나 두 번째 머신이 하나의
`ASSAY_DB_DIR`에 쓰게 될 때, 또는 첫 충돌이 재현될 때입니다.

**CSAF VEX의 범위는 purl이 아니라 product tree에 있다.** Red Hat과 SUSE의 CSAF 문서는 상태가
무엇에 적용되는지를 관계 id(`red_hat_ceph_storage_5:openssh.src`)로 이름 짓고, purl은 컴포넌트
leaf(`pkg:rpm/redhat/openssh?arch=src`, 버전 없음)에 있습니다. Red Hat의 CVE-2024-6387 문서에서,
rpm purl로 해석되는 `known_not_affected` 항목 36개는 모두 버전 없는 purl로 해석됩니다. 따라서
CSAF 문장을 leaf purl로 평탄화하는 변환기는 "Ceph Storage 5에서는 영향 없음"을 "어디서도 영향
없음"으로 바꾸며, D121의 purl과 함께라면 모든 RHEL 이미지의 finding을 억제하게 됩니다. CSAF를
waiver 출처로 읽는 모든 경로(직접이든 CSAF→OpenVEX 변환을 거치든)는 관계의 플랫폼을 범위로
가져가야 합니다. assay 자신의 Red Hat과 SUSE provider는 CSAF를 advisory 데이터로 읽으므로 이
문제가 생기지 않습니다.

**Go 바이너리 대상은 파싱과 따로 읽어 해시한다.** D196 수정 이후 디렉터리 스캔과 jar 대상은 Java
아카이브의 패키지, 개수, 해시를 한 열린 파일에서 얻으며, 읽는 도중 바뀐 파일은 읽지 않은 것이고
exit 2입니다. Go 바이너리 하나를 대상으로 하면 여전히 `gobinary.Parse`가 다시 열기 전의 읽기에서
`target.sha256`을 기록하므로, 그 사이에 바뀐 바이너리는 한 파일의 패키지와 다른 파일의 해시로
보고됩니다. 어느 읽기도 크기를 유지하고 수정 시각을 되돌리는 재작성은 알아채지 못합니다. **다시 볼
때는** Go 바이너리 대상의 해시로 보고서를 바이트에 묶을 때, 또는 이 모양이 보고될 때입니다.

**중첩된 Maven 패키지의 위치는 중첩과 이름을 구별하지 못한다.** D201 이후
`unidentifiedArchives[]`는 `entryPath`를 담지만, 패키지의 `locations[].path`는 여전히 단계를 `!`로
이어 붙이며(`archive.jar!nested.jar`), `!`는 zip 항목 이름에 쓸 수 있는 문자입니다. `a.jar!b.jar`라는
이름의 항목 안의 Maven 패키지와 중첩된 `a.jar` 안의 `b.jar`에 있는 패키지는 위치 문자열 하나를 함께
가집니다. 매처의 위치 키, VEX 경로 범위, SARIF의 위치가 모두 그 문자열을 읽으므로 두 설치가 하나로
다뤄질 수 있습니다. 고치려면 `pkgmeta.Location`에 단계를 두고 스트림 리더의 JSON 전달, 매처의 키, JSON
보고서, SARIF를 거쳐야 하며 스키마 변경이 필요합니다. **2026-12-15에 D201 개정으로 해결됐습니다.**
`locations[].entryPath`(schema 42)이며, 위치 경로를 이름 대는 면제는 없으므로 위의 "VEX 경로 범위"는
부정확했습니다. **다시 볼 때는(해결 전 기록)** 항목 이름에 `!`가 들어간
아카이브가 보고될 때, 또는 중첩된 jar를 겨냥한 VEX 경로 문장이 쓰일 때입니다.

**재빌드가 같은 한 모듈 release의 두 빌드에는 순서가 없다.** 2026-12-24의 D80 개정 이후 모듈 빌드는
release로, 그다음 해시 뒤의 재빌드로 비교합니다. 플랫폼, 빌드 번호, 해시는 비교하지 않습니다. 한 advisory의
아키텍처끼리도 서로 다르기 때문입니다. 남은 부분에 측정된 경우 셋이 들어갑니다. Oracle은 두 부분 중 어느
것도 바꾸지 않고 모듈을 재빌드하므로, 잇따른 수정을 가르는 것은 빌드 번호뿐입니다. httpd
`2.4.37-65.0.1.module+el8.10.0+90909+2fc0e3ca.8`과, release와 재빌드가 같고 빌드 번호가 90969, 91023,
91092인 빌드는 errata 넷이고(ELSA-2026-25090부터 ELSA-2026-92616까지), 더 이른 것에 있는 패키지는 나중
수정에 도달한 것으로 판정됩니다. 모듈이 이름을 따온 패키지에 대해, Oracle errata 27건(Oracle
Linux 8에 21건, 9에 6건)이 release와 재빌드가 같은 더 이른 erratum에 없는 CVE를 밝힙니다. 취약한 패키지의
이름이 모듈과 다른 모듈은 그 수에 들어 있지 않습니다. 그런 Oracle 쌍 13,256개 중 13,204개에서 빌드 번호가
날짜와 함께 커지고 Oracle의 항목은 아키텍처를 담고 있으므로, 거기서는 빌드 번호로 순서를 정하는 것이 타당해
보입니다. AlmaLinux와 Rocky의 레코드는 아키텍처 없이 빌드 번호를 여럿 나열하므로 거기서는 그렇지 않습니다.
둘째, Rocky 레코드는 한 release의 모든 빌드를 수정됐다고 나열할 수 있습니다(RLSA-2026:42828은 httpd -65를
재빌드 없이, 그리고 `.1`부터 `.8`까지 이름 댑니다). 레코드가 이름 댄 빌드는 그 레코드의 수정에 도달한
것이므로, 그 빌드들은 저마다 그 레코드에 대해 깨끗합니다. 셋째, AlmaLinux의 squid 4.15-3에는 `.1`이 붙은
2021년 날짜의 수정과 재빌드가 없는 2022년 날짜의 나중 수정이 있어, 2022년 빌드가 2021년 레코드로 보고됩니다.
**다시 볼 때는** 더 이른 빌드 번호의 Oracle 모듈 패키지가 나중 erratum에 대해 깨끗하다고 보고될 때입니다.
변경은 Oracle 키에서만 빌드 번호로 동점을 가르는 것입니다.

**커널이 아닌 서명된 부트 패키지는 템플릿의 이름으로 조회한다.** 2026-12-24의 D8 개정은 커널 서명 템플릿을
그것이 서명하는 소스로 읽습니다. 같은 방식으로 빌드된 다른 패키지는 그렇게 읽지 않습니다. Debian의
`grub-efi-amd64-signed`(소스 이름도 같음. Debian 12에서 grub2는 레코드가 76건이고 템플릿은 없음),
`shim-signed`와 `shim-helpers-amd64-signed`(shim: 8건), `fwupd-amd64-signed`, 그리고 Debian 13의
`systemd-boot-efi-amd64-signed`(systemd: 58건)입니다. 각각 평가된 것으로 세어지고 깨끗하다고 보고됩니다.
이들의 버전은 자기만의 체계로 적힙니다. grub2 2.06-13+deb12u1에 대해 `1+2.06+13+deb12u1`입니다. 그래서
패키지 자신의 버전을 비교하는 커널의 규칙을 그대로 옮길 수 없습니다. 예외는 systemd-boot이며, 그 버전은
서명되지 않은 소스의 버전입니다. Ubuntu의 `grub2-signed`와 `shim-signed`는 자기 이름의 레코드가 있어
그것으로 판정하고, `fwupd-signed`는 레코드가 없습니다. Ubuntu의 서명된 out-of-tree 모듈
패키지(`linux-main-signed-hwe-7.0`, `linux-nvidia-tegra-modules-signed`)도 손대지 않았습니다. 이것들은
커널이 아닙니다. **다시 볼 때는** 호스트 SBOM의 부트로더가 게시된 grub2나 shim advisory에 대해 깨끗하다고
보고될 때, 또는 두 번째 템플릿 계열에 규칙이 필요할 때입니다.

**커널 이름의 조회는 여전히 JSON 1기가바이트를 읽습니다.** 2026-12-16의 D67 개정 이후 조회는 자기 키의
항목만 디코드하며, Ubuntu 커널 패키지 하나가 4.5 GiB에서 0.37 GiB가 됐습니다. 그래도 그 키를 이름 대는
레코드를 모두 통째로 훑습니다. `Ubuntu:24.04:LTS` 아래 `linux`는 1,085 MiB, 조회 한 번에 7.1초, 커널
패키지 다섯 개에 33초입니다. 레코드의 헤더를 한 번만 저장하고 각 키의 항목을 인덱스 값에 두면 같은 조회를
18 MiB에서 0.17초에 답했고 데이터베이스는 커지지 않습니다(2026-12-14 데이터베이스로 만든 보조 파일에서
측정). 다만 데이터베이스 스키마가 바뀝니다. 새 아티팩트 태그와 재빌드가 필요하고, 릴리스된 바이너리는
읽지 못합니다. **다시 볼 때는** 커널이 든 이미지의 스캔 시간이 보고될 때, 또는 다른 이유로 스키마가
바뀔 때입니다.

**product 범위의 VEX 문장은 Go 컴포넌트를 purl 경로로 비교한다.** 2026-12-23의 D83 개정 이후 SBOM의
Go 패키지는 문서가 이름 댄 모듈로 불리고, finding 자신의 패키지에 대해서는 VEX product를 그 모듈에
맞춥니다. product 범위 문장의 product 노드와 subcomponent 노드(`internal/vex/product_scope.go`)는
여전히 SBOM의 컴포넌트를 purl 경로로 비교합니다. syft 1.3에서 1.20이 Go purl을 쓰는 방식, 곧 모듈
경로의 나머지를 subpath에 둔 문서에서는, product가 `github.com/containerd/containerd`인 문장이
`.../containerd/v2` 컴포넌트를 그 product로 받아들일 수 있습니다. 코드를 읽어 확인한 것이고 실행하지는
않았습니다. 그런 형태의 문서를 수집한 적도 없습니다. **다시 볼 때는** product 범위 처리를 다음에 고칠
때, 또는 그런 문서가 나올 때입니다.

**네 가지 작업은 데드라인을 확인하지 않아, 조작된 입력이 각각을 몇 분 동안 붙잡아 둘 수 있다.**
`--timeout`은 레이어를 읽는 동안 확인합니다(D112). 여기 적은 네 곳에서는 확인하지 않고, docker
credential helper가 도는 동안에도 확인하지 않는데 이것은 아래에 따로 항목이 있습니다. 앞의 셋은
2026-12-23에 main에서 측정했습니다. 첫째는 두 패스 사이에 npm 루트 아래의 링크를 해석하는 일입니다. 대상이 각각
4,095바이트에 가깝고 다음 링크로 시작하는 링크 16개는 3초 데드라인에서 21초에 끝났고, 39개는 5초
데드라인에서 4분 41초에 끝났습니다(다음 읽기에서 exit 2). 둘째는 ndb 형식의 rpm `Packages.db`를 읽는
일입니다. 모든 체크섬이 맞는 채로 blob 하나가 다른 유효한 blob의 데이터 안에 들어 있을 수 있고,
단계마다 통째로 체크섬을 계산하고 복사하므로, 600단계짜리 100 MB 파일이 5초 데드라인에서 26초에
끝났습니다(BerkeleyDB와 SQLite 리더는 이 형태를 거부하지만 ndb 리더는 거부하지 않습니다). 셋째는
마지막 패스 뒤에 카탈로그를 만드는 일입니다. 패키지 id 하나를 n개 버전으로 나열한 `.deps.json`은
비교 n²번이 들어, 버전 10,000개(349 KB 파일)에 13초, 20,000개에 51초가 걸리고, 그 뒤 스캔은 exit
0으로 끝납니다. 순회가 끝난 뒤에 지난 데드라인은 스캔을 실패시키지 않기 때문입니다(D112, "What stays
out"). 넷째는 패키지를 매칭하고 보고서를 쓰는 일입니다(2026-12-24 리뷰). 얼마나 걸리는지는 이미지
자신의 패키지 목록이 정합니다. Ubuntu 22.04 `os-release`와, 소스가 `linux`이고 버전이 오래된 dpkg
항목을 담은 아카이브는 2초 데드라인에서 항목 하나에 13.1초, 셋에 37.0초가 걸렸습니다. 항목 하나에 약
12초와 JSON 40 MB이고, 둘 다 exit 0이며 아무 메시지도 없었습니다. 리뷰어는 5초 데드라인에서 항목 열
개에 126초를 측정했습니다. D112와 사용법 문구가 이 플래그를 레이어를 가져오고 읽는 일로 한정하므로,
플래그는 거기서도 계약을 지킵니다. 매칭까지 넓히면 D112를 개정하는 것이 됩니다. 앞의 셋은 조작된
입력이 있어야 하며, 그런 형태의 게시된 이미지나 manifest는 알려진 것이 없습니다. 고치는 방법은 링크
리졸버에 사슬이 만드는 경로의 한도와 컨텍스트 확인을 두고, ndb 리더가 겹치는 blob을 거부하고, NuGet
리더가 키로 찾는 집합을 쓰고, 매처가 패키지마다 컨텍스트를 확인하는 것입니다. **다시 볼 때는**
호출자가 의지하는 시간 예산 아래에서 신뢰할 수 없는 이미지를 스캔할 때, 또는 네 형태 중 하나가
보고될 때입니다.

**JSON manifest의 키는 대소문자를 구분하지 않고 맞춘다.** 여기의 모든 JSON manifest 리더가 쓰는 Go의
`encoding/json`은 객체의 키를 구조체 필드에 대소문자 구분 없이 맞추고, 마지막으로 맞은 것이 이깁니다.
`"version": "4.17.4"`와 `"Version": "9.9.9"`를 담은 `package.json`은 9.9.9로 카탈로그됩니다(2026-12-23
측정: lodash, finding 없음. 4.17.4에는 아홉 건이 있습니다). npm과 Node는 `version`만 읽는데도 그렇습니다.
한 키의 두 표기를 담은 manifest는 일부러 그렇게 쓴 것뿐입니다. 고치는 방법은 map으로 디코드해 정확한
키를 꺼내는 것이고, 리더 하나가 아니라 모든 리더에서 해야 합니다. **다시 볼 때는** 그런 manifest가 보고될
때, 또는 JSON 리더를 다음에 고칠 때입니다.

**Red Hat의 CVSS 벡터는 문서 전체에 대해 저장된다.** CSAF 문서의 `scores`는 항목마다 자기가 평가하는
product를 이름 댑니다. provider는 그 목록을 읽지 않고 모든 벡터를 레코드에 저장하므로, Red Hat이 5.3으로
매긴 product도 다른 product를 7.5로 매긴 문서 안에 있으면 `REDHAT` rating으로 7.5를 가집니다(D189가
product별로 나눈 것은 심각도 단어이지 벡터가 아닙니다). 2026-12-20 아카이브(문서 82,994건)에서 리뷰어가
센 바로는, 벡터가 둘 이상인 문서가 1,072건, 어떤 항목에 다른 product의 점수를 주는 문서가 111건(항목
1,455개)이고, 33건에서는 밴드가 틀리며(항목 486개) 언제나 높은 쪽으로 틀립니다(medium이 high로 473개,
low가 high로 10개, low가 medium으로 3개). finding 자신의 밴드는 출처들 가운데 가장 높은 것이므로(D25),
NVD의 rating이 더 낮거나 없는 곳에서만 움직입니다. **다시 볼 때는** 벤더의 rating을 그것만으로 보여 주거나
게이트에 쓸 때, 또는 Red Hat 레코드의 모양을 다음에 바꿀 때입니다.

**Chainguard와 Wolfi는 패키지에 수정이 없는 이유를 말하지만 읽지 않는다.** 두 곳의 OSV 항목은
`ecosystem_specific.components[].latest_event_status`를 담습니다. 레코드 120,000건 표본에서 수정 버전이
없는 항목 가운데(리뷰어의 집계, 2026-12-23) `fix_not_planned`가 9,409개, `pending_upstream_fix`가
8,701개, `detection`이 1,858개, `true_positive_determination`이 169개입니다. 변환기가 이 필드를 읽지
않으므로 그런 범위는 모두 수정 상태가 `unknown`이고, `--fail-on-unfixable=wont-fix`는 벤더가 고치지
않겠다고 말한 패키지를 그냥 지나칩니다. finding 자체는 보고됩니다. Red Hat, SUSE, Ubuntu, Debian에는 이
매핑이 있습니다(D52, D85, D188). 여기서 만들지 않은 것은 단어 하나에 결정이 필요하기 때문입니다.
`detection`은 아직 아무도 판단하지 않은 매칭으로 읽히며, 두 수정 상태 어느 쪽보다 Debian의
undetermined(D188)에 가깝습니다. **다시 볼 때는** 그 단어가 결정될 때, 또는 Chainguard 사용자가
`wont-fix`로 게이트할 때입니다.

**간격이 다르게 쓰인 Ubuntu tracker 줄은 읽지 않는다.** tracker 리더는 콜론 뒤에 공백이 하나이고 닫는
괄호 뒤에 아무것도 없는 상태 줄을 받습니다. assay가 키를 잡는 릴리스의 줄 102개가 다르게(공백 두 개, 또는
끝의 공백) 쓰여 있으며, `resolute_mapcache:  ignored (will not be fixed upstream)`이 그중 하나입니다.
그런 줄은 산문으로 여겨지고, 어떤 카운터에도 들어가지 않으며, tracker가 `ignored`라고 말하는 곳에서 그
범위의 수정 상태는 `unknown`으로 남습니다. finding은 어느 쪽이든 보고됩니다. **다시 볼 때는** tracker
리더를 다음에 고칠 때입니다.

**두 아키텍처를 서로 다른 빌드로 고치는 ALAS 업데이트는 먼저 나열된 것만 남긴다.** `buildAffected`는
이름마다 첫 빌드를 남기고 아키텍처를 버립니다. 살아 있는 업데이트 7,699건 가운데 하나가 아키텍처에 따라
다르므로(ALAS2NITRO-ENCLAVES-2022-018: `aws-nitro-enclaves-acm`이 먼저 나열된 aarch64에서는
1.1.2-2.amzn2, x86_64에서는 1.1.2-1.amzn2), 자기 수정 버전에 있는 x86_64 패키지가 다른 쪽의 수정 버전을
기준으로 보고됩니다. **다시 볼 때는** 그런 업데이트가 두 번째로 게시될 때입니다. 쓸 모양은 Oracle
provider가 하듯 아키텍처마다 항목 하나(`Affected.Arches`)입니다.

**오래된 NVD 구간의 rating 전용 backfill은 rating의 날짜를 현재로 적는다.** NVD provider는 몇 달 전에
닫힌 구간에 대해서도 응답의 시각을 `DataAsOf`로 기록하고, rating 커버리지를 병합할 때는 이번 실행의 값을
남깁니다. nightly가 밀려 있는 동안 backfill을 하고 나면 `db status`는 며칠 전에 끝나는 커버 범위 옆에
NVD의 data as of를 오늘로 보여 주고, `--db-max-rating-age`는 그만큼 며칠 묵은 rating을 통과시킵니다
(2026-12-23 측정: 열흘 된 seed는 `--db-max-rating-age=72h`에서 exit 2이고, 오래된 구간을 backfill한 뒤에는
같은 스캔이 exit 0입니다). 이어서 하는 빌드는 날짜가 아니라 커버 범위를 읽으므로 다음 nightly가 이를
바로잡습니다. 그 틈이 이어지는 동안 날짜는 D12에 어긋납니다. 여기서는 바꾸지 않았습니다. `db push`가
게시하는 data-as-of 날짜도 같은 필드에서 나오며, 바꾸려면 그 필드를 읽는 모든 곳을 함께 바꿔야 합니다.
**다시 볼 때는** nightly가 게시하지 못한 동안 backfill을 실행할 때, 또는 rating 나이 게이트에 의지할
때입니다.

**`db status`와 보고서는 rating 전용 빌드의 시각을 빌드 시각으로 보여 준다.**
`Meta.AdvisoriesBuiltAt`은 rating 전용 빌드가 이어받은 권고가 언제 빌드됐는지를 기록하고, 스캔의 나이
경고(D139)는 그것을 읽습니다. `db status`는 두 형식 모두에서, 보고서는 `provenance.database.builtAt`에서
`BuiltAt`만 출력하므로, 상태는 데이터베이스가 오늘 빌드됐다고 말하고 스캔은 열흘 전에 빌드됐다고
경고합니다. provider 행의 data-as-of 열은 더 오래된 날짜를 보여 줍니다. **다시 볼 때는** 상태 문서를
다음에 바꿀 때입니다. `advisoriesBuiltAt` 필드는 추가형입니다.

**하한으로 쓰인 Bitnami의 `1.24.0-0`은 1.24.0으로 읽힌다.** BIT-golang-2024-45340과
BIT-golang-2025-22865는 `introduced: 1.24.0-0`, `fixed: 1.24.0-rc.2`라고 적습니다. 1.24.0의 가장
낮은 pre-release부터 두 번째 release candidate까지라는 뜻입니다. Bitnami comparer는 `-0`을 패키징
리비전으로 떼어 내므로, 구간은 자기 닫힘보다 높은 1.24.0에서 열리고 끝나지 않습니다. 1.24 이후의
모든 Bitnami golang이 두 건 모두에 대해 high이며 수정 없음으로 보고됩니다(osv.dev는 1.25.7과
1.27.3에 대해 둘 다 돌려주지 않습니다). 게시된 데이터베이스에서 이 형태인 레코드는 두 건입니다.
comparer는 2026-12-24에 Java 컴포넌트의 뒤쪽 숫자 때문에 고쳤습니다(D99 개정). 그때 이것을 살펴보고
그대로 두었는데, 그 변경은 한 릴리스의 양쪽 꼬리가 모두 숫자뿐인 경우만 읽기 때문입니다. **다시 볼
때는** 세 번째가 나타날 때입니다. 열림이 자기 닫힘보다 높게 정렬되지만 순수한 SemVer로는 순서가 맞는
구간은 SemVer로 판정할 수 있습니다.

**`db push`는 모르는 플래그를 참조로 받아들인다.** `resolvePushRef`는 `--force`를 알고 그 밖의 토큰은
모두 참조로 받으므로, `db push --help`와 `db push --dry-run --force`는 각각 Docker Hub에서 그 이름의
저장소에 접속하려 합니다(2026-12-23에 프로세스의 네트워크를 닫힌 로컬 포트로 보내 놓고 측정: 둘 다
`index.docker.io`에 요청을 보냈고, 연결하지 못하자 exit 2로 끝났습니다). D147의 "모든 `db` 하위 명령은 받지 않는 인자를 거부한다"는 `push`에는 성립하지 않습니다. 그런
이름으로 실제 push를 하면 인가에서 실패할 가능성이 가장 큽니다. 고치는 방법은 `-`로 시작하는 토큰을
거부하는 것입니다. **다시 볼 때는** `db push`를 다음에 고칠 때, 그리고 기억에 의존한 플래그를 붙여 손으로
실행하기 전입니다.

**Trivy의 SPDX 운영체제 패키지는 평가하지 못한 패키지로 센다.** Trivy는 배포판을
`primaryPackagePurpose`가 `OPERATING-SYSTEM`이고 purl이 없는 SPDX 패키지로 씁니다. 문서의
`DESCRIBES`는 이 패키지가 아니라 이미지를 이름 대므로, 이 패키지는 대상의 건너뜀 하나로 셉니다. 그래서
이미지의 모든 Trivy SPDX 문서는 `targetIncomplete`가 1이고 `--fail-on-incomplete=target`에서 exit 2로
끝나지만, 같은 이미지의 CycloneDX 문서는 finding에 따라 끝납니다(debian:12.4-slim, oraclelinux:8,
ubi8/php-74, CBL-Mariner에서 측정). 이 실패는 눈에 보입니다. **다시 볼 때는** Trivy SPDX 문서를 그
플래그로 게이트할 때입니다. 쓸 규칙은 CycloneDX에 이미 있는 것, 곧 운영체제 항목은 패키지가 아니라는
규칙입니다.

**두 경계가 모든 버전을 제외하는 Azure Linux definition은 닫히지 않는 구간으로 저장된다.**
provider는 OVAL의 쌍 `less than A`와 `greater than B`를 B에서 도입되고 A에서 고쳐진 범위로 씁니다.
A가 B보다 낮게 정렬되면 벤더 자신의 검사를 만족하는 빌드는 없지만, 그 범위는 B보다 높은 모든
버전에서 수정 없이 영향받는 것으로 읽힙니다. Azure Linux 3의 `rust`에 대한 살아 있는 definition 두
건이 이 형태입니다. CVE-2023-45853(less than `0:1.85.0-1.azl3`, greater than `0:1.85.0.azl3`)과
CVE-2023-26964(less than `0:h2-0.3.26.azl3`, 하한은 같음)입니다. 2026-12-24 리뷰에서 `rust`
1.90.0-6.azl3은 둘 모두에 대해, 하나는 critical, 하나는 high로
`above 0:1.85.0.azl3, with no fixed version recorded`라고 보고됐으며, 어떤 업그레이드로도 지워지지
않습니다. 그 패키지에는 다른 finding도 있으므로 스캔의 exit code는 바뀌지 않았습니다. 고치는 방법은
`buildAdvisory`에서 두 경계를 비교해 그런 definition을 카운터에 세고 버리는 것입니다. **다시 볼
때는** 세 번째 definition이 이 형태일 때, 또는 Azure Linux provider를 다음에 고칠 때입니다.

**RustSec의 유지보수 공지가 취약점으로 보고된다.** RustSec은 취약점이 아닌 권고를
`database_specific.informational`(`unmaintained`, `unsound`, `notice`)에 표시하는데, OSV 변환기는 이
필드를 읽지 않습니다. 크레이트가 더 이상 유지보수되지 않는다고 말하는 레코드에는 수정 버전이
없으므로, 그 크레이트의 모든 버전이 심각도 `unknown`인 finding이 되고, 보고서의 어디에도 그것이
공지라는 말이 없습니다. 2026-12-24 리뷰에서 `paste` 1.0.15와 `instant` 0.1.13이 든 SBOM은
RUSTSEC-2024-0436과 RUSTSEC-2024-0384를 냈고 `--fail-on-unknown`에서 exit 1로 끝났습니다. exit 1
자체는 D17의 규칙입니다. 리뷰어가 센 바로는 살아 있는 crates.io 아카이브에 RUSTSEC 레코드가 1,643건
있고, 그중 `unmaintained`가 272건, `unsound`가 250건, `notice`가 7건입니다. D72가 취약점을 이름 대지
않는 권고에 한 것처럼 카운터에 세고 버리거나, 자기만의 kind로 저장하는 것(D15)에는 결정이 필요하고,
`unsound`에는 따로 결정이 필요합니다. **다시 볼 때는** 그 결정이 내려질 때, 또는 Rust 프로젝트가
`--fail-on-unknown`으로 게이트할 때입니다.

**`2.6.0-NA`로 적힌 PyPI 경계는 읽을 수 없어서, torch가 건너뜀과 함께 CVE를 놓친다.** 일부 PYSEC
레코드는 CPE의 update 필드를 버전에 담습니다. `last_affected: 2.6.0-NA`는 2.6.0을 뜻합니다. 이것은
PEP 440 버전이 아니므로 범위가 거부되고, 원인이 `advisory`인 건너뛴 검사로 나열됩니다. 2026-12-24
리뷰에서 `torch` 2.5.0에는 CVE-2025-3121, CVE-2025-3136, CVE-2025-63396의 finding이 없었고, torch
2.5.0, torch 2.9.1, `apache-airflow` 3.0.2에는 합쳐서 불완전한 검사가 27건 있었습니다. 리뷰어가 센
바로는 살아 있는 범위 14개에 그런 경계가 있습니다. D35는 문서화된 오타를 수집 시점에 고치며,
Alpine에만 적용됩니다. 같은 규칙으로 끝의 `-NA`를 떼어 낼 수 있습니다. 그래도 torch 스캔이
완전해지지는 않습니다. torch 버전마다 불완전한 검사 12건 가운데 7건은 `-NA` 경계, 2건은
`2.6.0-cu124`, 3건은 버전 목록의 읽을 수 없는 항목에서 옵니다. **다시 볼 때는** torch나 airflow가
있는 프로젝트에 `--fail-on-incomplete` 게이트를 쓸 때, 또는 D35의 고침을 다음에 넓힐 때입니다.

**openSUSE Leap의 Opera는 평가된 것으로 세지만 결코 보고되지 않는다.** SUSE는 릴리스의 non-oss
저장소에 대한 수정을 `openSUSE Leap 15.6 NonFree`라는 product 이름으로 게시합니다. `leapName`은
`openSUSE Leap N.N`만 받으므로 그 문장들은 버려지고 빌드 로그에서만 집계됩니다. 2026-12-24 리뷰에서
Leap 15.6의 `opera` 110.0.5130.23-lp156.2.6.1이 든 SBOM은 평가한 패키지 하나, 건너뜀 없음, finding
없음, exit 0이었지만, CVE-2024-11395에 대한 SUSE의 문서는 opera-116.0.5366.21-lp156.2.26.1에 수정이
있다고 말합니다. 리뷰어가 아카이브를 전수 조사한 바로는 문서 663건이 NonFree product를 이름 대고,
문서와 패키지의 쌍 1,380개는 모두 opera입니다. 위의 allowlist 항목과 D108은 NonFree를 SLE 미러의
대상이 아니라는 뜻으로만 언급합니다. 고치는 방법은 고유의 NonFree 이름을 그 릴리스의 Leap 키로
fold하는 것입니다. **다시 볼 때는** 두 번째 패키지가 NonFree 이름 아래 나타날 때, 또는 SUSE의 fold를
다음에 고칠 때입니다.

**매칭할 것이 하나도 없어 버려진 OSV 레코드는 어떤 카운터에도 없다.** 범위도 버전도 없는 affected
항목, `GIT` 범위만 있는 항목, 패키지 이름이 없는 항목은 그냥 `continue`로 건너뛰고, 남은 항목이 없는
레코드는 버려집니다. 빌드는 철회, 스트림, sentinel의 카운터를 출력하지만 이것들의 카운터는 없으므로,
범위 일부를 잃은 아카이브도 오늘과 똑같이 읽힙니다. 2026-12-24 리뷰는 살아 있는 아카이브에서 그런
PyPI 레코드 13건과 npm 레코드 한 건을 셌습니다. 그중 넷(PYSEC-2012-42, PYSEC-2019-257, OSV-2021-449,
PYSEC-2026-4)을 변환기에 두 번째로 돌렸고, 모든 카운터가 0이었습니다. 오늘 매칭할 수 있는데 잃는
것은 없습니다. 고치는 방법은 OSV 요약 줄에 이유마다 카운터를 두는 것입니다. **다시 볼 때는** OSV
변환기의 카운터를 다음에 고칠 때, 또는 그런 아카이브가 줄어드는 것이 보일 때입니다.

**GHSA id만 이름 대는 Fedora 업데이트에는 CVE가 없다.** `extractCVEs`는 업데이트의 제목, notes, 보안
버그 제목에서 CVE id를 찾고 GHSA id는 찾지 않습니다. CVE가 없는 업데이트도 보고되지만 NVD, KEV, EPSS
데이터를 받지 못합니다. 2026-12-24 리뷰에서 F43과 F44에서 뽑은 업데이트 600건 가운데 207건이 CVE를
이름 대지 않았고(커버리지 약 65%, 2026-08-19에 측정한 값은 81.7%), 그 207건 중 27건이 GHSA id를 이름
댔습니다. 이 표본은 릴리스 전체가 아닙니다. `internal/provider/fedora/fedora.go`와 `bodhi.go`의
주석은 아직 81.7%라고 적습니다. GHSA id를 `Related`에 남기면 레코드가 쌍둥이의 CVE와 이어질 수
있습니다. **다시 볼 때는** Fedora provider를 다음에 고칠 때, 또는 GHSA id로만 알려진 업데이트에 대한
질문이 들어올 때입니다.

**마지막 core 권고보다 새로운 Amazon Linux 2 core 빌드는 그 위의 모든 extras 라인에 대해 보고된다.**
D174는 저장소의 첫 수정부터 마지막 수정까지의 구간을 더 높은 저장소들의 범위에서 잘라 내고, 마지막
수정 바로 뒤에서 범위를 다시 엽니다. 권고 없이 게시된 재빌드나, 데이터베이스가 그 권고를 담기 전의
재빌드는 그 구간보다 위에 놓입니다. 2026-12-24 리뷰에서 `ruby` 2.0.0.648-36.amzn2.0.23, `memcached`
1.4.15-10.amzn2.1.2, `postgresql-server` 9.2.24-8.amzn2.0.12는 finding 55건(15, 1, 39)을 냈고 모두
extras 라인을 지목했습니다. 한 release 낮은 빌드들은 하나도 내지 않았습니다. 살아 있는 피드에는 그
ruby와 memcached 빌드의 권고가 아직 없었습니다. postgresql의 권고는 도착해 있었으므로 그 몫은 다음
데이터베이스에서 끝납니다. 이 finding들은 오탐입니다. 업스트림 버전 전체의 뒤에서 다시 열면
지워집니다. 다만 업스트림 버전이 topic에서 이어지는 라인(D174의 livepatch 사례)을 먼저 확인해야
합니다. **다시 볼 때는** 패치된 AL2 호스트가 이렇게 보고될 때, 또는 D174의 구간을 다음에 고칠
때입니다.

**Echo 자신의 피드는 assay가 읽는 OSV 아카이브에 없는 미수정 CVE를 나열한다.** assay는 Echo를
OSV에서만 읽습니다(D92). 2026-12-24 리뷰에서 Echo의 `advisory.echohq.com/data.json`은 OSV가 bare Echo 키 아래
가진 패키지들에 대해 수정되지 않은 패키지와 CVE의 쌍 744개를 담고 있었고, 그중
252개에는 살아 있는 OSV 레코드가 없었습니다. golang-1.24가 61, nodejs가 39, node-undici가 33,
imagemagick이 27, busybox가 24개입니다. 일부는 최근 것이라 게시 지연일 수 있습니다. 스캔은 아무 말도
하지 않습니다. nodejs와 busybox가 든 SBOM은 finding 6건과 20건을 냈고, 평가하지 못한 패키지도
assessment scope도 없었으며, Echo가 nodejs에 영향을 준다고 나열한 CVE-2026-111497은 없었습니다.
`db build`에서 그 피드를 읽어 OSV에 없는 것을 더하는 것이 D190이 Alpine에 준 모양입니다. **다시 볼
때는** Echo 사용자가 완전한 목록을 요청할 때, 또는 대조할 공개 Echo 이미지가 생길 때입니다.

**공백이 잘못 들어간 Azure Linux 경계 하나가 모든 golang 스캔을 불완전하게 만든다.** Microsoft의
OVAL은 golang의 CVE-2023-39323에 `0: 1.20.10-1.azl3`이라고 적습니다. provider는 양 끝만 잘라 내고,
RPM comparer는 스캔 시점에 그 공백을 거부합니다. 2026-12-24 리뷰에서 golang 1.27.5-1.azl3은 불완전한
검사 하나를 냈고, `--fail-on-incomplete`는 그것 때문에 exit 2로 끝났습니다. golang의 어떤 버전도 이
검사를 지우지 못합니다. 그 게이트가 없으면 `Not evaluated` 줄이 하나 더 있을 뿐입니다. 리뷰어가 읽은
바로는 CBL-Mariner 2의 golang 경계 하나와 nghttp2 경계 하나에도 같은 표기가 있습니다. 고치는 방법은
변환할 때 epoch의 콜론 뒤 공백을 없애고 그것을 세는 것입니다. **다시 볼 때는** Azure Linux
provider를 다음에 고칠 때, 또는 golang이 든 Azure Linux 이미지를 불완전성으로 게이트할 때입니다.

**epoch 없이 적힌 Debian 수정이 CVE를 숨긴다.** Debian의 tracker는, 따라서 OSV도, mariadb의
CVE-2025-13699에 대한 trixie 수정을 `11.8.6-0+deb13u1`로 적지만, 실제 빌드와 Debian 12와 14의
수정에는 epoch 1이 있습니다. 설치된 모든 trixie mariadb는 그 수정보다 높게 정렬됩니다. 2026-12-24
리뷰에서 `mariadb-server` 1:11.8.3-0+deb13u1은 그 CVE 없이 finding 48건을 냈고 불완전한 검사는
없었습니다. 같은 패키지에서 epoch를 빼면 59건이었고 그 CVE가 들어 있었습니다. 오류는 Debian의
데이터에 있으며, dpkg의 규칙으로 정렬하는 리더라면 모두 같은 답을 얻습니다. assay는 형제 릴리스들이
epoch를 적는다는 것을 알아채지 못합니다. 리뷰어는 현재의 다른 사례로 Debian 11의
nss(DEBIAN-CVE-2026-16389) 하나를 이름 댔으며, 이것은 두 번째로 확인하지 않았습니다. **다시 볼
때는** 그런 수정이 또 발견될 때, 또는 `db build`에 한 패키지의 릴리스들에 걸친 epoch 검사가 생길
때입니다.

**apk comparer의 주석은 출시된 모든 Alpine이 apk-tools 2.14.x를 싣는다고 하지만, Alpine 3.23은 3.0을
싣는다.** D31도 같은 말을 했고 정정했습니다. `internal/version/apk.go`의 주석은 정정하지 않았습니다.
2026-12-24 리뷰에서 Alpine이 게시한 인덱스에는 v3.21과 v3.22에 apk-tools 2.14.15-r0, v3.23에
3.0.15-r0이 있었습니다. 그 기록은 comparer가 0으로 시작하는 구성 요소를 2.x가 아니라 3.x처럼
정렬한다는 점도 빠뜨립니다. comparer는 `9.1.0`을 `9.1.0011`보다 아래에 두지만 2.14.6은 위에 둡니다.
리뷰어가 97,729쌍을 재생한 바로는 assay와 2.14가 156쌍에서 다르고 모두 그 종류이며, assay와 3.x는 둘
다 받아들이는 모든 쌍에서 일치합니다. comparer의 답 가운데 바꿔야 하는 것은 없습니다. **다시 볼
때는** apk comparer를 다음에 고칠 때입니다.

**Fedora와 CentOS의 bootc 이미지는 스캔할 수 없다.** ostree 이미지는 심볼릭 링크를 포함한 자기
파일을 `sysroot/ostree/repo/objects` 아래의 객체로 가는 하드링크로 씁니다.
`quay.io/fedora/fedora-bootc:42`에서 디렉터리 `usr/lib/sysimage/rpm`은, rpm 데이터베이스가 있는
`../../share/rpm`으로 가는 심볼릭 링크인 객체로 가는 하드링크입니다. `internal/source/walk.go`의
리졸버는 찾는 경로보다 위의 디렉터리에 놓인 하드링크를 일반 파일로 여기고 그 경로를 사라진 것으로
표시합니다. 그 주석이 대는 전제는 여기서 성립하지 않습니다. 리뷰어의 2026-12-24 스캔은 exit 2로
끝났습니다(`none of [...] holds an rpm database`). 두 번째 확인은 Fedora 이미지를 스캔하지 않고 그
레이아웃을 읽었고, 그런 항목 하나만 다른 작은 아카이브 둘 중 하나에서 그 실패를 얻었습니다. 이미지에
읽을 수 있는 다른 것이 없는 한 이 실패는 눈에 보입니다. 고치는 방법은 하드링크를 그 객체로 해석하고
거기서 찾은 링크를 따라가는 것입니다. **다시 볼 때는** bootc나 ostree 이미지를 스캔하게 될 때입니다.

**distroless Java 이미지는 OpenJDK 자신의 jar 때문에 `--fail-on-incomplete=target`에서 exit 2로
끝난다.** 읽을 수 있는 파일 목록이 없는 이미지는 누가 파일을 소유하는지에 대한 증거를 주지
않으므로(D191), `pom.properties`가 없는 `usr/lib/jvm/java-17-openjdk-amd64/lib/jrt-fs.jar`는 신원
없는 아카이브로, 대상의 것으로 셉니다. 증거는 거기 있습니다. `status.d`는 각 stanza 옆에
`<package>.md5sums`를 담고 있고, openjdk-17-jre-headless의 것이 그 jar를 이름 댑니다. 스캔은 그것을
읽지 않으며, `internal/scancmd/owners.go`의 `knowsFiles` 주석은 파일이 어느 패키지에 속하는지 말하는
것이 거기에 없다고 합니다. 2026-12-24 리뷰에서 실행한 이미지 하나인
`gcr.io/distroless/java17-debian12:latest`에서 측정했습니다. 호출자가 그 안에서 고칠 수 있는 것은
없습니다. 고치는 방법은 그 파일들을 dpkg 파일 목록으로 읽는 것입니다. **다시 볼 때는** distroless
Java 이미지를 그 플래그로 게이트할 때입니다.

**버전이 없는 Go 의존성은 평가하지 못한 것으로 세지만 이름은 나오지 않는다.** 로컬 디렉터리로 대체된
모듈은 바이너리의 빌드 정보에 버전이 없습니다. 스캔은 그것을 대상의 평가하지 못한 컴포넌트로 세지만,
`unversioned`와 stderr의 알림은 메인 모듈에 버전이 없는 바이너리만 이름 댑니다. 2026-12-24 리뷰에서
그런 프로그램이 든 작은 이미지는 `notEvaluated`가 2이고 이름은 하나였습니다. 그 의존성의 이름은
JSON에도 stderr에도 없었습니다. 리뷰어는 `gitea/gitea:1.22.3`(`environment-to-ini`)에서도 같은 것을
발견했습니다. 개수는 맞고 게이트도 제대로 걸립니다. 고치는 방법은 그런 모듈을 저마다 자기 바이너리와
함께 나열하는 것입니다. **다시 볼 때는** `inventoryScope`의 Go 기록을 다음에 고칠 때, 또는 사용자가
남는 개수가 무엇인지 물을 때입니다.

**자기 타임스탬프가 RFC 3339가 아닌 VEX statement에는 아무 말 없이 문서의 날짜가 매겨진다.** 시각이
없는 날짜(`2026-06-01`)나 시간대가 없는 시각은 없는 것으로 다루고, statement는 문서의 날짜를
가집니다. 2026-12-24 리뷰에서 날짜가 2026-01-01인 문서가 2026-02-01의 `not_affected`와
`2026-06-01`이라고 적힌 더 새로운 `affected`를 담고 있었습니다. 더 오래된 statement가 이겨 finding이
억제됐고, exit 0이었으며 경고는 없었습니다. `2026-06-01T00:00:00Z`로 적으면 finding이 보고됐고
스캔은 exit 1로 끝났습니다. 문서 자신의 날짜가 그 형태이면 경고는 문서가 `carries none either`라고
말하는데, 이는 사실이 아닙니다. 이 입력은 OpenVEX 명세에 어긋납니다. 고치는 방법은 읽을 수 없는
날짜를 없는 날짜와 구분하고 그 값과 함께 경고하는 것입니다. **다시 볼 때는** 그런 날짜를 담은
생산자의 문서가 나올 때, 또는 VEX 리더를 다음에 고칠 때입니다.

**errata에 대한 더 오래된 면제와 그 CVE 하나에 대한 더 새로운 `affected`는 어느 방향으로도 만나지
않는다.** D171은 면제를 먼저 finding 자신의 이름들에 대해 읽고 그다음 묶인 CVE마다 읽으며, 날짜는 두
층 중 하나의 안에서만 비교합니다. 2026-12-24 리뷰에서 CVE-2025-9230과 CVE-2025-9231을 담은
ALAS2023-2025-1225에 대해, 2025-10의 errata `not_affected`와 2026-11의 CVE `affected`가 함께 있으면
finding이 억제됐고, 2025-10의 두 CVE `not_affected`와 2026-11의 errata `affected`가 함께 있어도
억제됐습니다. 두 statement가 모두 errata를 이름 대면 더 새로운 것이 이겼습니다. 자기 이름을 먼저
보는 순서는 D171이 명시한 것이므로 결정한 대로 만들어진 것입니다. 두 층이 날짜로 어긋날 때 어떻게
되는지는 D171도 D104도 말하지 않으며, D104의 "latest statement wins"는 반대쪽을 가리킵니다. 첫째
경우에는 stderr가 더 새로운 `affected`를 어떤 finding과도 맞지 않은 statement로 세기도 하는데, 이는
틀렸고 그것만 따로 고칠 수 있습니다. **다시 볼 때는** D171의 우선순위를 다시 결정할 때입니다.

**subcomponent로 좁힌 VEX statement가 product 패키지 자신의 finding도 면제한다.** 이미지가 아닌
product에서는 product 자신의 패키지를 subcomponent보다 먼저 맞춥니다. CVE 하나가 두 패키지를 모두
덮는 경우, spring-webmvc 안의 spring-beans에 대한 statement가 spring-webmvc의 finding도 억제하고, 그
finding의 사유는 subcomponent를 언급하지 않습니다(CVE-2022-22965, 2026-12-24 리뷰. 그 형태의 패키지
둘로 테스트에서 재현). D124의 개정은 subcomponent를 product 안의 패키지에 대한 주장으로 묶는데,
이것은 그것을 따르지 않습니다. status는 product의 것이므로 OpenVEX에는 넓게 읽을 여지가 있고, 그래서
결정이 필요합니다. 적어도 사유는 subcomponent를 이름 대야 합니다. **다시 볼 때는** 그 결정이 내려질
때, 또는 생산자의 문서가 패키지 product를 이렇게 좁힐 때입니다.

**대소문자가 다르게 적힌 Composer vendor는 VEX에는 다른 패키지다.** Composer 패키지의 vendor는
purl의 namespace입니다. `namespaceEqual`은 apk, deb, rpm에서만 대소문자를 구분하지 않고,
`nameEqual`은 패키지 자신의 이름에 대해 composer에서도 구분하지 않습니다. 2026-12-24 리뷰에서
`laravel/framework` 8.0.0에 대해 `pkg:composer/laravel/framework`의 `not_affected`와
`pkg:composer/Laravel/framework`의 더 새로운 `affected`가 함께 있으면 GHSA-3p32-j457-pg5x가 억제된
채로 남았고, 둘 다 `laravel`로 적으면 보고됐습니다. `Laravel`로만 적힌 면제는 아무것에도 적용되지
않습니다. finding이 숨으려면 한 vendor를 두 가지로 적은 statement 둘이 있어야 합니다. 고치는 방법은
이름을 비교하는 방식으로 namespace를 비교하는 것입니다. **다시 볼 때는** VEX purl 비교를 다음에 고칠
때입니다.

**아무것에도 맞지 않는 ignore 규칙은 stderr에도 표에도 언급되지 않는다.** CVE의 오타나, 패키지
이름이 `org.apache.logging.log4j:log4j-core`인데 `log4j-core`라고 적은 것은 규칙이 아무것도 면제하지
않게 만듭니다. 2026-12-24 리뷰에서 CVE-2021-44229와 패키지 `log4j-core`에 대한 규칙은 log4j-core
2.14.1의 finding 8건을 모두 그대로 두었고, stderr에는 `scanned` 줄과 데이터베이스 나이 경고만
있었습니다. 맞은 개수는 JSON의 `provenance.waivers`에만 들어갑니다. VEX 문서는 이 경우에 한 줄을
출력합니다(D121). 그런 규칙 가운데 한 종류는 2026-12-24부터 알려 줍니다. 아직 보고되는 finding이
related로만 나열한 배포판 공지를 지목한 규칙입니다(D172 개정). 이 실패는 안전한 쪽입니다. finding은
여전히 보고됩니다. 고치는 방법은 아무것에도 맞지 않은 살아 있는 규칙들을 이름 대는 알림 하나입니다.
**다시 볼 때는** ignore 파일의 메시지를 다시 고칠 때, 또는 규칙이 무시되는 것 같다고 사용자가 알려 올
때입니다.

**반은 ignore 파일로, 반은 VEX로 면제된 finding은 전체가 `vex`로 표시된다.** errata의 CVE들은 두
곳에서 면제할 수 있고, 억제의 출처는 묶음을 마저 채운 패스입니다. 2026-12-24 리뷰에서 Amazon Linux
2023 errata의 CVE 둘이 ignore 파일에, 둘이 VEX 문서에 있을 때, 표와 SARIF는 모두 사용자 자신의
사유를 `vex` 아래에 두었고 JSON의 `suppressed[].source`는 `vex`라고 했습니다. JSON의 `waived[]`는
CVE마다 올바른 출처를 담습니다. 고치는 방법은 출처가 서로 다를 때 각 CVE의 사유 옆에 출처를 출력하는
것입니다. **다시 볼 때는** 억제 문구를 다음에 고칠 때, 또는 감사가 SARIF에서 출처를 읽을 때입니다.

**docker 아카이브는 자기 이미지에 대한 statement가 다른 이미지를 이름 댄다는 말을 듣는다.** docker
아카이브에는 레지스트리 참조가 없고, assay가 출력하는 다이제스트는 레지스트리가 제공하는 것이
아닙니다. 2026-12-24 리뷰에서 이미지 하나를 로컬 레지스트리에서 제공하고 아카이브로도 썼습니다.
태그로 지목한 statement와 레지스트리 다이제스트로 지목한 statement는 레지스트리 대상에는 적용되고
아카이브에는 적용되지 않았으며, 아카이브에는 아카이브 자신의 출력된 다이제스트만 적용됐습니다.
메시지는 `1 name an image that is not this target`이지만, 실제로는 그 이미지입니다. 패키지를 이름
대는 statement는 평소대로 적용됩니다. 가이드의 예시는 정정했습니다. 그 메시지와, 다이제스트가
레지스트리의 것과 다르다고 말하지 않는 `internal/vex/scope.go`의 `Target.Repository` 주석은 정정하지
않았습니다. **다시 볼 때는** 그 메시지를 다음에 고칠 때입니다.

**`--explain`은 KEV와 EPSS 줄을 어느 CVE에 대한 것인지 없이 출력한다.** `epssKevLines`는 값을
출력하고 CVE는 출력하지 않으므로, 여러 CVE를 묶은 errata에서는 어느 것이 악용되고 있는지 아무도 알
수 없습니다. 2026-12-24 리뷰에서 Amazon Linux 2023 커널에 대한
`--explain ALAS2023-2024-683 --fail-on-kev`는 EPSS와 KEV 줄 47개와 함께 exit 1로 끝났고, 어느 줄에도
CVE가 없었습니다. 하나뿐인 KEV 줄은 날짜와 `ransomware use: Unknown`을 적었습니다. CVE는 JSON의
`ratings[].advisoryId`에 있습니다(CVE-2024-36971). errata의 면제는 CVE 단위이므로(D171), 이것이 읽는
사람에게 다음으로 필요한 사실입니다. 고치는 방법은 두 줄 모두에 id를 출력하는 것입니다. **다시 볼
때는** `--explain`을 다음에 고칠 때입니다.

**표 출력에서는 `--fail-on-epss`가 exit 1로 끝나도 이유를 말하는 것이 없다.** 표는 EPSS 값을 보여
주지 않고, 어느 줄도 걸린 게이트나 finding을 이름 대지 않습니다. 2026-12-24 리뷰에서
`--fail-on-epss 0.7`을 준 log4j-core 2.14.1은 stderr에 `scanned` 줄과 나이 경고만 남기고 exit 1로
끝났습니다. `--fail-on-kev`에서는 요약의 `2 known-exploited`가 유일한 흔적이었고 표시된 행은
없었습니다. 수치는 `--explain`과 JSON에 있으므로(D86), 이것은 문구의 빈틈이지 틀린 판정이 아닙니다.
고치는 방법은 둘 중 하나의 게이트가 걸릴 때 개수와 첫 권고들을 담은 알림을 stderr에 내는 것입니다.
**다시 볼 때는** 게이트의 메시지를 다음에 고칠 때입니다.

**SARIF 규칙의 도움말은 EPSS와 KEV를 심각도 출처로 나열한다.** `helpText`는 모든 rating을 심각도와
수정과 함께 `Sources:` 아래에 출력하며, EPSS와 KEV 행은 둘 다 말하지 않는데도 거기에 들어갑니다.
2026-12-24 리뷰에서 log4j-core 2.14.1의 한 규칙은 GHSA와 NVD 행 옆에
`EPSS CVE-2026-34480: unknown, no fixed version`을 담고 있었습니다. 리뷰어는 CVE-2021-44228에서 KEV
행을 봤습니다. D86은 그런 행을 `never as rows pretending to be severity sources`라며 `--explain`의
rating에서 빼고, SARIF에 대해서는 아무 말도 하지 않습니다. 고치는 방법은 그 루프에서 그것들을
건너뛰고 `--explain`처럼 확률과 KEV 날짜를 출력하는 것입니다. **다시 볼 때는** SARIF 렌더러를 다음에
고칠 때입니다.

**표의 Suppressed 블록은 어느 설치 버전이 면제됐는지 말하지 않는다.** 억제된 줄은 패키지, ecosystem,
권고, 사유를 출력합니다. 2026-12-24 리뷰에서 SBOM 하나에 requests 2.19.0과 2.20.0이 있고 VEX
statement는 2.19.0에 대한 것뿐일 때, 표에는 `requests 2.20.0`의 활성 행과, 같은 패키지와 권고에 대한
버전 없는 억제된 줄이 있었습니다. 읽는 사람은 다른 설치가 아직 보고되는 동안에만 그것을 짐작할 수
있습니다. JSON, SARIF, `--explain`은 버전을 적고, 표의 Not applicable 블록도 적습니다. 고치는 방법은
거기에도 버전을 출력하는 것입니다. **다시 볼 때는** 표를 다음에 고칠 때입니다.

**SARIF의 실행 요약은 억제된 개수와 악용이 알려진 개수를 빠뜨린다.** 코드는 그 notification을 표가
출력하는 것과 같은 요약이라고 부릅니다. 2026-12-24 리뷰에서 표의 줄은 finding 하나가 면제된 zlib
스캔에서 `1 suppressed`로, log4j-core 2.14.1에서 `2 known-exploited`로 끝났지만, SARIF 문장에는 어느
것도 없었습니다. 코드를 읽어 보면 읽지 못한 경로도 빠뜨립니다. 억제된 finding 자체는 `suppressions`
항목이 붙은 결과로 파일에 있고, 개수만 없습니다. 고치는 방법은 두 렌더러를 위해 문장을 한 번만
만드는 것입니다. **다시 볼 때는** SARIF 렌더러를 다음에 고칠 때입니다.

**레이어 항목의 이름은 한도 없이 메모리에 보관된다.** 이미지 어디에서나 애플리케이션 파일을 찾는
패스는 이름마다, 그리고 그 위의 디렉터리마다 항목을 하나씩 보관하며, 그중 어느 것도 스캔의 크기
한도에 계산되지 않습니다. 2026-12-24 리뷰에서 한 글자짜리 디렉터리 2,040개 아래에 각각 놓인 빈 파일
1,000개짜리 레이어는 30,720바이트 아카이브에서 571 MiB와 30.4초를 썼고, 그것들이 없는 이미지는 65
MiB와 0.1초였습니다. exit 0이었고 비용은 선형이며 항목 하나에 약 0.5 MiB와 30 ms입니다. 리뷰어는
항목 2,000개에서 1,091 MiB를 측정했습니다. `--timeout`은 시간을 제한하지만 메모리는 제한하지
않습니다. 조작된 이미지가 있어야 합니다. 고치는 방법은 패스가 기억하는 이름에 예산을 두고, 레이어가
이미 표시한 디렉터리에서 멈추는 것입니다. **다시 볼 때는** 호출자가 의지하는 메모리 한도 아래에서
신뢰할 수 없는 이미지를 스캔할 때입니다.

**docker credential helper가 스캔을 `--timeout` 너머까지 붙잡는다.** assay는 라이브러리의 keychain을
통해 자격 증명을 해석하고, keychain은 컨텍스트 없이 helper 프로그램을 실행하므로, 데드라인은
helper가 돌아온 뒤에야 알아챕니다. 2026-12-24 리뷰에서 `--timeout 3s` 아래 12초를 기다린 helper는
스캔을 12.2초에 exit 2와 평소의 메시지로 끝나게 했고, 레지스트리는 요청을 하나도 받지 않았습니다.
돌아오지 않는 helper는 스캔을 끝없이 붙잡을 것입니다. 고치는 방법은 해석을 컨텍스트와 나란히 돌리고
컨텍스트가 끝나면 돌아오는 것입니다. **다시 볼 때는** 서비스가 credential helper를 설정한 채 스캔할
때, 또는 자격 증명 코드를 다음에 고칠 때입니다.

**이미지 메타데이터는 개수를 검사하기 전에 디코드된다.** 디스크립터 4,096개의 한도는 JSON 디코더가
모두 만든 뒤에 적용되며, 빈 객체 하나는 JSON으로 3바이트이고 메모리로는 수백 바이트입니다.
manifest의 레이어 목록과 config의 history에는 개수 한도가 없습니다. 2026-12-24 리뷰에서 gzip으로
인코딩해 10,263바이트로 보낸 10 MiB 레지스트리 인덱스는 거부되기 전에 1,652 MiB를 썼습니다. 같은
바이트 수의 빈 레이어를 담은 manifest는 2,215 MiB를, 10 MiB `oci-dir:` 인덱스는 1,732 MiB를
썼습니다. 각각 exit 2로 끝났습니다. 보통의 작은 스캔은 최대 65 MiB 가까이 씁니다. 본문 한도는 100
MiB이므로 더 큰 문서는 비용이 더 듭니다. 리뷰어는 20 MiB manifest에서 4,533 MiB를 측정했습니다.
적대적인 레지스트리나 레이아웃이 있어야 합니다. `docs/operating-envelope.md`는 디코드한 객체가
메모리를 더한다고 말하고 배수는 적지 않습니다. 고치는 방법은 디코드하면서 원소를 세거나 본문 한도를
낮추는 것입니다. **다시 볼 때는** 호출자가 의지하는 메모리 한도 아래에서 신뢰할 수 없는 레지스트리를
스캔할 때입니다.

**자기 자신을 가리키는 레지스트리 리다이렉트를 끝없이 따라간다.** 레지스트리 라이브러리 자신의
리다이렉트 검사는 Go의 열 번 한도를 대체하면서 아무것도 세지 않습니다. 2026-12-24 리뷰에서 레이어
요청에 같은 경로로 307을 답한 로컬 레지스트리는 15초 뒤에 요청 73,274건을 받았고, 스캔은 아무 메시지
없이 계속 돌고 있었습니다. `--timeout 3s`를 주면 3.0초에 exit 2로 끝났습니다.
`docs/operating-envelope.md`는 이 플래그가 없는 스캔에 데드라인이 없다고 말하지만 리다이렉트 횟수에
제한이 없다고는 말하지 않습니다. 고치는 방법은 홉을 세는 transport입니다. **다시 볼 때는**
레지스트리 클라이언트를 다음에 고칠 때, 또는 라이브러리에 한도가 생길 때입니다.

**레이어가 리다이렉트된 호스트의 403이 레지스트리가 자격 증명을 거부한 것으로 보고된다.**
`asAuthError`는 모든 401이나 403을 `registry X answered`로 바꾸며 어느 호스트가 그랬는지는 보지
않습니다. 2026-12-24 리뷰에서 로컬 레지스트리가 레이어 요청에 307로 두 번째 서버를 가리켰고 그
서버가 403을 답했습니다. 메시지는 레지스트리를 이름 대고, 제시된 자격 증명이 없다고 말하고,
`docker login`을 권했습니다. 서명된 URL을 거부하는 스토리지 호스트도 똑같이 읽힐 것입니다. 메시지의
끝에는 실제 요청이 나옵니다. 고치는 방법은 호스트를 비교해 서로 다르면 원래 오류를 그대로 두는
것입니다. **다시 볼 때는** 자격 증명 메시지를 다음에 고칠 때, 또는 사용자가 이것 때문에
`docker login`을 하러 가게 될 때입니다.

**docker 아카이브 안에서 레이어로 가는 링크에는 홉 한도가 없다.** 아카이브의 manifest와 config는
링크를 최대 40개까지 거쳐 해석합니다. 레이어 파일은 라이브러리가 여는데, 라이브러리는 순환만 찾고,
홉마다 아카이브를 한 번씩 열며 그것들을 모두 열어 둡니다. 2026-12-24 리뷰에서 링크 400개를 거쳐
지목된 레이어는 3.3초와 프로세스 핸들 559개를, 링크 1,200개는 27.7초와 핸들 1,361개를 썼고, 둘 다
exit 0이었습니다. `--timeout 2s`를 주면 둘째는 2.1초에 exit 2로 끝났습니다. 조작된 아카이브만 이
형태입니다. 고치는 방법은 아카이브를 열 때 각 레이어의 이름을 같은 한도의 순회로 해석하는 것입니다.
**다시 볼 때는** `--timeout` 없이 신뢰할 수 없는 docker 아카이브를 스캔할 때, 또는 아카이브 리더를
다음에 고칠 때입니다.

**첫 레이어가 압축되지 않은 tar이고 나중 레이어가 gzip인 docker 아카이브는 변조된 것으로 거부된다.**
라이브러리는 첫 레이어만 보고 아카이브의 레이어들이 압축됐는지 정하고, 나중의 gzip 레이어를 압축된
채로 넘깁니다. 2026-12-24 리뷰에서 diff id가 올바르고 그 순서인 아카이브는 exit 2로 끝났으며,
레이어의 `content does not match`, `so the image read is not the image its digest names`라고
말했습니다. 압축되지 않은 것과 gzip의 나머지 세 순서는 스캔됐습니다. 이 실패는 눈에 보이고
`docker save`가 둘을 섞지 않으므로 이런 입력은 드물지만, 올바른 아카이브에 대해 메시지가 틀립니다.
고치는 방법은 각 레이어를 자기 첫 바이트에 따라 압축 해제하는 것입니다. **다시 볼 때는** 그런
아카이브를 쓰는 도구가 확인될 때입니다.

**scheme 없이 준 docker 아카이브는 `docker-archive:`가 빠진 목록과 함께 거부된다.** 2026-12-24
리뷰에서 이미지 하나짜리 유효한 아카이브를 경로만으로 주자
`prefix it with file:, sbom:, dir: or jar: to say which it is`와 함께 exit 2로 끝났는데, 넷 중 어느
것도 그것을 읽지 못합니다. 같은 파일에 `docker-archive:`를 붙이면 스캔됐습니다. 고치는 방법은
`Classify`의 마지막 오류에서 그 접두사를 이름 대는 것입니다. **다시 볼 때는** 분류기의 메시지를
다음에 고칠 때입니다.

**Windows에서 `db build`는 지우지 못해 남은 `.tmp`에 그대로 쓴다.** `Update`는 `<dbPath>.tmp`를 지울
때의 오류를 버리고 내용이 그대로인 파일을 엽니다. Windows에서는 다른 프로그램이 파일을 열어 둔 동안
삭제가 실패합니다. 2026-12-24 리뷰에서 남은 데이터베이스를 빌드가 시작될 때 열어 두고 provider가
도는 동안 닫았습니다. provider는 레코드 하나를 냈고, 빌드는 `2 advisories`라고 말하며 exit 0으로
끝났고, 설치된 데이터베이스에는 어떤 provider도 내지 않은 권고가 들어 있었습니다. 철회된 권고가 남는
것이 이런 식입니다(D16). 리뷰어의 실행에서는 그 결과에 대해 `db verify`가 통과하고 `db push`가
받아들입니다. Windows, 남은 파일, 그것을 붙잡고 있는 다른 프로그램이 모두 있어야 합니다. nightly
게시는 Linux에서 돌고 거기서는 삭제가 성공합니다. `db update`와 rating 전용 빌드는 파일을 비우고
쓰므로 영향이 없습니다. 고치는 방법은 파일을 지울 수 없을 때 exit 2로 멈추는 것입니다. **다시 볼
때는** Windows에서 빌드한 데이터베이스를 게시하거나 거기에 의지할 때, 또는 `Update`를 다음에 고칠
때입니다.

**`db status`와 빌드 로그는 알 수 없는 동결 날짜를 0001-01-01로 출력한다.** OSV provider의
data-as-of는 그 ecosystem 중 하나라도 날짜가 없었으면 비워 두며, 그런 데이터베이스에서 동결된 키에는
알려진 날짜가 없습니다. JSON 상태 문서는 날짜를 빼지만(D147), `frozenSummary`와 이어받기 줄들은 검사
없이 형식에 맞춰 출력합니다. 2026-12-24 리뷰에서 텍스트는
`Retired-Eco since 0001-01-01 (osv)`였습니다. 고치는 방법은 날짜를 알 수 없다고 출력하는 것입니다.
**다시 볼 때는** 게시된 데이터베이스가 그 날짜를 보여 줄 때, 또는 그 줄들을 다음에 고칠 때입니다.

**손상된 헤더 페이지 하나가 `--allow-unsigned` 설치의 기록을 떨어뜨리는데 `db verify`는 통과한다.**
받은 아티팩트의 기록은 빌드의 마지막 트랜잭션 뒤의 트랜잭션에서 씁니다. bbolt의 두 헤더 페이지 중 더
새로운 것이 체크섬에 실패하면 bbolt는 더 오래된 상태를 여는데, 그 상태는 그 기록만 빼면 완전하고,
아무것도 이를 보고하지 않습니다. 2026-12-24 리뷰에서 그 페이지의 비트 하나를 뒤집었습니다. store는
열렸고, 아티팩트 기록이 없었고, 오류 없이 검증됐습니다. 리뷰어의 실행에서는 그 뒤 `db status`가
`pulled:` 줄도 `signed: NO`도 출력하지 않습니다. 잃는 권고는 없습니다. D173은 메타데이터 레코드가
다이제스트 밖에 있다고 말하지만 이것은 적지 않습니다. 고치는 방법은 `db verify`가 두 헤더 페이지를
모두 검사하는 것입니다. **다시 볼 때는** 받은 기록을 증거로 쓸 때, 또는 `db verify`를 다음에 고칠
때입니다.

**nightly 게시 게이트의 연결을 지키는 것이 없다.** 게이트(D114)는 scandiff의 exit code를 기록하는
단계, 그 값으로 끝나는 단계, 조건 없는 게시 단계로 되어 있습니다. `internal/ciguard`는 거기서 단계의
id, run, 환경을 읽고 `if:`나 `continue-on-error:`는 읽지 않습니다. 2026-12-24 리뷰에서 한 줄 편집
아홉 개를 두 번째로 시도했고 하나도 잡히지 않았습니다. 그중에는 거부하는 단계의
`continue-on-error: true`, 게시 단계의 `if: always()`, scandiff 뒤의 `|| true`, 서명 단계의
`if: false`, 그리고 주간 판정 단계에 대한 두 편집 각각이 있습니다. 대조군인 `|| 2` fallback 제거는
잡혔습니다. 워크플로는 오늘 올바르므로 이것은 빠진 가드이지 틀린 결과가 아닙니다. 고치는 방법은
`release.yml`을 지키는 것과 같은 방식의 검사입니다. **다시 볼 때는** `db-publish.yml`이나
`scanner-diff.yml`을 다음에 고칠 때입니다.

**npm이나 Composer 패키지를 하나도 매칭하지 못하는 후보가 게시 게이트와 주간 차등 검사를 통과한다.**
D167은 인벤토리에 든 애플리케이션 패키지 수를 지키고 그중 매칭되는 것이 있는지는 지키지 않으며, 그
타깃들의 finding 하한은 대부분 OS 패키지입니다. 2026-12-24 리뷰에서 저장된 ubi8n18 캡처의 npm
finding을 모두(finding 8,164건에서 8,094건으로), phpmyadmin 캡처의 Packagist finding을
모두(326건에서 299건으로) 지웠습니다. scandiff는 `-regressions-only`가 있든 없든 둘 다 exit
0이었습니다. 그 실행에는 Trivy 캡처가 없었습니다. 30개 타깃 전부에 대한 리뷰어의 실행도 exit
0이었습니다. truthset에는 npm과 Go 라벨이 있으므로 게시 뒤에 npm의 손실을 보여 줄 것이고, Packagist,
Maven, NuGet, PyPI, RubyGems의 라벨은 없습니다. 모든 타깃에 대한 리뷰어의 실행에서는 PyPI, RubyGems,
NuGet, Go 매칭의 손실은 한도를 어기며, Maven finding이 있는 타깃은 없습니다. 고치는 방법은
ecosystem마다 finding 하한을 두고, 라벨이 없는 ecosystem에 라벨을 두는 것입니다. **다시 볼 때는**
게시된 데이터베이스가 한 ecosystem의 매칭을 잃은 것이 발견될 때, 또는 하한을 다음에 고칠 때입니다.

**모든 finding이 수정 버전을 잃은 후보가 게시 게이트를 통과한다.** 차등 검사는 패키지와 CVE의 쌍을
비교합니다. 수정 데이터는 `maxAssayOnlyFixed` 상한에서만 읽으므로, 그것을 잃으면 수가 낮아질
뿐입니다. 2026-12-24 리뷰에서 상태가 `unknown`이고 수정 버전이 없는 합의된 finding 스무 건은 두 모드
모두에서 exit 0이었고 아무것도 출력되지 않았습니다. 타깃 30개의 finding 17,727건에 대한 리뷰어의
재생도 같았습니다. D157은 `db push`에서 Ubuntu의 수정 상태만 지킵니다. 이것은 빠진 가드이며, 이를
약속하는 결정은 없습니다. 고치는 방법은 수정이 있는 합의된 finding에 대한 하한입니다. **다시 볼
때는** 게이트의 하한을 다음에 고칠 때, 또는 provider가 수정 버전을 잃는 것이 보일 때입니다.

**모든 실제 피드 테스트 패키지가 CI에서 도는지 보는 검사가 결코 돌지 않는 단계를 받아들인다.**
`taggedRuns`는 `ci.yml`을 텍스트 줄로 읽으므로, 단계의 조건이 무엇이라고 하든 명령이 있는 줄이면
셉니다. 2026-12-24 리뷰에서 SUSE 피드 단계의 `if: false`, 그 명령의 `-skip .`, root가 아닌
`scripts/install_test.sh` 뒤의 `|| true`는 각각 잡히지 않았습니다. `-run`을 더한 것은 가드가 말하는
대로 잡혔습니다. 고치는 방법은 파싱한 단계를 읽고 `-run`과 함께 `-skip`도 거부하는 것입니다. **다시
볼 때는** 그 CI 단계들을 다음에 고칠 때입니다.

**워크플로 가드 일곱 개가 `.yaml` 파일을 읽지 않는다.** GitHub는 두 확장자 중 어느 쪽의 워크플로든
실행합니다. `packages: write`에 대한 규칙은 둘 다에 적용되지만(D138 개정), run 블록 안의 입력, 단계
출력으로 끝나는 exit, 환경 안의 단계 출력, 알림의 결과와 조건, 스케줄, `--force`에 대한 가드는
`*.yml`만 읽습니다. 2026-12-24 리뷰에서 규칙 셋을 어기는 새 `extra.yaml`은 통과했고, 같은 파일을
`extra.yml`로 이름 지으면 테스트 셋이 실패했습니다. 실제 피드 패키지에 대한 검사도 `*.yml`만 읽지만,
거기서 놓치는 것은 눈에 보입니다. 오늘 여기에 `.yaml` 이름의 워크플로는 없습니다. 고치는 방법은 둘
다 나열하는 헬퍼 하나입니다. **다시 볼 때는** 그 확장자의 워크플로가 추가될 때, 또는 가드를 다음에
고칠 때입니다.

**일수를 뒤바꾸거나 잘못 입력해 dispatch한 backfill은 다른 구간을 실행하고 게시한다.**
`db-backfill.yml`은 `since_days`와 `until_days`를 검사하지 않고 빌드에 넘기고, `nvdOptionsFromEnv`는
쓸 수 없는 값에 경고와 다른 구간으로 답합니다. 2026-12-24 리뷰에서 120과 240, 240과 `12O`(글자 O),
240과 -120의 쌍은 각각 최근 120일 구간을 냈습니다. `24O`와 120은 피드 전체를 냈고, 이것은 작업의
120분을 넘길 것이므로 눈에 보이게 실패합니다. 기록되는 커버 범위는 실제 범위이므로 데이터베이스는
틀리지 않고 운영자의 의도만 잃습니다. 워크플로는 읽기만 했고 dispatch하지는 않았습니다. 고치는
방법은 빌드 전에 그 값들을 거부하는 단계입니다. **다시 볼 때는** 다음 backfill을 계획할 때입니다.

**`NVD_SINCE_DAYS` 도움말은 `(max 120)`이라고 하지만, 문서화된 backfill에는 더 큰 값이 필요하다.**
한도는 값이 아니라 구간의 폭에 걸립니다. `docs/DESIGN.md`가 적은 대로 `NVD_SINCE_DAYS=240`에
`NVD_UNTIL_DAYS=120`을 주면 240일 전부터 120일 전까지의 구간이 됩니다. `NVD_UNTIL_DAYS`가 없을 때만
값 자체가 120으로 제한됩니다. 그 줄은 `cmd/assay/main.go`의 도움말에 있습니다(2026-12-24 리뷰,
코드를 읽고 `nvdOptionsFromEnv`를 실행해 확인). 고치는 방법은 구간이 최대 120일에 걸칠 수 있다고
말하는 것입니다. **다시 볼 때는** 그 도움말을 다음에 고칠 때입니다.

**~~코드 주석 넷이 차등 검사와 게시 워크플로를 여전히 예전 모습으로 설명한다.~~ — 2026-12-28 해결.** D177 이후 어떤 모드도
`maxFindings`를 판정하지 않습니다. 수정이 없는 finding 5,000건을 지어내 넣은 2026-12-24 리뷰는 두 모드 모두에서 exit
0과 정보 줄 하나를 봤습니다. `cmd/scandiff/judge.go`의 `demoteCeilings` 주석은 주간 실행이 그런 증가를 여전히 잡는다고
하고, `cmd/scandiff/targets.go`는 `MaxFindings`가 그것을 잡는다고 합니다. `cmd/scandiff/main.go`는 이
도구가 표준 라이브러리만 쓴다고 하지만 `golang.org/x/net/idna`를 import합니다.
`internal/dbcmd/coverage_safety_test.go`는 어떤 워크플로도 `--force`를 넘길 수 없다고 하지만
`db-publish.yml`의 `force` 입력이 그렇게 합니다. D146의 문장은 정정했습니다. **다시 볼 때는** 그 파일들 중 하나를 다음에
고칠 때입니다.

**2026-12-28 해결 (Codex 교차검증).** 넷 모두 코드가 하는 일을 말합니다(D177 개정). 수정을 밝히지 않는 finding이 폭증해도
여전히 어떤 실행도 실패하지 않으며, 이것은 D177의 결정입니다. 증가 줄은 실행 페이지의 경고와 요약에 남습니다.

**출시된 바이너리는 새 `undetermined` 행을 `--fail-on`에 센다.** v0.21.2와 그 이전은 이 상태를 모릅니다(D188).
Debian에서는 그 행이 이미 영향받는 것으로 보고되고 있었으므로 바뀐 것이 없었습니다. Red Hat의 `under_investigation`과
Oracle의 이름 없는 epoch는 행을 더하므로(D188과 D144, 2026-12-28 개정), 이것으로 빌드한 데이터베이스가 발행되면 출시된
바이너리의 RHEL 스캔이 아무 안내 없이 새로 `--fail-on <band>`에 걸릴 수 있습니다. 게시된 v0.21.2로 RHEL 9 패키지 하나를
재면 finding 31건이 38건이 됐습니다. **처리할 때는** 그런 데이터베이스를 처음 발행할 때입니다. v0.22.0과 함께 발행하거나, 둘의
릴리스 노트에서 말해야 합니다. 그 옆에서 주간 차등 검사의 RHEL과 UBI 타깃을 한 번 측정해야 합니다.

**Red Hat의 `under_investigation` 행이 빠뜨리는 것 (D188 개정 2026-12-28).** 소스의 이름 없이 나열된 하위
패키지는, 문서가 같은 릴리스의 다른 패키지를 확정한 곳에서는 저장하지 않습니다. matcher는 레코드 하나에서 항목 하나를 취하므로 하위 패키지 자신의
항목이 소스의 것을 가리게 되기 때문입니다. 2026-12-27 아카이브에서 CVE 둘이 이것으로 패키지를 잃습니다. 모두 RHEL 7이며
CVE-2017-3736의 OVMF와 CVE-2014-3086의 java-1.8.0-ibm입니다. 빌드 로그는 수를 말하고 이름은 말하지 않습니다. 앞선
마이너의 채널 수정보다 위인 뒤 마이너의 빌드는 보고하지 않습니다(gvisor-tap-vsock `6:0.8.5-1.el9_6`,
CVE-2025-68121). 반대로, 자신은 고쳐졌거나 영향받지 않는데 소스만 조사 중인 바이너리는 소스의 이름을 통해 undetermined로 보고될
수 있습니다. 그리고 `known_not_affected` 진술이 이름 댄 그 빌드 하나는 여전히 undetermined로 보고됩니다. **다시 볼
때는** matcher가 undetermined에 맞은 뒤에도 레코드의 다른 조회 이름을 읽게 될 때입니다. 그러면 provider의 규칙은 없앨 수
있습니다. Debian, Oracle, Photon의 레코드에 이 형태가 있는지는 확인하지 않았습니다.

**OS 패키지의 소스를 여전히 잘못 읽을 수 있는 형태 일곱 (D83, D153, D166, 2026-12-28 개정).** 스스로 모순되는 문서는
미평가로 보고하지만, 이것들은 모순되기에는 말이 너무 적습니다. 자기 Epoch를 가진 하위 패키지의 main 패키지를 문서가 나열하지 않으면 하위
패키지는 자기 epoch로 판정됩니다. 이름만으로 적힌 rpm 소스는 바이너리의 버전으로 비교하며, 둘의 버전이 따로 매겨진 곳에서는 틀립니다. 한 필드의
이름만 적은 진술은 다른 필드의 버전을 받습니다(`openssl (300.0.1)` 옆의 `upstream=openssl`: finding 59건이 7건이
되고, 평가한 것이며 아무 말도 없습니다). `component.version`만 epoch를 밝히면 purl의 버전은 그것 없이 판정합니다.
Trivy의 문장과 정확히 같지 않은 SPDX `sourceInfo`는 아무것도 밝히지 않습니다. epoch를 밝히지 않는 SPDX `arch=src` 패키지는
바이너리의 purl에 `upstream` 한정자도 있으면 epoch를 D153의 단계에 맡기며, 그 끝은 바이너리 자신의 epoch일 수 있습니다.
mod_ssl은 관계만 있으면 finding이 11건이고 둘 다 있으면 1건입니다. 그리고 이미지의 rpm 데이터베이스에서는 SOURCERPM의 이름 부분이
패키지 이름일 수 있는지 확인하지 않습니다. SBOM의 것은 확인합니다. **다시 볼 때는** 실제 도구의 SBOM이나 실제 이미지가 이 형태 중 하나로
발견될 때입니다.

**잠금 파일 항목은 여전히 잠금 파일이 뒷받침하지 않는 이름으로 읽힐 수 있다 (D200 개정 2026-12-28).** npm의 적힌
이름은 루트 프로젝트 자신의 요구에만 견주고 다른 패키지의 요구에는 견주지 않습니다. `overrides`가 그것을 바꿀 수 있고
잠금 파일은 그 사실을 기록하지 않기 때문입니다. 간접 요구자나 해소된 URL하고만 어긋나는 이름은 적힌 이름으로
판정합니다. 찾는 것은 루트 프로젝트 자신의 의존성뿐입니다. 워크스페이스 멤버나 `file:` 디렉터리가 요구하는 의존성이
파일에서 사라져도 보고하지 않습니다. 디렉터리를 제거하면 npm 7~9가 스스로 그런 파일을 쓰며, 거기에 남기는 `extraneous`
표시가 온전한 파일에서 그렇게 되는 유일한 이유라고 보지 않았기 때문입니다. 그리고 패키지 배열의 이름이 uv가 읽지 않는
것인 버전 1 `uv.lock`은 빈 잠금 파일로 셉니다. npm은 7.24.2, 8.19.4, 9.9.3, 11.16.0을 실행해 봤고 10은 실행하지
않았습니다. **다시 볼 때는** npm이 overrides를 잠금 파일에 기록할 때, 또는 그런 파일이 나올 때입니다.

**빌드 시점 출처 둘은 멈춰 있을 수 있고, 로그만 그렇게 말한다.** `db build`는 Fedora와 Arch의 epoch를 Koji와 Arch
Linux Archive에 견줍니다(D75와 D97, 2026-12-28 개정). 결정에 따라 실패의 비용은 로그 한 줄뿐이므로, 하나가 멈춘 동안
seed 없이 만든 빌드는 예전의 빈틈을 그대로 저장하고 로그에서만 그렇게 말합니다. 나가는 연결을 허용 목록으로 제한하는 빌드 환경에는
`https://koji.fedoraproject.org`와 `https://archive.archlinux.org`가 필요합니다. **다시 볼 때는**
게시된 데이터베이스가 이렇게 epoch를 잃은 것이 드러날 때입니다.

**`--provenance`는 듣지 못한 파일을 여전히 대체할 수 있다 (D120 개정 2026-12-28).** 스캔한 디렉터리 안에서는 이전 기록이
아닌 기존 파일을 대체하지 않고, 다른 곳에서는 대상, ignore 파일, VEX 문서, 데이터베이스, 레지스트리 로그인 파일을 대체하지 않습니다. 그 둘의
밖에서, 스캔이 읽지 않는 프로젝트 파일로 가는 하드링크나 credential helper가 로그인을 보관하는 파일은 비교하지 않습니다. 검사는 시작할 때 하므로 스캔하는 동안 그 경로에 생긴 입력은 보지 못합니다. **다시 볼 때는** 사이드카가
무언가를 대체한 것이 발견될 때입니다.

**수정을 뒤쪽 숫자 하나로 적은 Bitnami Java 레코드는 숫자 둘을 가진 컴포넌트와 비교하지 않는다.**
Bitnami의 Java 컴포넌트는 빌드와 리비전을 갖고(`jre 21.0.13-1115-0`), 일부 레코드는 수정을 버전의 네
번째 구성 요소로, 숫자 하나로 적습니다(`21.0.13-1`, 곧 21.0.13.1). 두 표기만으로는 컴포넌트가 그
수정에 이르렀는지 알 수 없으므로 그 레코드는 비교하지 못한 것으로 셉니다(D99 개정 2026-12-24).
2026-12-24의 피드로는 Bitnami의 Tomcat, Jenkins, Keycloak 이미지가 설치하는 `jre 21.0.13-1115-0`에서
레코드 9건, `jre 11.0.33-1115-0`(Cassandra, ZooKeeper)에서 5건, `java 17.0.21-1115-0`에서 6건,
`java 27.0.1-1115-1`에서 10건입니다. 그런 이미지에서 `--fail-on-incomplete`는 exit 2로 끝나고
`--fail-on-incomplete=target`은 그렇지 않습니다. Bitnami 자신의 comparer는 숫자 둘인 모든 버전을
숫자 하나인 모든 경계보다 위에 두므로 이것들을 깨끗하다고 하겠지만, 그 수정보다 낮은 GA 빌드
`21.0.13-11-0`도 깨끗하다고 할 것입니다. 같은 읽기에 더 작은 것 셋이 따라옵니다. 숫자 둘인 꼬리는
피드가 쓰인 방식대로 텍스트로 정렬하므로, 아홉 번째 빌드가 있는 릴리스의 열 번째 빌드는 그 앞에
정렬될 것입니다(`1.8.513-10-0`이 `1.8.513-9-0` 앞에). 피드에는 그런 쌍이 없습니다. 뒤쪽 숫자가 없는
버전은 자기 릴리스의 마지막 영향 빌드에서 끝나는 구간 안에 있는 것으로 판정되지만(레코드와 숫자 없는
버전의 쌍 33개), Bitnami의 컴포넌트는 숫자를 갖고 있습니다. 그리고 `1.8.0-432`로 적힌 버전은 update
0으로 읽혀 거의 모든 Java 8 레코드에 대해 보고되지만, 그렇게 버전을 매긴 컴포넌트는 없습니다. **다시
볼 때는** 피드가 이 컴포넌트들의 한 CVE에 대해 수정을 두 방식 모두로 적을 때, 컴포넌트가 한 릴리스
안에서 자릿수가 바뀌는 빌드 번호를 낼 때, 또는 Bitnami가 뒤쪽 숫자 둘을 어떻게 만드는지 문서로 밝힐
때입니다.

**GitHub의 범위는 패치된 버전이 없는 곳에서는 읽고, 있는 곳에서는 읽지 않는다.** "X 미만이 영향받음,
패치: 없음"인 경우 그 경계를 수집할 때 읽습니다(D13 개정 2026-12-24). 권고가 패치된 버전도 이름 대면
OSV는 그 수정까지의 범위를 내보내고 GitHub의 더 좁은 경계를 그 옆에 두며, assay는 수정을 읽습니다.
"영향 `< 4.0.0`, 패치 4.2.1"이면 버전 4.1.0은 수정 4.2.1과 함께 보고되는데, GitHub는 그것을
영향받는다고 하지 않습니다. 2026-12-23에 언어 아카이브에는 그 형태의 항목이 `<`로 적힌 것 252개,
`<=`로 적힌 것 11,598개 있었습니다. 그것들을 읽으면 경계와 수정 사이의 버전에 오늘 있는 finding이
없어질 것이고, 그 경계 중 몇 개가 수정보다 좁은지는 측정하지 않았습니다. 같은 읽기에 한계가 둘 더
있습니다. 경계는 적고 패치된 버전은 적지 않은 항목 256개 중 하나는 Composer의 순서에 그런 버전이
없어서 읽지 않습니다(zencart/zencart `< 1.5.5e`, `github bounds` 줄에 셉니다). 그리고 Go 권고와 모듈의 쌍 51개에서는 Go 취약점
데이터베이스 자신의 레코드가 끝을 적지 않으므로, GitHub의 경계를 지난 모듈이 여전히 그 레코드로
보고되며 GitHub의 rating은 없습니다(그중 14쌍은 그러면 rating이 아예 없습니다). **다시 볼 때는**
그런 경계와 그 수정 사이의 finding이 오탐으로 보고될 때, 또는 Go 취약점 데이터베이스가 그 범위들을
닫을 때입니다.

**한 아키텍처에만 있고 수정이 없는 Chainguard나 Wolfi 레코드는 다른 아키텍처에 대해 읽지 않는다.**
한 아키텍처에 대해 쓰였고 다른 쪽에 짝이 없는 레코드는 피드의 빈틈이며, 취약점이 어디서 끝나는지
적으면 둘 다에 대해 읽습니다(D184 개정 2026-12-24). 끝을 적지 않은 것은 읽지 않습니다. 벤더가 한
아키텍처의 레코드를 철회하고 다른 쪽 것을 수정 없이 남겨 둔 경우 저장된 것 중 그 사실을 말하는 것이
없고(철회된 레코드는 버립니다, D16), 그런 레코드를 읽자 `kubectl-1.27-default`와
`kubectl-1.28-default`의 가장 새로운 빌드에 aarch64에서 finding 20건이 늘었는데, 철회된 레코드들이
고쳐졌다고 했던 것들입니다. 그래서 한 아키텍처에만 있는 수정 없는 레코드는 다른 쪽에 대해 읽지
않으며, 그것이 참으로 기록한 고쳐지지 않은 취약점은 거기서 여전히 보고되지 않습니다. 그런 레코드는
2026-12-24의 Wolfi 아카이브에 34건이고 그중 20건은 저 두 패키지의 것으로 읽지 않는 것이 옳으며,
Chainguard의 것에는 두 아키텍처 모두의 레코드가 있는 패키지 중에서 948건이고 그중 849건은 커널
패키지 다섯 개에 있습니다. 고치는 방법은 `db build`가 이 두 키에 대해 철회된 레코드 각각이 어느
아키텍처에 대해 쓰였는지를 보관해, matcher가 철회된 짝과 없는 짝을 구별할 수 있게 하는 것입니다. 이
규칙이 적용될 때 하는 일이 둘 있습니다. 보여 주는 수정은 홀로 있는 레코드의 것이므로 Chainguard의
`security.json`이 적은 것보다 낮을 수 있습니다(x86_64의 `ffmpeg-7.1`: 보여 주는 것은 7.1.3-r1,
`security.json`은 7.1.5-r2). 그리고 피드가 레코드를 쓰지 않는 아키텍처의 패키지는 두 아키텍처의
레코드 모두로 읽으므로, 취약점에 각각 하나씩 있으면 행이 둘입니다. **다시 볼 때는** 고쳐지지 않은
Chainguard나 Wolfi 취약점이 패키지의 한 아키텍처에서는 보고되고 다른 쪽에서는 보고되지 않을 때, 또는
피드가 아키텍처 없이 레코드를 적기 시작할 때입니다.

**2026-12-28 결정 (D184 개정, Codex 교차검증, 결정 B3).** `db build`는 다른 아키텍처의 레코드가 아직 서 있을 때 어느
아키텍처의 레코드가 철회됐는지를 남기므로(`withdrawn_arches`), 끝을 적은 레코드를 그것이 철회된 아키텍처에 대해 더 이상 읽지 않습니다.
이 항목이 이름 댄 고치는 방법이 그것이며, 끝이 없는 범위를 열어 주지는 않습니다. 짝이 없다는 것은 다른 빌드에 대해 아무것도 말하지 않으므로 그런
범위는 자기 아키텍처에 머무르며, 이제는 근거가 없어서가 아니라 결정으로 그렇습니다. 한 아키텍처에 대해서만 기록된 고쳐지지 않은 취약점은 여전히 다른
쪽에서 보고하지 않습니다. 철회는 벤더의 말로 받아들입니다. 이 변경 전에 빌드한 데이터베이스에는 그런 근거가 없습니다.

**VEX statement의 이미지 범위가 읽지 않는 것.** statement는 자신이 이름 대는 이미지에 한정되며(D121,
D124, 개정 2026-12-24), 다음 표기들은 읽는 범위 밖입니다. 패키지 purl 옆에서 태그가 붙은 이름인
`@id`(`registry/app:1.0`)는 제품 라벨도 그 형태이므로 어떤 이미지도 이름 대지 않으며, 그래서 그런
statement는 모든 이미지의 그 패키지에 적용됩니다. 그리고 `name@sha256:<hex>`로 적힌 `@id`는 작성자가
무엇을 뜻했든, 해시로 고정한 패키지나 파일이라도, 이미지로 읽으므로 그 이미지 말고는 어떤 이미지에도
적용되지 않습니다. 다이제스트가 대문자로 적힌 참조는 파싱되지 않고 경고와 함께 그 제품을 어떤
대상에도 넣지 않지만, 이미지 purl의 다이제스트는 대소문자를 가리지 않고 비교합니다. 해시는
hex만이므로, 값으로 적힌 `sha256:<hex>`와 이미지의 config 다이제스트(`docker images`가 보여 주는
id)는 어떤 대상도 이름 대지 않습니다. 한 제품 안에서 한 variant를 말하는 두 진술은 표기가 같아야
합니다(`variant=7`과 `platform=linux/arm/v7`이 나란히 있으면 모순입니다). 이미지 purl의 qualifier 중
`arch`, `os`, `variant`, `platform`, `tag`, `repository_url`이 아닌 것은 무시합니다. 그리고 파싱되지
않는 패키지 `identifiers.purl`은 자기 제품을, 그 `@id`가 이름 대는 이미지까지 함께 떨어뜨리므로, 그
옆의 이미지 없는 제품은 모든 이미지에 적용됩니다. 패키지 purl 옆에서 고정된 이미지를 적는 세 가지
표기도 읽지 않으며, 그 옆의 패키지는 모든 이미지에서 면제됩니다. URL로 적은
`@id`(`https://ghcr.io/org/app@sha256:<hex>`, BuildKit의 `docker-image://`)가 그렇습니다. OpenVEX의
`@id`는 IRI이고 제품 자신의 페이지 주소는 무엇으로든 끝날 수 있기 때문입니다. 다이제스트의 알고리즘을
대문자로 적은 것(`@SHA256:`), 그리고 subcomponent의 `@id`도 그렇습니다. 이 규칙은 statement 자신의
제품만 읽습니다. 병합된 브랜치들의 검토(2026-12-25)는 `@sha256:`과 hex 64자리로 끝나는 URL이 그
statement를 어떤 대상에도 넣지 않게 해야 하는지를 물었습니다. 그렇게 하면 오늘 적용되는 statement가
멈추며, 정하지 않았습니다. 이것들 각각은 개수나 경고와 함께 finding을
남기거나, statement를 2026-12-24 전에 적용되던 만큼 넓게 적용합니다. 그 날짜 전의 스캔이 보고한
finding을 숨기는 것은 하나도 없습니다. **다시 볼 때는** 생산자의 문서가 이미지에 대해 이 표기 중
하나를 쓰는 것이 발견될 때입니다.

**개정 2026-12-28 (D121과 D104 개정, Codex 교차검증).** 해결된 것: URL이나 `docker-image://`로, 또는
알고리즘을 대문자로 적은 고정된 이미지, subcomponent에 있거나 파싱되지 않는 패키지 purl 옆에 있는 `@id`, 그리고 비교하기 전에
정규화하는 한 variant의 두 표기입니다. 이제 각각이 자기 statement를 한정합니다. 다른 무엇일 수 있어서 여전히 읽지 않는 것: 패키지
purl 옆에서 태그가 붙은 이름인 `@id`, 값으로 적힌 `sha256:<hex>` 해시, 이미지의 config 다이제스트, `urn:`, 경로 없는
`name@sha512:`와 `@sha1:`과 홀로 적힌 `sha256:<hex>`, 레지스트리의 `/manifests/sha256:` 주소, URL의
쿼리나 프래그먼트에만 있는 고정, `repository_url` 안의 다이제스트, `containers-storage:`입니다. 패키지 purl 옆에 그런
식별자가 있으면 statement는 모든 이미지의 그 패키지에 적용됩니다.

**읽지 못한 VEX statement가 하는 일 (D104 개정 2026-12-28).** 면제에서는 경고와 함께 어디에도 적용되지 않습니다.
`affected`나 `under_investigation` statement에서는 이미지의 신원을 잃으면 그 패키지의 앞선 면제를 모든 이미지에서
거두며, 의도적으로 더 많이 보고하는 쪽입니다. 알아 둘 형태가 둘 있습니다. 패키지 purl이 파싱되지 않는 철회는 이름 대는 패키지가 없으므로 경고만
하고 아무것도 거두지 않습니다. 그리고 스캔이 계산하지 않는 알고리즘(BLAKE2, BLAKE3)의 해시를 밝히는 제품은 맞는 SHA-256 옆에서도
거부하므로, 올바른 문서가 면제를 멈출 수 있습니다. **다시 볼 때는** 생산자의 문서가 그 알고리즘 중 하나를 쓰는 것이 발견될 때입니다.

**~~Fedora 수정 열아홉 건이 epoch 없이 저장되고, 그 업데이트들은 보고되지 않는다.~~ — 2026-12-28 D75 개정으로 해결
(Codex 교차검증, 결정 B2).** Bodhi는 epoch가 있는 일부 빌드에 대해 명시적인 epoch 0을 답하며, epoch 없이 저장된 수정은
설치된 모든 빌드보다 낮게 정렬됩니다. 여덟 건은 그 패키지의 다른 업데이트가 적은 epoch로 복원합니다(D75 개정 2026-12-24). 열아홉 건은
그러지 못합니다. 피드의 어떤 업데이트도 그것들을 확정할 epoch를 적지 않기 때문입니다. F43, F44, F45의 Rails gem
다섯(rubygem-actionmailer, -actionpack, -activerecord, -activesupport, -rails), F43의
rubygem-rack과 rubygem-sinatra, F43의 s390utils, F45의 vlc 빌드 하나입니다. 그중 열일곱 건은 epoch가 없는
패키지와 구별할 수 없으므로 어떤 카운터에도 들어가지 않습니다. 그 패키지 중 하나가 수정보다 낮은 Fedora 이미지는 그 업데이트에 대해 아무것도
보고하지 않고, 그 패키지는 평가한 것으로 셉니다. 벗어나는 방법 둘을 측정했고 어느 것도 택하지 않았습니다. Koji의 `getBuild`는 저장된 모든
수정에 답하고(요청 약 40건에 빌드 7,990개) 복원한 것 모두와 일치하지만, 자기만의 실패 방식을 가진 새 빌드 시점 네트워크 출처입니다. D176이
Hummingbird에 대해 하듯 matcher에서 epoch 없는 수정을 설치된 패키지의 epoch로 읽는 방법은, 보안 피드 자신의 빌드들이 제공하는,
수정과 그보다 오래된 설치 빌드의 쌍 셋을 찾아냈고 잘못 보고한 것은 없었지만 표본이 작습니다. 그 비용은 버전을 낮추면서 epoch를 얻은 패키지에 대한
거짓 finding입니다. **다시 볼 때는** Fedora 스캔이 이 업데이트 중 하나에 대해 깨끗하다고 나온 것이 발견될 때, 또는 같은 종류의 두
번째 Bodhi 결함이 나타날 때입니다. 둘 중 어느 것으로 할지는 소유자가 정합니다.

**2026-12-28 해결.** `db build`가 Bodhi가 내보내는 모든 빌드의 epoch를 Koji에 묻고, 열아홉 건이 모두 바로잡힙니다.
위의 여덟 건을 포함해 저장한 피드의 수정 7,990건 중 27건입니다. 남은 것: Koji도 seed도 모르는 빌드는 Bodhi가 적은 대로 남습니다.
Koji가 멈춘 동안 seed 없이 만든 빌드에는 다음 빌드까지 예전의 빈틈이 있고 로그가 그렇게 말합니다. 자기 epoch를 따로 가진 하위 패키지는
다루지 않습니다.

**~~Arch 수정 두 건이 epoch 없이 저장된다.~~ — 2026-12-28 D97 개정으로 해결 (Codex 교차검증, 결정 B2), 하나는
undetermined로.** tracker는 일부 그룹의 `fixed`에서 epoch를 빠뜨립니다. 다섯 건은 그 패키지의 더 이른 그룹으로
복원합니다(D97 개정 2026-12-24). samba의 AVG-2892(`4.22.2-1`, 실제로는 `2:`)와 gnome-keyring의
AVG-932는 그러지 못합니다. samba의 그룹 열여섯 개 중 어디에도 epoch를 적은 것이 없습니다. samba `2:4.22.1-1`은
AVG-2892에 대해 깨끗하다고 나오고 평가한 것으로 셉니다. epoch 없는 수정 열두 건은 그 밖에 더 있으며, 패키지 아카이브로는 아예 판단할 수
없습니다. 그런 수정을 matcher에서 설치된 epoch로 읽는 방법을 아카이브로 측정했습니다. 수정보다 낮은 보관된 samba 빌드 12개를 찾아내고,
패치된 빌드 12개(avahi 7, libmp4v2 5)를 잘못 보고하는데, 그중 하나는 현재의 libmp4v2 `1:2.1.4-1`이어서 어떤
업데이트로도 없앨 수 없는 finding입니다. 다른 방법은 Arch 패키지 데이터베이스나 아카이브를 빌드 시점 출처로 쓰는 것입니다. **다시 볼
때는** Arch 스캔이, 수정에 epoch가 빠진 권고에 대해 깨끗하다고 나온 것이 발견될 때입니다.

**2026-12-28 해결.** samba의 AVG-2892는 `db build`가 읽는 Arch Linux Archive에서 epoch를 받습니다.
gnome-keyring의 AVG-932는 `undetermined`(D188)입니다. 아카이브에 3.27.2-1 파일이 없고 그 패키지를 epoch
1로만 알아서, tracker와 모순되지만 확정하지는 못합니다. archive.org에 있는 Arch의 과거 업로드라면 확정하겠지만, 소유자가 빌드 출처로
승인하지 않은 세 번째 호스트입니다. 남은 것: 아카이브가 한 버전의 두 빌드 중 하나를 지우면 남은 빌드가 혼자 정합니다. 아카이브가 확인해 줄 수 없는
수정은 게시된 대로 남습니다.

**AlmaLinux로 복원한 Rocky Linux epoch는 AlmaLinux가 이름 대는 것에만 닿는다.** OSV.dev가 가진 Rocky
errata 사본은 두 자리 epoch 모두에서 첫 자리를 잃었고, `db build`는 그런 수정에 AlmaLinux가 적은
epoch를 줍니다(D71 개정 2026-12-24). 복원한 경계 533개는 모두 Rocky 자신의 Apollo 서비스와 일치하고,
그대로 둔 경계 중 Apollo에 있는 것은 틀린 것이 하나도 없습니다. 약 240개는 Apollo에 비교할 빌드가
없고, 15,540개는 이 규칙이 찾는 세 가지 방식 어느 것으로도 AlmaLinux가 이름 대지 않는 패키지의
것입니다. 그 가운데 잃은 자리가 있다면 그대로 남을 것이며, 알려진 것은 없습니다. 복원한 경계 중
스물세 개는 레코드가 모듈 스트림을 이름 대지 않는 el8 모듈형 qemu-kvm 항목이므로, 전과 같이 개수와
함께 건너뛰며(D82) el8 qemu-kvm에는 finding이 늘지 않습니다. AlmaLinux 아카이브가 없는 빌드는
아무것도 복원하지 않고 그렇다고 말합니다. **다시 볼 때는** OSV.dev가 자기 사본을 고칠 때(그러면 이
규칙은 하는 일이 없어 없앨 수 있습니다), 또는 그 사본의 다른 필드가 손상된 것으로 드러날 때입니다.
뒤의 경우는 Apollo를 직접 읽을 근거가 됩니다.

**Oracle Linux에서 아카이브가 한 번도 이름 대지 않은 라인의 빌드는 그 위 라인들에 대해 깨끗하다고
읽힌다.** KVM 스택의 수정은 자기 epoch 라인에서 열리므로(D144 개정 2026-12-24), 더 낮은 epoch의
빌드는 더 이상 거기에 걸리지 않습니다. 이것은 AppStream 라인에는 옳고 제3의 라인에는 틀립니다.
Oracle 7의 `developer_EPEL` 저장소에서 온 `qemu-system-x86`과 `qemu-common` `2:2.0.0-1.el7.6`은
finding 50건에서 0건이 되고 평가한 것으로 셉니다. epoch 2를 이름 대는 definition이 없으므로 데이터는
그것이 어느 라인인지 말하지 않습니다. 이웃한 문제 둘은 이 변경보다 오래됐습니다. KVM 스택 빌드는
main 라인만 고친 CVE에 대해 아무 알림 없이 깨끗하다고 읽힙니다(Oracle 7의 qemu는 CVE 73개 중 47개,
Oracle 9의 것은 24개 중 11개). 그리고 새 라인의 첫 ELSA 뒤에 main 라인이 한 번 고쳐질 때까지 그
라인의 수정은 여전히 0에서 열리므로, Oracle 10 KVM 스택의 첫 ELSA는 AppStream이 그 이름을 다음에
고칠 때까지 AppStream 빌드에서 보고될 것입니다. 셋 모두 레코드가 라인을, 또는 수정을 이름 대지 않는
위쪽 경계를 적어야 하고, 라인이 적히지 않은 빌드에 대해 지금 아무 말도 하지 않는 matcher가 "비교하지
않음"이라고 말해야 합니다. Oracle의 yum 메타데이터에는 있고 OVAL에는 없는, 아키텍처별 저장소 목록이
있으면 셋 중 마지막은 해결될 것입니다. 라인을 읽기 전에 D144가 포기했던 것이 그대로 남는 구석이 하나 더
있습니다. 자기 이력이 없는 패키지는 옆에서 함께 빌드된 패키지에게서 바닥을 받는데, 그 바닥이 그 패키지
자신의 아래 라인 epoch와 같거나 그보다 낮으면 위쪽 fix가 자기 train 시작점에서 열리므로, 그 train 아래의
고쳐지지 않은 위쪽 라인 빌드는 보고되지 않습니다(2026-12-24 아카이브에는 그런 그룹이 없습니다).
**다시 볼 때는** 오래된 것이 분명한 KVM 스택이나 `developer_EPEL`
빌드에서 Oracle Linux 스캔이 깨끗하다고 나온 것이 발견될 때, 또는 Oracle 10의 KVM 스택이 첫 ELSA를
받을 때입니다.

**개정 2026-12-28 (D144 개정, Codex 교차검증, 결정 B7).** 셋 중 첫째는 해결됐습니다. 어떤 정의도 이름 대지 않는 epoch의
빌드는 `undetermined`(D188)이므로, `developer_EPEL`의 두 패키지는 finding이 0건에서 50건이 되고, 보고하되
`--fail-on <band>`만으로는 실패시키지 않습니다. KVM 스택의 사각지대, Oracle 10 KVM 스택의 첫 ELSA, 바닥을 나눠 받는
구석은 설명한 그대로입니다. 새로 생긴 것: epoch를 빠뜨린 SBOM은 epoch 0으로 읽히며, 깨끗하던 그 qemu가 이제 undetermined로
보입니다.

**Photon 5에서 피드는 수정이 어느 빌드 라인의 것인지 말하지 못하며, 네 가지 형태가 틀린 채로
남는다.** 수정이 둘 이상인 키는 각 수정을 버전 문자열에서 읽은 자기 라인의 시작점에서 엽니다(D96
개정 2026-12-24). 그것으로 `photon:5.0-20260214`에서 거짓 finding 39건, 6.1 커널에서 약 600건이
없어지고, 다음이 남습니다. sub-release 라인의 가장 새로운 빌드들은 그 라인이 이미 고친 CVE에 대해
보고되는데(`nodejs 22.24.0-0.0.1`은 11건, `postgresql16 16.16-0.0.1`은 26건,
`postgresql15 15.20-0.0.1`은 22건), 그것들이 대체하는 빌드는 이제 그 대부분에 대해 깨끗하다고
읽히므로 업그레이드하면 finding이 늘어납니다. 버전 순서로는 main 라인의 빌드가 브랜치의 빌드 사이에
놓이므로, 하나를 깨끗하게 하면서 다른 하나를 남기는 단일 범위는 없습니다. 이미 수정이 들어 있던 main
빌드에서 갈라져 나온 브랜치 빌드도 보고됩니다(커널 밖에서 spec과 CVE의 묶음 73개). 한 라인의 수정이
둘이면 더 높은 것이 결정하는데, 수정이 들어 있지 않은 첫 빌드를 피드가 올린 적이 있기 때문입니다(키
36,187개. `photon:5.0-20260610`에 대한 리뷰의 17행 중 15행이 이 종류입니다). 그리고 커널 키 1,394개
중 약 16개는 피드의 말에 따라 6.1 빌드를 깨끗하다고 하지만, kernel.org는 6.1을 그보다 나중에 고쳤고
Photon의 트리에서 패치를 찾지 못했습니다. 앞의 셋에는 matcher가 설치된 release에 견줄 수 있도록
라인이 레코드의 필드로 있어야 하거나(`0.`으로 시작하는 release가 sub-release 90 형태입니다),
Photon의 spec changelog를 빌드 시점 출처로 써야 합니다. 넷째는 벤더의 진술과 업스트림의 진술이
맞서는 것입니다. 오늘은 해당하는 것이 없는 형태가 하나 더 있습니다. 아래 series에도 fix가 있으면 어떤
series의 고쳐지지 않은 사전 릴리스는 어느 범위에도 들지 않습니다(fix가 `3.5.7-2`와 `3.6.1-1`일 때
`3.6~rc0-1`은 둘째 범위가 열리는 `3.6`보다 아래로 정렬됩니다). Photon 5의 저장소에는 물결표로 적힌
버전이 없습니다(패키지 2,143개, 2026-12-24). series를 `3.6~`에서 열면 닫힙니다. **다시 볼 때는** 아무것도
고치지 않은 업그레이드에서 Photon 스캔의 finding이 바뀔 때, Broadcom이 피드에 release를 더할 때, 또는
Photon이 물결표로 적힌 버전을 게시할 때입니다.

**개정 2026-12-28 (D96 개정, Codex 교차검증, 결정 B7).** 넷 중 첫째는 이제 `undetermined`(D188)이며
`--fail-on <band>`만으로는 실패시키지 않습니다. sub-release 라인의 가장 새로운 빌드들로, `postgresql16 16.16-0.0.1`의
finding 83건 중 26건입니다. 한 형태는 예외입니다. 피드가 어디에서도 밝히지 않은 버전의 sub-release 빌드는, 첫 숫자가 다른 라인의
수정과 같으면(`8.21.0-0.0.1`과 `8.22.0-1` 사이의 `8.21.1-0.0.1`) 여전히 영향받는 것으로 보고합니다. 이것을 닫으려면
matcher에, 설치된 release가 `0.`으로 시작하고 레코드가 그와 같거나 낮은 같은 형태의 수정을 지닌 경우를 위한 규칙이 필요합니다. 그리고
첫 숫자 하나에 sub-release 라인의 수정만 있는 곳에서는 그보다 위인 main 라인 빌드도 undetermined입니다. 나머지 셋은 설명한
그대로입니다.

**~~`db update`, `db push`, `cmd/dbstatus`는 docker 라이브러리가 자격 증명에 대해 출력하는 것을 그대로
출력한다.~~ — 2026-12-28 D118 개정으로 해결 (Codex 교차검증, 결정 B5와 B6).** 스캔은 레지스트리 자격 증명을 자기 체인으로
해석하고(이 체인은 docker 로그인에 대해서만 docker 라이브러리에 묻습니다) 해석한 것은 하나도 인용하지 않습니다(D118 개정
2026-12-24). 데이터베이스 아티팩트를 위해 레지스트리에 접속하는 세 명령은 여전히 docker 라이브러리만으로 해석합니다. 거기서는 docker가
거부하는 `DOCKER_AUTH_CONFIG`에 대한 불평이 그 값의 일부를 담은 채 stderr로 나가고, 실패한 credential helper의
출력이 그대로 출력되는데, 그것이 자격 증명 전체일 수 있습니다(답을 출력한 뒤 1로 끝나는 helper로 `db update`에서 확인했습니다. `db
push`와 `cmd/dbstatus`는 같은 호출을 하며 실행해 보지는 않았습니다). 스캔 쪽은 대상을 입력된 그대로 다시 출력하므로 거기에 적어 넣은
자격 증명은 드러나고, 레지스트리의 거부 응답 본문과 credential helper가 자기 stderr에 쓰는 것은 무엇이든 그대로 전달합니다. 또
레지스트리나 토큰 서버가 매니페스트·토큰 요청을 리다이렉트한 주소도, 그 요청이 이어서 실패하면 출력합니다. 레지스트리 라이브러리는 레이어의 주소는
가리지만 이 둘은 가리지 않으며, 서명된 주소는 쿼리에 서명을 담고 있습니다(2026-12-25에 루프백 레지스트리로 확인했고, main도 같습니다).
그런 오류를 출력하거나 사이드카에 저장하기 전에 쿼리를 잘라 내면 닫힙니다. 세 명령을 고치는 방법은 `internal/source`에 있는 스캔의
체인으로 해석하는 것입니다. **다시 볼 때는** 서비스가 credential helper를 설정한 채 `db update`를 실행할 때, 또는
데이터베이스 명령을 다음에 고칠 때입니다.

**2026-12-28 해결.** 이 셋과 `db build --seed`는 스캔의 체인으로 자격 증명을 찾고 스캔의 함수로 오류를 적습니다. 주소의
사용자, 쿼리, 프래그먼트, 레지스트리의 형식이 아닌 거부 응답 본문, helper의 출력, 대상이나 참조에 적어 넣은 로그인은 이 명령들도 스캔도 더
이상 출력하지 않습니다.

**레지스트리 오류가 여전히 보여 줄 수 있는 것 (D118 개정 2026-12-28).** 주소의 경로가 보이므로 리다이렉트의 경로에 든 비밀은
출력됩니다. 레지스트리의 메시지에 되울린 네 글자 미만의 값도 보입니다. stderr가 터미널일 때의 credential helper stderr도
그렇습니다. 뒤에 저장소가 없는 `token@registry.example`과, 포트 없는 한 단어 호스트 앞의 `user:password`는 태그와
구별할 수 없습니다. 파일 경로처럼 시작하는 글에 든 로그인이나 쿼리, 그리고 스킴 없이 적힌 `#` 뒤의 것도 보입니다. 파일 이름에 이런 글자가
들 수 있기 때문입니다. `WWW-Authenticate` 챌린지에 `://` 없이 적힌 주소도 보입니다. 그리고 `db build`는 피드를 받지 못한 오류를 net/http가 쓴 대로 출력하므로, 서명된 주소로 리다이렉트한 뒤 실패하는
피드가 있으면 그 주소가 출력될 수 있습니다. 오늘 읽는 피드 가운데 그런 것은 알려져 있지 않습니다. **다시 볼 때는** 경로에 비밀을 넣는 저장소가
발견되거나, 서명된 리다이렉트 뒤에 있는 피드를 더할 때입니다.

**~~CVE의 릴리스와 패키지 쌍 82,113개에서, Ubuntu Pro에만 있는 수정은 여전히 메인라인 패키지에서 보고되지 않는다.~~ —
2026-12-28 D53 개정으로 해결 (Codex 교차검증, 결정 B1), 아래에 적은 것은 제외.** Canonical이 Pro 계보에만 기록한
CVE는 메인라인 키에 수정 없는 항목을 주지만(D53 개정 2026-12-24), 그 쌍이 거부되면 예외입니다. 거부된 94,401쌍 가운데
82,113쌍은 Pro 범위가 ESM 표시 없는 빌드에서 끝나서 거부된 것입니다. CVE 레코드마다 그 릴리스와 소스 패키지를 세는 방식으로 세면 커널에서
81,266쌍, 다른 패키지에서 847쌍이며, 뒤의 것은 대부분 16.04부터 20.04까지의 openjdk-8, -17, -21과
openjdk-lts이고, 그다음이 nvidia 드라이버, grub2, intel-microcode, unzip입니다. ESM 커널이나 openjdk
빌드는 메인라인 것처럼 버전이 매겨지므로, 열린 범위는 이미 수정이 있는 Pro 시스템을 보고할 것입니다. 그래서 그 쌍은 거부하고 빌드 로그에 셉니다.
따라서 20.04의 메인라인 `openjdk-17-jre`는 Pro에만 있는 자기 CVE 74건 모두에 대해 여전히 깨끗하다고 나오고 평가한 것으로
셉니다. 레코드가 영향받는다고 나열한 가장 높은 메인라인 빌드에서 끝나는 범위라면 Canonical이 나열한 빌드만 정확히 보고하고 수정에 이른 빌드는
건드리지 않을 것입니다. 여기에는 어떤 Pro 수정도 그 빌드와 같거나 낮게 정렬되지 않는다는 전수 조사와, 평범한 버전의 ESM 빌드로만 존재하는 수정에
대해 보고서가 무엇이라고 말할지에 대한 결정이 필요합니다. 이 규칙에 더 작은 한계 셋이 따라옵니다. 범위는 수정 상태를 갖고 사유는 갖지
않으므로(D85), 보고서는 수정이 Ubuntu Pro에 있다고 말하지 않습니다. 커널 소스에서 빌드된 패키지가 있는 이미지는 행이 수천 개
늘어나며(20.04의 kavita 0.8.0: `linux-libc-dev`를 통해 소스 `linux`의 6,525개), 각각은 Canonical의 목록이
뒷받침합니다. 이들은 Pro에도 수정이 없는 커널 CVE이며, 거부된 쌍에 들지 않습니다. 그리고 tracker 줄 없이 만들어진 쌍 57개에서는,
메인라인으로 보이고 ESM 수정보다 위에 나열된 빌드가 레코드의 말만으로 보고됩니다. **다시 볼 때는** 커널 헤더 패키지의 분량이 노이즈로 보고될 때,
표준 지원이 지난 릴리스의 메인라인 openjdk나 커널이 Pro에만 있는 CVE에 대해 깨끗하다고 나온 것이 발견될 때, 또는 소유자가 경계 있는 범위에
대해 결정할 때입니다.

**Ubuntu Pro에만 있는 수정은 이름 대지 않으며, 그것에 ESM 표식이 없으면 Canonical이 나열한 빌드만 보고한다(D53 개정
2026-12-28).** 위의 쌍 가운데 82,112개에는 이제 레코드가 나열한 메인라인 빌드만 그대로 담은 항목이 있습니다. 하나는 나열한 것이 없어
거부된 채로 남습니다. 그래서 20.04의 메인라인 `openjdk-17-jre`는 레코드가 그 빌드를 이름 대는 곳에서 보고됩니다. 나열된 가장 높은
빌드에서 끝나는 범위는 택하지 않았습니다. 아무도 이름 대지 않은 빌드를 보고하게 되기 때문입니다. 남은 것은 이렇습니다. 레코드가 나열하지 않은 빌드,
곧 로컬 재빌드나 나열된 두 빌드 사이의 빌드는 깨끗하고 평가한 것으로 셉니다. JSON과 SARIF는 Pro 수정이 있다고 말하지 않으며, 그러려면
저장된 사유가 필요합니다(D85). 그런 finding은 `fixState`가 `unknown`, `unfixable`이 true이고
`--fail-on-unfixable`에는 세지만 `=wont-fix`에는 세지 않습니다. 표와 `--explain`은 수정이 없는 모든 Ubuntu
finding에 대해 그것을 한 줄로 말합니다. 커널 헤더 패키지의 분량은 표에서 접히고 JSON과 SARIF에서는 그대로이며, 수정이 있는
finding은 결코 접지 않습니다(kavita는 `linux-libc-dev`에 대해 여전히 그런 행 1,063개를 출력합니다). tracker 줄 없이
만들어진 쌍 57개에서는 전처럼 레코드의 말만 있습니다. 나열된 빌드를 담아 실제 아카이브에서 빌드한 데이터베이스의 크기와 메모리는 측정하지 않았습니다. **다시
볼 때는** Canonical이 나열하지 않은 메인라인 빌드가 영향받는 것으로 드러날 때, 또는 보고서가 Pro 수정을 이름 대야 할 때입니다.

**`pom.properties`를 남기지 않은 풀린 Java 애플리케이션은 이름을 대지 못하며, 그 읽기가 그 밖에
남기는 것.** 이미지 스캔은 이미지 안에 풀려 있는 애플리케이션의 일반 파일
`META-INF/maven/<groupId>/<artifactId>/pom.properties`를 읽습니다(D193 개정 2026-12-24). 그것을
남기지 않은 풀린 애플리케이션, 예를 들어 Gradle 빌드는 여전히 이름을 대지 못하고, 그것을 세는 것도
없습니다. `pom.xml`만 있으면 읽지 않습니다. 그리고 이 규칙은 이미지 probe에만 있으므로 디렉터리
스캔은 일반 파일인 `pom.properties`를 읽지 않습니다. 아카이브는 루트보다 아래에 둔 식별 정보를
숨깁니다. JSPWiki와 GeoNetwork에서 본 `ehcache-2.10.9.2.jar`는
`rest-management-private-classpath/META-INF/maven/` 아래에 `pom.properties` 52개를 갖고
있고(jackson-databind 2.11.1이 그중 하나입니다), `openam.war`는 `api/META-INF/maven/` 아래에 하나를
갖고 있습니다. 아카이브 리더는 아카이브 루트의 `META-INF/maven/`만 받아들이지만, 그 트리들이 풀려
있으면 이제 읽습니다. 그렇게 묶여 들어간 사본이 애플리케이션이 로드하는 패키지인지는 측정하지
않았습니다. `jedis-8.0.2.jar`는 `redis/clients/jedis/pom.properties`에 하나를 두는데, 어떤
`META-INF/maven` 아래도 아니어서 어느 형태로도 읽지 않습니다. WAR가 자기 클래스를 라이브러리 jar로도 담으면 설치 하나가 두 번 나열됩니다(GeoNetwork).
그리고 파일별 한도보다 작은 `pom.properties`는 통째로 파싱합니다. 200 MiB짜리 하나는 아카이브
안에서든 디스크에서든 메모리 약 4 GB를 쓰며, 고치는 방법은 실제 파일들을 전수 조사해 정한, 그 종류의
파일에 대한 크기 한도입니다. **다시 볼 때는** Maven 없이 빌드한 Java 애플리케이션을 이미지로 스캔할
때, `META-INF/maven`에 대한 아카이브 리더의 규칙을 다음에 고칠 때, 또는 메모리 한도 아래에서 신뢰할
수 없는 이미지를 스캔할 때입니다.

**일부 해결 2026-12-28 (D193 개정, Codex 교차검증, 결정 B9).** 위에서 말한 크기 한도가 생겼습니다.
`pom.properties` 하나에 1 MiB, 스캔 하나가 파싱하는 전체에 64 MiB입니다. 거기서 남은 것: 두 숫자는 실제 이미지를 조사하지 않은
정책입니다. 전체 한도를 다 쓰면 그 뒤의 평범한 파일도 읽는 순서대로 평가하지 않으며, 각각 세고 이름을 밝힙니다. 그리고 읽을 수 없는 것으로 드러난
아카이브는 그 사실을 알기 전에 파싱한 파일만큼 이미 한도를 썼습니다. 이 항목의 나머지는 그대로입니다. **다시 볼 때는** 1 MiB를 넘는
`pom.properties`나 전체 한도를 다 쓰는 실제 이미지가 발견될 때입니다.

---

## 가정

설계 결정이 이 위에 서 있기 때문에 기록합니다.

### 해소됨 — 2026-07-29 측정

| 가정 | 결과 |
|---|---|
| OSV 레코드 수는 수백만이 아니라 수십만 규모다 | **확인됨.** 슬라이스 1 생태계 전체 257,075건, `MAL-*` 제외 시 28,613건. bbolt와 JSON이 어느 쪽이든 여유 있게 성립. 전체 수치는 로드맵의 *Measured data volumes* 참조. |
| OSV의 RHEL 계열 커버리지가 Alpine/Debian보다 얕다 | **서술이 틀림.** `Red Hat` 생태계가 존재함(압축 25 MB). 정확한 매칭에 필요한 만큼 백포트를 반영하는지는 이 시점에는 미해결이었고, 아래 2026-08-07에서 해결됨 — 반영하고 있으며, 대신 다른 종류의 얕음이 문제임. |
| 배포판 권고가 소스 패키지 기준인 것은 Debian과 RHEL이다 | **맞지만 축소 서술.** Alpine도 소스 기준임(`purl`에 `?arch=source`). 따라서 간접 매칭이 나중이 아니라 **슬라이스 2부터** 필요(D8). |
| KISA 조인용 CVE 링크는 `aliases`에 있다 | **틀림.** OSV 1.7 레코드는 `upstream`을 씀. 표본 Alpine 레코드는 `upstream`만 있고 `aliases`가 아예 없었음. **두 필드를 모두** 읽어야 함(D3). |

### 해소됨 — 2026-08-02 측정

| 가정 | 결과 |
|---|---|
| KNVD가 기계 판독 가능한 API를 제공하고, 이용 약관이 재배포를 허용한다 | **둘 다 아니고, 세 번째 답이 더 중요함.** 문서화된 RSS 피드가 둘 있지만 각각 최신 10건만 반환함. SPA의 POST API는 문서화되지 않았고 포털의 이전 딥링크는 이제 500을 반환하므로 안정된 계약이 아님. 푸터는 `Copyright(C) 2026 KISA. All rights reserved.`이고 공공누리 표시가 없음. 다만 슬라이스를 결정짓는 발견은 커버리지임 — **전체 173건**, 전부 국내 상용 소프트웨어. 로드맵의 슬라이스 5 참조. |

### 해소됨 — 2026-08-03 측정

| 가정 | 결과 |
|---|---|
| 다중 레코드 그룹의 약 90%가 fixed 버전을 두고 엇갈린다 (D25의 "169건 중 152건") | **서술이 틀렸고, 재현되지 않음.** 데이터베이스 전체로 다시 재면 8,893건 중 2,210건(25%)이고, `GHSA`+`PYSEC` 조합만 보면 4,488건 중 510건(11%)이며, D25가 예시로 든 Django 스캔에서는 15건 중 0건임. 최초 수치의 범위는 "실제 스캔이 건드리는 패키지"였는데 그 패키지 목록 없이는 복원할 수 없으므로, 두 측정이 같은 것을 재고 있지 않을 수 있음. D25는 이 수치에 기대지 않음 — rating이 자기 fixed 버전을 갖는 이유는 그 출처의 조치 정보가 그 출처에 속하기 때문이지 일치 여부와 무관함. 로드맵에서 최초 수치 옆에 나란히 기록함. |
| 출처들은 심각도를 두고 충분히 자주 엇갈린다 | **확인됨, 다만 메커니즘이 분명해짐.** 다중 레코드 그룹 8,893건 중 5,693건이 서로 다른 밴드에 도달하지만, 그중 5,423건은 한 출처가 평가한 것을 다른 출처가 평가하지 않은 경우이고 두 평가가 실제로 갈리는 것은 306건뿐임. 집계의 어려운 경우는 상충하는 점수가 아니라 `unknown`이며, D17이 `unknown`을 순서 바깥에 두는 것이 집계를 성립시키는 이유가 그것임. |

### 해결 — 2026-08-07 측정

| 가정 | 결과 |
|---|---|
| OSV의 Red Hat 데이터가 정확한 RHEL 매칭에 충분할 만큼 백포트를 반영한다 | **확인됨, 그리고 이것이 RHEL을 막는 것이 아님.** fixed 이벤트 588,150개가 전부 epoch와 release를 달고, 95.8%가 `.elN`을 달며, 업스트림 모양 버전은 어디에도 없음. 실제 `ubi9` 이미지로 확인하면 패치된 패키지가 전부 fixed로 읽힘. 대신 매칭을 막는 것은 이 피드가 *errata 전용*이라는 점 — "affected, will not fix"를 표현할 수 없고, 그 부류는 Red Hat VEX 피드에만 존재하는 CVE 39,372개에 걸쳐 있음. *RHEL 계열 패키지 지원* 참조. |
| rpmdb를 읽으려면 세 번째 의존성이 필요하다 | **틀림.** 스캐너는 열거만 하고 이름으로 조회하지 않으므로 해시 인덱스가 사표임. 페이지를 순차로 걸으면 모든 레코드를 복구할 수 있고, BerkeleyDB 자신의 key-0 카운터로 자체 검증됨(`ubi8` 185개, `amazonlinux:2` 107개). SQLite 쪽은 overflow 체인이 붙은 b-tree 순회이고, 이미지 7개에서 실제 SQLite와 바이트 단위로 일치함을 검증함. `modernc.org/sqlite`는 모듈 4개, 패키지 136개, 3.8 MB를 치르고 정작 가장 쓰기 쉬운 백엔드 하나를 사 옴(D44). |
| RHEL 8은 ndb를 쓰므로 EOL인 RHEL 7만 BerkeleyDB가 필요하다 | **틀림.** `redhat/ubi8`, `almalinux:8`, `rockylinux:8`의 매직 바이트로 확인함. 셋 다 여러 파일 구조에 `Packages`가 BerkeleyDB 해시(`0x00061561`)임. ndb는 openSUSE/SLES 전용이고 Red Hat 계열은 아무도 쓰지 않음. 두 엔진 다 필요함. |

### 미해결

| 가정 | 무엇이 여기 걸려 있나 |
|---|---|
| grype의 기본 데이터베이스 나이 동작은 경고이고 강제는 옵트인이다 | 선행 사례로만 참조. 의존하지는 않음 |

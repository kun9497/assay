# 변경 이력

이 프로젝트의 주목할 만한 변경 사항은 모두 이 문서에 기록합니다. 형식은
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/)를 따르고, 프로젝트는
[Semantic Versioning](https://semver.org/)을 사용합니다. 항목에 따로 적혀 있지 않은 한 JSON 보고서의
`schemaVersion`은 바뀌지 않았습니다. 데이터베이스 저장소 스키마는 v0.1.0 이후 계속 9입니다.

## [Unreleased]

### Changed (read before upgrading)

- **값 없이 조건을 적은 ignore 규칙을 거부합니다(D102 개정). 스캔이 새로 exit 2가 될 수 있습니다.** `vulnerability`,
  `package`, `ecosystem`, `expires`를 뒤에 아무것도 없이 적은 것(키만 적은 것, `null`, `~`, `""`, 공백)은
  그 줄이 없는 것처럼 읽혔습니다. CVE 하나를 뜻한 규칙이 패키지의 모든 finding을 면제했고, 빈 `expires`는 만료되지 않았습니다. 이제
  스캔은 규칙과 키를 이름 대며 exit 2로 멈춥니다. 그 줄에 값을 주거나, 그 조건 없이 쓰려는 규칙이면 줄을 지우세요. 키를 빼는 것의 의미는
  전과 같습니다.

- **한 finding에 든 GitHub advisory 둘 중 하나를 지목한 면제는 그것만 면제합니다(D171과 D25 개정). 바뀐 플래그 없이
  finding이 다시 나타날 수 있습니다. JSON `schemaVersion` 45이며, `findings[].waived[].cve`를 CVE로
  읽는 소비자에게는 깨지는 변경입니다.** Go 보고서 하나가 GitHub advisory 둘을 다루면 둘은 한 finding으로 보이는데, 어느 하나를
  지목한 ignore 규칙이나 VEX 문장이 둘 다 억제했습니다. `github.com/swaggo/http-swagger` v1.2.5에서
  GHSA-49w7-5r33-jm9m(moderate)에 대한 규칙이 GHSA-xg75-q3q5-cqmv(high)를 숨겼습니다. 이제 둘 다 면제될
  때까지 finding은 남고, 면제된 advisory의 id가 `waived[]`에 들어갑니다. finding은 표시되던 심각도를 유지합니다. 둘 다
  면제하려면 두 id를 모두 적으세요.

- **일부 VEX 문장이 면제를 멈춥니다(D104, D121, D124 개정). 바뀐 플래그 없이 finding이 다시 나타날 수 있습니다.**
  손상됐거나 모순된 문장을 거부할 때마다 경고를 냅니다.
  - `hashes`에 빈 항목이나 반복된 항목이 있거나, SHA-256이 없거나, 값의 길이가 틀리거나, SHA-256과 같은 바이트의 것이 아닌 값이
    있는 product. 맞는 SHA-256 옆에 틀린 SHA-512가 있는 이미지가 면제됐었습니다. 스캔이 계산하지 않는 알고리즘(BLAKE2,
    BLAKE3)도 product를 거부합니다. MD5, SHA-1, SHA-2, SHA-3는 확인합니다.
  - `@` 뒤에 아무것도 없는 `pkg:type/name@`. 모든 버전을 뜻하려면 `@`를 빼세요.
  - v9 이미지에 대한 `linux/arm64/v8`, 그리고 스스로 모순되거나, 빈 부분으로 끝나거나, 네 번째 부분이 있는 플랫폼.
  - `@id`가 URL로, `docker-image://`로, 대문자 `@SHA256:`으로, 또는 하위 컴포넌트에서 다른 이미지를 고정하는 문장. 그
    패키지가 든 모든 이미지에 적용됐었습니다.
  - 어느 것이 가장 새로운지 알 수 없는, 한 문서의 개정판들. `--vex` 플래그의 순서가 정했었습니다.
  - 같은 패키지에 대한 더 새로운 `affected` 문장의 버전, 해시, 플랫폼, 이미지가 손상된 경우의 앞선 면제. 철회가 버려지고 면제가
    유지됐었습니다.

- **더 많은 lockfile이 읽지 않은 것으로, 더 많은 항목이 평가하지 않은 것으로 보고됩니다(D200 개정).
  `--fail-on-incomplete`가 새로 exit 2가 될 수 있고, 읽지 않은 파일의 finding은 사라질 수 있습니다.**
  `poetry.lock`, `uv.lock`, `Cargo.lock`을 온전한 TOML로 읽습니다.
  - 읽지 않음: 두 번 적은 키를 포함해 올바른 TOML이 아닌 파일, 그리고 패키지를 나열하더라도 잠금 버전이 버전이 아닌 파일.
  - 평가하지 않음: 출처를 리더가 모르는 형태로 밝힌 패키지, 앞뒤에 공백이 붙은 것처럼 그 생태계가 가질 수 없는 이름,
    `package-lock.json`의 루트 프로젝트가 요구하지만 그 파일에 항목이 없는 의존성(워크스페이스 멤버의 것은 찾지 않음), 그리고
    프로젝트가 그 자리에 요구하는 것과 다른 패키지인 npm 항목.
  - 반대 방향으로도 finding이 움직입니다. 이스케이프된 이름(`dj\u0061ngo`)은 원래 패키지로 매칭하고, 드문 표기로 적은 git 출처나
    uv 가상 프로젝트는 더 이상 PyPI 릴리스로 보지 않습니다.

- **패키지의 소스나 epoch에 대해 스스로 모순되는 SBOM은 그 패키지를 평가하지 않은 것으로 남깁니다(D83, D153, D166 개정).
  `--fail-on-incomplete`가 새로 exit 2가 될 수 있습니다.** purl의 `upstream` 한정자가 다른 모든 필드를 이기고
  반복된 속성은 첫 번째가 두 번째를 이겼으므로, 문서의 순서가 판정을 정할 수 있었습니다. 일치하거나 무언가를 빠뜨린 필드는 함께 읽습니다. rpm의
  모듈 라벨, purl의 epoch와 맞서는 `component.version`의 epoch, 그리고 이미지에 있는 것을 포함해 손상된 dpkg
  `Source` 필드에도 같은 규칙이 적용됩니다. `upstream=%20openssl-1.1.1k-1.el8.src.rpm`처럼 어떤 패키지도 가질 수
  없는 이름의 소스도 평가하지 않습니다. 전에는 깨끗한 것으로 세었습니다. 실제 문서 87개 가운데 바뀐 것은 없습니다.

- **`--provenance`가 스캔한 프로젝트의 파일을 대체하기를 거부합니다(D120 개정). exit 2이며 기록을 쓰지 않습니다.** 경로가
  그것을 가리키면 스캔한 디렉터리 안의 lockfile, `oci-dir:` 레이아웃의 `index.json`, 취약점 데이터베이스, docker나 podman의
  로그인 파일을 대체했었습니다.
  이제 스캔한 디렉터리나 레이아웃 안에서는 자신이 쓴 이전 기록만 대체합니다. 거기에 이미 있는 파일은 `touch`나 `mktemp`가 만든 빈
  파일이라도 먼저 지워야 합니다. 새 경로는 전과 같습니다.

- **`db update`, `db build --seed`, `db push`, 상태 게시 도구가 레지스트리 자격 증명을 스캔과 같이 읽습니다(D118
  개정).** `ASSAY_REGISTRY_AUTH_*`, 그다음 `DOCKER_AUTH_CONFIG`, 그다음 docker 로그인, 그다음
  podman의 파일입니다. 반쪽만 설정된 `ASSAY_REGISTRY_AUTH_*`는 무시되던 이 명령들에서 이제 exit 2이고, 거부된 로그인은
  exit 2이며 로그인 없이 다시 시도하지 않습니다. 자기 레지스트리용 로그인을 설정하고 다른 곳에 `db update --from`을 실행하는 작업은
  `ASSAY_REGISTRY_AUTH_AUTHORITY`를 설정하세요. 그러지 않으면 로그인은 `--from`이 이름 댄 레지스트리에 제시되며,
  assay 자신의 데이터베이스 저장소에는 결코 제시되지 않습니다.

- **Red Hat, Oracle Linux, Photon OS, Fedora, Arch의 finding이 `undetermined`일 수
  있습니다(D188 개정). 바뀐 플래그 없이 finding이 나타나며, 이 버전으로 빌드한 데이터베이스가 필요합니다.** 이 상태는 Debian만의
  것이었습니다. 표시하고 세며, `--fail-on <band>`만으로는 실패시키지 않습니다.
  - Red Hat이 조사 중이라고 나열한 패키지를 보고합니다. 전에는 평가했고 깨끗한 것으로 셌습니다.
  - Oracle 7 `developer_EPEL`의 `qemu` `2:2.0.0`을 다시 보고합니다. finding 50개이며, 어느 빌드 라인의
    것인지 말하는 advisory가 없습니다.
  - Photon 5 sub-release 라인의 가장 새로운 빌드들이 영향받음에서 `undetermined`로 바뀝니다. `postgresql16` 16.16-0.0.1의
    finding 83개 중 26개입니다.
  - **v0.21.2와 그 이전은 이 상태를 모르고 이 finding을 `--fail-on`에 셉니다.** 이렇게 빌드한 데이터베이스를 쓰면 그런
    바이너리의 RHEL 스캔이 새로 실패할 수 있습니다. 바이너리도 데이터베이스와 함께 올리세요.

- **이미지 스캔이 이미지에 풀려 있는 애플리케이션을 그 `pom.properties`로 읽습니다(D193 개정). 바뀐 플래그
  없이 Java 이미지의 finding이 늘 수 있습니다. JSON `schemaVersion` 44이며, Maven 위치를 모두 아카이브로
  여기는 소비자에게는 깨지는 변경입니다.** 애플리케이션 서버는 WAR를 풀어 놓으며, 그러면 애플리케이션의 이름을
  대는 파일은 일반 파일인 `META-INF/maven/<groupId>/<artifactId>/pom.properties`가 됩니다. 지금까지 이 파일은
  아카이브 안에서만 읽었습니다. `docker.osgeo.org/geoserver:2.24.0`에서는 `org.geoserver.web:gs-web-app`과
  finding 15개가 늘고, 그중 넷이 critical입니다. 이제 Maven 패키지의 위치가 그 일반 파일일 수 있고,
  `unidentifiedArchives[].path`도 그런 파일일 수 있습니다. 쓸 수 있는 신원이 없는 파일은 평가하지 않은 것으로
  세므로, `--fail-on-incomplete`가 전에는 그러지 않던 곳에서 exit 2가 될 수 있습니다.

- **`DOCKER_AUTH_CONFIG`가 레지스트리 자격 증명 체인의 한 단계가 됩니다. JSON `schemaVersion` 43이며,
  `provenance.target.registryCredentials`로 분기하는 소비자에게는 깨지는 변경입니다.** 체인은 네
  단계입니다. `ASSAY_REGISTRY_AUTH_*`, 그다음 `DOCKER_AUTH_CONFIG`, 그다음 docker config, 그다음 podman의
  파일입니다. 지금까지 이 변수는 docker `config.json`이 하나라도 있을 때만 쓰였고 docker config로
  보고되었습니다. 이제는 그 파일이 있든 없든 docker 자체 클라이언트의 규칙으로 읽으며, stderr에서 그 이름으로,
  보고서에서 `docker-auth-config-variable`로 밝힙니다. 이 변수를 설정하고 `config.json`이 없는 작업은, 익명으로
  받거나 podman의 로그인을 쓰던 곳에서 이제 이 변수의 자격 증명을 제시합니다. 그래서 변수에 든 틀린 로그인은 이제
  그 pull을 exit 2로 실패시키며, 오래된 `docker login`이 그러는 것과 같습니다. `credHelpers`나 `credsStore`가 든
  값(GitLab은 자기 러너용으로 둘 다 문서화합니다)처럼 docker의 클라이언트가 거부할 값은 stderr에 경고 한 번을
  내고 통째로 지나치며, 스캔은 다음 단계로 넘어갑니다. finding은 바뀌지 않습니다(D118 개정).

- **Debian과 Ubuntu의 커널 이미지, 모듈 RPM의 재빌드, 다른 소스와 이름이 같은 Debian 또는 Ubuntu 패키지를
  다르게 판정합니다. 바뀐 플래그 없이 finding이 바뀝니다. 모든 릴리스에 해당합니다.** 패키지를 무엇과
  비교하는지에 대한 수정 다섯 가지입니다(D8, D30, D71, D80 개정. 각각은 Fixed에서 설명합니다).
  - Debian 또는 Ubuntu 커널 이미지(`linux-image-*`)는 서명의 원본인 커널 소스로 판정합니다. 지금까지는
    깨끗하다고 보고했습니다. 호스트 SBOM이나 커널이 든 이미지는 훨씬 많은 finding을 보고합니다. 6.1.76-1인
    Debian 12 커널은 0개에서 10,580개가 됩니다.
  - 수정이 나온 release의 더 이른 재빌드인 모듈 RPM은 그 수정보다 아래입니다. 지금까지는 그 수정에 도달한
    것으로 판정했습니다.
  - Debian 또는 Ubuntu 바이너리 패키지를 더 이상 이름이 같은 다른 소스 패키지의 레코드로 판정하지 않습니다.
    Ubuntu 22.04의 패치된 `runc`, `containerd`, `docker.io`, `bind9-libs`에서 수정이 없던 finding 64개가
    사라지고, Ubuntu의 커널 메타패키지(`linux-aws`, `linux-azure`)는 이름 때문에 받던 커널 finding을
    잃습니다.
  - 클라우드 커널 advisory(RXSA)의 재빌드 원본인 빌드에 있는 메인라인 Rocky Linux 커널을 더 이상 그
    advisory로 보고하지 않습니다.
  - advisory가 같은 range의 첫 닫힘 뒤에서 last affected로 이름 댄 버전을 보고합니다. 지금까지는 영향을
    받지 않는다고 판정했습니다(PyPI 레코드 16건의 버전 36개).

  `--fail-on`으로 게이트를 거는 파이프라인은 이 패키지들 때문에 새로 실패하거나 더 이상 실패하지 않을 수
  있습니다. JSON 스키마는 바뀌지 않습니다.

- **배포판의 공지를 지목한 면제는 그 공지와 관련될 뿐인 CVE finding을 더 이상 억제하지 않으며, VEX
  문장은 추가된 세 가지 방식에서도 자기가 지목한 이미지로 한정됩니다. 바뀐 플래그 없이 finding이 다시
  나타날 수 있습니다.** 각각은 Fixed에서 설명합니다(D172와 D121 개정).
  - 배포판의 공지를 지목한 무시 규칙이나 VEX 문장은 레코드가 그 공지를 `related`에 나열한 모든
    finding을, 어느 패키지에서든 억제했습니다. 게시된 데이터에서 그런 공지는 Ubuntu 레코드에 있는
    USN입니다. 이제 자기 레코드가 그 공지이거나 그 공지를 자기 것으로 지목한 finding만 억제합니다.
    아직 보고되는 finding을 면제했을 규칙이나 문장은, 다른 것을 아무것도 면제하지 않았다면 stderr에
    그렇게 말합니다. 어떤 CVE의 finding을 면제하려면 그 CVE를 지목하십시오.
  - `@id`가 이미지인 패키지에 대한 VEX 문장, `variant`를 밝힌 문장, 이미지 product가 `hashes`를 지닌
    문장은 이제 그 이미지에만 적용됩니다. 패키지 purl 옆에서 `@id`는 이미지 purl이거나, 전송 표기를 붙여
    적었거나, `@sha256:`으로 고정됐을 때 이미지로 읽습니다. 태그가 붙은 이름은 거기서 여전히 이미지로
    읽지 않으며, `name@sha256:<hex>`는 작성자가 무엇을 뜻했든 이미지로 읽습니다.

  그런 면제 때문에 통과하던 파이프라인은 그 finding을 다시 보고합니다.

- **Debian이 판단하지 않은 CVE는 `undetermined`로 보고되며 더 이상 `--fail-on <band>`를 건드리지
  않습니다(D188). JSON `schemaVersion` 34이며, 네 개의 `fixState` 단어로 분기하는 소비자에게는 깨지는
  변경입니다.** Debian의 추적기는 패키지가 영향을 받는지 확정하지 못했을 때 패키지와 CVE를
  `undetermined`로 표시합니다. OSV는 이것을 "영향을 받음, 수정 없음"과 똑같이 내보내므로 이런 CVE가
  영향을 받는 것으로 보고되고 게이트에 걸렸습니다. 모든 Debian 12 이미지의 `pam` CVE-2025-8941이
  그랬고, Debian 12, 13, 14에 걸쳐 범위가 408개입니다. 이제 `db build`가 추적기를 읽어 그 상태를
  유지합니다.
  - finding은 여전히 모든 렌더러에서 보고되며, `fixState`는 `undetermined`, 수정 열은
    `undetermined`이고 각주가 붙습니다. `summary.undetermined`가 그 개수를 셉니다.
  - `--fail-on <band>`는 패키지에 대해 매칭된 모든 레코드가 undetermined일 때 이것들을 넘어가며
    stderr에 그렇게 말합니다. 패키지가 영향을 받는다고 말하는 레코드가 함께 있으면 그 finding은 영향을
    받는 것입니다. `--fail-on-unfixable`, `--fail-on-unknown`, `--fail-on-kev`, `--fail-on-epss`는
    그대로입니다.
  - `--fail-on high`를 쓰는 파이프라인은 그 등급의 유일한 finding이 이런 것이었던 곳에서 더 이상
    실패하지 않습니다. 계속 실패시키려면 `--fail-on-unfixable`을 더하십시오.
  - `db build`는 Debian을 가져올 때 문서 하나(약 100 MB, 15초)를 더 가져오며, 가져오지 못하면
    실패합니다. `DEBIAN_TRACKER_ENABLE=0`이면 그것 없이 빌드합니다. 스캔은 아무것도 가져오지 않습니다.
  - 배포된 바이너리도 이렇게 만든 데이터베이스를 읽으며 전과 똑같이 동작합니다. 이런 것들을
    `unknown`으로 보고하고, 표에서는 `none`이며, `--fail-on`이 셉니다.
  - SARIF에서 결과는 수준을 유지하며, `--explain`은 그 상태를 말하는 등급에 표시를 붙입니다.

- **상한은 밝히고 패치된 버전은 밝히지 않은 GitHub advisory가 더 이상 그 경계를 지난 버전과 매칭되지
  않습니다(D13 개정). 바뀐 플래그 없이 finding이 사라지거나 바뀌며, 이 버전으로 빌드한 데이터베이스가
  필요합니다.** nuxt 4.7.1, xlsx 0.20.3, Keycloak 26.7.3, Undertow 2.4.3.Final, Mautic 7.2.0이 그보다
  아래에서 끝나는 advisory에 대해 수정 없음으로 보고되었습니다. Go, Maven, npm, NuGet, Packagist, PyPI,
  crates.io 데이터의 항목 255개를 다르게 읽습니다.
  - 경계를 지난 버전은 더 이상 그 advisory로 보고하지 않습니다. Go 모듈이라면 끝을 밝히지 않는 Go 취약점
    데이터베이스 자신의 레코드가 여전히 보고하는 경우가 많으며, 그때 finding에는 GitHub의 등급이 없습니다.
    그런 advisory와 모듈의 쌍 가운데 14개는 발행된 데이터베이스에 NVD 등급도 없어 등급 없음이 됩니다.
    `--fail-on <band>`는 더 이상 거기에 걸리지 않고 `--fail-on-unknown`이 걸립니다.
  - 수정이 있는 이후 라인의 버전에는 그 수정을 알려 줍니다(mautic/core 6.0.0: 6.0.9에서 수정). 전에는
    수정이 없다고 했습니다.
  - 경계보다 아래인 버전은 전과 같이 보고하며, 이 버전의 스캐너에서는 이 advisory가 대표하는 finding의
    이유가 경계를 이름 댑니다.

- **UPX로 패킹된 실행 파일을 담은 이미지는 다 읽지 못한 것으로 보고합니다.** 패킹된 실행 파일은 무엇으로
  빌드했는지를 감추며, Go 바이너리가 아닌 파일로 여겨 지나쳤습니다. 이제 `unread[]`에 나열되고
  `inventoryScope`의 Go 레코드는 `partial`이며, `--fail-on-incomplete`는 그런 이미지에서 exit 0이던 것이
  exit 2가 됩니다. Go로 작성하지 않은 패킹된 프로그램도 마찬가지입니다. 둘을 구별할 수 없기 때문입니다.
  bin 디렉터리 밖에서 OS 패키지가 소유한 패킹된 실행 파일은 OS 인벤토리에 맡기며, 이 검사가 탐지하지 못하는
  경우는 D180에 적혀 있습니다.
  그런 파일이 없는 이미지는 아무것도 바뀌지 않으며, JSON 스키마도 바뀌지 않습니다(D180 개정).

- **Bitnami Java 이미지: 설치된 release에 대한 잘못된 finding이 사라지고, Java 8을 보고하며, 현재
  이미지에서 검사 몇 개가 불완전합니다(D99 개정). 바뀐 플래그 없이 finding과 종료 코드가 바뀝니다.**
  - `java`, `jre`, `java-min` 컴포넌트를 자기 자신인 release에서 수정된 레코드로 더 이상 보고하지
    않습니다. `jre 21.0.8-12-0`은 finding 4개를 잃고, `jre 21.0.13-1115-0`은 갖고 있던 47개를 모두
    잃습니다(38개는 수정된 것으로 판정하고, 9개는 아래에 적은 대로 비교하지 않은 것으로 셉니다).
  - Java 8 컴포넌트(`1.8.432-7-1`)를 판정합니다. 2026-12-24의 피드에 대해 finding이 127개 늘어납니다.
    지금까지는 finding이 2개였습니다.
  - 레코드의 창이 열리는 바로 그 release의 빌드는 그 창 안에 있습니다. 지금까지는 창보다 아래로 정렬되어
    놓쳤습니다. `java 22.0.0-11-0`이라면 finding 102개를 얻습니다.
  - 레코드가 수정을 `21.0.13-1`로 적고 컴포넌트가 `21.0.13-1115-0`이면, 둘은 순서가 정해지지 않으며 그
    레코드를 비교하지 않은 것으로 셉니다. Bitnami의 현재 Tomcat, Jenkins, Keycloak 이미지가 설치하는
    `jre 21.0.13-1115-0` 위의 이미지를 스캔하면 그런 검사가 9개 있습니다(Cassandra와 ZooKeeper 이미지에
    있는 `jre 11.0.33-1115-0`에는 5개). 그 이미지에서 `--fail-on-incomplete`는 exit 2이고,
    `--fail-on-incomplete=target`은 그렇지 않습니다.

- **이미지 스캔이 Java 아카이브 안의 Maven 패키지를 읽습니다(D193). Java 이미지는 finding과 평가하지 않은
  개수가 늘며, `--fail-on`이 새로 exit 1이, `--fail-on-incomplete`가 2가 될 수 있습니다. JSON
  `schemaVersion` 37.** 지금까지 이미지의 jar는 세기만 하고 읽지 않았습니다.
  - 이미지 안의 모든 `.jar`, `.war`, `.ear`(와 Java 아카이브가 쓰이는 다른 이름)를, 중첩된 아카이브까지
    포함해, jar 자체를 스캔할 때와 같이 `pom.properties`로 읽습니다. `keycloak:24.0.2`에서는 없던 Maven
    finding이 228개(critical 6개, high 93개) 생깁니다.
  - `pom.properties`가 없는 아카이브는 `dir:` 스캔에서처럼 평가하지 않은 것으로 셉니다. keycloak의 381개
    중 38개입니다. 이런 이미지에서 `--fail-on-incomplete`와 `=target`은 exit 2입니다. 파일 이름에서
    신원을 추측하지 않습니다. JSON 보고서의 `unidentifiedArchives[]`가 각각을 이유와 함께 이름
    붙입니다(D196, 아래).
  - Java 이미지를 스캔하며 `--fail-on-incomplete`를 거는 파이프라인이 새로 exit 2가 될 수 있습니다. exit 2는
    아무것도 찾지 못했다는 뜻이 아닙니다. 보고서에는 모든 finding이 그대로 있으므로, 실패했을 때도 JSON을
    보관하세요.
  - 앞에서 뒤로 읽을 수 없는 아카이브(앞에 실행 스크립트가 붙은 것, 손상된 것)는 `unread[]`에 오릅니다.
  - `inventoryScope.applicationScope[]`: Maven 레코드는 `read`, `none`, `partial`이고, `archives`는 전과 같이
    이미지에 있는 Java 아카이브 전부를 세며, `unidentified`가 새로 생겼습니다.
  - 중앙 디렉터리와 항목이 서로 어긋나는 아카이브(이름, 크기, 체크섬, 또는 디렉터리의 위치)는 `unread[]`에
    오르며, 추측으로 읽지 않습니다.
  - 아카이브는 레이어 스트림에서 읽고 붙들지 않으므로, 그 크기는 스캔의 한도에 물리지 않습니다.
- **epoch를 잃었던 Rocky Linux, Fedora, Arch의 수정을 epoch와 함께 읽습니다(D71, D75, D97 개정). 바뀐
  플래그 없이 finding이 나타나며, 이 버전으로 빌드한 데이터베이스가 필요합니다.** 수정보다 아래인 Rocky
  Linux의 `bind`나 `dhcp`는 아무것도 보고하지 않았습니다. 빌드의 epoch는 32나 12인데 수정이 epoch 2로
  저장되었기 때문입니다. `qemu-kvm`, `libpcap`, `tcpdump`, `aspell`도, Fedora 업데이트 스물일곱 개(nginx,
  ImageMagick, Rails gem들 등)도, Arch 수정 여섯 개(go, rust, lib32-openssl, samba)도 같았습니다. 그런
  패키지에서 통과하던 파이프라인이 실패할 수 있습니다.

- **Red Hat과 SUSE 자신의 심각도 단어가 이제 등급에 반영됩니다(D189). finding의 등급이 오를 수 있고,
  등급이 없던 SUSE finding이 등급에 이를 수 있으며, 바뀐 플래그는 없습니다.** Red Hat의 단어(Critical,
  Important, Moderate, Low)는 문서에 CVSS 벡터도 있는 곳에서 버려졌고, SUSE의 단어는 읽은 적이
  없었습니다. 이제 벤더의 등급은 그 단어와 벡터 중 높은 쪽이며, Oracle은 이미 그랬습니다. Red Hat의 단어는 Red Hat이
  밝히는 대로 제품별로 적용됩니다: 한 문서에서 firefox는 Critical, thunderbird는 Important이면 그대로 둡니다.
  Red Hat이 Critical로 매긴 `ca-certificates` CVE-2026-114406은 medium에서 critical이 되고, 비교한 이미지
  19개에서 finding 19개가 오르며 내려가는 것은 없습니다. JSON 보고서는 바뀌지 않습니다. 변경은
  데이터베이스와 함께 오며, 이것으로 만든 데이터베이스를 `assay db update`가 설치한 뒤에 적용됩니다.

- **Oracle Linux와 Photon OS: 빌드를 자기 빌드 라인의 수정으로 판정합니다(D144와 D96 개정). 바뀐 플래그
  없이 finding이 사라지며, 이 버전으로 빌드한 데이터베이스가 필요합니다.** Oracle Linux의 AppStream qemu,
  libvirt, edk2 패키지는 KVM 스택에만 필요했던 errata로 보고되었고, Photon 5 패키지는 다른 하위 릴리스
  빌드의 수정으로 보고되었습니다. 현재 Oracle 9 패키지에서 finding 15개, Oracle 7의 qemu에서 25개,
  `photon:5.0-20260214`에서 39개입니다. 이것들이 사라졌습니다. Photon에서는 어떤 빌드가 깨끗하다고 읽히는데
  같은 패키지의 더 새로운 빌드는 `undetermined`로 보고되는 경우가 있습니다. 한계는 두 결정에 있습니다.

- **Canonical이 Ubuntu Pro에 대해서만 기록하는 CVE를 메인라인 Ubuntu 패키지에 보고합니다(D53 개정). 바뀐
  플래그 없이 finding이 나타나며, 그중 다수는 표준 지원이 끝난 릴리스의 것입니다. 이 버전으로 빌드한
  데이터베이스가 필요합니다.** 그런 CVE는 Pro 계보에만 기록되며, 거기에 수정이 있기도 하고 없기도 합니다.
  메인라인 패키지는 깨끗하다고 나왔습니다. 20.04의
  `libssl1.1`은 finding이 0개에서 37개로, `ubuntu:20.04`는 10개에서 285개로 늘고, 20.04에서
  `linux-libc-dev`가 든 이미지는 커널 소스에 대한 행이 수천 개 늘어납니다(kavita 0.8.0: 1,204개에서
  8,581개). 새 finding은 수정 버전을 밝히지 않고 Canonical의 상태(`wont-fix`, `not-fixed`, `unknown`)를
  담으므로, `--fail-on <band>`와 `--fail-on-unfixable`이 파이프라인을 실패로 바꿀 수 있습니다. 표식(`+esmN`)을
  단 ESM 빌드는 전과 같이 평가하지 않습니다. 메인라인 빌드처럼 버전이 매겨진 것(ESM 커널이나 openjdk)은 전과
  같이 메인라인 빌드로 판정하며, 이제 Ubuntu Pro에도 수정이 없는 CVE로 보고됩니다.

### Added

- **발행된 데이터베이스가 이전 빌드에서 붙들고 있는 키를 밝힙니다(D110 개정).** provider의 피드를 찾지 못하는 동안
  `status.json`이 붙든 키마다 그 데이터가 마지막으로 최신이던 날짜를 이름 대고(`published.held`, `status.json`
  `schemaVersion` 2, 추가적 변경), 아티팩트는 `dev.assay.held`를 지닙니다. 키를 붙들고 있는 동안 이 저장소의 고정 이슈가
  열려 있으며, 데이터의 나이가 7일, 14일, 30일일 때마다 할 일을 요청합니다.
- **보고서가 `pom.properties`가 어느 크기 한도를 넘었는지 밝힙니다(D196 개정). JSON `schemaVersion` 45이며 이
  필드는 추가적 변경입니다.** `pom-properties-unreadable`이 손상이 아니라 한도를 뜻하는 곳에서
  `unidentifiedArchives[].detail`이 그 한도를 이름 댑니다. 표와 SARIF도 출력합니다.
- **`db build`가 Fedora와 Arch 수정의 epoch를 그 배포판의 빌드 기록에 견줍니다(D75와 D97 개정).**
  `koji.fedoraproject.org`와 `archive.archlinux.org`에 묻고, 둘 다 기본으로 켜져 있으며,
  `FEDORA_KOJI_ENABLE=0`과 `ARCH_ARCHIVE_ENABLE=0`이 끕니다. 답하지 않는 출처의 비용은 빌드 로그 한 줄이고 빌드를
  실패시키지 않습니다. 스캔은 둘 중 어디에도 묻지 않습니다.
- **표와 `--explain`이 Ubuntu Pro에만 게시된 수정은 이름 대지 않는다고 밝힙니다(D53 개정).** Ubuntu 패키지의
  `none`과 `won't fix`는 Ubuntu Pro가 없는 릴리스에 대한 말입니다. 패키지를 지우기 전에 그 CVE를 찾아보세요.

- **보고서는 식별하지 못한 아카이브 항목의 중첩 단계를 하나씩 밝힙니다(D201). JSON
  `schemaVersion` 41, 추가적 변경.** `unidentifiedArchives[].entryPath`는 항목을 중첩 단계마다 요소
  하나로 담으며, 각 요소는 그 단계의 아카이브가 적은 항목 이름입니다. `entry`가 있을 때에만 있습니다.
  `entry`는 단계를 `!`로 이어 붙이는데 항목 이름에도 이 문자가 들어갈 수 있어서, `a.jar!b.jar`라는
  이름의 항목과 중첩된 `a.jar` 안의 `b.jar`가 둘 다 `a.jar!b.jar`로 읽혔습니다. `entry`는 바뀌지 않습니다.
  패키지 위치는 스키마 42까지 같은 모호함을 지녔습니다(아래 Fixed).
- **finding은 보여 주는 수정이 해소한다고 알려지지 않았을 때 그렇게 말합니다(D197). JSON
  `schemaVersion` 40, 추가적 변경.** 안내되는 수정은 이제 취약점의 모든 레코드에 대해, 설치된 버전을 판정한
  범위 판정으로 검사됩니다. 다른 레코드나 같은 레코드의 다른 범위가 보여 준 버전을 여전히 보고하면 finding은 `fixUnverified: true`를
  담고, `--explain`과 SARIF가 그렇게 말하며, 표는 개수와 함께 한 줄을 찍습니다. `advisedFix`는, 레코드들이
  하나를 밝힐 때, 모든 레코드가 해소되는 가장 낮은 버전을 이름 붙입니다. `github.com/fleetdm/fleet/v4`
  v4.75.0과 CVE-2026-23517에서는 4.78.3이며, 행은 그 사전 릴리스 버전을 보였고 다시 스캔하면 여전히
  보고되었습니다. 밴드, 개수, 종료 코드는 바뀌지 않습니다.
- **보고서는 식별하지 못한 Java 아카이브를 하나씩, 이유와 함께 이름 붙입니다(D196). JSON
  `schemaVersion` 39, 추가적 변경.** `unidentifiedArchives[]`는 읽었으나 Maven 패키지로 이름 붙이지
  못한 아카이브, 중첩 아카이브, `pom.properties`마다 레코드 하나를 담습니다: `path`, `entry`(아카이브
  자신이 아닐 때 그 안의 단위), `reason`, 이미지라면 `layerDigest`. 여섯 가지 이유는
  `docs/compatibility.md`에 나열되어 있습니다. 이것들은 이미 `summary.notEvaluated`에 세어져
  있었으며, 목록은 개수를 더하지 않고 종료 코드를 바꾸지 않습니다. 이미지, 디렉터리, jar 하나가 같은 방식으로
  자신의 것을 보고합니다. 표는 최대 열 개를 찍고, SARIF가 같은 줄을 담습니다.
- **`scan --list-all-pkgs`: JSON 보고서가 스캔이 카탈로그한 모든 패키지를 나열할 수 있습니다(D194). JSON
  `schemaVersion` 38, 추가적 변경.** `--output json`에서 보고서에 `packages[]`가 생깁니다. 스캔이 매처에
  넘긴 패키지를 finding이 있든 없든 모두, 버전, purl, source, 위치와 함께 담습니다(매처가 비교하지 못한 패키지도 나열하며, `skipped[]`에도 있습니다). 기본은 꺼져
  있습니다(패키지당 약 0.5 KB이고 대상의 파일 이름이 드러납니다). 표나 SARIF와는 거부됩니다. 카탈로그하지
  못한 컴포넌트는 나열하지 않으며, 전과 같이 `summary`에서 셉니다.
- **레이팅은 누구의 점수를 보여 주는지 말합니다(D192). band, 카운트, 종료 코드는 바뀌지 않습니다.**
  보고서가 잘못 귀속한 세 가지를 바로잡습니다.
  - 다른 이의 벡터를 지닌 배포판 레코드는 그렇다고 말합니다. Ubuntu는 severity 항목마다 라벨을 붙입니다
    (`NVD`, `CNA`, 자체 priority는 `SELF`). 그 라벨이 버려져서 NVD의 9.8이 Ubuntu 자신의 "low" 옆에
    "UBUNTU critical (9.8)"로 보였습니다. 라벨은 이제 `ratings[].assessments[]`와 `--explain`, SARIF의
    레이팅 아래에 있습니다.
  - 벤더의 단어를 대신하는 점수는 그렇다고 말합니다. `ratings[].vendorWord`와 `--explain`의 설명입니다.
    "REDHAT critical (9.0)"은 Red Hat이 게시한 숫자가 아니라 band의 숫자였습니다.
  - scorer가 기록되기 전에 저장된 NVD 레이팅은 `--explain`과 SARIF에서 "scorer not recorded"라고
    말합니다. 전에는 NIST 자신의 것으로 읽혔습니다.
  JSON `schemaVersion` 36, 추가적 변경입니다. 이 가운데 첫째는 데이터베이스와 함께 옵니다.
- **이미지 스캔은 OS 패키지가 설치하지 않은 언어 런타임의 이름을 댑니다(D191). finding, 카운트,
  종료 코드는 바뀌지 않습니다.** 공식 `node`, `php`, `python` 이미지는 인터프리터를 소스에서
  `/usr/local`로 빌드합니다. 어떤 패키지 데이터베이스에도 없고, 지금까지 보고서의 어디에도 그것이 있다는
  말이 없었습니다. 스캔은 이제 어떤 OS 패키지도 소유하지 않은 Node.js, PHP, Python 실행 파일을 파일이
  밝히는 버전과 함께 stderr, 표, SARIF, `inventoryScope.unpackagedRuntimes[]`에 나열합니다.
  `verdaccio:5.30.3`은 Node.js 20.12.1을 보여 줍니다. 어떤 advisory와도 비교하지 않으며, 목록은 알아본
  것이지 이미지의 모든 런타임이 아닙니다. JSON `schemaVersion` 35, 추가적 변경입니다.
- **OSV의 Alpine 피드에 없는 Alpine 수정(D190). 플래그를 바꾸지 않아도 Alpine 스캔에 finding이 늘 수
  있습니다.** OSV는 Alpine의 보안 데이터베이스를 변환하며, CVE가 아직 NVD에 없을 때, 행의 두 번째 CVE일 때,
  행의 버전이 OSV의 패턴에 맞지 않을 때 수정을 버립니다. `db build`는 이제 피드 옆에서 Alpine의 secdb를 읽고
  빠진 것을 더합니다. 측정한 날 레코드 189개에 수정 쌍 631개이며, 그 가운데 195개가 Alpine 3.25에 있고
  `libpng` CVE-2026-46675도 그중 하나입니다. 이것들은 `ALPINE-SECDB-<CVE>` 아래 저장되고 처음에는 대부분
  등급이 없어서 `--fail-on-unknown`을 걸고 `--fail-on <band>`는 걸지 않습니다.
  `ALPINE_SECDB_ENABLE=0`이면 그것 없이 빌드합니다. 변경은 데이터베이스와 함께 옵니다.
- **이미지 스캔이 이미지에 설치된 Ruby gem, Composer 패키지, NuGet 패키지를 읽습니다(D187). 플래그를
  바꾸지 않아도 finding, 심각도 게이트, 불완전 검사 수가 달라질 수 있습니다.** 지금까지 셋 중 어느 것도
  이미지 안에서 읽지 않았고, 범위 노트도 그렇게 말하지 않았습니다. 측정 결과: `fluent/fluentd:v1.16.5-1.0`은
  gem 31개와 finding 26건(critical 2, high 19), `phpmyadmin:5.2.1-fpm-alpine`은 Composer 패키지 56개와
  finding 27건(critical 6, high 10), `kareadita/kavita:0.8.0`은 NuGet 패키지 85개와 finding 73건(critical 6,
  high 48)이 늘어납니다. 읽는 것:
  - gem: `specifications` 디렉터리 또는 그 `default` 하위 디렉터리의 `<name>-<version>.gemspec`마다이며,
    이름과 버전은 RubyGems가 생성하는 리터럴이어야 합니다. 다른 방식으로 쓰인 버전은 평가하지 않은
    것으로 셉니다.
  - Composer: 어떤 vendor 디렉터리든 `composer/installed.json`이며, Composer의 두 형태를 모두
    읽습니다. 이미지 안의 `composer.lock`은 읽지 않습니다. 프로덕션 설치가 뺀 개발 패키지까지
    나열하기 때문입니다.
  - NuGet: 모든 `<app>.deps.json`. 패키지는 애플리케이션이 그것으로 실행될 때 남기고, 컴파일 시점
    참조는 남기지 않습니다. 자체 포함 애플리케이션의 런타임 팩은 번들된 .NET 런타임 자체인
    `Microsoft.NETCore.App.Runtime.<rid>`로 보고합니다.
  - OS 패키지가 설치한 gem specification이나 `installed.json`은 OS 인벤토리에 맡기고 `osOwned`로
    셉니다. npm과 Python의 경우와 같습니다. `deps.json`은 누가 소유하든 읽으며, 패키지가 소유자를
    이름으로 말합니다. 패키지 관리자가 설치하는 .NET은 흔히 Microsoft 자신의 패키지이고, 어떤 배포판
    권고도 그것을 다루지 않기 때문입니다.
  JSON `schemaVersion` 33, 추가: `inventoryScope.applicationScope`에 `RubyGems`, `Packagist`, `NuGet`
  레코드와 항상 `not-read`인 `crates.io` 레코드가 늘고(Rust crate는 읽지 않습니다), 이미지 스캔의
  finding이 이 세 생태계를 지닐 수 있습니다.

### Changed

- **미정(undetermined) finding은 배포판이 아직 판단 중이라고 말하지 않고, 정해지지 않은 것이
  무엇인지 말합니다.** 표의 각주, `--explain`, stderr 안내, SARIF가 "the distribution has not
  determined whether the package is affected"라고 했는데, 이는 Debian의 경우에만 맞습니다. 릴리스
  라인을 데이터로 알 수 없는 Photon·Oracle 빌드에 대해 벤더가 그런 말을 한 적은 없습니다. 이제
  "whether the package is affected has not been determined"라고 하고, 그런 finding의
  `evidence.reason`은 그 경계를 더 이상 "the range the advisory states as affected"라고 부르지
  않습니다. 판정과 exit code는 바뀌지 않습니다.
- **표가 수정이 없는 Ubuntu finding을 소스 패키지와 fix state마다 한 줄로 출력합니다(D53 개정). 바뀌는 것은 표뿐입니다.**
  한 줄에 건수, 가장 높은 심각도, 가장 심한 advisory 열 개를 싣습니다. kavita 0.8.0의 그런 finding 7,358개가 50줄이
  됩니다. `--fail-on` 옵션이 세는 finding, 수정이 있는 finding, 등급이 없는 finding은 자기 행을 유지합니다. 표에서
  패키지나 CVE를 찾는 스크립트는 이제 놓칠 수 있습니다. 전과 같이 모든 finding을 나열하는 `--output json`을 읽으세요.
- **스캔이 대상보다 먼저 `--vex` 문서를 읽습니다.** 파싱되지 않는 문서는 여전히 같은 메시지와 함께 exit 2로 스캔을 끝내며, 이제
  이미지를 받기 전입니다. jar는 SHA-256과 그 문서들이 밝히는 알고리즘으로 해시합니다.
- 스캐너 차등 검사의 증가 줄, 곧 `maxFindings`를 넘은 finding 총량이 워크플로 실행 페이지의 경고가 되고 그 요약에
  나열됩니다(D177 개정). 여전히 어떤 실행도 실패시키지 않습니다.

- **`db build --seed`가 Photon OS 피드를 찾지 못할 때 발행된 데이터를 유지할 수 있습니다
  (`PHOTON_HOLD_MISSING=1`, D110 개정). 기본은 꺼짐이고 야간 발행에서 켭니다.** Broadcom이
  2026-12-23에 Photon CVE 메타데이터 폴더를 없앴고 야간 발행이 다섯 밤 실패해 어떤 배포판의
  데이터도 갱신되지 않았습니다. 스위치를 켜면 모든 Photon 파일이 세 번의 요청 모두에
  `404 Not Found`로 답한 빌드는 더 이상 실패하지 않습니다. seed의 Photon OS 키를 넘겨받아 동결로
  표시하고, Photon 이미지 스캔은 다른 동결 키와 마찬가지로 언제부터인지 알립니다. 그 밖의 경우는
  여전히 빌드를 실패시킵니다. 한 파일은 없고 다른 파일은 답하는 경우도 그렇습니다. 피드는 빌드마다
  다시 묻습니다. 키를 붙든 동안 Photon이 내는 수정과 철회는
  데이터베이스에 없습니다.
- **읽을 것이 없는 이미지는 그 사실을 온전히 말합니다.** exit 2 거부 메시지는 패키지
  데이터베이스가 없다는 것만 말했습니다. 이미지 스캔이 그것만 읽던 때의 문장입니다. 이제는 이미지
  스캔이 읽는 애플리케이션 패키지도 하나도 찾지 못했다는 것과 대신 무엇을 스캔할지를 함께
  말합니다. exit code는 바뀌지 않습니다.
- **레지스트리 이미지가 4분의 1의 시간에 스캔됩니다(D186). 보고서는 바뀌지 않습니다.** 스캔은 모든
  레이어를 다섯 번 또는 여섯 번 훑으면서 매번 레이어를 다시 내려받았습니다. 레이어 14개짜리
  이미지에서 블롭 요청이 84건이었습니다. 이제 레이어는 한 번 내려받아 스캔의 나머지 동안 압축된
  채로 임시 파일에 둡니다. 측정 결과는 distroless base-debian12 68.7초에서 14.3초, verdaccio 58.2초에서
  17.1초, phpmyadmin 79.5초에서 19.5초이며 JSON은 바이트 단위로 같습니다. 스캔은 임시 디렉터리에
  최대 이미지의 압축 크기만큼, 많아야 2 GiB를 씁니다. 파일은 이름으로 열 수 없고 스캔이 끝나거나
  강제로 종료되면 사라집니다. 공간이 없거나 임시 디렉터리가 없으면 스캔은 이전처럼 돕니다.
  `oci-dir:`와 `docker-archive:` 스캔은 바뀌지 않습니다.
- **이미지 스캔이 이미지 어디에 있든 npm과 Python 패키지를 읽습니다(D180). 플래그를 바꾸지 않아도
  finding, 심각도 게이트, 불완전 검사 수가 달라질 수 있습니다.** 지금까지 이미지 경로는 정해진
  위치에서만 애플리케이션 패키지를 읽었습니다. 전역 `node_modules` 루트 세 곳과 표준 Python site
  디렉터리입니다. `ghost:5`에서는 이것이 도구만 읽고 애플리케이션은 전혀 읽지 못했습니다(Trivy
  0.74.0과 Grype 0.116.1이 둘 다 527건을 보고하는데 npm finding 행은 118건). `apache/airflow:3.4.0`에서는
  가상 환경에 있는 의존성 444개를 포함해 Python 패키지를 하나도 읽지 못했습니다. 이제 둘 다
  맞습니다. ghost는 527행, airflow는 PyPI 53행으로 Grype의 52행, Trivy의 60행과 비슷합니다. 읽는
  대상은 다음과 같습니다.
  - npm: 어떤 `node_modules` 아래든 깊이와 관계없이 모든 패키지 루트, 그리고 모든 `node_modules`
    밖에 있으면서 이름과 버전을 모두 가진 `package.json`(애플리케이션 자체이며, ghost에서는 이
    파일이 CVE 28건을 가졌고 그중 2건이 critical이었습니다). 패키지 루트가 아닌 곳의 패키지 안에
    있는 `package.json`은 읽지 않습니다.
  - Python: 어떤 `python3*/site-packages`나 `dist-packages` 안이나 그 아래에 있는
    `*.dist-info/METADATA`, `*.egg-info/PKG-INFO`, 단일 파일 `*.egg-info`. 가상 환경과 패키지가
    번들로 담은 사본도 포함합니다. Python 2는 여전히 읽지 않습니다.
  - 매니페스트 자신의 이름이 tar 하드링크인 경우(pnpm의 store, uv의 cache)도 읽습니다. 심볼릭
    링크는 이전과 같이 전역 `node_modules` 루트 세 곳 아래에서만 따라갑니다.
  - 그 루트 밖에서 OS 패키지가 설치한 매니페스트는 OS 인벤토리에 맡기고 개수를 셉니다. 루트
    아래에서는 npm 사본을 여전히 소유자와 함께 보고합니다(D162).

  읽지 않는 것은 다음과 같고, 모든 스캔이 그렇게 밝힙니다. Yarn Plug'n'Play 설치, 그리고 전역
  `node_modules` 루트 세 곳 밖에서 심볼릭 링크로만 닿는 패키지입니다. Java 아카이브는 D193(위)
  이후 읽습니다. 스캔 시간은 두 이미지 모두 1초 안에서 그대로입니다. 로컬 레이아웃에서 `ghost:5`는
  16초, `apache/airflow:3.4.0`은 46초(이전 45초)입니다.
- **이미지 스캔이 이미지 어디에 있든 Go 바이너리를 읽습니다(D180, 2단계).** 지금까지는 bin
  디렉터리 일곱 곳 바로 아래만 읽어서, `/app/server`, `/kube-state-metrics`,
  `/usr/share/grafana/bin/grafana`에 있는 애플리케이션은 Go 범위가 `none`이었습니다. 애플리케이션
  이미지 다섯 개의 Go finding 행 수는 kube-state-metrics 0 → 39, grafana 0 → 22,
  hashicorp/vault 0 → 8, cockroach 0 → 1, argocd 38 → 38입니다. 이제 바이너리의 빌드 정보는
  레이어가 스트리밍되는 동안 읽고 파일을 통째로 들고 있지 않으므로, 스캔 시간과 메모리는 그대로이며
  파일당 한도 512 MiB를 넘는 바이너리도 읽습니다. vault의 `/bin/vault`는 527 MiB이고, 아무 말
  없이 건너뛰어지고 있었습니다. bin 디렉터리 밖에서 OS 패키지가 설치한 바이너리는 OS 인벤토리에
  맡기고 개수를 셉니다. 그 밖에서 Go 1.18 이전에 빌드한 바이너리는 이 방식으로 읽을 수 없어
  `unread[]`에 나열하며, `--fail-on-incomplete`가 이를 봅니다. 실행 비트가 없는 Go 바이너리는
  읽지 않습니다. 버전이 없는 모듈(워크스페이스 모듈, `(devel)`)은 bin 디렉터리에서 이미 그랬듯
  세어지는 건너뜀이므로, 그런 모듈이 있는 바이너리를 가진 이미지에서는 `--fail-on-incomplete`가
  2로 바뀔 수 있습니다(grafana 38건, vault 7건).
- JSON 보고서 `schemaVersion` 29(추가이며, 두 레코드에서 필드 하나가 빠집니다):
  `inventoryScope.applicationScope[]` 레코드에 `reach`(`image` 또는 `roots`), `osOwned`(npm,
  PyPI, Go), `archives`(Maven), `unreadable`(npm, Yarn Plug'n'Play 로더)가 생겼습니다. npm
  레코드의 `roots`는 이제 패키지를 읽는 곳이 아니라 심볼릭 링크를 따라가는 곳을 뜻하고, PyPI와
  Go 레코드에는 `roots`가 더 이상 없습니다. `docs/compatibility.md`를 보십시오.
- stderr의 범위 안내와 SARIF의 `assay/inventory-scope` 메시지를 새 범위에 맞게 고쳤고,
  `assay --help`도 함께 고쳤습니다.
- `cmd/scandiff`가 grype의 `python` 타입을 인벤토리 대상으로 세고, `minApplicationPackages`에서
  `PyPI` 하한을 받습니다.
- 스캐너 차등 비교가 이미지 스캔이 프로브하는 모든 생태계에 하한을 둡니다(D167 개정, R8):
  digest로 고정된 대상 넷이 합류하며, `fluentd`(RubyGems 15), `phpmyadmin`(Packagist 28),
  `mealie`(PyPI 67), `kavita`(NuGet 42)이고, `bitnami-legacy-pg`는 `Maven` 1을 얻습니다. 그
  전에는 PyPI, RubyGems, Packagist, NuGet, Maven 패키지를 전부 잃은 후보가 두 모드 모두
  통과했습니다. `scandiff`는 대상의 캡처가 지니지만 하한을 두지 않은 프로브 생태계를 가리키는
  `info:` 줄을 출력하며, 위반하지는 않습니다.
- 스캐너 차등의 회귀 하한을, 대상이 재는 값의 절반 아래로 떨어져 있던 곳에서 다시 잡았습니다
  (D145 개정). 16개 대상의 하한 30개를 각각 최근 야간 캡처 14회의 최저값의 85%로 두었습니다.
  `photon5`는 발견 162건에 `minFindings` 5, `hummingbird`는 190건에 2, `alpaquita`와
  `liberica21`은 132건과 164건에 1이어서, 한 대상의 매칭을 95% 잃은 후보 데이터베이스가 야간
  게이트를 통과했습니다. `scandiff`는 하한이 측정값의 절반 아래이면 두 모드 모두에서 `info:` 줄을
  출력합니다. 대상이 `lowFloors`에 이유를 적어 두었으면 출력하지 않습니다. 이 줄은 위반하지
  않습니다. `kavita`는 Ubuntu Pro 전용 항목이 들어온 뒤의 야간 게이트 세 번을 근거로 2026-12-31에
  다시 잡았습니다(`minAgree` 133에서 855, `minFindings` 1,090에서 7,346, `maxFindings` 2,566에서
  17,286).

- 테이블 출력: 열 순서가 `PACKAGE, VERSION, FIXED IN, ECOSYSTEM, ADVISORY, SEVERITY, ALIASES`가
  됐습니다. `FIXED IN`은 `ALIASES` 뒤의 마지막 열이었는데, `ALIASES`의 너비는 스캔에서 가장 긴
  별칭 목록이 정합니다. 별칭이 많은 finding 하나가 모든 행의 수정 버전을 오른쪽 멀리 밀어내,
  그 값이 답하는 설치 버전에서 떨어져 보였습니다. 이제 `ALIASES`가 마지막이라 그 너비가 다른
  열을 밀지 않습니다. 표를 열 위치로 읽는 스크립트는 맞춰 바꿔야 하고, JSON·SARIF 보고서는
  바뀌지 않았습니다. README 데모도 새 순서로 다시 생성했으며, v0.21.2는 이 순서로 출력하지
  않습니다.

### Fixed

- **Poetry 1.0.0~1.0.5의 빈 `poetry.lock`을 읽습니다(D200 개정). 모든 릴리스에 해당합니다.** 릴리스는 빈 `poetry.lock`을
  아예 읽지 않습니다(exit 2). 이 버전은 현재 Poetry의 빈 lock은 읽었지만 `lock-version`을 쓰지 않는 1.0.0~1.0.5의 것은 읽지
  않았습니다. 이제 `[metadata]`에 온전한 `content-hash`와 `python-versions`가 있고 파일 목록이 아무것도 가리키지 않으면
  읽습니다. 잘린 lock이나 파일 목록이 아직 패키지를 가리키는 lock은 읽지 않습니다.

- **`db build`가 실패한 Azure Linux 다운로드를 다시 시도합니다.** OVAL 파일마다 요청을 한 번만 보내서, 마지막 provider의 TLS
  handshake timeout 한 번이 1시간 28분 돌던 빌드를 끝냈습니다. 응답이 없거나, 429나 5xx이거나, 전송 계층이 본문이 잘렸다고
  알리면 30초, 2분을 쉬며 세 번까지 시도합니다. 404는 전과 같이 바로 실패합니다.

- **`--explain`이 undetermined 상태를 표, SARIF, stderr와 같은 말로 씁니다.** 배포판이 "말하지 않았다"고 하던 것을 "패키지가
  영향을 받는지 정해지지 않았다"로 씁니다.

- **이미지 rpm 데이터베이스의 한 사본에만 있는 패키지를 말없이 잃지 않습니다(D170 개정). 모든 릴리스에 해당합니다.** 본체 파일이 같은 두
  rpm 데이터베이스를 하나로 보았는데, 둘째 것의 write-ahead log에는 첫째에 없는 패키지가 있었습니다. 이제 둘째 것을 읽지 않음으로
  나열하며, `--fail-on-incomplete`는 거기서 exit 2로 끝납니다. 그리고 빈 데이터베이스가 읽을 수 없는 것보다 앞에 있으면, 없다고 하던
  오류가 이제 그것을 읽지 못한 이유를 말합니다.

- **모순된 rpm이 더 이상 다른 패키지에 epoch를 빌려주지 않습니다(D153 개정).** openssl을 epoch 둘로 나열한 SBOM에서
  openssl-libs가 그 첫 번째를 받아 finding 12개가 1개가 됐습니다.

- **버전과 탭으로 나뉜 dpkg 소스를 읽습니다(D8 개정). 모든 릴리스에 해당합니다.** 탭과 버전이 소스의 이름에 들어가, finding 7개인
  패키지가 하나도 없는 것이 됐습니다.

- **한 아키텍처에 대해 철회된 레코드를 그 아키텍처에 대해 다시 읽지 않습니다(D184 개정). 해당하는 릴리스는 없습니다. 이것이 바로잡는 규칙(아래
  Fixed)은 v0.21.2 이후에 새로 생겼습니다. 이 버전으로 빌드한 데이터베이스가 필요합니다.** 다른 아키텍처에 대해 남아 있는
  Chainguard나 Wolfi 레코드를 그 자리에서 읽었습니다.

- **secdb에서 사라진 Alpine 수정을 깨끗한 결과로 발행하지 않습니다(D190 개정).** `db build`는 수정 버전이 읽히지 않게 된
  secdb 파일을 거부하고, `db push`는 secdb가 한 릴리스에 준 수정을 두 패키지 이상에 걸쳐 5% 넘게 잃은 후보를 거부합니다.
  secdb가 영향 없음으로 표시했거나, 그 버전이나 그보다 뒤의 수정을 여전히 싣고 있는 패키지에서 뺀 수정은 잃은 것으로 세지 않습니다.

- **seed에서 붙든 provider는 실제로 이월한 것으로 판정합니다(D110 개정). 해당하는 릴리스는 없습니다.** 키를 선언하고 그 아래
  advisory를 하나도 이월하지 않은 빌드가 붙들었다고 말했습니다. 이제 실패합니다.

- **작은 이미지 레이어가 `pom.properties`로 스캔에 기가바이트의 메모리를 쓰게 할 수 없습니다(D193 개정). 해당하는 릴리스는
  없습니다.** 파일 하나는 1 MiB까지 읽고 스캔 하나는 64 MiB까지 파싱합니다. 어느 한도든 넘은 것은 평가하지 않은 것으로 세고, 그 옆의
  패키지는 판정을 유지합니다.

- **이미지에 풀려 있는 Java 애플리케이션을 보고합니다(D193 개정). 해당하는 릴리스는 없습니다. 이미지 안의
  Java를 읽는 것은 v0.21.2 이후에 새로 생겼습니다.** 풀린 WAR나 buildpack 배치의 `pom.properties`는 읽지도 세지도
  않았는데, 그 옆의 라이브러리 jar는 읽고 세었습니다. 이제 그 파일은 jar 리더 자신의 규칙에 따라 Maven 패키지
  하나이며, 신원을 주지 않는 파일은 `unidentifiedArchives[]`에 이름을 밝힙니다. 여전히 이름을 대지 못하는 것은
  `pom.properties`를 남기지 않은, 풀려 있는 애플리케이션입니다.

- **`assay scan`의 어떤 메시지도 레지스트리 자격 증명을 인용하지 않습니다. v0.9.0 이후의 모든 릴리스에
  해당합니다.** 다음이 자격 증명이나 그 일부를 출력했습니다. `user:password@`가 든 URL로 준
  `ASSAY_REGISTRY_AUTH_AUTHORITY`, 실패한 credential helper의 출력, 읽지 못한 `DOCKER_AUTH_CONFIG`에 대한
  docker의 불평, 경로 대신 JSON을 담은 `REGISTRY_AUTH_FILE`이나 `DOCKER_CONFIG`의 열기 오류, podman 항목의 키,
  그리고 토큰을 주지 않는 토큰 서버의 응답 전체(refresh token 포함)입니다. 이제 오류는 출처와 실패의 종류를
  밝힙니다. 그런 실패의 CI 로그를 보관하고 있다면 그 안의 자격 증명을 교체하세요. 레지스트리 자신의 응답이
  여전히 출력할 수 있던 것과 데이터베이스 명령은 아래 Security에 있습니다(D118 개정,
  `docs/operating-envelope.ko.md` 4절).

- **자기 release의 나중 재빌드보다 아래인 모듈 RPM을 보고합니다. 모든 릴리스에 해당합니다.** 모듈 빌드의
  release는 플랫폼, 빌드 번호, 컨텍스트 해시로 끝나고, 같은 release의 나중 재빌드는 그 뒤에 숫자를 더합니다.
  `2.4.37-51.module+el8.7.0+18499+2e106f0b.5`가 그렇습니다. 한 스트림 안에서는 모듈 마커 뒤의 모든 것을
  재빌드까지 함께 무시했으므로, 재빌드 앞의 빌드가 재빌드의 수정에 도달한 것으로 판정되었습니다. Red Hat은
  그 `.5` 빌드를 RHEL 8.7에서 CVE-2023-25690의 유일한 수정으로 이름 댑니다. `...+16050+02173b8e`를 스캔하면
  아무것도 보고하지 않았고, 이제 보고합니다. 데이터베이스의 수정 빌드 8,862개가 재빌드를 담고 있으며, Red
  Hat, AlmaLinux, Oracle Linux, Rocky Linux 각각의 8과 9 릴리스에 걸쳐 있습니다. 안내되는 수정도 따라 바뀝니다. 한
  release를 수정하는 두 레코드 중 재빌드가 없는 빌드를 안내했고, 그 빌드에서 스캔하면 깨끗했습니다. 레코드가
  스스로 수정됐다고 이름 댄 빌드는 여전히 그 레코드의 수정에 도달한 것입니다. AlmaLinux와 Rocky는 한
  release의 재빌드 여러 개를 한 레코드에서 이름 대기 때문입니다. 두 번 적힌 Rocky
  레이블(`.rocky.0.2.rocky.0.2`)은 한 번으로 읽습니다. 플랫폼, 빌드 번호, 해시는 여전히 아무 순서도 정하지
  않습니다(D80 개정).

- **Debian 또는 Ubuntu 패키지를 이름이 같은 다른 소스 패키지로 판정하지 않습니다. 모든 릴리스에
  해당합니다.** 이 배포판들의 레코드는 소스 패키지를 이름 대는데, 패키지를 소스의 이름뿐 아니라 자기
  이름으로도 조회했습니다. Ubuntu 22.04는 `runc`를 소스 `runc-app`에서 빌드하며, `runc`라는 다른 소스도
  있습니다. 그 소스는 `-dev` 패키지 하나를 빌드하고 수정되는 일이 없습니다. 패치된 `runc`가 그 소스의 CVE를
  수정 없음으로 지고 있었습니다. 이제 Debian과 Ubuntu 키에서는 소스를 밝힌 패키지를 그 소스로만 조회합니다.
  Debian 12와 13, Ubuntu 22.04와 24.04에 걸쳐 릴리스별로 센 바이너리 82개가 해당했습니다. 그중 60개는
  Ubuntu의 커널 메타패키지(`linux-aws`, `linux-azure`)이며, 이름이 같은 커널 소스의 finding을 더 이상 지지
  않습니다. 다른 배포판은 두 조회를 모두 유지합니다(D8 개정).

- **Ubuntu Pro에 대해서만 기록된 CVE를 메인라인 패키지에 보고합니다(D53 개정). 모든 릴리스에 해당하며, 이
  버전으로 빌드한 데이터베이스가 필요합니다.** Canonical은 그런 CVE를 Pro 계보에만 기록하면서 메인라인 빌드를 영향받는
  것으로 이름 대는데, 계보 레코드는 모두 버려졌습니다. 이제 `db build`가 메인라인 릴리스에 수정 버전이 없고
  추적기의 fix state를 담은 항목을 줍니다. 2026-12-24 데이터에서 325,080개이며, 대부분 14.04에서 20.04의
  것입니다. 만들지 않고 빌드 로그에 세는 것은 추적기가 not-affected라고 하는 쌍입니다. ESM 수정에 ESM 표식이
  없는 쌍 82,112개(대부분 커널과 openjdk)에서는 Canonical이 영향받는다고 나열한 빌드만 그대로 보고하며, 그
  사이나 뒤의 빌드는 보고하지 않습니다.

- **구분자 없이 적힌 Ubuntu ESM 빌드를 메인라인 빌드로 판정하지 않습니다(D53 개정). 모든 릴리스에
  해당합니다.** python-apt `2.0.1ubuntu0.20.04.2esm2`를 `+esmN` 표식이 붙은 빌드처럼 평가하지 않은 것으로
  보고합니다. 전에는 평가되었고 깨끗한 것으로 세었습니다.

- **Debian 또는 Ubuntu 호스트의 커널 이미지를 판정합니다. 모든 릴리스에 해당합니다.** 서명된 커널 이미지는
  서명 템플릿을 자기 소스로 밝히는데(`linux-signed-amd64`, `linux-signed`, `linux-signed-hwe-6.8`), 템플릿을
  대상으로 쓰인 advisory는 없습니다. 그래서 패키지가 평가된 것으로 세어지고 깨끗하다고 보고되었습니다. 이제
  템플릿을 그것이 서명하는 커널 소스(`linux`, `linux-6.12`, `linux-hwe-6.8`)로 읽고 패키지 자신의 버전을
  비교합니다. finding은 어느 템플릿이 어느 소스를 대신했는지 말합니다. 서명된 다른 부트 패키지는 다루지
  않습니다. Debian의 서명된 grub, shim, fwupd, systemd-boot 패키지는 여전히 레코드가 없는 이름으로
  조회합니다(D8 개정).

- **epoch가 두 자리인 Rocky Linux 패키지를 판정합니다(D71 개정). 모든 릴리스에 해당하며, 이 버전으로
  빌드한 데이터베이스가 필요합니다.** OSV.dev가 가진 Rocky errata 사본은 두 자리 epoch마다 첫 자리를
  잃었습니다. 그래서 수정이 설치된 모든 빌드보다 아래로 정렬되었고, errata 109개의 수정 533개가 한 번도
  보고되지 않았습니다. `db build`는 그런 수정에 AlmaLinux가 같은 패키지에 대해 밝히는 epoch를 주고, 빌드
  로그의 `rocky epochs` 줄이 고친 것과 확인할 수 없었던 것을 셉니다. 533개 모두 Rocky 자신의 Apollo
  서비스와 일치합니다.

- **Fedora 수정 스물일곱 개를 epoch와 함께 저장합니다(D75 개정). 모든 릴리스에 해당하며, 이 버전으로 빌드한
  데이터베이스가 필요합니다.** Bodhi는 epoch가 있는 일부 빌드에 epoch 0으로 답하고, 그 업데이트들은 한 번도
  보고되지 않았습니다. Fedora 45의 nginx, gimp, ImageMagick, OpenImageIO, kstars와 Rails gem들, rubygem-rack,
  rubygem-sinatra, s390utils, vlc 빌드 하나입니다. 이제 수정은 Koji가 같은 빌드에 대해 기록한 epoch를 받고,
  Koji가 답하지 않으면 그 패키지의 다른 업데이트가 밝히는 epoch를 받습니다.

- **Arch Linux 수정 여섯 개를 epoch와 함께 저장합니다(D97 개정). 모든 릴리스에 해당하며, 이 버전으로 빌드한
  데이터베이스가 필요합니다.** 수정에서 epoch를 빠뜨린 tracker 그룹은 Arch Linux Archive가 그 빌드에 대해
  기록한 epoch나 그 패키지의 앞선 그룹이 밝히는 epoch를 받습니다. 그룹 셋의 go, 그리고 rust, lib32-openssl,
  samba(AVG-2892)입니다. 아카이브가 모순되지만 확정하지는 못하는 gnome-keyring의 AVG-932는
  `undetermined`로 보고합니다.

- **패치된 Rocky Linux 커널을 클라우드 커널 advisory로 보고하지 않습니다. 모든 릴리스에 해당합니다.**
  Rocky의 RXSA 레코드는 자기 수정을 SIG/Cloud 재빌드(`...el8_10.cloud.0.1`)로 적습니다. rpm은 이것을 같은
  수정이 든 메인라인 빌드 바로 위로 정렬하므로, 그 빌드에 있는 메인라인 커널이 보고되었습니다.
  `kernel-headers` 4.18.0-553.180.1.el8_10이 RXSA-2026:92209로 critical이었습니다. 이제 클라우드 빌드가 아닌
  빌드는 클라우드 빌드의 재빌드 원본인 빌드와 비교합니다. 그보다 아래인 커널은 전과 같이 보고하고, 클라우드
  빌드는 적힌 그대로 비교합니다(D71 개정).

- **Oracle Linux AppStream 패키지를 KVM 스택의 erratum으로 보고하지 않습니다(D144 개정). 모든 릴리스에
  해당하며, 이 버전으로 빌드한 데이터베이스가 필요합니다.** Oracle은 자신의 KVM 스택을 위해 qemu, libvirt,
  edk2를 더 높은 epoch로 한 번 더 빌드하며, 그 스택의 수정이 그보다 아래인 모든 AppStream 빌드를 붙들었습니다.
  이제 그 스택의 수정은 바로 아래 라인의 epoch 바로 위에서 열리며, 라인은 아카이브가 밝히는 발행일과
  저장소에서 읽습니다. Oracle 7, 8, 9의 패키지 이름 54개입니다. 아카이브가 한 번도 이름 대지 않는 빌드 라인 하나는 그 수정들에 대해
  `undetermined`로 보고됩니다. Oracle 7의 `developer_EPEL`에 있는 qemu `2:2.0.0`입니다.

- **Photon 5 패키지를 다른 빌드 라인의 수정으로 보고하지 않습니다(D96 개정). 모든 릴리스에 해당하며, 이
  버전으로 빌드한 데이터베이스가 필요합니다.** Photon 5는 일부 패키지를 하위 릴리스마다 한 번씩 빌드하고 모든
  수정을 한 CVE와 패키지 아래 나열하는데, 가장 높은 것 혼자서 판정을 정했습니다. glibc 2.36은 2.43의 수정에,
  6.1 커널은 6.12의 수정에 맞춰졌습니다. 이제 각 수정은 자기 라인이 시작하는 곳에서 열립니다.
  `photon:5.0-20260214`는 finding 308개에서 269개가 되고 커널 `6.1.177-1`은 약 600개를 잃습니다. 피드가 말해
  줄 수 없는 곳은 여전히 보고합니다. 한 라인의 수정 둘, 그리고 `undetermined`로 보고하는 하위 릴리스 라인의 가장
  새로운 빌드입니다.

- **advisory가 마지막 영향 버전으로 이름 댄 버전을 보고합니다. 모든 릴리스에 해당합니다.** `introduced` 하나
  뒤에 영향받는 릴리스를 각각 `last_affected`로 이름 대는 레코드는 그중 첫 번째에서 창이 닫혔습니다. 그 뒤에
  이름 댄 릴리스는 영향 없음으로 판정되었고 아무것도 세지 않았습니다. 이벤트가 introduced 0, last_affected
  3.0.0, last_affected 3.1.0인 PYSEC-2025-128에 대한 lunasvg 3.1.0이 그랬습니다. 이제 그런 이벤트가 이름 댄
  버전은 영향을 받으며, osv.dev의 답과 같습니다. 그런 두 버전 사이의 버전은 영향을 받지 않습니다. PyPI
  레코드 16개의 버전 36개가 잘못 판정되었고, 그중 오늘 PyPI가 제공하는 릴리스는 없습니다(D30 개정).

- **한 공지에 대한 면제가 다른 패키지의 CVE를 면제하지 않습니다(D172 개정). v0.2.0 이후에 해당합니다(VEX
  문장은 v0.3.0부터).**
  한 CVE에 대한 Canonical의 레코드는 그 CVE를 언급한 모든 USN을 패키지와 릴리스를 가리지 않고
  `related`에 나열하며, 면제는 그중 무엇이든 지목할 수 있었습니다. rsync 공지 USN-5573-1에 대한 규칙이
  zlib의 critical UBUNTU-CVE-2022-37434를 억제했습니다. finding이 관련될 뿐인 공지는 더 이상 무시
  규칙이나 VEX 문장이 그 finding을 가리키는 데 쓸 수 있는 이름이 아닙니다. 그 공지는 여전히 finding의
  식별자 사이에 표시됩니다.

- **VEX 문장은 추가된 세 가지 표기에서도 자기가 지목한 이미지로 한정됩니다(D121 개정). v0.10.0 이후에
  해당합니다.** 세 가지 각각은 문장을 적힌 것보다 넓게 적용했습니다.
  - `@id`가 `@sha256:`으로 고정된 이미지 참조, 이미지 purl, 또는 전송 표기 참조인 패키지 product: 문장이
    그 패키지가 든 모든 이미지에 적용됐습니다. URL로 적은 `@id`(`https://...@sha256:<hex>`)도 그렇게
    읽습니다.
  - `variant`가 있는 이미지 purl: `?arch=arm&variant=v7`이 같은 인덱스의 arm/v6 이미지를 면제했습니다.
    variant는 스캔이 플랫폼을 기록하는 방식으로 비교하므로 `variant=7`은 `v7`입니다. 어떤 이미지와도 매칭되지 않던
    `platform=linux/arm/7`은 이제 arm/v7을 가리킵니다.
  - `hashes`가 있는 이미지 product: 다른 빌드의 SHA-256 옆에 적힌 태그가 그 태그에 든 것이 무엇이든
    면제했습니다. v0.20.0부터는 맞는 해시 옆에 적힌 digest도 그 product의 하위 컴포넌트가 아예 적용되지
    않게 했으며, 이것도 함께 고쳤습니다. SHA-256은 purl의 digest와 `@id`의 digest 외에 스캔한 이미지가
    지녀야 하는 digest 하나가 더 있는 것이며, 어느 digest나 그렇듯 이미지가 어떤 이름으로 스캔되든 그
    이미지를 가리킵니다. 다른 빌드의 SHA-256이 붙은 태그는 이제 그 빌드에 적용됩니다. 무언가를 밝히면서
    64자리 16진수인 SHA-256이 없거나,
    서로 다른 SHA-256 값이 둘인 hashes는 경고와 함께 그 product를 어떤 대상에도 두지 않습니다.

- **rpm 데이터베이스가 둘인 이미지는 패키지가 든 쪽에서 읽습니다. 모든 릴리스에 해당합니다.** Docker Hub의
  현재 `oraclelinux:9`는 `usr/lib/sysimage/rpm`에 빈 `rpmdb.sqlite`를, `var/lib/rpm`에 실제 데이터베이스를 함께
  담고 있습니다. 빈 쪽을 읽어 스캔이 "none of [...] holds an rpm database"와 함께 exit 2로 끝났습니다. 이제
  186개 중 186개 패키지를 읽습니다(D170 개정).

- **GitHub advisory가 밝힌 범위를 지난 버전을 보고하지 않습니다(D13 개정). 모든 릴리스에 해당하며, 이
  버전으로 빌드한 데이터베이스가 필요합니다.** "affected: below X, patched: none"에 대해 OSV는 끝이 없는
  범위를 내보내고, 경계는 항목의 `database_specific.last_known_affected_version_range`에 둡니다. 그 경계를
  읽지 않아 범위가 이후의 모든 버전을 담았고, 사용자가 무엇으로 업그레이드해도 finding이 해소되지
  않았습니다. 이제 `db build`는 그런 범위를 경계에서 닫고(수정이 아닌 `limit`으로), OSV가 나열한 버전
  가운데 경계와 같거나 위인 것을 버립니다. 빌드 로그에는 개수를 담은 `github bounds` 줄이 생깁니다. 수정
  버전, 마지막 영향 버전, 또는 레코드 자신의 limit 옆에 있는 경계는 아무것도 바꾸지 않으며, 256개 가운데
  경계 하나는 읽지 않습니다(zencart/zencart의 `< 1.5.5e`로, Composer의 순서에서 버전이 아닙니다).

- **Rocky Linux 8의 go-toolset에서 Go CVE 셋을 보고합니다. 모든 릴리스에 해당하며, 이 버전으로 빌드한
  데이터베이스가 필요합니다.** Rocky의 리브랜딩이 RLSA-2023:3083과 RLSA-2023:3319에서 모듈 제목
  `go-toolset:rhel8`을 `go-toolset:Rocky Linux8`로 바꿔 썼고, 두 레코드는 어떤 패키지에도 없는 스트림
  `go-toolset:Rocky` 아래 저장되었습니다. 그래서 `go-toolset:rhel8` 스트림의 golang 패키지는
  CVE-2022-41724, CVE-2022-41725, CVE-2023-24540을 놓쳤고, 세어진 것도 없었습니다. 이제 리브랜딩된
  제목을 패키지가 지닌 스트림으로 읽습니다. 제목의 스트림은 그 뒤에 오는 것이 이름의 나머지일 수 없는
  곳에서만 신뢰하며, 그렇지 않으면 레코드의 모듈 패키지를 미평가로 보고합니다. 제목이 자기 id로
  시작하는 ALSA-2022:5468은 `php:8.0`으로 읽습니다(D82 개정).

- **Bitnami Java 빌드는 자기 버전의 pre-release가 아닙니다(D99 개정). 모든 릴리스에 해당합니다.**
  `jre 21.0.8-12-0`은 패키지 리비전이 0인 BellSoft의 21.0.8+12입니다. 마지막 숫자만 떼어 냈고
  `21.0.8-12`가 21.0.8보다 아래로 정렬되어, 설치된 release에서 수정된 모든 레코드를 보고했습니다. 이제
  뒤에 붙은 숫자를 모두 떼어 냅니다. 한 release의 버전과 경계는 Bitnami의 피드가 쓰인 대로 순서를
  정합니다. 뒤에 붙은 숫자가 각각 하나이면 숫자로, 각각 둘 이상이고 개수가 같으면 텍스트로
  비교합니다(`1115-0`이 `25-0`보다 앞). 양쪽 모두 뒤에 붙은 숫자가 있고 그 개수가 다르면 순서가 정해지지
  않으며, 그 레코드를 비교하지 않은 것으로 셉니다.

- **Bitnami의 Java 8 컴포넌트를 판정합니다(D99 개정). 모든 릴리스에 해당합니다.** 이 컴포넌트의 버전은
  `1.8.432`인데 대부분의 레코드는 Java 8을 `8.0.x`로 쓰고 `1.8.x`를 범위에서 잘라 내므로, 그런 모든 CVE에
  대해 깨끗하다고 나왔습니다. 이제 두 번호 체계로 읽으며, 새 체계에서 나온 finding은 어느 버전을
  비교했는지 말합니다. `java`, `jre`, `java-min`만, 그것도 `1.1`부터 `1.8`까지만 이렇게 읽습니다. Java 9가
  앞의 `1.`을 없앴기 때문입니다.

- **LTSS 앞에 공백을 쓴 SLES 11 진술을 읽습니다. 모든 릴리스에 해당하며, 이 버전으로 빌드한
  데이터베이스가 필요합니다.** SUSE는 `...SP4-LTSS`뿐 아니라 `SUSE Linux Enterprise Server 11 SP4 LTSS`라고도
  쓰는데, 공백으로 쓴 이름은 거부되었습니다. 패키지가 fix 없이 영향받는다는 진술 가운데
  데이터베이스의 다른 어떤 것도 담고 있지 않던 3,572개가 사라졌고 그중 3,568개가 SLES 11 SP4의
  것이었으며, 그곳의 호스트는 curl의 CVE-2025-14524에 대해 깨끗하다고 나왔습니다. 이제 이 진술들을 저장합니다.
  이와 별도로 쌍 128개는 저장하지 않습니다. 같은 문서가 하이픈으로 쓴 이름 아래에서 고쳐진 빌드를
  주거나(67개) 패키지가 영향받지 않는다고 하면(61개), 그 진술이 유효합니다(D91 개정).

- **Rocky의 클라우드 커널 errata가 심각도 단어를 유지합니다. 이 버전으로 빌드한 데이터베이스가
  필요합니다.** RXSA 레코드 아홉 개는 CVSS 벡터가 없어 등급 없이 저장되었는데, 같은 번호의 RLSA는 제목의
  단어로 등급이 매겨졌습니다. 이제 같은 방식으로 등급이 매겨지며(Important 6개, Moderate 3개),
  `--fail-on`에 닿습니다(D82 개정).

- **이미지의 두 번째 rpm 데이터베이스를 읽지 않았다고 보고합니다. 모든 릴리스에 해당합니다.** 이미지에 rpm
  데이터베이스가 둘 있고 둘 다 패키지를 담고 있으면 한쪽만 읽고 다른 쪽은 언급하지 않았습니다. stderr에 줄이
  없고 `unread[]`에도 없으며 `--fail-on-incomplete`에서도 exit 0이었습니다. 이제 읽은 데이터베이스와 함께
  `unread[]`에 나오고, 불완전성 게이트가 이를 봅니다. 읽을 수 없는 두 번째 rpm 데이터베이스도 같습니다. 빈
  데이터베이스와, 재배치된 데이터베이스를 가리키는 `var/lib/rpm` 링크는 보고하지 않습니다. 측정한 공식 이미지
  25개 중 둘을 가진 것은 없습니다. JSON 스키마는 바뀌지 않습니다(D170 개정).

- **`db verify`와 `--verify-db`가 인덱스 페이지가 손상된 데이터베이스를 거부합니다. 이 기능이 있는 모든
  릴리스에 해당합니다.** 이 검사는 데이터베이스를 순회하며 읽은 것을 빌드가 기록한 다이제스트와 대조했는데,
  순회는 조회의 길을 정하는 키를 검사하지 않습니다. 디스크에서 그런 키 하나가 바뀌면 검사는 통과하고 조회는 빈
  결과로 돌아왔습니다. `--verify-db`를 붙인 스캔이 취약한 패키지를 깨끗하다고 보고했습니다. 이제 둘 다 순회가
  읽는 것에 조회가 키로도 접두사로도 닿을 것을 함께 요구하며, 닿지 않으면 `vulnerability database is
  damaged`와 함께 exit 2입니다. `db update`, `db push`, `db build --seed`도 같은 검사를 씁니다. 발행된
  데이터베이스에서 걸리던 6.8초에 약 1.3초가 더해집니다(D173 개정).

- **Ubuntu나 RHEL 커널 패키지의 스캔이 더는 메모리를 기가바이트 단위로 쥐지 않습니다. 모든 릴리스에
  해당합니다.** 조회가 advisory를 통째로 디코드했는데, 커널 CVE 하나는 모든 릴리스의 모든 커널 변종을 버전과
  함께 나열합니다. Ubuntu 24.04 커널 패키지 하나가 4.5 GiB를 썼고 다섯 개는 9 GiB를 넘었습니다. 이제 조회는
  요청받은 패키지의 항목만 디코드합니다. 0.37 GiB와 1.75 GiB이고 더 빠릅니다(하나에 11.7초에서 7.1초).
  finding, 종료 코드, 데이터베이스는 그대로입니다(D67 개정).

- **Yarn 4의 pnpm 링커로 설치한 npm 패키지를 읽습니다. 해당하는 릴리스는 없습니다. 이미지 어디서든 npm
  패키지를 읽는 기능(D180)이 아직 릴리스되지 않았기 때문입니다.** `nodeLinker: pnpm`이면 Yarn은 각 패키지를 `node_modules/.store/<key>/package/`에 두고
  `node_modules/<name>`을 그곳으로 링크합니다. 그런 모양의 매니페스트는 읽지 않았고 전역 npm 루트 밖의
  링크는 따라가지 않으므로, 이렇게 설치한 애플리케이션은 의존성이 하나도 스캔되지 않았는데 보고서는 npm
  패키지를 읽었다고 했습니다. lodash 4.17.4는 finding이 없었고, 보통의 배치에서는 아홉 개입니다. 이제 Yarn의
  store에 있는 매니페스트는 패키지이며, store 경로에 위치합니다(D180 개정).

- **이름이 `.pnp.js`인 Yarn Plug'n'Play 로더를 보고합니다. 해당하는 릴리스는 없습니다. 로더의 이름을 대는
  것은 D180부터이며, D180은 아직 릴리스되지 않았습니다.** 스캔은 Plug'n'Play 설치를 읽을 수 없고 그렇다고
  말하지만, 로더를 `.pnp.cjs`라는 이름으로만 알고 있었습니다. `--pnp`를 쓴 Yarn 1과 초기 Yarn 2는
  `.pnp.js`를 씁니다. 이제 둘 다 npm 레코드의 `unreadable`에 나열되고 안내에 이름이 나옵니다. 카운터도 종료
  코드도 바뀌지 않습니다(D180 개정).

- **UPX로 패킹된 Go 바이너리를 더는 말없이 지나치지 않습니다. bin 디렉터리 바로 아래에 있는 바이너리는
  v0.16.0 이상에 해당합니다.** 빌드 정보를 읽을 수 없어 Go 바이너리가 아닌
  파일로 여겨 버렸고, Go 레코드는 `none`, `--fail-on-incomplete`에서 exit 0이었습니다. 이제 이유와 함께
  `unread[]`에 나열됩니다. 패키지 데이터베이스가 없고 달리 읽을 것도 없는 이미지는 전과 같이 여전히 exit
  2로 거부되며, 이제 에러가 그 실행 파일의 이름을 댑니다. `assay scan file:<binary>`는 "not a Go executable"이라고 하던 곳에서 패킹되었다고 말합니다.
  이것이 종료 코드에 뜻하는 바는 위의 "Changed"를 보십시오(D180 개정).

- **다른 패키지 형식을 쓰는 배포판 아래에 놓인 SBOM 패키지는, 깨끗하다고 판정되거나 틀린 레코드로
  판정되던 것을 이제 미평가로 보고합니다(D198). v0.21.2 이하에 해당합니다.** finding이 20개인 Debian
  `libc6`이, 문서가 Alpine 운영체제를 선언하거나 purl이 `distro=alpine-3.19`라고 하면 하나도 없고
  `--fail-on high --fail-on-incomplete`에서 exit 0이었습니다. Alpine 키가 붙어 apk 규칙과 비교되었기
  때문입니다. Debian 선언 아래의 apk는 Debian의 레코드로 판정되었습니다. 이제 그런 패키지는 사유와 함께
  `skipped[]`에 들어가 미평가로 한 번 세어지며, `--fail-on-incomplete`와 `=target`은 exit 2입니다.
  문서의 나머지는 전과 같이 판정합니다.
  - Syft는 두 번째 패키지 관리자의 데이터베이스를 가진 이미지에 그런 purl을 적습니다
    (`pkg:apk/debian/busybox...?distro=debian-11.11`). 그 SBOM의 스캔은 strict 게이트에서 새로
    exit 2가 되며, 다른 배포판의 것이던 finding을 잃습니다.
  - 다른 벤더의 같은 형식 릴리스는 D202의 호환 관계가 그 쌍을 나열할 때 키를 정합니다. RHEL 선언
    아래의 Rocky purl은 RHEL로 판정합니다.

- **OS 패키지의 파일 위에 놓인 파일은 나중에 패키지를 설치해도 계속 스캔합니다. Python
  배포본은 v0.20.0 이상에 해당하고, 나머지 종류를 OS 인벤토리에 맡기는 것은 아직 릴리스되지 않은
  코드뿐입니다.** 이미지 작성자가 apk나 rpm 패키지가 소유한
  파일(jar, Python 배포본, gem, 매니페스트, Go 바이너리)을 교체하고 나중 레이어가 `apk add`나
  `dnf install`을 실행하면, 다시 쓰인 패키지 데이터베이스가 모든 레코드를 그 레이어만큼 새것으로
  만들었습니다. 교체된 파일은 패키지 자신의 것으로 여겨져 인벤토리에서 빠졌습니다. 아직 릴리스되지 않은 코드에서,
  apk가 소유한 경로 위의 실제 log4j-core 2.14.1은 finding 8개에 exit 1이던 것이 0개에 exit 0이 되었습니다. 이제 레코드가 지닌
  그 파일의 다이제스트가 정합니다. 바이트가 레코드가 명시한 것이 아닌 파일은 소유자가 없고, 카탈로그되어
  판정되며, `ownedBy`를 싣지 않습니다. 실제 이미지 16개에서 바뀐 것은 없고, 그중 12개에서 비교한
  다이제스트 4,150개 가운데 다른 것은 없었습니다. JSON 스키마는 바뀌지 않습니다(D162 개정).

- **자기 `distro` 한정자가 문서의 운영체제 선언과 다른 배포판을 지목하는 SBOM 패키지는, 선언된
  배포판의 레코드로 판정되던 것을 이제 미평가로 보고합니다(D202). v0.21.2 이하에 해당합니다.** finding이
  5개인 Wolfi `zlib`이 Alpine 선언 아래에서는 하나도 없고 `--fail-on high --fail-on-incomplete`에서
  exit 0이었습니다. `Alpine:v3.19` 키가 붙어 어느 레코드에서도 발견되지 않았기 때문입니다. Debian 선언
  아래의 Ubuntu `openssl`은 Debian finding 79개를 받았습니다. 이제 그런 문서는 `--fail-on-incomplete`나
  `=target`에서 새로 exit 2가 되고, 패키지는 둘 다 이름 대는 사유와 함께 `skipped[]`에 들어갑니다.
  재빌드와 부분집합은 선언 아래에서 계속 판정합니다. RHEL 아래의 Rocky Linux와 AlmaLinux, Chainguard
  아래의 Wolfi, Alpaquita 아래의 BellSoft Hardened Containers, 서로의 아래에 놓인 SLES와 openSUSE
  Leap입니다. 지금까지 RHEL로 판정되던 RHEL 선언 아래의 Oracle Linux 패키지는 새로 미평가가 됩니다. 실제
  Oracle Linux 9 이미지에서 그렇게 판정하면 finding 409개 중 43개를 잃었기 때문입니다. 같은 배포판의
  다른 릴리스, 릴리스 없는 한정자, SPDX 문서는 그대로입니다. 실제 Syft와 Trivy 출력은 영향을 받지
  않았습니다. 이전 리뷰의 그런 SBOM 127개 중 바뀐 것은 없습니다.

- **SARIF는 더 이상 Debian이 판단하지 않은 finding을 "affected"라고 부르지 않습니다(D188, D197).**
  메시지는 `<id> affects <package>`라고 한 뒤 배포판이 패키지가 영향받는지 판단하지 않았다고
  말했습니다. 이제 `<id> is recorded for <package>`라고 합니다. 레벨, `fixState`, 지문은 바뀌지
  않습니다.

- **관련 없는 SBOM 컴포넌트 하나가 Oracle Linux, Chainguard, Wolfi 패키지의 finding을 모두 없애고
  exit 0을 낼 수 있었습니다(D195). v0.20.0부터 v0.21.2까지 해당합니다.** 매처는 `all`, `any`를 포함해
  어떤 아키텍처 단어든 시스템 CPU의 이름으로 읽고 그것을 인벤토리 전체에 적용했습니다. finding이 열 개인
  Wolfi `zlib`이, 같은 SBOM에 `arch=all`인 Debian `tzdata`가 들어오자 하나도 없어졌습니다. 건너뛴 것은
  없었고 `--fail-on high --fail-on-incomplete`에서 exit 0이었습니다. 이제 CPU를 뜻하는 단어만 세며,
  같은 ecosystem 키 아래의 패키지에만 적용합니다.
  - 영향받는 입력은, 그런 패키지가 자기 CPU를 적지 않은(`noarch`, 또는 `arch`가 없는 purl) SBOM에서
    그 레코드가 이름 붙이지 않은 아키텍처 단어를 지닌 컴포넌트가 함께 있는 경우입니다. `all`, `any`,
    또는 다른 배포판이나 ecosystem 패키지에 적힌 다른 CPU가 그렇습니다. 이미지 스캔은 애플리케이션
    패키지를 통해서는 영향받지 않았습니다.
  - 릴리스된 바이너리는 Oracle Linux에서는 어떤 데이터베이스로든, Chainguard와 Wolfi에서는
    2026-12-11 이후 게시된 데이터베이스로 영향받습니다. 업그레이드하기 전에는 그런 SBOM을 배포판 하나씩
    스캔하거나 이미지를 스캔하십시오.
  - 업그레이드한 뒤에는 그 SBOM을 다시 스캔하십시오. 빠져 있던 finding이 보고되며, 통과하던 게이트가
    실패할 수 있습니다.
  - 시스템은 패키지가 속해 나열된 운영체제 컴포넌트이며, 그 배포판의 모든 패키지가 아닙니다.
    Oracle Linux 9 시스템 둘, 하나는 aarch64인 SBOM이 이제 다른 쪽의 finding을 없애지 않습니다(이
    또한 v0.20.0부터 v0.21.2까지 틀렸습니다).

- **USN은 스캔한 릴리스에 대해서만 공지로 읽습니다(D172 개정). 플래그를 바꾸지 않아도 Ubuntu finding의
  수와 등급이 달라집니다. 이 릴리스 이후에 빌드한 데이터베이스를 쓸 때 그렇습니다.** USN은 여러 Ubuntu
  릴리스를 다루고 그 레코드는 모든 릴리스의 CVE를 나열합니다. jammy 행이 다른 릴리스에만 있는 CVE를
  지니고, 그 등급을 받고, 자신이 중복하는 CVE별 finding에 접히지도 않았습니다. Ubuntu 이미지 세 개에서
  그런 행이 82개였고, 일곱 개는 그 릴리스의 것이 아닌 CVE로 등급이 매겨졌습니다. 이제 공지는 Canonical이
  그 릴리스에 대해 밝힌 목록과, tracker가 거기서 여전히 affected로 보는 CVE로 좁혀집니다. 시뮬레이션으로
  측정했습니다. jammy는 finding 497개에서 458개로 줄고, CVE별 finding은 하나도 제거되지 않으며, CVE를
  지목하지 않는 공지는 모두 남습니다. 이제 접히는 USN을 지목한 `.assay.yaml` 규칙은 아무것도 매칭하지
  않습니다.
- **다른 아키텍처의 짝이 없는 Chainguard나 Wolfi 레코드를 그 아키텍처에 대해서도 읽습니다(D184 개정).
  2026-12-11 이후 게시된 데이터베이스를 쓰는 v0.20.0부터 v0.21.2까지 해당합니다.** 피드는 레코드를
  패키지와 아키텍처별로 쓰는데, 그중 일부에는 다른 아키텍처의 레코드가 없습니다(2026-12-24의 Wolfi
  데이터에서 aarch64 레코드 6,141건과 x86_64 레코드 6,076건, 3.3%). 자기 아키텍처로 한정하면 그런
  레코드는 다른 쪽에 대해 아예 묻지 않았습니다. conftest, k9s, delve, runc가 x86_64에서 CVE 21개를
  잃었습니다. 이제 자기 취약점이 어디서 끝나는지 밝힌 레코드는 둘 모두에 대해 읽으며, finding의 이유가
  레코드가 어느 아키텍처에 대해 적혔는지 말합니다. 두 아키텍처 모두에 레코드가 있으면 여전히 각자 자기
  것을 유지합니다. 끝을 밝히지 않은 레코드(수정도 마지막 영향 버전도 없는 것)는 자기 아키텍처에 남으므로,
  한 아키텍처에 대해서만 기록된 수정 없는 취약점은 여전히 다른 아키텍처에서 보고하지 않습니다.

- **Chainguard나 Wolfi 패키지는 자기 아키텍처의 레코드로 판정합니다(D184).** 피드가 아키텍처마다
  레코드 하나를 게시하는데, amd64 이미지가 aarch64 레코드로도 판정되었습니다. 한 이미지에서 (패키지,
  CVE) 쌍 12개에 행이 30개였고, 그 안에 다른 아키텍처의 수정이 들어 있었습니다. 이제 15개입니다. SBOM의
  `amd64`와 `arm64`는 `x86_64`와 `aarch64`로 읽습니다.
- **CVE 하나를 지목한 면제가 함께 묶인 레코드의 다른 CVE까지 가져가지 않습니다(D171 개정).**
  여러 CVE를 묶은 레코드와 그중 하나인 레코드는 하나의 finding입니다. finding은 공유하는 식별자가
  하나라도 있으면 묶이기 때문입니다. 단일 레코드가 자기 CVE를 finding 전체의 이름으로 만들어서, 그
  CVE 하나에 대한 무시 규칙이나 VEX 진술이 finding과 형제 CVE를 모두 억제했고 exit 1이 exit 0이
  됐습니다. 게시된 데이터베이스에서는 Arch의 `openssl`이 그랬습니다. CVE-2016-7055에 대한 규칙이
  AVG-154의 다른 CVE 둘을 판정에서 뺐습니다. 이제 그 CVE만 면제되고(`findings[].waived`), finding은
  묶인 CVE가 모두 면제될 때까지 보고됩니다. CVE 하나인 레코드를 그 자신의 id(AVG-67, 또는 CVE 하나를
  이름 짓는 GHSA id)로 지목해도 같은 방식으로 그 CVE만 면제됩니다. OSV가 CVE를 `upstream`에 적는
  AlmaLinux와 Rocky Linux의 errata는 아예 묶음으로 읽히지 않았습니다. CVE 하나에 대한 규칙이
  ALSA-2023:0946과 그것이 고치는 다른 CVE 일곱 개를 억제했습니다. 이제 묶음으로 읽습니다(ALSA
  3,232건, RLSA 2,870건). 묶는 레코드 자신의 id를 지목하면 D171대로 여전히 finding을 억제하고,
  OSV가 같은 finding의 다른 GHSA id의 별칭으로 적은 GHSA id를 지목해도 그렇습니다. 그 경우에는 CVE를
  지목하십시오(`docs/deferred-decisions.md`, 알려진 함정).
- **finding이 이름 짓는 수정은 묶인 모든 레코드를 해소합니다(D185, JSON 스키마 32, 추가).**
  `path-to-regexp` 0.1.7은 취약점 두 개에 "fixed 0.1.10" 행 하나였고, 두 번째는 0.1.13에서 수정되었습니다.
  이제 FIXED IN, SARIF의 "Fixed in", 해결 안내 문구가 0.1.13을 말합니다. JSON은 `evidence.fixed` 옆에
  `advisedFix`를 더하며, `evidence.fixed`는 여전히 표시되는 레코드가 말하는 것을 말합니다. finding,
  등급, exit code는 달라지지 않습니다.
- **OS 패키지 데이터베이스가 없는 이미지도 담고 있는 애플리케이션 패키지를 기준으로 스캔합니다
  (D183). exit 2였던 이미지가 이제 exit 0 또는 1이 될 수 있습니다.** `scratch`나 busybox 베이스
  위에 바이너리 하나로 배포되는 Go 프로그램에는 패키지 데이터베이스가 없고, 스캔은 이를 거부했습니다.
  "no supported package database found"와 exit 2였고, `prometheus`와 `node-exporter` 등이 그
  예입니다. 이제는 다른 것을 하나라도 읽었다면 스캔을 계속하고, `inventoryScope.osPackages`는
  `none`이며, stderr와 SARIF는 OS 패키지를 하나도 검사하지 않았다고 말합니다. 이는 OS의
  흔적이 없는 이미지의 경우입니다. OS의 흔적이 있는데 데이터베이스가 없는 이미지(배포판을 밝히는
  `os-release`, 링크로만 이루어진 데이터베이스, 이미지 밖을 가리키는 링크인 데이터베이스 경로)는
  `not-read`이며 `unread[]`의 항목이므로 `--fail-on-incomplete`가 여전히 이를 실패시킵니다.
  아무것도 읽지 못한 이미지는 이전처럼 거부하고, 데이터베이스가 없는 RPM 배포판도 그렇습니다.
- **자기 모듈에 버전이 없는 Go 프로그램을 세고 이름을 밝힙니다(D183, JSON 스키마 31, 추가).
  `--fail-on-incomplete`가 이전에는 통과시킨 이미지를 실패시킬 수 있습니다.** 어떤 OS 패키지도
  설치하지 않은 바이너리, 예를 들어 `/kube-state-metrics`는 빌드 정보가 main 모듈을 `(devel)`로
  적습니다. 스캔은 그 의존성과 툴체인만 비교하고 프로그램 자체는 비교하지 않은 채 모든 구성 요소를
  평가했다고 보고했습니다. 이제는 `notEvaluated` / `targetIncomplete` 하나로 세며,
  `inventoryScope.applicationScope[]`의 Go 레코드가 이를 `unversioned` 아래에 `path (module)`로
  나열합니다. OS 패키지가 설치한 바이너리는 그대로입니다. Trivy처럼 링커 플래그에서 버전을
  읽는 일은 만들지 않았습니다.
- **Go 취약점 데이터베이스가 다른 플랫폼으로 한정한 Go 권고는 더 이상 finding이 아닙니다(D181).
  이 릴리스 이후에 빌드한 데이터베이스를 쓰면 플래그를 바꾸지 않아도 finding과 심각도 게이트가
  달라질 수 있습니다.** Windows의 `os.Root`에 있는 결함인 `CVE-2026-56857`(GO-2026-6604)이, 영향받는
  툴체인으로 빌드한 모든 Linux Go 바이너리에서 critical 9.8로 보고되었습니다. Go 데이터베이스는
  플랫폼을 import마다 명시합니다(`goos`, `goarch`). assay는 import 경로만 보관하고 그 조건은
  보관하지 않았습니다. 4,889개 레코드 중 35개가 조건을 가지며, 그중 17개가 표준 라이브러리 것입니다.
  이제 조건을 저장하고, 바이너리의 빌드 정보가 밝힌 `GOOS`와 `GOARCH`에 대해 읽습니다. 스캔이
  플랫폼을 모르는 경우(SBOM, `go.mod`, 빌드 설정이 없는 바이너리)에는 레코드가 이전과 같이
  적용됩니다. GHSA 레코드도 보고하는 취약점은 계속 finding입니다. GHSA는 플랫폼을 명시하지 않기
  때문입니다.
- **제외한 것은 버리지 않고 보여 줍니다: `notApplicable[]`, JSON 스키마 30(추가).** 각 항목은
  finding이 되었을 레코드이며, `reason`(두 플랫폼을 모두 밝힘)과 `cause`(`platform`)를 가집니다.
  `summary.notApplicable`이 그 수를 셉니다. 표는 이를 별도 블록에 출력하고, `--explain <id>`가
  이에 대해서도 답하며, SARIF는 결과가 아니라 알림(notification)으로 싣습니다. 게이트에는 전혀
  관여하지 않습니다.
- SARIF `assay/inventory-scope` 규칙 설명과 `docs/integrations.md`의 게이트 문단이 아직 이미지
  스캔이 Python 패키지를 읽지 않는다고 적고 있었습니다. 이미지 스캔은 이를 읽으며(D178, 그리고
  D180(위) 이후 어떤 python3 site-packages나 dist-packages 디렉터리에서든), 스캔의 안내문도 그렇게
  말합니다. 문구만 바뀌었습니다.
- `db build`는 URL에 설정된 릴리스가 아닌 다른 릴리스를 이름 대는 Photon, Amazon Linux, Azure Linux
  문서를 거부하고 그 파일을 이름 댑니다(D199). 다른 메이저의 `.phN` 빌드를 담은 Photon 파일, ALAS id가
  다른 Amazon Linux 릴리스를 이름 대는 updateinfo, `<evr>`이 다른 릴리스의 `.cmN`/`.azlN`으로 끝나는
  OVAL 파일이 그렇습니다. 이런 문서는 종료 코드 0으로 설정된 키 아래에 저장되었습니다. 릴리스를 이름
  대지 않는 레코드는 프로바이더마다 요약 줄에서 셉니다(N-DB-3, N-DB-4, N-DB-5).

- **`db push`가 Alpine secdb 파일을 잃었거나 EPSS나 KEV 등급을 거의 모두 잃은 데이터베이스를 더는
  게시하지 않고, `db build`는 형식이 잘못된 secdb 파일을 거부합니다(D190 개정).** 2026-12-14 데이터를
  다시 돌리면서 v3.25의 community 파일을 `"packages":[null]`로 바꾸거나 404로 답하게 하면, 보충 레코드
  192개 대신 142개로 오류 없이 빌드되었고 게시 가드도 통과시켰습니다. 잃은 행은 Alpine:v3.25 권고의 2%
  미만이었습니다. EPSS 426,203개에서 1개, KEV 1,826개에서 1개도 통과했습니다.
  - secdb 파일의 `packages` 목록에 null, 빈 객체, 이름이나 `secfixes`가 없는 `pkg`, 식별자가 없는
    버전이 있거나, 그 객체 중 하나가 키를 반복하면 `db build`가 파일과 `ALPINE_SECDB_ENABLE=0`을
    이름 붙이며 실패합니다.
  - 읽은 파일마다 그 파일이 이름 붙이는 패키지의 수를 데이터베이스 메타데이터(`providers.osv.secdb_files`)와
    아티팩트 주석 `dev.assay.secdb-files`에 기록합니다. `db push`는 게시된 빌드가 읽은 파일을 후보가 읽지
    않았거나, 그 파일의 패키지가 5%보다 많이 줄었으면(0으로 떨어지면 언제나) `--force`가 없는 한
    거부합니다. fix 쌍이 아니라 패키지를 세는 것은 Alpine이 큰 패키지 하나의 이력을 스스로 줄이고, 그러면
    파일의 쌍이 6~9% 줄기 때문입니다. 후보가 동결해 가져오는(D110) Alpine 키도 다른 키처럼 맞추므로, OSV
    아카이브가 더 다루지 않게 된 릴리스는 `--force`까지 한 번 거부됩니다.
  - `db push`는 게시된 것보다 5%보다 많이 적은 EPSS나 KEV 수를 거부합니다.
  - `db build`는 자기 파일을 시드의 것과 비교하지 않으므로, 잃은 파일은 빌드가 아니라 게시를 멈춥니다.
    JSON 스캔 보고서, `db status --output json`, `schemaVersion`은 바뀌지 않았습니다.

- 디렉터리나 jar 스캔이 Java 아카이브의 식별하지 못한 목록을 한 번의 읽기에서, 그 개수나 해시를
  다른 읽기에서 보고하지 않습니다(D196 수정). 매니페스트마다 한 번 읽으며, 읽는 도중에 바뀐 jar는
  어긋나게 보고하지 않고 `unread[]`에 나열합니다(exit 2). 24 MiB jar를 스캔 도중에 바꾸자, 시간을
  맞춘 28회 중 3회가 식별하지 못한 단위를 이름 붙이고도 평가하지 않은 것을 하나도 세지 않아
  `--fail-on-incomplete`에서 exit 0이었습니다. `target.manifests[].sha256`과 jar 대상의
  `target.sha256`은 이제 파싱한 바이트의 해시입니다. JSON 필드는 바뀌지 않았습니다.
- **도구가 쓸 패키지를 하나도 담지 않은 매니페스트를 더는 깨끗한 것으로 읽지 않습니다(D200).
  exit 0이던 스캔이 `--fail-on-incomplete`에서 exit 2가 될 수 있습니다.** 아래는 모두 평가하지
  않은 것 없이 스캔되던 것입니다.
  - 런타임 대상이 배포하는 deps.json 라이브러리 가운데 타입이 없거나 비었거나 null이거나 .NET
    SDK가 쓰지 않는 것, 그리고 패키지를 이름 붙이지 않은 Composer `packages` 항목(`installed.json`
    또는 `composer.lock`)은 각각 평가하지 않은 패키지 하나입니다.
  - 디렉터리 스캔에서 형식의 패키지 컨테이너를 하나도 담지 않은 `package-lock.json`,
    `packages.lock.json`, `Pipfile.lock`, `Cargo.lock`, `uv.lock`, `Gemfile.lock`(`{}`, `null`,
    빈 파일)은 이유와 함께 `unread[]`에 나열합니다. 의존성이 없는 프로젝트에 대해 각 도구가 쓰는
    것은 여전히 빈 것으로 읽습니다. 2017년 이전의 Cargo가 `[root]` 테이블만 써 둔 `Cargo.lock`도
    마찬가지입니다.
  - NuGet 버전 3 `packages.lock.json`은 빈 것으로 읽지 않고 자기 이유와 함께 읽지 않음으로
    나열합니다. 그 배치를 읽는 것은 만들지 않았습니다.
  - Poetry가 의존성 없는 프로젝트에 쓰는 `package = []`의 `poetry.lock`은 빈 lock으로 읽습니다.
    전에는 거부했습니다.
  - 버전이 없는 설치된 OS 패키지 레코드(apk, dpkg, pacman, rpm)는 평가하지 않은 것 하나로 세고
    매칭하지 않습니다. 전에는 평가한 것으로 세면서 그것을 이름 붙인 권고마다 불완전한 검사를 하나씩
    더했고(apk 레코드 하나에 27개), 그것을 이름 붙인 권고가 없으면 깨끗한 것으로 셌습니다. 그
    레코드는 여전히 자기 파일을 소유합니다. 이미지 스캔은 이런 레코드의 이름을 stderr 한 줄에 열
    개까지 적고 나머지는 개수로 적습니다. stdout은 바뀌지 않습니다.

  JSON 필드는 바뀌지 않았습니다. 개수가 `notEvaluated`, `unread[]`, `incompleteChecks` 사이에서
  옮겨 가며, `packages[]`는 버전 없는 OS 레코드를 더는 나열하지 않습니다.
- **렌더러는 JSON이 밝히는 것을 밝힙니다(D201).** 종료 코드는 바뀌지 않습니다.
  - `--explain`은 수정이 없는 finding의 수정 상태를 밝힙니다(`fix: wont-fix: ...`, `not-fixed`,
    `unknown`, `undetermined`). JSON, 표, SARIF는 이미 그렇게 했습니다.
  - `--explain`은 표가 대상의 지원 종료 줄을 찍을 때마다 그 줄을 stderr에 찍으므로(`note: EOL: ...`),
    `--fail-on-eol`의 exit 1에 화면상의 이유가 생깁니다.
  - `--explain`은 패키지를 읽은 파일마다 `location:` 줄을 찍고, SBOM 컴포넌트의 자리 표시 경로 `sbom`에는
    찍지 않습니다. 패키지가 아키텍처를 밝히면 `arch:` 줄도 찍습니다. 표는 한 행이 다른 행을 그대로 되풀이할 때
    그 아래에 그렇다고 말합니다. 그 행들은 표가 똑같이 찍는 발견입니다. 위치나 아키텍처처럼 표가 찍지 않는 것이
    다를 수도 있고(SBOM에 `arch=amd64`와 `arch=i386`으로 있는 deb 하나), SBOM이 한 패키지를 두 번 나열한
    것일 수도 있습니다. `--explain`과 `--output json`이 각각을 보여 줍니다.
  - VEX나 무시 규칙이 억제한 SARIF 결과는 더는 권고가 패키지에 "affects"라고 하거나 수정을 이름 붙이지
    않습니다. 메시지는 억제되었다는 것, 무엇이 억제했는지, 왜인지를 말합니다. 규칙 id, level, locations,
    fingerprint, `suppressions` 객체는 바뀌지 않습니다.
- 디렉터리 스캔의 여섯 단계 깊이 한도 아래에 있는 `requirements.txt`와 `uv.lock`도, 2026-12-07부터
  다른 lockfile이 그랬듯 읽지 않은 것으로 이름이 나오고 불완전으로 집계됩니다. 이 두 종류는 빠져
  있었습니다. 버전이 고정된 Django가 한도보다 한 단계 아래에 있으면 패키지도, 안내 줄도 없이
  `--fail-on-incomplete`에서 exit 0이었고, 같은 파일이 한 단계 위에 있으면 발견 27건이 나왔습니다.
- 문서와 도움말을 코드에 맞췄습니다. `docs/operating-envelope.md`(레지스트리 스캔은 D186부터 압축된
  레이어를 임시 파일에 최대 2 GiB까지 둡니다. 깊이 한도와 잃어버린 패키지 데이터베이스가 하는 일),
  `docs/compatibility.md`(스키마 22, 29, 34, 37도 순수한 추가가 아니었습니다. 스키마 29는 Go
  레코드뿐 아니라 PyPI 레코드에서도 `roots`를 뺐습니다), `docs/DESIGN.md`(`db push`에서 EPSS와 KEV는
  5%까지만 줄 수 있습니다. 아무것도 평가하지 못한 출처는 거부합니다. 이미지 안에서 아직 읽지 않는
  것), `AZURELINUX_ENABLE`과 `NVD_UNTIL_DAYS` 도움말, 그리고 하위 명령 목록에 `verify`를 넣은
  `assay db`.
- 문서: README의 `--list-all-pkgs` 예시는 CI 명령에 플래그를 더한 것이므로 게이트가 남습니다. 비교
  페이지와 운영 범위 페이지는 차등 비교의 현재 대상 30개, 그중 trivy 22개를 적습니다. (D201)
- **3d4d7321에 대한 Codex 리뷰의 수정. 몇 가지는 exit 0이던 스캔을 `--fail-on-incomplete`에서 exit 2로
  바꿀 수 있습니다:** 비었거나 공백이 붙은 Composer, npm, NuGet 이름, 공백뿐인 버전, 대입이 아닌 TOML
  lockfile 줄, `[metadata]`가 없는 빈 `poetry.lock`, null인 `Pipfile.lock` 카테고리나 `packages.lock.json`
  프레임워크, NuGet 버전 3 lock, runtime 대상의 자리가 정해지지 않은 deps.json, 그리고 rpm 소스 하나의
  epoch를 두 가지로 밝히는 SBOM입니다. 아래 각 항목이 자기 것을 밝힙니다.
- **SBOM의 rpm은 자기 시스템에서 소스의 epoch를 가져옵니다(D195 개정).** SBOM 하나에 든 Rocky 8 시스템
  둘이 ecosystem 키 하나를 함께 썼고, 한쪽의 epoch 2 openssl이 나열 순서에 따라 다른 쪽 openssl-libs에
  epoch를 빌려주거나 다른 쪽의 것을 가져갔습니다. 한 순서로는 finding 36개에 exit 1, 다른 순서로는 1개에
  exit 0이었고, 시스템을 따로 읽으면 24개와 0개입니다. 이제 두 순서 모두 24개입니다. 한 시스템이 소스의
  주 패키지나 한 이름을 epoch 둘로 나열하면, epoch를 빌려 올 패키지는 두 epoch를 이유에 담아 평가하지
  않습니다(`--fail-on-incomplete`에서 exit 2). epoch는 수로 비교합니다. epoch 없음, `0`, `00`은 하나입니다.
  이미지의 rpmdb는 바뀌지 않습니다.
- 한 운영체제 선언 아래의 CycloneDX 항목을 다른 선언 아래 같은 이름과 버전의 항목에 더는 접지 않습니다(D195
  개정). 접으면 아키텍처를 밝힌 항목이 그것을 둘 모두에 주었습니다. Wolfi zlib은 애플리케이션이 문서의
  subject일 때 finding 5개, 최상위에 있을 때 15개였습니다. 이제 둘 다 15개입니다. syft와 trivy가 쓰는
  것처럼 두 번 나열된 이미지 하나는 여전히 패키지 하나입니다.
- **SBOM의 Go 패키지를 문서가 이름 댄 모듈로 매칭합니다(D83 개정).** Go 패키지의 이름을 purl에서만
  가져왔습니다. Trivy는 Go purl을 소문자로 바꾸고(`github.com/Azure/...`를
  `github.com/azure/...`로), syft의 1.3.0과 1.20.0 소스는 경로의 세 번째 요소 뒤를 purl의 subpath에
  넣습니다(`.../go-git/go-git@v5.4.2#v5`). 그래서 패키지가 어떤 advisory도 쓰지 않는 이름으로
  조회되고 평가된 것으로 세어졌습니다. 이제 컴포넌트 자신의 이름이 purl과 일치하면 그것이
  모듈입니다. 모듈 열 개짜리 `go.mod`에서 Trivy 0.74.0의 CycloneDX와 SPDX 문서는 이름 10개 중 4개가
  틀리고 finding이 45개였는데, 이제 디렉터리 스캔과 같은 47개를 냅니다. 그런 패키지의 VEX product는
  모듈 자신의 경로로 맞추거나, 문서의 purl이 대소문자만 다를 때 그 purl로 맞춥니다.
- **AlmaLinux, Oracle Linux, Amazon Linux, CBL-Mariner의 Trivy SBOM을 평가합니다(D166 개정). 그런
  스캔에는 OS finding이 새로 생기며, `--fail-on`이 새로 exit 1이 될 수 있습니다.** Trivy는 이들을
  `alma`, `oracle`, `amazon`, `cbl-mariner`라고 부르는데 assay가 아는 배포판이 아니어서 모든 OS
  패키지가 미평가였습니다(Trivy 0.74.0으로 `almalinux:9`에서 159개, `oraclelinux:9`에서 188개,
  Amazon Linux 2023과 2에서 106개와 107개, CBL-Mariner 2.0에서 69개). 이제 그것이 가리키는
  배포판으로 읽습니다. OS 컴포넌트의 이름이 `redhat`이면 RHEL로 읽으므로, RHEL 이미지의 Trivy
  보고서는 이제 배포판과 `--fail-on-eol`이 읽는 지원 종료일을 밝힙니다.
- **Trivy SBOM에서 rpm의 모듈 스트림을 읽습니다(D84 개정).** Trivy는 모듈 레이블을 purl qualifier
  `modularitylabel`과 property로 적습니다. 어느 쪽도 읽지 않았으므로 모듈 rpm은 스트림이 없어
  평가되지 않았습니다. `ubi8/nodejs-18`의 rpm 291개 중 8개이며, 이제 모두 평가되고 finding이 6개
  늘어납니다. 서로 다른 레이블 둘을 적은 컴포넌트는 CycloneDX와 SPDX 모두에서 평가하지 않습니다.
- **Trivy SPDX 문서의 OS 패키지를 소스 패키지로 판정합니다(D84 개정).** Trivy의 SPDX는 소스를
  `sourceInfo`에 적는데 이것을 읽지 않아, 하위 패키지가 자기 이름만으로 조회됐습니다.
  `debian:12.4-slim`은 Trivy의 SPDX에서 finding 40개, CycloneDX에서 370개였습니다. 이제 두 형식이
  같은 finding을 냅니다(Debian 370개, CBL-Mariner core 151개, `ubi8/php-74` 7,576개). Trivy SPDX
  문서의 apk 패키지는 여전히 평가되지 않으며 그렇다고 알립니다. 그 purl은 릴리스만 적고 배포판을
  적지 않습니다.
- purl을 적은 CycloneDX `file` 컴포넌트를 패키지로 읽습니다(D83 개정). syft가 쓰는 purl 없는 파일
  목록과 함께 세지도 않고 버렸습니다. cdxgen이 실행 파일에 쓰는 것처럼 purl이 `pkg:generic`인 것은
  여전히 파일 목록입니다.
- 반복된 컴포넌트 참조가 문서에 적힌 것 외에 간선을 1,048,576개 넘게 더할 SBOM은 거부하며 exit
  2입니다(D124 개정). 참조 하나 아래에 컴포넌트 수천 개를 둔 몇 킬로바이트짜리 문서가 기가바이트를
  요구했습니다.
- **VEX: 이미지 product의 어느 식별자가 적은 태그든 문장을 좁힙니다(D121 개정).** 저장소만 적은 purl
  옆의 `"@id": "ghcr.io/org/app:1.0"`이 모든 태그에 적용되어, 1.0을 두고 쓴 `not_affected`가 2.0의
  finding을 억제했습니다. `@id`의 태그는 purl의 저장소를 이름 댈 때 칩니다. 제품 레이블이나 다른
  저장소의 태그는 아무것도 더하지 않습니다.
- SARIF: 아키텍처만, 또는 purl만 다른 한 패키지의 두 설치는 경고 둘입니다(D55 개정). 지문 하나를
  함께 써서 한쪽의 면제가 둘 모두의 면제로 읽혔습니다. 두 지문 값은 그 결과들에서만 바뀌며, 코드
  스캔은 그것들을 새 경고로 한 번 보여 줍니다.
- Windows의 SARIF: Java 아카이브나 Go 바이너리 대상의 finding이 실행 수준 결과가 가리키는 파일
  `file:///C:/work/app.jar`를 가리킵니다. 전에는 `C%3A%5Cwork%5Capp.jar`라고 적었습니다(D55 개정).
  지문은 바뀌지 않습니다.
- 비어 있거나 마지막 규칙이 주석 처리되어 규칙이 없는 `.assay.yaml`은 규칙이 없는 설정입니다(D102
  개정). `parse ignore config .assay.yaml: EOF`로 실패했고, 이 파일은 저절로 찾아지므로 그
  디렉터리의 모든 스캔이 exit 2였습니다.
- 테이블 출력: 앞에 ASCII가 아닌 글자가 있는 행에서도 심각도 색이 심각도 칸을 덮습니다(D107 개정).
  파이프로 보낸 출력은 바뀌지 않습니다.
- SPDX: 형식 때문에 거부된 패키지(D198)는 그 패키지의 어느 purl이 먼저 적혔든 거부된 purl과 그 유형을
  보여 줍니다. 다른 purl이 먼저 오면 보고서는 거부된 purl에 관한 이유 옆에 그 다른 purl을 적었습니다.
  개수와 종료 코드는 바뀌지 않습니다.
- `db build`는 패키지 이름, 버전 키, 식별자가 null이거나 비었거나 앞뒤에 공백이 있는 Alpine secdb 파일을
  거부하며, 파일과 `ALPINE_SECDB_ENABLE=0`을 이름 댑니다(D190 개정). null이거나 빈 식별자는 패키지를 센
  채로 문제없이 빌드되었으므로, v3.25 community 파일이 보충 행 198개 중 125개를 잃는 동안(보충 레코드
  192개에서 142개) 게시 가드는 움직이지 않았습니다. 2026-12-14의 파일 47개에는 그런 것이 없습니다. 패키지는
  그대로 둔 채 그 수정 일부를 통째로 잃는 파일은 여전히 보지 못합니다.
- `db push`는 Alpine secdb 파일이 패키지를 여전히 이름 대지만 그중 CVE 수정을 이름 대는 패키지가 게시된
  빌드보다 5%보다 많이 적은 데이터베이스를 거부합니다(D190 개정 2026-12-16). v3.25 community에서 그런 패키지
  512개 중 52개의 CVE 행을 다른 식별자로 바꾸거나 수정 버전을 "0"으로 바꾼 파일이 빌드되고 게시되었습니다.
  이 개수는 패키지 수 옆에 기록합니다(`providers.osv.secdb_fix_bearing`, 주석 `dev.assay.secdb-fix-bearing`;
  2026-12-14에 패키지 10,451개 중 10,293개). `secdb_files`는 바뀌지 않으며, 그런 기록이 없는 오늘 게시된
  아티팩트와는 아무것도 비교하지 않습니다. 패키지마다 CVE 수정 하나를 남긴 채 다른 것을 잃는 파일은 여전히
  보지 못합니다.
- cdxgen `-t os` 문서(cdxgen 13.5 이상)의 OS 패키지를 평가합니다. cdxgen 13.10.1이 Debian 12
  컨테이너에서 만든 문서는 deb 패키지 413개가 하나도 평가되지 않았고, RHEL 9 컨테이너의 문서는 rpm
  패키지 301개가 그랬으며, 둘 다 게이트 없이 exit 0이었습니다. 이제 두 문서 모두 그 문서를 만든
  이미지를 직접 스캔한 결과와 패키지별로 일치합니다. 버전이 같은 deb 패키지 390개 중 390개, rpm
  패키지 301개 중 295개입니다. 나머지 6개는 문서가 스트림을 밝히지 않은 모듈 빌드이고, 전과 같이
  미평가로 셉니다. 바뀐 읽기는 네 가지입니다.
  - 이름이 이 빌드가 아는 배포판이 아니고 `syft:distro:id`도 없는 operating-system 컴포넌트는 버전이
    있어도 운영체제를 선언하지 않습니다. cdxgen은 실행 중인 커널 이미지를 `os-image`라는 이름의
    operating-system 컴포넌트로 적는데, 이것이 패키지마다 있는 `distro` qualifier를 꺼 버렸습니다.
    Syft가 밝힌 ID와, 아는 배포판의 권고 키 없는 릴리스(`debian` `sid`)는 전과 같이 문서의
    운영체제입니다.
  - `distro=redhat-<버전>`을 RHEL로 읽습니다. 다른 배포판 선언 곁에 있으면 `rhel-<버전>`과 같이
    D202를 적용합니다.
  - purl의 버전과 `epoch` qualifier에 두 번 적힌 epoch(`dbus@1:1.12.20-10.el9_9.1?epoch=1`)는 하나의
    epoch입니다. 전에는 `1:1:1.12.20-10.el9_9.1`로 읽었습니다. 두 값이 다르면 CycloneDX와 SPDX
    모두에서 그 패키지를 평가하지 않습니다.
  - purl이 소스 패키지를 밝히지 않으면 cdxgen의 `cdx:deb:source`와 `cdx:rpm:sourceRpm` 속성에서
    읽습니다.

  옛 표기(cdxgen 13.4.0까지. 12.9.3이 아직 npm에서 `@cyclonedx/cdxgen`의 `latest`입니다)는 purl에
  `distro` qualifier도, 소스도, rpm 릴리스도 없습니다. 그 OS 패키지는 전과 같이 미평가로 보고합니다.
- Trivy CycloneDX 문서의 rpm 패키지를 소스 패키지로 판정합니다. Trivy는 소스를
  `aquasecurity:trivy:Src*` property에 적는데 이것을 deb와 apk에서만 읽었습니다. 그래서 rpm
  하위 패키지는 자기 이름으로만 조회되고 evaluated로 집계됐습니다. 실제 `trivy vm` Rocky 9
  문서에서 rpm 421개가 모두 소스를 적었고 읽힌 것은 0개였습니다. `openssl-libs` 3.0.7-24.el9는
  소스 `openssl`의 발견 12건 중 2건만 보였습니다. 소스 버전은 Trivy의 version-release이고, epoch는
  문서의 다른 목록에서 놓습니다(D153). Azure Linux와 Photon 키에는 epoch가 없습니다. Trivy가 옆에 적는
  epoch는 바이너리 패키지의 것이라 쓰지 않습니다. 2026-12-23의 몇 시간 동안 이것을 소스의 것으로
  읽었고, 그때 패치된 `ubi8/php-74`에 perl 거짓 발견 10건이 나왔습니다. purl 자신의 `upstream`
  qualifier가 있으면 전처럼 그것을 씁니다.
- 로컬 버전 표기가 붙은 PyPI 빌드(`torch 2.0.0+cu118`)가, 그 공개 버전을 나열하거나
  `last_affected`로 그 버전에서 끝나는 레코드에 맞습니다. PEP 440은 `2.0.0+cu118`을 `2.0.0`보다
  위로 정렬하는데, 이 순서를 "목록에 있다"와 "이하"에도 그대로 써서 그 빌드가 영향 없음으로
  판정됐고 아무것도 집계되지 않았습니다. 이제 레코드의 버전에 로컬 표기가 없으면 이 두 비교에서
  설치 버전의 로컬 표기를 뺍니다. PEP 440의 매칭 규칙 그대로입니다. 배타적인 `fixed` 경계는
  바뀌지 않았습니다. `2.0.0+cu118`은 전처럼 `2.0.0`에서 수정된 것으로 봅니다.
- 레지스트리 호스트로 시작하는 `pnpm-lock.yaml` 키(`registry.npmjs.org/lodash/4.17.20`. pnpm이
  lockfile 버전 6까지, 프로젝트의 레지스트리가 아닌 곳에서 받은 패키지에 쓰는 형태)를 그 항목이
  적은 패키지로 읽습니다. 전에는 호스트가 이름에 남았습니다. lodash 4.17.20이
  `registry.npmjs.org/lodash`로 카탈로그되어 evaluated로 집계됐고 어떤 권고와도 맞지 않았습니다.
  키에 호스트나 경로가 있는데 항목이 일치하는 `name:`을 적지 않으면 이제 집계되는 skip입니다.
  그런 lockfile은 `--fail-on-incomplete`에서 exit 0 대신 exit 2가 됩니다.
- `db status`는 다이제스트로 받은 데이터베이스의 다이제스트를 한 번만 씁니다. `pulled:` 줄이
  `repo@sha256:…@sha256:…`로 나왔습니다.
- `db push`는 한 데이터베이스를 한 레이어 다이제스트로 게시합니다. 바뀌지 않은 같은 데이터베이스가 push
  열두 번에 세 가지 다이제스트로 레지스트리에 올라갔습니다. 담기 전의 compaction에서 bbolt가 버킷 둘을 map
  순서로 배치했기 때문입니다. 내용은 매번 같았지만(`db verify` 통과) 다시 게시하면 새 서명이 필요할 수
  있었습니다. 이제 compaction은 버킷마다 먼저 커밋합니다. 이 변경 뒤 첫 게시는 데이터가 같아도 다이제스트가
  새로 나옵니다.
- `db push`는 담는 동안 데이터베이스와 그 gzip을 메모리에 들지 않습니다(7.5 GB 데이터베이스에서 9.3 GB였고
  이제 59 MB). 레이어의 바이트는 같습니다.
- **`db build`는 읽지 않은 NVD 창을 더 이상 커버한 것으로 기록하지 않습니다(D65 개정).**
  `totalResults: 0`인 200 응답을 그 창의 내용으로 받아들였습니다. 아무것도 저장되지 않았는데
  커버리지의 끝이 요청의 끝으로 옮겨 갔고, 다음 delta는 아무도 읽지 않은 rating을 지나
  이어받았습니다. 이제 빈 응답은 두 경우에 다시 요청하고, 그래도 비어 있으면 빌드를 실패시킵니다.
  실행 전 24시간 안에 끝나는 24시간 이상의 창, 그리고 레코드가 있던 페이지 뒤의 모든 페이지입니다.
  실행보다 24시간 넘게 앞서 닫힌 창은 첫 요청에서 여전히 비어 있을 수 있습니다. NVD는 각 레코드의
  현재 `lastModified`로 거르므로, 오래된 기간은 그 레코드들이 다시 수정되면서 비기
  때문입니다(2022-01과 2023-08 사이에서 표본으로 고른 창은 2026-12-23에 모두 0으로 답했습니다). 그런
  슬라이스를 거부했다면 backfill이 거기서 끝났을 것입니다.
- `db build`는 Red Hat이나 SUSE의 `changes.csv`에 행이 하나도 없으면 실패합니다(D135 개정). 이
  파일은 피드가 게시하는 모든 문서를 나열하므로, 비어 있으면 실패한 다운로드입니다. 지금까지는
  "아카이브 이후 바뀐 것이 없다"로 읽혔고, 빌드는 아카이브만으로 계속했습니다.
- `cveID`의 앞이나 뒤에 공백이 있는 KEV 항목은 그것이 가리키는 CVE 아래 저장됩니다(D86 개정). 적힌
  그대로 저장했을 때는 어떤 finding도 가리키지 않는 rating이었고, `--fail-on-kev`가 그 CVE를
  지나쳤습니다.
- `db push`는 실패한 검사가 잃은 것을 모두 이름 댑니다. 전에는 첫 손실만 이름 댔습니다(D28 개정).
  전체 건수, 누락된 provider와 생태계 각각, 줄어든 키 각각을 거부 메시지와 강제한 push의 경고에
  적습니다. 무엇을 거부하는지는 바뀌지 않습니다.
- **`db push`는 advisory가 게시된 것보다 오래된 데이터베이스를 거부합니다(D28 개정).**
  `--ratings-only` 빌드는 seed의 advisory를 자기 빌드 시각 아래 담습니다. 그래서 태그가 가진 것보다
  오래된 아티팩트에서 seed한 빌드가 빌드 시각 검사를 통과했고, 새 advisory 위에 오래된 advisory를
  올렸을 것입니다. 이제 매니페스트가 advisory를 언제 빌드했는지
  밝히며(`dev.assay.advisories-built-at`), advisory가 더 이른 쪽인 후보는 거부됩니다. `--force`로
  해제합니다. 이 주석이 생기기 전에 게시된 태그와는 이것으로 비교하지 않습니다.
- `db build --seed <reference>`는 그 참조가 없으면 실패합니다(D60 개정). 이전 스키마의 태그로
  넘어가는 것은 이 바이너리 자신의 스키마 태그에만 해당합니다. 존재하지 않는 다이제스트나 다른
  태그를 주면 지금까지는 이전 스키마의 데이터베이스에서 seed하고 exit 0으로 끝났습니다.
- 게시하는 워크플로(`db-publish`, `db-backfill`, `db-sign`)는 `main`에서만 돕니다(D138 개정). 다른
  ref에서 dispatch하면 게시 job이 첫 단계에서 멈추고, 그 실행은 `status.json`에 아무것도 쓰지 않으며
  이슈도 열지 않습니다.
- 이름이 숫자로 시작하는 Rocky Linux나 AlmaLinux 모듈을 온전히 읽습니다(D82 개정). `389-ds:1.4`를
  `ds:1.4`로 읽었는데, 이는 어떤 패키지도 밝히지 않는 스트림입니다. 그래서 그 모듈이 설치된 Rocky
  Linux 8이나 AlmaLinux 8의 389-ds-base는 자기 모듈 레코드 어느 것과도 매칭되지
  않았습니다(2026-12-23에 측정한 두 아카이브에서 레코드 24개). 다음에 게시되는 데이터베이스부터
  적용됩니다.
- Oracle Linux: 한 패키지를 한 CVE에 대해 rpm이 같다고 읽는 버전들(`5.el9_4`, `5.el9.4`)로 고치는 두
  advisory를 모두 유지합니다(D144 개정). 하나가 버려졌고, 어느 쪽인지는 빌드마다 달라졌습니다.
  게시된 데이터베이스에서 그런 쌍은 발견되지 않았습니다.
- `db push --force`는 게시된 매니페스트에 읽히지 않는 주석이 있을 때 더 이상 모든 검사를 지나쳐 게시하지
  않습니다. 그 경우를 비교할 수 없는 것으로 다뤄, 해결 방법 없이 거부했고 `--force`에서는 손실을 하나도 이름
  대지 않는 경고 한 줄과 함께 게시했으며, 그렇게 secdb 파일의 패키지 손실이 나갔습니다. 이제 게시된 레이어
  안의 데이터베이스와 비교합니다. 거부와 강제한 push의 경고는 처음 실패한 검사 하나가 아니라 실패한 검사를
  모두 이름 댑니다. 읽을 수 없는 레지스트리를 지나 강제한 push는 비교하지 않았다고 말합니다. 메타데이터
  오류는 각각 자기 주석 이름을 댑니다.
- `db build`는 릴리스 검사가 읽는 Photon(`cve_id`, `pkg`, `res_ver`, `status`)과 Amazon Linux(업데이트 id)
  필드를 잘라 냅니다. Azure Linux의 `<evr>`는 이미 그랬습니다(D199 개정). 다른 릴리스의 공백 붙은
  `8.0.2-1.ph3 `나 ` ALAS2023-...`는 URL의 릴리스 아래 저장되었고 이제는 거부됩니다. 실제 행에는 그런
  공백이 없으므로 오늘의 데이터베이스는 바뀌지 않습니다.
- **dpkg 데이터베이스가 둘이거나 apk 데이터베이스가 둘인 이미지는 패키지가 든 쪽에서 읽고, 다른 쪽은
  보고합니다(D170 개정). `--fail-on-incomplete`가 새로 exit 2가 될 수 있습니다.** rpm 데이터베이스가
  2026-12-16부터 따르는 규칙이 이제 나머지 두 형식에도 적용됩니다. `status.d` 위에 패키지 하나짜리
  `status` 파일을 쓴 distroless 이미지는 아무 말 없이 finding 119개에서 0개가 되었고, `usr/lib`의
  데이터베이스 위에 레코드 하나짜리 `lib/apk/db/installed`를 쓴 Wolfi 이미지는 123개에서 0개가
  되었습니다. 이제 두 번째 데이터베이스는 인벤토리에 없는 패키지를 담고 있거나 읽히지 않을 때
  `unread[]`에 나열합니다. 인벤토리에 없는 것을 하나도 기록하지 않은 데이터베이스는 나열하지 않습니다.
  `status.d` 옆에 빈 `status` 파일이 있거나 실제 apk 데이터베이스 옆에 빈 것이 있는 이미지는 exit
  2였는데 이제 스캔합니다.
- **이미지 스캔의 `--timeout`이 레이어 항목 하나 안에서도 지켜집니다(D112 개정).** 데드라인을 항목
  사이에서만 확인했으므로, 1테라바이트를 선언한 Go 바이너리, Java 아카이브, 런타임 버전 텍스트 항목은
  `--timeout 2s`를 26초 기다리게 했고, 더 큰 것은 끝없이 기다리게 했습니다. 이제 적어도 1 MiB를 읽을
  때마다 한 번 확인합니다. 같은 이미지가 2.0~2.4초 만에 돌아옵니다.
- 이름이 4,096바이트보다 긴 이미지 항목은 들여다보지 않고, 대상이 4,095바이트보다 긴 링크는 따라가지
  않습니다(D112 개정). 둘 다 읽지 않음으로 나열합니다. 이를 해석하는 데 이름 하나에 최대 38초가
  걸렸습니다.
- 파일 목록이 적는 경로가 512 MiB를 넘거나, 레코드들이 오버플로 페이지를 함께 써서 파일 자체보다 많은
  바이트를 담는 패키지 데이터베이스는 거부합니다(D112 개정). 200 KB 데이터베이스가 메모리를 한도 없이
  요구할 수 있었습니다.
- **이미지 안의 Go 바이너리 가운데 빌드 정보가 있는데 파싱되지 않는 것은 읽지 않음으로 나열합니다(D180
  개정). `--fail-on-incomplete`가 새로 exit 2가 될 수 있습니다.** Go 바이너리가 아닌 파일로 여겨
  말없이 버렸습니다. 섹션 헤더 테이블이 없는 것처럼 `debug/buildinfo`가 빌드 정보를 찾지 못하는
  바이너리는 이제 읽습니다.
- 이미지 스캔이 egg 디렉터리로 설치된 Python 배포본, 곧 `<name>.egg/EGG-INFO/PKG-INFO`를 읽습니다(D178
  개정). zip으로 묶인 `.egg`는 여전히 읽지 않습니다.
- 파일 끝을 지나치는 슬라이스가 있는 유니버설(멀티 아키텍처) Go 바이너리는 들어맞는 슬라이스를 읽고,
  나머지 슬라이스는 이름을 대고 셉니다(D181 개정).
- `requirements.txt`: 줄은 Python이 끝내는 곳에서 끝납니다(D38 개정). 캐리지 리턴만으로 쓴 파일을 한
  줄로 읽었으므로, 주석 뒤의 고정된 requirement는 패키지가 아니었습니다.
- **병합 충돌이 든 `Gemfile.lock`은 읽지 않습니다(D200 개정). `--fail-on-incomplete`가 새로 exit 2가
  될 수 있습니다.** 충돌 표식마다 그 앞의 gem 목록이 끝났습니다. finding 62개짜리 lockfile에 충돌이 든
  것이 0개, exit 0으로 스캔되었습니다. 이제 Bundler 자신이 거부하듯, 표식의 줄과 함께 파일을 읽지
  않음으로 나열합니다.
- 위쪽 레이어가 링크로 바꾼 이미지 디렉터리는 더 이상 아래 레이어에서 읽지 않습니다(D54 개정).
  dpkg의 `status.d`와 journal, pacman의 데이터베이스, Bitnami의 marker를 오래된 사본으로 읽고
  있었습니다. pacman 데이터베이스가 링크 뒤로 옮겨진 이미지는 옛 인벤토리로 스캔되어 exit 0이었고,
  이제 exit 2로 끝납니다. 그런 링크 뒤에 있는 것은 여전히 읽지 않습니다.
- 디렉터리 스캔이 `gems.locked`와 `packages.<project>.lock.json`을 읽습니다. Bundler와 NuGet이 자기
  lockfile에 붙이는 다른 이름입니다(D69 개정). 둘 다 찾지 않고 있었습니다.
- **`pom.properties`가 해석되지 않은 Maven 표현식을 담은 Java 아카이브는 패키지를 이름 대지
  않습니다(D196 개정).** `version=${revision}`이면 그 텍스트 그대로 카탈로그했습니다. log4j-core는
  finding 8개 중 3개만 냈고 Log4Shell은 없었으며, 평가된 것으로 집계되었습니다. 이제 평가하지 않은
  것으로 세고 `unidentifiedArchives[]`에 나열합니다.
- **그 도구가 쓰는 것이 아닌 lockfile은 더는 깨끗한 것으로 읽지 않습니다(D200 개정).
  `--fail-on-incomplete`에서 exit 0이 exit 2가 될 수 있습니다.**
  - `poetry.lock`, `Cargo.lock`, `uv.lock`에서 테이블 헤더도 `key = value`도 아닌 줄은 파일을 읽지 않음으로
    만듭니다. `package = []` 뒤에 `invalid input`이 오는 파일은 빈 `poetry.lock`이고 exit 0이었습니다.
  - `[[package]]`가 없는 `poetry.lock`은 현재 Poetry가 쓰는 `[metadata]` `lock-version`이나 Poetry
    1.0.0~1.0.5의 `[metadata]`(Fixed 참조)를 지녀야 하며, `package = []`만 있는 것은 읽지 않습니다. 괄호 안에 탭을 넣어 쓴 것은 이제 빈 것으로 읽습니다(exit 2에서
    0).
  - `null`인 `Pipfile.lock` 카테고리, `null`인 `packages.lock.json` 프레임워크, `dependencies`도 지닌 NuGet
    버전 3 `packages.lock.json`은 읽지 않습니다. 패키지가 든 버전 3 lock은 finding 하나로 읽혀 exit 1이었습니다.
  - `runtimeTarget`이 없거나 문서에 없는 대상을 가리키는 deps.json은 모든 대상을 `libraries`와 대조합니다.
    어느 것도 나열하지 않는 배포된 라이브러리는 평가하지 않은 것으로 한 번 셉니다. 전에는 넘어가 exit 0이었습니다.
- **비었거나 공백이 붙은 이름과 버전은 그 형식으로 판정합니다(D200 개정).** 공백뿐이거나 앞뒤에 공백이
  붙은 Composer, npm, NuGet 이름은 카탈로그되어 아무것과도 맞지 않았고 exit 0이었습니다. 이제 평가하지 않은
  것으로 셉니다(`--fail-on-incomplete`에서 exit 2). 공백이 붙은 Composer나 npm 버전은 그 도구들이 읽듯 잘라
  낸 버전으로 읽습니다. ` 4.17.20 `의 npm `lodash`는 불완전 검사 10개에서 finding 4개가 되었습니다. 공백뿐인
  버전은 apk 레코드를 포함해 모든 리더에서 버전이 없는 것입니다. 다른 형식은 공백이 붙은 이름이나 버전을
  적힌 대로 둡니다.
- **중첩 Java 아카이브 안의 패키지는 중첩 단계를 이름 댑니다: `locations[].entryPath`, JSON
  `schemaVersion` 42, 추가적 변경(D201 개정).** `a.jar!b.jar`라는 이름의 항목과 중첩된 `a.jar` 안의
  `b.jar`는 위치 문자열 하나를 가졌습니다. 바이트까지 같은 finding 둘, SARIF fingerprint 하나, 같은
  `--explain` 줄이었습니다. `path`는 바뀌지 않습니다. 매처의 위치 키, SARIF(`logicalLocations`, 그리고
  충돌하던 결과에만 새 fingerprint), `--explain`(`(nested entries ...)`)이 단계를 읽습니다. 종료 코드는
  바뀌지 않습니다. 중첩 아카이브 밖의 위치와 충돌하지 않았던 fingerprint는 모두 그대로입니다.

### Security

- **레지스트리 오류가 더 이상 자격 증명이나 서명된 주소를 되풀이하지 않습니다(D118 개정). `db update`, `db build --seed`,
  `db push`는 모든 릴리스, 스캔은 v0.9.0 이후에 해당합니다.** 이 명령들은 실패한 credential helper의 출력(로그인 자체일
  수 있습니다), `DOCKER_AUTH_CONFIG`의 일부, 그리고 레지스트리가 요청을 리다이렉트한 주소를 서명째로 출력할 수 있었습니다. 상태 게시
  도구는 같은 글을 공개된 `status.json`에 썼습니다. 스캔도 그 주소와, 대상에 적어 넣은 로그인이나 쿼리를 출력했습니다. 이제 이 가운데 어느 것도
  출력하지 않으며, 레지스트리 자신의 형식이 아닌 거부 응답 본문도 출력하지 않고 상태 코드만 보입니다. 그런 실패의 로그를 보관하고 있다면 그 안의
  로그인을 교체하세요. 여전히 보이는 것은 주소의 경로, 터미널에서 credential helper가 stderr에 쓰는 것, 파일 경로처럼
  시작하는 대상입니다.

- `golang.org/x/net` 0.56.0 → 0.57.0, `golang.org/x/text` 0.38.0 → 0.40.0. GO-2026-5026(`x/net/idna`가
  거부해야 할 ASCII 전용 Punycode 라벨을 받아들임)과 `x/text`의 잘못된 입력에서의 무한 루프 때문입니다.
  둘 다 소스 URL의 호스트를 정규화하는 `cmd/scandiff`에서만 닿았고, `assay` 바이너리는 이들을 임포트하지
  않습니다. 이 변경으로 `golang.org/x/sys`가 0.46.0 → 0.47.0으로 함께 올라가며, 이쪽은 `assay` 바이너리가
  링크합니다(Windows 터미널 색상과 최종 경로).

## [0.21.2] - 2026-12-09

### Changed

- 테이블 출력: finding이 하나라도 있는 스캔은 요약 줄 아래에 심각도별 개수를 출력합니다.
  `by severity: 1 critical, 2 high, 0 medium, 4 low, 0 unknown`. 다섯 밴드는 항상 나오고
  `none`은 그 밴드의 finding이 있을 때만 붙으므로, 이 줄의 합은 finding 개수와 같습니다.
  파이프나 파일로 내보낼 때도 출력되므로 finding이 있는 스캔의 테이블 출력은 한 줄 길어집니다.
  요약 줄 자체와 종료 코드, JSON 보고서는 바뀌지 않았습니다. (D107 개정)
- 테이블 색상: low finding은 청록색입니다. low와 unknown이 둘 다 흐린 색이어서 평가되지 않은
  finding이 low처럼 보였습니다. 색상은 지금처럼 `NO_COLOR`가 없거나 비어 있는 터미널에서만 나옵니다.

### Fixed

- `assay --help`와 `assay scan --help`가 이미지 스캔이 읽지 않는 애플리케이션 패키지에 Python을
  넣어 두고 있었습니다. D178 이후 표준 site 디렉터리의 Python 패키지는 읽으며, 스캔의 stderr
  안내문도 그렇게 말합니다. 도움말은 또 `--platform`의 기본값을 "this host's platform"이라고
  했습니다. 실제 기본값은 README대로 바이너리 아키텍처의 linux입니다. 도움말 문구만 바뀌었고
  동작은 바뀌지 않았습니다.
- README: 이미지 스캔이 읽는 Python site 디렉터리에 `usr/local/lib64`를 더했고, 설치 문단은
  설치 스크립트의 실제 순서(에셋을 받고, 서명과 체크섬을 검증한 뒤 설치)를 적습니다.
- README: 데모 이미지를 `assay scan alpine:3.19`의 실제 실행 캡처에서 다시 생성했습니다
  (`scripts/make-demo-svg.py`). 2026-08-27 이미지는 표가 7열(`ALIASES` 포함)인데 6열이었고,
  터미널에 보이는 stderr 줄과 EOL·coverage 줄이 없었으며, 바이너리가 출력하지 않는
  "...and 4 more" 줄과 지금 명령의 모양과 다른 요약된 `db status`가 있었습니다. 새 이미지는
  실행 결과를 터미널 너비에서 줄바꿈한 그대로 보여 주고, 각 열을 위치로 배치해 반복 공백을
  합치는 렌더러에서도 표가 어긋나지 않습니다. 위의 `by severity` 줄이 나오며, v0.21.1은 이 줄을
  출력하지 않습니다.

## [0.21.1] - 2026-12-09

### Changed

- `install.sh`와 `install.ps1`: 다운로드가 실패하면 실패한 URL을 알리고 README의 "GitHub 다운로드 시간이
  초과되면" 절(영문 "If GitHub downloads time out")을 안내합니다. 릴리스 아카이브를 받는 중에 네트워크가 연결을 끊으면
  `curl: (35) ... Connection reset by peer`만 출력돼 릴리스가 잘못된 것처럼 읽혔습니다. 다운로더의
  메시지와 종료 코드는 그대로이고, 재시도는 하지 않으며(`scripts/recover-install.py`가 이미 자산
  호스트의 다른 주소로 재시도합니다), `ASSAY_RELEASE_DIR`로 설치할 때는 안내가 나오지 않습니다.
  이 안내는 v0.21.1 설치 스크립트부터 나옵니다. v0.21.0 설치 스크립트에는 없습니다.
- README: 빠른 시작을 첫 스캔에 필요한 두 명령, `assay db update`와 `assay scan alpine:3.19`로
  줄였습니다. 여덟 줄짜리 CI 예시는 "CI에서 빌드 게이트로 쓰기" 절로 옮기고 각 줄과 옵션의 용도를
  표로 붙였습니다. 명령과 옵션은 바뀌지 않았습니다.

## [0.21.0] - 2026-12-09

### Changed

- Alpine 패키지가 있는 대상은 그 패키지를 무엇으로 평가하는지 밝힙니다(D179). "Assay's Alpine assessment
  covers the fixes the distribution has published. A CVE with no recorded fix may exist." Assay의
  데이터베이스에는 Alpine이 게시한 수정이 들어 있습니다. Alpine의 자체 데이터에는 패키지가 어떤 CVE에
  처음부터 영향이 없다는 진술도 `secfixes["0"]` 아래에 있는데(busybox `CVE-2021-42373`), 데이터베이스는 그
  진술을 싣지 않습니다. 같은 패키지와 CVE에 Alpine이 게시한 수정이 있으면 그 수정은 다른 수정과 똑같이
  실리고 판정에 쓰입니다(Alpine 3.25 zlib `CVE-2026-22184`, `"0"`과 `1.3.2-r0` 양쪽에 있음). 매칭할 기록이
  없는 것은 게시된 수정이 없는 CVE입니다. 지원 중인 Alpine 3.25 이미지에서
  데이터베이스에 수정이 없는 busybox CVE 두 건을 측정했고, 그때 스캔은 apk finding을 하나도 보고하지 않았습니다.
  이 문장은 표·JSON·SARIF 실행의 stderr `note:`, JSON의 `assessmentScope[]`, SARIF의 note 수준 결과와
  알림 `assay/assessment-scope`, `--explain`에서 Alpine finding 아래의 `scope:` 줄로 나옵니다. 스캔이
  아니라 데이터를 설명하므로 데이터베이스에 없는 릴리스에도 나오며, finding, 카운터, 종료 코드를 바꾸지
  않습니다. JSON 보고서 스키마 28 (추가).
- 주간 스캐너 차등 검사: `grypeOnlyAdjudicated` 항목은 `vendorFixed`와 `vendorNotAffected` 중 정확히 하나를
  적습니다. `vendorNotAffected`는 소유 패키지에 그 코드가 처음부터 없었다는 배포판의 사유이고, 적을 수정
  버전이 없는 항목에 씁니다. ubuntu2204는 `CVE-2022-0563`을 이렇게 등록합니다. Canonical은 `chfn`과
  `chsh`를 `passwd`에서 빌드하고, 고정한 이미지에서 두 파일은 `util-linux`가 아니라 `passwd`의 파일입니다.
  grype는 `util-linux`의 `/usr/bin/getopt`에서 버전을 읽었습니다. 이 대상은 다시 `ok`입니다. 프로젝트 자체
  CI만 바뀌고 바이너리는 그대로입니다.

### Fixed

- SARIF: 스캔 대상 전체에 대한 결과가 실제로 스캔한 파일을 가리킵니다(QA 2026-12-08). 대상 문자열을
  `artifactLocation.uri`에 입력한 그대로 썼기 때문에 SBOM `clean Alpine #1.cdx.json`은 경로
  `clean Alpine `과 fragment `1.cdx.json`으로, Windows 드라이브 경로는 스킴 `c`로 해석됐습니다. purl이나
  버전이 없는 컴포넌트의 not-evaluated 결과, `assay/frozen-data`, `assay/inventory-scope`,
  `assay/assessment-scope`가 모두 그랬습니다. 이제 파일·디렉터리 대상은 경로로 되돌아가는 URI 참조로
  쓰고, Windows 드라이브 경로와 UNC 경로는 `file` 스킴 아래에 씁니다. 레지스트리 참조는 그대로이고,
  `docker-archive:`와 `oci-dir:` 대상은 접두사를 유지한 채 경로를 인코딩합니다. 인코딩할 문자가 없는
  경로는 전과 같이 쓰되, Windows에서는 달라지고 `sbom:`, `dir:`, `file:`, `jar:` 접두사는 더 이상
  포함하지 않습니다. Windows 확장 길이 경로(`\\?\C:\...`)는 그것이 가리키는 드라이브 경로나 UNC 경로로
  쓰고, 드라이브 상대 경로(`C:sbom.json`)와 드라이브 없이 루트에서 시작하는 경로는 먼저 절대 경로로 풀며,
  슬래시 두 개로 시작하는 POSIX 경로는 호스트가 빈 `file` 스킴으로 씁니다. 서버 이름이 URI 호스트가 될 수
  없는 UNC 경로(`localhost` 포함)도 그렇게 씁니다. 어느 경우도 다른 파일이나 호스트로 해석되지 않습니다.
  Windows에서는 위치가 담을 경로를 Win32 방식과 적힌 그대로의 방식으로 모두 열어, 둘 다 스캔이 읽은
  파일일 때만 씁니다. 아니면 파일 자체의 최종 경로를 시도합니다. 그래서 `\\?\` 접두사 없이 입력한
  `bill.cdx.json.`은 실제로 읽은 파일로, 볼륨 GUID 경로는 드라이브 문자 아래 경로로 위치를 씁니다.
  `\\?\` 접두사로만 닿는 이름(점이나 공백으로 끝나는 이름)은 Python, Node, .NET 모두에서 같은 파일을
  여는 URI가 없습니다(측정: 어느 표현이든 적어도 한 곳에서 `bill.cdx.json`을 열었습니다). 그래서 대상에 대한
  결과는 위치를 싣지 않고, 그런 결과가 있는 실행은 알림과 stderr 한 줄로 그 사실을 밝힙니다. `oci-dir:`
  대상은 쓰는 경로에 `@` 선택자를 유지합니다. 다만 그 경로에 선택자를 붙인 이름이 별개의 디렉터리로
  읽히면(`layout@stable` 디렉터리 옆의 `layout@stable.`) 위치를 싣지 않습니다. 위치는 결과가
  어떤 대상에 관한 것인지 알려 줄 뿐 다시 스캔하는 수단이 아닙니다. 보고서에 기록된 다이제스트와
  플랫폼으로 같은 이미지를 다시 스캔하는 방법은 `docs/compatibility.ko.md`에 있습니다.
- 주간 스캐너 차등 검사는 `vendorFixed`나 `vendorNotAffected`가 공백뿐인 `grypeOnlyAdjudicated` 항목을
  거부합니다(QA 2026-12-08). `"vendorNotAffected": "   "`를 사유가 있는 것으로 받아 그 튜플을 세지
  않았습니다. 이제 둘 다 없는 항목과 마찬가지로 설정 오류입니다. 다른 필수 필드도 같은 방식으로
  확인하고, `source`는 호스트가 있는 https URL이어야 합니다. `https://`, `https:///ubuntu.com/...`,
  두 번 붙여 넣은 URL이 접두사 검사를 통과하고 있었습니다. 호스트는 이름이거나, 유효한 IPv4
  주소이거나(`256.256.256.256`은 거부), 대괄호로 감싼 IPv6 주소입니다. 포트를 적었다면 1에서 65535
  사이의 숫자여야 하므로 `https://ubuntu.com:443/...`은 포트 없는 URL과 같은 출처입니다.
  규칙은 한쪽 방향입니다. 브라우저의 URL 파서가 거부하는 호스트는 절대 받지 않습니다. 호스트를
  IDNA(UTS #46)에 통과시키고, 그 결과가 원래와 달라지지 않는 형태만 받습니다. 그래서 평범하게 쓴 국제화
  도메인 이름(`안녕.example` 또는 그 `xn--` 형태. 레이블마다 따로 보므로 `예시.xn--3e0b707e`는
  `예시.한국`과 같은 호스트)은 통과하고, 전각 x가 든 `256.256.256.0ｘ10`, 히브리
  문자와 라틴 문자를 섞은 레이블, 자기 이름의 인코딩이 아닌 `xn--` 레이블은 거부합니다. 오른쪽에서
  왼쪽으로 쓰는 문자나 결합 제어 문자(joiner)가 든 호스트는 아예 거부하고, 브라우저가 접어서 읽는 문자로
  쓴 호스트(전각 문자, 전각 마침표)도 거부합니다. 브라우저 파서와 호스트 230만 개로 대조했고, 그쪽이
  거부하는데 통과한 것은 없었습니다. 이 도구만 쓰는 직접 의존성 `golang.org/x/net`이 추가됩니다. 프로젝트 자체 CI만 바뀌고 바이너리는 그대로입니다.

## [0.20.0] - 2026-12-07

### Changed

- 주간 스캐너 차등 검사(QA 2026-12-07): 대상에 `grypeOnlyAdjudicated` 항목을 둘 수 있습니다. 파일을 소유한
  OS 패키지까지 추적해 그 패키지에서 수정된 것으로 확인한 grype 전용 애플리케이션 매치이고, 소유 패키지와
  버전, 배포판의 수정 버전, 출처를 함께 적습니다. 상한은 이 항목을 세지 않고 하나씩 출력합니다. 항목은
  유형·이름·버전·CVE가 정확히 같을 때만, 그 튜플 뒤의 매치가 모두 덮일 때만 적용되며, 아무것과도 맞지 않는
  항목은 제거하라고 출력합니다. 상한을 넘으면 센 튜플의 이름을 밝힙니다. ubuntu2204에는 6건을 적었습니다(grype의
  바이너리 카탈로거가 패치된 dpkg 빌드에서 upstream gzip 1.10과 util-linux 2.37.2를 읽은 것). CVE-2022-0563은
  적지 않았으므로 계속 셉니다. `truthset`은 어떤 계열이 affected 라벨이나 clean 라벨을 하나도 판정하지 못하면 그
  계열을 밝히며 종료 2입니다. 일부 라벨만 `validFrom` 때문에 빠진 계열은 안내만 합니다. 이 변경은 프로젝트 자체
  CI에만 영향을 주고 바이너리는 바뀌지 않습니다.
- 이미지: 인터프리터의 표준 site 디렉터리에 있는 Python 배포본을 읽습니다(D178). `usr/lib`,
  `usr/lib64`, `usr/local/lib` 아래 `python3*`의 `site-packages`나 `dist-packages` 바로 아래에 있는
  `*.dist-info/METADATA`, `*.egg-info/PKG-INFO`, 단일 파일 `*.egg-info`이고, OS 패키지가 설치한
  배포본(D162)은 배포판 공지가 이미 판정하므로 제외합니다(QA 2026-12-07). 그 위치의 requests 2.20.0
  wheel이 PyPI `not-read`로 스캔되고 `--fail-on-incomplete=any`에서 종료 0이었습니다. 이제 CVE 4건을
  Grype·Trivy와 같은 수정 버전으로 보고합니다. 다른 곳의 가상 환경과 Java는 여전히 읽지 않으며 범위
  문장이 그렇게 밝힙니다. JSON 보고서 스키마 27(추가, 새 필드 없음): `applicationScope`가 `PyPI`를
  roots와 함께 `read`나 `none`으로 적습니다.
- `db status --output json` 스키마 2(추가형): `providers[].frozen[].basis`(사유, `uncertain`, 기록된 철회 수와 보존한 수, 철회 없이 키에서 사라진
  공지 수 `vanished`)와 `providers[].retired[]`(이월할 것이 남지 않아 은퇴한 키)를 냅니다(QA I4, QA 2026-12-04). JSON은 모든 근거를 담습니다. 텍스트 출력은
  불확실하거나 철회·소실 공지를 기록한 동결에만 `basis:` 줄을, 은퇴한 키마다 `retired:` 줄을 냅니다. 단순 동결은 `frozen:` 줄에만 나옵니다.
- 주간 scanner differential은 `maxFindings`와 `trivy.maxFindings`에서 실패하지 않고 `info:` 줄로
  출력합니다. 불일치를 세는 상한인 `maxAssayOnlyFixed`와 `maxGrypeOnlyApp`만 판정합니다(D177).
  nightly의 Build 단계는 `GOMEMLIMIT=12GiB`로 실행되고 메모리 사용량을 로그에 남깁니다. 프로젝트 자체
  CI와 nightly만 바뀌고 바이너리는 바뀌지 않습니다.
- JSON 보고서 스키마 25(추가): `provenance.policy.verifyDb`에
  `--verify-db` 지정 여부를 기록합니다(QA 2026-12-02 G7). 이 값은 요청 여부입니다.
  검사에 실패한 데이터베이스는 이전처럼 보고서 없이 종료 2로 끝나고, sidecar에 원인이 남습니다.
- provenance sidecar 스키마 2: `reportSchemaVersion`에 내포된
  `provenance`가 따르는 보고서 스키마를 적습니다. 표·SARIF·explain 실행과 출력 전에 거부된
  실행을 포함해 모든 실행에서 적습니다(QA 2026-12-03 K5). 스키마 1 sidecar에서는 이 값을
  알 수 없습니다. docs/compatibility.ko.md를 참고하십시오.
- SARIF: 모든 결과가 `primaryLocationLineHash`를 담고, 값은 Assay 자체 지문과
  같습니다. GitHub 코드 스캔이 경고를 대조할 때 쓰는 지문은 이것뿐입니다(QA 2026-12-03 J3).
  이전에는 `/var/lib/dpkg/status` 같은 이미지 경로나 SBOM 구성요소의 경고를 GitHub가
  추적할 근거가 없었습니다. 체크아웃에서 읽을 수 있는 위치라면 업로드 액션이 자신이 계산한 해시와 다르다는
  경고를 남기고 Assay의 값을 유지합니다.
- `truthset` 보고서는 스키마 4(추가형)다. `databaseBuiltAt`과 `toolCommit`이
  채점한 데이터베이스와 빌드를 기록한다. `docs/compatibility.md`를 갱신했다.
- 문서: 면제한 finding과 GitHub code scanning(QA 2026-12-03 L8).
  README와 `docs/integrations.md`에서 GitHub가 면제한 finding을
  dismissed로 표시한다는 안내를 뺐고, 한·영 로드맵 D102와 SARIF 렌더러 주석에서도 같은 설명을 고쳤습니다. 면제한 finding은 SARIF에서 원래 level의 결과로
  남고 `suppressions` 항목이 붙습니다. 경고를 닫을지는 GitHub가 정합니다. 활성 결과만
  업로드하는 방법도 안내합니다.
- 문서: `status.json`(QA 2026-12-03 H10). `docs/integrations.md`는
  이제 `published`를 마지막 관측으로 설명합니다. `signed`를 믿기 전에
  `publishedError`와 `published.observedAt`부터 확인하도록 했고, 현재 관측·이전
  관측·관측 없음의 예시를 넣었습니다.
- 릴리스 노트는 GoReleaser의 커밋 제목 목록 대신 태그의 CHANGELOG.md 섹션입니다(`scripts/release-notes.py`가 추출). 섹션이 없는 태그는
  빌드 전에 실패합니다.
- NVD 평가가 CVSS 벡터 각각을 누가 매겼는지 표시합니다. NVD는 NIST 자신의 점수와 CNA의 점수를 함께 배포합니다. 이전에는 둘 다 "NVD" 아래에 들어가서
  CVE-2023-52636은 NVD 8.2 high 한 행만 나왔고, NIST의 5.5는 되찾을 수 없었습니다. 이제 지표마다 평가자(`nvd@nist.gov` 또는 CNA의
  주소나 UUID), 유형(`Primary` / `Secondary`), 버전, 벡터, 게시된 점수를 저장합니다. JSON 리포트에서는
  `findings[].ratings[].assessments`로 나옵니다(리포트 스키마 26, 추가). `--explain`과 SARIF 도움말 텍스트에서는 `scored
  by` 줄로 나옵니다. rating의 등급과 게이트는 여전히 벡터 중 가장 높은 값이므로 판정과 종료 코드는 바뀌지 않습니다. 이 변경 이전에 빌드한 데이터베이스도 스캔되며,
  그 NVD 행에는 `assessments` 키가 없습니다. seed 빌드에서는 NVD가 그 CVE를 다시 돌려주거나 재조정 빌드를 할 때 귀속이 생깁니다. (QA
  2026-12-04 H5, D27 개정)

### Fixed

- 데이터베이스 빌드(QA 2026-12-07, D110 개정): 불확실했으나 그 이유일 수 있는 것을 기록하지 않은
  seed(`vanished`가 생기기 전에 만든 모든 seed)는 기록한 철회가 재발행돼도 의심을 유지합니다. 소실로 기록된
  공지가 나중에 상류에서 철회되면 동결 키와 은퇴 키 모두에서 그 날짜로 `withdrawn`에 옮깁니다. 항목 단위
  동결은 철회 없이 뺀 공지를 로그가 이미 말하던 대로 `vanished`, 불확실로 기록합니다. 은퇴 로그는 오늘 밤의
  공지를 세고 이름을 밝히며 이전 빌드의 것은 따로 셉니다. 스캔 판정은 바뀌지 않습니다.
- 디렉터리 스캔(QA 2026-12-07): 여섯 단계 깊이 제한보다 아래에 있는 잠금 파일을 읽지 않았다고 밝히고
  불완전으로 셉니다(`--fail-on-incomplete=target`은 종료 2). 그 아래는 이름만 살피며 32단계와 10만 항목으로
  제한합니다. 같은 npm 잠금 파일이 깊이 6에서는 finding 4건, 깊이 7에서는 아무 말 없이 지나갔습니다.
  잠금 파일 아래의 `package.json`은 그 잠금 파일(yarn.lock이면 루트의 `workspaces`)이 workspace 멤버로
  적을 때만 해소된 것으로 봅니다. 그래서 루트 잠금 파일 아래의 독립 앱도 형제 잠금 파일 옆에서처럼 "not
  read" 안내를 받습니다. `npm-shrinkwrap.json` 옆의 `package-lock.json`은 npm처럼 무시했다고 밝히고 읽지
  않습니다. 오래된 그 파일이 lodash 공지 4건으로 CI를 실패시켰었습니다.
- SBOM: 한 purl에 같은 한정자를 서로 다른 값으로 두 번 적으면(`arch=aarch64&arch=x86_64`) CycloneDX와
  SPDX 모두 그 한정자를 밝혀 미평가로 보고합니다(QA 2026-12-07). 이전에는 먼저 적힌 값을 썼기 때문에
  Oracle LibRaw purl이 순서에 따라 깨끗하게도, ELSA 2건으로도 나왔고 둘 다 평가 완료로 셌습니다. 이제
  어느 순서든 `--fail-on-incomplete=target`에서 종료 2입니다. 같은 값을 반복한 것은 하나로 읽습니다.
  SPDX에서 한 패키지의 두 purl이 서로 다른 아키텍처를 적은 경우도 모순으로 처리합니다.
- Debian·Ubuntu 이미지: dpkg의 저널(`/var/lib/dpkg/updates/NNNN`)을 dpkg가 자기 데이터베이스를 읽는
  방식대로 `status` 위에 반영합니다. 마지막 체크포인트 이후에 설치하거나 제거한 패키지가 실제 상태대로
  보고됩니다(QA 2026-12-03 L1). 저널에만 있던 curl이 깨끗하다고 나왔었습니다. dpkg가 거부할 저널은
  사유와 함께 읽지 못한 것으로 보고하고(`--fail-on-incomplete=target`은 종료 2), `tmp.i` 등 숫자가 아닌
  항목은 dpkg처럼 무시합니다.
- OpenVEX: `@id`와 작성자가 같은 두 문서는 `--vex`에 준 순서와 관계없이 가장 새 개정판만 적용합니다
  (`version`, 없으면 `last_updated`)(QA 2026-12-03 L2, D104 개정). v2 뒤에 준 철회된 v1이 Critical 면제를
  되살렸었습니다. 기준이 같은데 내용이 다른 두 개정판은 충돌로 보고 어느 쪽도 억제하지 않습니다.
- OpenVEX: 제품의 `hashes`는 그 제품을 한 빌드로 한정합니다(QA 2026-12-03 L3, D104 개정). jar 파일의
  SHA-256이 지정한 값과 같을 때만 그 jar의 finding을 억제합니다. jar A에 발행한 진술이 같은 Maven 좌표의 jar B를
  면제했었습니다. 스캔이 해시를 계산하지 않은 패키지(중첩 jar, SBOM 구성요소, 이미지 패키지)는 해시로 한정한
  진술로 면제되지 않습니다.
- 공지의 CVE 하나에 대한 면제(D171 개정, QA 2026-12-03 A1, K1, A4, I6): USN의 `UBUNTU-CVE-...` 표기와 Arch
  AVG의 CVE 별칭을 공지가 묶은 CVE로 읽으므로, 하나를 면제해도 공지와 형제 CVE가 더 이상 억제되지 않습니다
  (Arch에서 Medium 면제가 High를 숨겼었습니다). 면제한 CVE의 KEV 등재와 EPSS 점수는 `--fail-on-kev` /
  `--fail-on-epss`를 발동하지 않고 `knownExploited`에도 세지 않습니다. 전부 면제된 결과의 SARIF 문구가 더 이상
  "다른 묶음 CVE로 보고된다"고 말하지 않습니다.
- 이미지 범위 OpenVEX 문장은 이제 지목한 이미지에만 면제를 적용합니다. 이미지 제품의
  `arch`·`os`·`platform` 한정자를 스캔이 선택한 플랫폼과 대조하므로, 인덱스 다이제스트에
  `arch=arm64`를 붙인 문장이 같은 인덱스의 amd64 이미지를 더 이상 면제하지 않습니다 (QA
  2026-12-02 B1).
- `@id`나 `identifiers.purl` 중 한쪽에 다이제스트가 있는 이미지 제품은 그 다이제스트로
  판정합니다. 함께 적힌 태그 때문에 같은 태그로 올라온 다음 이미지까지 면제가 넘어가지 않습니다 (QA
  2026-12-03 I1).
- `pkg://type/...`를 SBOM purl과 VEX 제품 모두에서 `pkg:type/...`로 읽습니다
  (ECMA-427 §5.6.1). 이 표기의 이미지 제품은 문장의 범위를 좁히지 못했고, 같은 표기의 패키지
  제품은 이전 면제를 철회하지 못했습니다 (QA 2026-12-02 E5).
- 한정자 키가 중복된 VEX 제품 purl과 finding purl은 경고와 함께 거부합니다. 이런 purl은
  무효이고(ECMA-427 §5.6.6), 값을 적은 순서에 따라 패키지를 면제하거나 유지했습니다. 이렇게 거부된
  이미지 제품도 문장의 범위는 계속 좁히며, 그 범위는 어떤 대상과도 일치하지 않습니다 (QA 2026-12-02
  E9).
- `docker://alpine`으로 적은 VEX 제품은 `docker://library/alpine`과 같은
  이미지인 `docker.io/library/alpine`을 가리킵니다. 예전에는 이 표기를 거부해서 그 문장이
  담은 철회가 적용되지 않았습니다 (QA 2026-12-03 H3).
- 면제 설정 파일(`--config`, `.assay.yaml`)은 YAML 문서 하나여야 합니다. 정상 문서
  뒤에 두 번째 문서가 있으면 깨졌든 아니든 면제 목록을 일부만 적용하지 않고 종료 2로 끝냅니다 (QA
  2026-12-02 E11).
- OSV 범위: 유한한 `limit` 이벤트는 OSV 평가 규칙대로 배타적 상한이고 수정 버전으로 표시하지
  않습니다. `limit: "*"`는 상한이 아닙니다(QA 2026-12-03 G8). `limit=2.0.0`
  범위가 2.0.0과 2.0.1을 취약하다고 보고했었습니다.
- PyPI, RubyGems, Maven, NuGet, Packagist 레코드의 `SEMVER` 유형 범위는 그
  유형이 가리키는 SemVer 순서로 비교합니다(QA 2026-12-03 G9). PyPI `SEMVER`
  `fixed=1.0.0`이 그 SemVer 선행 버전인 `1.0.0-1`을 통과시켰었습니다. SemVer로 읽을
  수 없는 설치 버전은 그 범위에 대해 미평가로 보고합니다.
- 열거된 `versions` 목록은 설치 버전을 찾은 뒤에도 끝까지 읽으므로, 읽을 수 없는 항목은 일치 항목
  앞에 있든 뒤에 있든 보고됩니다(QA 2026-12-03 C10). PYSEC-2017-102에서
  `incompleteChecks`와 `--fail-on-incomplete`가 목록 순서를 따랐었습니다.
- 배포판 공지(USN, DSA, DLA)가 그 CVE의 finding보다 등급이 높거나 수정 버전이 더 높으면 더
  이상 그 finding에 합치지 않습니다(QA 2026-12-03 F4, D172 개정). 3.0에서 수정되는
  High 공지가 2.0에서 수정되는 Low CVE finding에 합쳐져 Low·2.0·종료 0으로 나왔고,
  2.0은 여전히 취약했습니다.
- 안내하는 수정 버전을 공지의 모든 범위에 다시 대입하고, 어느 범위에도 걸리지 않는 첫 버전까지 따라갑니다(QA
  2026-12-03 G2). Drupal persistent_login 2.0.0에 2.1.0과 2.2.0을
  차례로 안내했지만 둘 다 취약했고, 이제 2.2.2를 안내합니다. 그런 버전을 입증할 수 없으면(다음 구간이
  `last_affected`로 끝나거나 수정 버전이 영향 목록에 있으면) 수정 버전을 표시하지 않고 사유를
  적습니다.
- 한 공지에 같은 패키지 행이 여러 개 있으면 함께 판정하므로, 행의 순서가 권장 수정 버전이나
  `--fail-on-unfixable`을 바꾸지 않습니다(QA 2026-12-03 C8). 모듈 스트림이나 미러
  출처가 다른 행은 따로 판정합니다.
- SBOM: 설치 패키지 하나에 대한 증거를 문서 순서와 관계없이 모두 읽습니다(QA 2026-12-01..03
  A2, C3, F3). - SPDX 패키지의 purl들이 같은 설치 패키지를 가리키면, 그중 어느 purl이든
  밝힌 소스로 판정합니다. `upstream=openssl` purl이 두 번째에 있던 libssl3가 깨끗하다고
  나왔었습니다. - SPDX 관계가 바이너리 rpm 하나에 서로 다른 소스 rpm 두 개를 주는 경우와
  CycloneDX 컴포넌트의 `aquasecurity:trivy:Src*` 속성 값이 서로 다른 경우는 사유와
  함께 평가하지 않은 것으로 보고합니다(`--fail-on-incomplete=target`은 종료 2).
  이전에는 먼저 나온 값을 썼습니다.
- SPDX: 문서에 대한 `X DESCRIBED_BY`도 `DESCRIBES`처럼 X를 문서 루트로
  표시합니다(C11). 이렇게 표기한 루트가 평가하지 않은 패키지로 집계됐었습니다.
- rpm: 이미지, 두 SBOM 판독기, VEX 모두에서 `.nosrc.rpm`(NoSource로 빌드)을 소스
  rpm으로, `arch=nosrc`를 소스 패키지로 다룹니다(F2). 이런 소스에서 빌드한 바이너리가 소스를
  잃어 깨끗하다고 나왔었습니다.
- CycloneDX: purl의 `epoch` 한정자를 `component.version`에서 가져온 버전에도
  적용합니다(B7). 패치된 빌드가 취약하다고 보고됐었습니다.
- SBOM: syft가 쓰는 `pkg:golang/stdlib@1.21rc1`을 바이너리 판독기가
  `go1.21rc1`을 판정하는 방식 그대로 판정합니다(J5). 모든 stdlib 공지가 비교 불가로 처리돼
  스캔이 게이트를 통과했었습니다.
- SBOM 형식 판별은 최상위 키만 봅니다(G3). 앞부분에 `spdxVersion`이라는 이름의 속성이 있는
  CycloneDX 문서가 SPDX로 오인돼 종료 2로 거부됐었습니다.
- VEX: 여러 이미지를 명시한 문장에서 각 이미지의 하위 구성요소는 그 이미지 안에서만 적용된다. 같은 문장이
  이미지 A도 명시하더라도 이미지 B 아래의 `libssl3` 면제가 이미지 A의 `libssl3`를 억제하지
  않는다(QA 2026-12-02 B2). 하위 구성요소가 아닌 최상위 제품은 문장의 이미지 중 하나가 스캔
  대상이면 계속 적용된다(D121).
- VEX: 소스 표시가 있는 rpm 문장(`?arch=src&epoch=N`)의 epoch는 바이너리가 아니라
  인벤토리가 확정한 소스 패키지의 epoch와 비교한다(D153: 같은 SRPM에서 설치된 주 패키지를 먼저
  사용). `httpd`(epoch 0)에서 빌드된 `mod_ssl`(epoch 1)은 이제
  `httpd@…?arch=src&epoch=0`으로 면제되고 `epoch=1`로는 면제되지 않는다(QA
  2026-12-02 B3).
- VEX: 패키지 이름은 해당 레지스트리의 규칙으로 비교한다. PyPI는 PEP 503을 따르므로
  `pkg:pypi/Jinja2`와 `pkg:pypi/jinja2`는 같은 제품이다.
  NuGet·Packagist·crates.io는 대소문자를 구별하지 않고,
  npm·Go·Maven·RubyGems와 배포판 패키지는 정확히 비교한다. 이제 어느 표기의 최신
  `affected` 문장도 이전 면제를 철회한다(QA 2026-12-02 C4).
- VEX: 버전이 `component.version`에만 있는 CycloneDX 구성요소(`"version":
  "2.20.0"`과 함께 적힌 `pkg:pypi/requests`)는 그 버전으로 대조한다. PURL에 버전이
  반복된 경우와 마찬가지로 버전을 지정한 문장이 적용된다. rpm에서 버전의 epoch가 PURL의 `epoch`
  한정자와 충돌하면 버전이 없는 것으로 남긴다(QA 2026-12-02 C5).
- VEX: `justification`과 `impact_statement`가 공백뿐인 `not_affected`
  문장은 빈 문장처럼 근거 없는 문장 경고와 함께 건너뛴다. 사유 문자열에는 공백을 제거한 값이 표시된다(QA
  2026-12-02 E10).
- Python 및 TOML 잠금 파일을 pip, pipenv, uv, Poetry, Cargo가 읽는 방식대로
  읽습니다(QA 2026-12-02/03 C6, H2, H7, H11, K3, B6, E3). 이 도구들이 취약한
  `requests==2.20.0`으로 해석하는 여러 입력이 깨끗하다고 나왔었습니다. -
  `requirements.txt`: `-rdeps.in`과 축약한 `--requirem deps.in`은 `-r
  deps.in`과 같이 따라가지 않은 include로 보고합니다. 전에는 무시되어 불완전 항목 없이
  통과했습니다. - `requirements.txt`: 역슬래시로 끝나는 주석 줄이 더 이상 다음 줄의 요구사항을
  삼키지 않습니다. - `requirements.txt`: `requests (==2.20.0)`을 버전 핀으로
  읽습니다. - `requirements.txt`: BOM이 있는 UTF-16 파일을 디코딩합니다. UTF-32
  파일이나 잘린 UTF-16 파일은 읽지 못한 것으로
  보고합니다(`--fail-on-incomplete=target`은 종료 2). - `Pipfile.lock`:
  PEP 440 epoch(`==0!2.20.0`)를 `!=` 연산자가 아니라 버전의 일부로 읽습니다. -
  `uv.lock`: 가상 프로젝트(`source = { virtual = "." }`)는 설치되지 않으므로
  이름만 표시하고 더 이상 PyPI 릴리스로 판정하지 않습니다. - `uv.lock`, `poetry.lock`,
  `Cargo.lock`: 값이나 테이블 헤더 뒤의 주석(`[[package]] # locked`), 공백이
  있거나 따옴표로 묶은 헤더 키, 리터럴 문자열을 TOML 규격대로 읽습니다. 문자열이나 괄호가 닫히지 않은
  파일은 일부만 읽지 않고 읽지 못한 것으로 보고합니다.
- 프로젝트 디렉터리를 키로 갖는 npm v2/v3 락파일 항목(워크스페이스 멤버, `file:` 대상)을 이름을
  빌린 공개 패키지로 더 이상 카탈로그하지 않습니다. 로컬 `lodash@4.17.20` 워크스페이스에
  lodash GHSA 4건이 붙던 문제입니다. 이제 공개하되 집계하지 않으며, 그 아래에 설치된 레지스트리
  패키지는 계속 평가합니다 (QA 2026-12-02 B5).
- 어떤 항목이 tarball URL, git, `file:` spec으로 요청한 npm v2/v3 의존성을, v1
  판독기가 이미 그랬듯 레지스트리 릴리스가 아닌 것으로 거부합니다. npm 7+는 설치된 버전과 레지스트리처럼
  보이는 `resolved` URL만 기록하므로, Node의 해석 규칙으로 찾은 요청 항목의 spec을 읽습니다.
  미러와 `npm:` 별칭은 그대로입니다 (QA 2026-12-03 H6).
- UTF-8 BOM으로 시작하는 npm `package-lock.json`과 이미지 안에 설치된
  `package.json`을 npm처럼 읽습니다. 이전에는 락파일이 읽지 못한 매니페스트(종료 2)가 되고,
  이미지의 패키지는 `--fail-on high`가 통과시키는 집계된 건너뜀이 됐습니다. 잘린 JSON은 계속
  오류입니다 (QA 2026-12-03 J2).
- `packages:` 맵을 YAML 별칭으로 쓴 `pnpm-lock.yaml`을 읽습니다. 이전에는 완전하다고
  보고되는 빈 스캔이 나왔습니다. 있지만 맵이 아닌 `packages:`는 거부하고, YAML 병합 키는 지원하지
  않는다고 명시합니다 (QA 2026-12-02 E4).
- `go.mod`의 `require`·`replace`에서 따옴표로 감싼 버전(`"v0.1.0"`, 역따옴표 원시
  문자열)을 Go처럼 따옴표를 풀어 읽습니다. 따옴표 친 require 버전 때문에 모든 공지가 비교
  불가능해졌고, 따옴표 친 replace 버전 때문에 모듈이 교체되지 않은 채 원래 모듈로 검사됐습니다. 다른
  버전을 지정한 replace는 여전히 아무것에도 적용되지 않습니다 (QA 2026-12-02 E1).
- Composer `path` 저장소에서 설치한 패키지를 선언한 이름의 Packagist 패키지로 더 이상
  매칭하지 않습니다. `composer.lock` 옆에 공개하되 집계하지 않습니다 (QA 2026-12-02
  E14).
- `packages.lock.json`은 대상 프레임워크 사이의 중복을 NuGet의 패키지 식별 규칙, 즉
  대소문자를 구분하지 않는 ID와 정규화한 버전(`12.0.1` == `12.0.1.0`)으로 제거합니다. 한
  프레임워크가 `newtonsoft.json`처럼 소문자로 써도 같은 GHSA를 두 번 보고하지 않습니다. 실제로
  다른 버전은 계속 별개 패키지입니다 (QA 2026-12-02 E15).
- 배포판 정보가 `/usr/lib/os-release`에만 있는 이미지도 식별합니다. os-release(5)의
  순서대로 `/etc/os-release`를 먼저 읽고, 없을 때만 공급사 사본을 읽습니다(QA
  2026-12-02 C1). 이전에는 이런 이미지의 dpkg 패키지가 키 없이 남았습니다. 그래서 High
  취약점이 있는 Debian 12 이미지라도 평가된 npm 패키지가 하나 함께 있으면
  `--fail-on-incomplete=target`에서 종료 0으로 통과했습니다.
- 이미지 자체 형식과 다른 형식의 패키지 DB를 이미지 배포판 기준으로 판정하지 않습니다(QA 2026-12-02
  C2, D170). 이전에는 dpkg DB 없이 apk DB 한 건만 있는 Debian 12 이미지에서 그
  apk 기록이 `Debian:12`로 키되고 deb 비교기로 판정되어 모든 게이트를 통과했습니다. 이제 이런
  패키지는 미평가로 보고되고, 배포판 네임스페이스의 purl을 갖지 않습니다. 본래 DB가 없다는 사실은
  `unread[]`에 기록되므로 `--fail-on-incomplete=target`에서 종료 2가 납니다.
- apk 패키지의 위치는 항상 `/lib/apk/db/installed`가 아니라 실제로 읽은 DB
  경로(`/usr/lib/apk/db/installed`,
  `/var/lib/apk/db/installed`)입니다(QA 2026-12-02 F8).
- os-release에 릴리스가 `BUILD_ID=rolling`으로만 적힌 Arch Linux에서도 pacman
  패키지가 purl(syft 표기대로 `distro=arch-rolling`)을 가지므로, 해당 패키지에 대한
  VEX가 적용됩니다(QA 2026-12-02 F7). Arch에만 해당하며, 다른 배포판의 빠진 릴리스는 채우지
  않습니다.
- 구형 `.bitnami_components.json`에서 버전이 없는 항목은 버리지 않고 버전을 알 수 없는
  구성요소로 집계합니다. 따라서 구형 마커와 SPDX 마커가 같은 판정을 냅니다(QA 2026-12-02 C7).
- Bitnami SPDX 마커의 범위 밖 항목(Maven jar)은 버전이 없어도
  `--fail-on-incomplete=target`을 실패시키지 않습니다. D99의 범위를 먼저 적용한 뒤
  버전 누락을 집계합니다(QA 2026-12-02 F9).
- SBOM에서 rpm 소스의 epoch는 같은 릴리스의 패키지에서만 가져옵니다(QA 2026-12-03 H1).
  이전에는 같은 SRPM 파일명으로 빌드된 epoch 2의 Rocky 9 패키지가 Rocky 8 소스에
  epoch를 빌려줘서, CycloneDX와 SPDX 모두에서 Rocky 8 취약점 12건이 사라지고 종료 0이
  났습니다. 결과도 입력 순서에 따라 달라졌습니다.
- `locations[].ownedBy`가 dpkg diversion을 반영합니다(QA 2026-12-03
  I5). 로컬 diversion된 원래 경로의 파일을 목록에 그 경로를 둔 패키지 소유로 표시하지 않습니다.
- 활성 WAL이 있는 rpm SQLite DB를 거부할 때 실제로 효과가 있는 방법을 안내합니다. 이미지를
  빌드하는 단계에서 `PRAGMA wal_checkpoint(TRUNCATE)`로 체크포인트하거나, 로그를 읽는
  도구가 만든 SBOM을 스캔하면 됩니다. 이전 안내는 `-wal`과 `-shm` 파일을 함께 두라고 했는데,
  그것이 바로 거부되는 상태였습니다(QA 2026-12-03 L9).
- jar의 `pom.properties`를 `java.util.Properties.load`와 같은 방식으로
  읽는다. 줄 연속, `\uXXXX` 등 이스케이프, `:`·공백 구분자, `!` 주석을 해석한다. 지금까지는
  `artifactId=log4j-core`가 어떤 공지에도 없는 이름으로 등록되어 finding 8건이 0건이
  됐다. JVM이 거부하는 파일(잘못된 `\u` 이스케이프)은 원문 그대로 등록하지 않고 미평가로 센다 (QA
  2026-12-03 E2).
- Mach-O Universal Go 실행 파일은 첫 슬라이스만이 아니라 모든 CPU 슬라이스로 판정한다.
  슬라이스는 CPU 순서로 합치고, 각 패키지 위치는
  `locations[].install`(`cpu=arm64`)에 해당 슬라이스를 기록한다. 지금까지는 같은 두
  슬라이스의 순서만 바꿔도 finding 23건이 0건이 됐다. 다른 슬라이스는 읽었는데 일부 슬라이스를 읽지
  못하면 unread로 보고하고 `targetIncomplete`에 센다 (QA 2026-12-03 I3).
- 이미지 설정에 `variant`가 없는 OCI 이미지는 OS·CPU가 인덱스 디스크립터와 일치하면 디스크립터의
  variant를 쓴다. 지금까지 `linux/arm/v6` 매니페스트는 인덱스로 지정하면 v6로 스캔됐지만,
  태그로 지정하거나 레이아웃의 유일한 항목일 때는 "a single linux/arm/v7 image"로
  거부됐다. `amd64/v3` 디스크립터도 같은 경로에서 일반 `amd64`로 읽혔다 (QA 2026-12-03
  L5).
- 앞에 실행 스크립트가 붙은 Java 아카이브(예: Spring Boot의 fully executable
  jar)를 `jar:`뿐 아니라 경로만 줘도 스캔한다. 지금까지는 경로만 주면 스크립트의 첫 바이트를 보고
  파일을 거부했다. `.jar` 이름의 일반 텍스트나 손상된 아카이브는 계속 입력 오류로 처리한다 (QA
  2026-12-03 L6).
- 같은 공지 ID를 한 빌드에서 두 번 쓰는 경우(아카이브 판본 뒤 델타 정정)에 첫 판본에만 있던 인덱스 항목을
  이제 지웁니다. 이전에는 남은 항목 때문에 동결된 릴리스가 살아 있는 것처럼 보였고, carry-forward가
  동결 공지와 동결 표시를 종료 0으로 잃었습니다(QA 2026-12-01 A3).
- `db build` 완료 줄의 공지 수가 이제 DB에 실제로 있는 수를 셉니다. `--ratings-only`
  빌드는 5건인 DB를 3건으로 표시했습니다(QA 2026-12-02 B10).
- `db build --seed`는 이제 무엇이든 가져오기 전에 seed를 그 빌드가 기록한 다이제스트와
  대조하고, `--ratings-only`는 복사본을 대조합니다. 손상된 seed는 종료 2로 거부하고,
  다이제스트 이전에 빌드된 seed는 경고와 함께 사용합니다. 이전에는 새 빌드가 유실된 등급 위에 새
  다이제스트를 기록해 `db verify`를 통과했습니다(QA 2026-12-02 E6).
- `db push`는 이제 발행할 스냅샷을, `db update`는 설치 전에 내려받은 파일을 검증합니다. 기록된
  다이제스트와 내용이 다른 DB는 서명이 있어도, `--force`를 줘도 거부하며 기존 태그와 설치된 DB는
  그대로 유지됩니다. 다이제스트 이전 아티팩트는 경고와 함께 설치됩니다(QA 2026-12-02 G1).
- `db push`는 이제 이전에 보지 못한 세 가지 손실을 `--force` 없이는 거부합니다(QA
  2026-12-02 E7, B8, G4): - 같은 태그가 가진 아티팩트보다 먼저 빌드된 후보 - 기록된 창
  종료일이 발행본보다 이른 등급 출처 - 발행된 카탈로그에 지원 종료 행이 있던 배포판 릴리스 이 정보는 새
  manifest annotation `dev.assay.ratings-until`과
  `dev.assay.eol-releases`에 담깁니다. 이 annotation 이전에 발행된 태그는 레이어에서
  풀어 비교합니다.
- 점수나 백분위가 [0, 1]을 벗어나거나 NaN·무한대인 EPSS 행은 이제 파싱할 수 없는 행처럼 빌드를
  실패시킵니다(QA 2026-12-02 E8).
- 선언 건수가 서로 다르고 비어 있지 않은 CVE ID 수와 맞지 않는 KEV 카탈로그는 이제 빌드를 실패시키며,
  그 내용은 전혀 저장되지 않습니다. 이전에는 중복되거나 비워진 행 때문에 CVE 하나가 조용히
  `--fail-on-kev`에서 빠졌습니다. 빈 `cveID`는 전에는 건너뛰었습니다(QA 2026-12-03
  H4).
- OSV: 여러 생태계 아카이브에 실린 같은 레코드는 아카이브 순서와 관계없이 `modified`가 가장 최신인
  판을 저장한다. 구판이 마지막에 읽히면 최신 수정 버전을 덮어써(2.0.0 위에 1.0.0) Critical
  finding이 사라졌다. 내용이 같은 사본은 한 번만 저장한다. 같은 `modified`에 내용이 다르면 어느
  순서로 읽어도 같은 판을 고르고, 빌드 로그 경고에 그 ID를 남긴다 (QA 2026-12-03 I2).
- OSV: `affected[].severity`는 그 항목의 패키지에만 적용한다. 같은 레코드에 Critical
  패키지가 함께 있으면 Low 패키지도 Critical로 보고되어 `--fail-on high`에 걸렸다. 레코드
  전체 등급은 모든 항목이 같은 등급을 밝힐 때만 매긴다 (QA 2026-12-03 C9).
- Fedora: 업데이트의 보안 버그(Bodhi `bugs[]` 중 `security: true`)에만 적힌
  CVE ID를 읽는다. 현재 F43 보안 업데이트 100건 중 22건은 CVE가 그곳에만 있어 NVD 등급이
  연결되지 않았다. 보안과 무관한 버그의 CVE는 읽지 않는다 (QA 2026-12-03 F1).
- Fedora: 페이지 경계에서 반복된 업데이트는 Bodhi 전체 수에 세지 않는다. 수집을 고유 업데이트 수로
  판단하므로, 10행에 업데이트가 9개뿐이면 하나가 빠진 DB를 만들어 발행하지 않고 빌드를 중단한다 (QA
  2026-12-03 K4).
- Fedora: 릴리스 키마다 자체 데이터 시각(`KeyAsOf`)을 기록하므로, 일주일 지난 F43 때문에
  `--db-max-age` 아래의 F44 스캔이 모두 실패하던 문제가 사라진다. 요청한 릴리스와 다른 릴리스를
  명시한 응답은 요청 키에 저장하지 않고 거부한다 (QA 2026-12-03 F5, F6).
- Oracle Linux: 시스템 아키텍처로 한정된 OVAL 수정("Oracle Linux arch is
  x86_64")은 그 아키텍처에만 적용한다. ELSA-2026-13284의 x86_64 전용 LibRaw 수정이
  aarch64에도 보고됐었다. 아키텍처별 수정은 따로 묶고 구간을 나눈다. 시스템 아키텍처를 알 수 없으면 해당
  항목을 그대로 적용한다. 다음 DB 빌드부터 반영된다 (QA 2026-12-03 L4).
- NVD: 응답의 `startIndex`가 요청한 위치와 다르면 다시 요청하고, 그래도 다르면 수집을 실패시킨다.
  첫 페이지가 반복되어 CVE 등급 변경이 누락된 채 해당 기간이 완료로 기록됐었다 (QA 2026-12-03
  C15).
- `--db-max-age`와 `--db-max-rating-age`는 시계보다 24시간 넘게 앞선 데이터 시각을
  음수 나이로 읽지 않고, 그 원천을 밝혀 거부한다 (QA 2026-12-03 G5).
- SARIF: `artifactLocation.uri`의 파일 경로를 경로 요소별로 퍼센트 인코딩합니다. 이제
  `services/#legacy/package-lock.json`이 `services/`와 fragment가
  아니라 원래 파일로 해석됩니다(QA 2026-12-02 C12).
- SARIF: 한 공지가 한 패키지의 두 설치(한 SBOM의 두 버전)에 해당하면 결과마다 다른 지문을 받습니다.
  한 설치의 면제가 아직 활성인 다른 설치와 식별자를 공유하지 않습니다(QA 2026-12-02 E13). 한
  번만 설치된 패키지는 버전이 들어가지 않은 기존 지문을 유지합니다(D55).
- SARIF: 면제된 결과가 있는 실행에서는 다른 모든 결과도 빈 `suppressions` 배열을 담습니다.
  SARIF 2.1.0 §3.27.23의 요구입니다(QA 2026-12-03 L7).
- `--explain`에 `findings[].notices`에 표시된 DSA·DLA 번호를 주면 그 공지를
  인용한 finding을 보여줍니다(QA 2026-12-02 F13). 이전에는 종료 2였습니다. 공지 번호는
  면제 범위가 되지 않습니다.
- `--explain`의 "highest of N sources"는 심각도를 평가한 출처만 셉니다.
  EPSS·KEV 행은 세지 않습니다(QA 2026-12-03 H12).
- `--fail-on-eol`은 공지 키가 없는 릴리스라도 수명주기 행이 `VERSION_ID`를 정확히 가리키면
  그 행으로 판정합니다. Amazon Linux 1(2010.11–2018.03)과 Ubuntu
  4.10–9.10이 `EOL unknown`·종료 0 대신 종료 1을 냅니다(QA 2026-12-03 J1).
  이 릴리스의 패키지는 이전처럼 미평가로 보고됩니다.
- 수명주기: 지원 종료일을 지난 릴리스를, 종료일 이전 카탈로그 스냅샷에 maintained로 적혀 있었다는
  이유만으로 "still under extended support"라고 표시하지 않습니다(2026-12-02의
  Fedora 43, QA 2026-12-02 C14). 공급자가 적은 아직 지나지 않은 연장지원 종료일이나
  종료일 이후에 만든 카탈로그는 이전처럼 그대로 따릅니다.
- `scandiff`는 `summary`가 `null`·`{}`·누락이거나, 게이트가 판정하는
  수치(`components`, `notEvaluated`, `incompleteChecks`,
  `targetIncomplete`, `findings`) 중 하나가 없거나 음이 아닌 정수가 아닌 assay
  캡처를 거부한다. 종료 2와 함께 해당 수치를 표시한다. 이전에는 이런 캡처가 미평가 0으로 읽혀 통과했다(QA
  A5).
- `scandiff`는 대상 파일의 미등록 키(중첩 `trivy` 블록 포함)와 대상 배열 뒤의 추가 내용을
  거부한다. 종료 2와 함께 키 이름을 표시한다. `minApplicationPackage` 오타 때문에 npm
  하한이 조용히 해제됐었다(QA B9).
- `scandiff`는 assay와 grype 캡처가 같은 인덱스의 서로 다른 자식 이미지를 읽은 경우 측정 전에
  종료 2를 낸다. 식별 기준은 매니페스트 다이제스트이고, grype의 매니페스트가 docker 데몬이 다시
  직렬화한 것일 때는 플랫폼(assay가 기록한 플랫폼과 grype의 이미지 설정)이다. amd64와 arm64를
  섞은 비교가 회귀로 판정됐었다(QA G6).
- `scandiff -offline`은
  `oci-dir:`·`oci-archive:`·`docker-archive:` 대상에 대해 스스로 만든 캡처를
  다시 읽는다. 스킴이 빠진 grype `userInput`은 grype가 assay와 같은 매니페스트를 읽었을
  때만 대상 참조로 인정한다(QA G10).
- `truthset -offline`은 면제가 적용된 스캔(suppressed 결과, VEX 문서, ignore
  규칙)의 캡처를 채점하지 않고 해당 라벨을 UNEVALUATED로 남긴다. VEX로 면제된 캡처가 잘못된
  clean 라벨을 TN으로 채점했었다(QA E12).
- `truthset`은 아티팩트 다이제스트만이 아니라 첫 캡처의 데이터베이스 기록 전체(빌드 시각, 각 공급원의
  데이터 기준일)로 모든 캡처를 대조한다. 서로 다른 로컬 DB에서 나온 캡처나 DB를 기록하지 않은 캡처는 종료
  2다(QA F10).
- `truthset`은 모든 캡처를 첫 캡처의 assay 버전·커밋과 대조한다. 두 릴리스의 캡처는 첫 릴리스의
  성적으로 채점되지 않고 종료 2가 된다(QA J4).
- `truthset`은 같은 purl(qualifier 순서 무시)과 CVE에 두 번째 라벨이 있는 라벨 파일을
  중복 또는 모순으로 거부한다. 같은 라벨 16개가 16개 표본으로 계산됐었다(QA F11).
- `truthset`은 라벨 객체 뒤의 추가 내용을 거부한다. 정상 JSON 뒤의 깨진 내용이 무시된 채
  채점됐었다(QA F12).
- `--provenance`가 다른 경로 표기로 가리킨 스캔 입력을 덮어쓰지 않습니다(QA 2026-12-02
  B4). 기존 검사는 경로 문자열만 비교했기 때문에, 상대 경로 대상과 그 절대 경로, 하드링크, 대소문자만
  다른 이름은 종료 0과 함께 SBOM을 실행 기록으로 바꿨습니다. 이제
  대상(`sbom:`/`dir:`/`file:`/`jar:`/`docker-archive:`/`oci-dir:`
  접두사가 있든 없든), ignore 파일, 모든 `--vex` 문서를 실제 파일 단위로 비교합니다. 같은
  파일이면 아무것도 쓰지 않고 종료 2로 끝납니다.
- `install.ps1`이 비어 있거나 디렉터리이거나 없는 `assay.exe` 멤버, 그리고
  `assay.exe`가 디렉터리인 설치 목적지를 거부합니다. 이전에는 서명된 ZIP의 0바이트 멤버가 기존
  설치를 빈 파일로 바꾸고 성공을 알렸습니다(QA 2026-12-03 H8). 목적지에 같은 이름의 디렉터리가
  있으면 실행 파일이 그 안에 복사됐습니다(QA 2026-12-02 C13). 새 실행 파일은 목적지 옆에 임시로
  복사한 뒤, 복사가 끝난 경우에만 교체합니다. 따라서 거부할 때 기존 설치는 바이트 단위로 그대로 남습니다.
- 릴리스 아카이브에 해당 릴리스 커밋에 고정한 README를 넣습니다. 이전에는 직전 릴리스에 고정된
  README가 들어갔습니다(QA 2026-12-02 F14).
- 릴리스는 초안으로 만들어집니다. 같은 태그의 설치기가 체크섬 서명, 아카이브, 추출한 실행 파일을 확인한 뒤에만
  공개합니다(QA 2026-12-03 H9).
- 늦게 끝난 구버전 릴리스가 `main`의 README와 CI 예제 고정 커밋을 되돌리지 않습니다. 동시 갱신으로
  푸시가 거부되면 `main`을 다시 읽고 판단합니다. 공개할 때 GitHub의 "latest" 표시도 같은
  규칙으로 정합니다(QA 2026-12-02 F15).
- Azure Linux: OVAL 피드가 `greater than`으로 쓴 하한은 엄격한 하한이므로, 정확히 그 버전인 빌드를 더 이상 해당으로 보고하지 않습니다(QA A6).
  공급자는 공급자의 연산자를 범위의 `database_specific`에 보존하고(OSV에 대한 Assay 확장이며 `introduced`의 표준 의미는 그대로),
  `greater than or equal`은 포함 하한으로 읽습니다. 이 릴리스가 만든 DB부터 적용되며, 이전 바이너리로 새 DB를 읽거나 이 바이너리로 이전 DB를 읽으면
  경계 빌드가 여전히 보고됩니다.
- `db build`: 상류가 명시적으로 철회한 공지를 더 이상 seed DB에서 되살리지 않습니다(QA I4). 이월할 공지가 남지 않은 릴리스는 동결하지 않고 은퇴 처리하며, 그
  패키지는 seed 없는 빌드와 같이 미평가로 보고됩니다. 그 아래 공지가 모두 철회됐거나, 공급원이 여전히 제공하는 릴리스에서 철회 없이 함께 사라졌거나(D16),
  둘이 섞인 경우입니다. 이런 릴리스는 공지 0건으로 동결·제공 범위에 들어가 엄격한 CI 게이트가 그 패키지를 평가 완료·통과로 판정했습니다(QA 2026-12-04).
  근거는 철회와 소실을 따로 기록하며, 소실만 있는 근거는 불확실로 표시합니다. 이전 빌드가 어떤 릴리스에서 철회나 소실로 기록한 공지를 상류가 같은
  릴리스로 다시 발행하면, 그 공지는 그 릴리스의 근거에서 빠집니다. 그 철회는 더 이상 유효하지 않은데, 근거는 릴리스가 동결된 동안 계속 그 공지를 철회·보존·
  불확실로 표시했습니다. 근거의 사유는 세는 철회의 날짜를 밝히고 이전 빌드가 기록한 철회를 따로 세며, 빌드 로그는 새 소식이 없는 밤에 seed에서 이어받은
  근거까지 포함해 DB에 저장된 근거를 그대로 출력합니다. 지원 종료 후 이미 동결된 릴리스의 철회나 지원 종료된 릴리스의 대량 철회는 지원 종료 정리로 읽고
  보존합니다(D110). 대량 철회는 그 릴리스에서 seed가 가진 공지를 기준으로 셉니다. 그중 10건 이상, 그리고 절반 이상이 철회돼야 하며, seed가 그 릴리스에서
  가진 적 없는 철회 ID는 세지 않습니다. 동결된 모든 키는 근거를 DB에 기록합니다. 근거에는 각 철회를 어떤 규칙으로 보존하거나 제외했는지와, 정리와 정정을
  가를 수 없는지가 들어갑니다. 근거는 새 증거를 가진 빌드가 나올 때까지 다음 seed 빌드로 그대로 이어지므로, 새 철회가 없는 밤이 불확실한 근거를 확실하게
  바꾸지 않습니다. `db status`와 빌드 로그는 그런 키에 `[basis uncertain]`을 붙이고, `db status`는 은퇴한 키와, 불확실하거나 철회를 기록한 근거를 출력합니다.
- VEX: 이미지가 아닌 product(purl, `name@version`, bom-ref) 아래에 subcomponent를 묶은 문장은 이제 스캔한 SBOM의 관계가 그
  패키지를 해당 product 안에 둘 때만 적용됩니다. 관계는 CycloneDX 중첩이나 `dependencies[]`, 또는 SPDX
  `CONTAINS`/`DEPENDS_ON`과 그 `*_OF` 역관계에서 읽습니다. 문서의 어떤 루트나 product 밖의 구성요소도 product를 거치지 않고는 그 패키지에
  닿지 않아야 합니다. 이전에는 "vendor-console 안의 lodash는 영향 없음"이 other-console의 lodash까지 면제했습니다(QA K2, D124
  개정). 관계를 확인할 수 없으면 finding은 남고 stderr에 이유가 출력됩니다. 두 애플리케이션이 공유하는 패키지는 한쪽에 한정한 문장으로는 면제되지 않습니다. 이미지
  product와 패키지를 직접 지목하는 문장은 그대로입니다. 읽을 관계가 없는 스캔(이미지, lockfile 디렉터리)에서는 이미지가 아닌 product의
  subcomponent가 더는 적용되지 않습니다. 보고서 스키마 변경은 없습니다.
- Java 아카이브는 온전할 때만 인벤토리로 읽습니다. 마지막 중첩 jar를 압축 없이 저장한 jar가 잘린 경우(마지막 200바이트, 또는 그 중첩 jar가 끝나는 지점에서
  정확히)에는 그 중첩 jar로 읽혔습니다. 애플리케이션 자체의 구성요소가 빠졌고 스캔은 손상을 이유로 실패하지 않았습니다. 일반 jar는 처음부터, 실행 스크립트가 앞에 붙은
  jar는 실행 스크립트 변경 이후부터 그랬습니다. 이제 둘 다 맨 경로와 `jar:` 양쪽에서 손상된 아카이브로 종료 2가 됩니다. 손상된 중첩 jar는 계수된 건너뜀으로
  처리합니다. 아카이브 뒤에 덧붙은 바이트도 이제 거부합니다(QA 2026-12-04 L6).
- Go finding: 권장 수정 버전이 이제 설치된 릴리스 계열을 따릅니다 (QA C8). Go 레코드가 한 모듈을 0부터 열린 여러 항목(import 경로별 또는 릴리스
  계열별)으로 나누는 경우, 설치된 계열에 자체 수정판이 있으면 다른 계열의 수정판을 권하지 않습니다. CometBFT 0.38.16에는 이제 1.0.1이 아니라 0.38.17을
  권합니다. 0.38.17에서도 GO-2025-3442는 계속 보고되지만 권장 버전은 표시하지 않습니다. 대신 모듈 버전만으로는 영향 여부를 알 수 없다는 이유와 함께 다른
  항목의 수정판과 import 경로를 이유에 적습니다. 판정, `ratings[].fixed`, `--fail-on-unfixable`은 바뀌지 않습니다. DB는 이제
  affected 항목마다 Go import 경로(`ecosystem_specific.imports`)를 저장합니다(추가 필드이며 다음 DB 빌드부터 반영됩니다). JSON
  스키마 변경은 없습니다.
- **npm 워크스페이스가 더 이상 엄격한 불완전 게이트에 걸리지 않습니다 (QA B5 후속, D103 개정).** `package-lock.json`의 워크스페이스 링크는
  `resolved` 경로가 프로젝트 안에 머물고, 잠금 파일에 멤버 항목이 있으며, 멤버 디렉터리가 `package.json`과 함께 존재하고 실제 경로가 프로젝트 안일 때
  확인된 링크로 봅니다. 확인된 링크는 프로젝트 코드이므로 구성요소로 세지 않으며 `--fail-on-incomplete`와 `=target`에 닿지 않습니다. stderr에
  `local link: <lockfile>: <name> -> <dir>`로 표시합니다. 이런 링크만 있는 잠금 파일은 `local only: <lockfile>: public
  dependencies: 0, evaluated: 0`을 출력하고 종료 0입니다. 워크스페이스 아래나 옆에 설치된 레지스트리 패키지는 계속 평가합니다. 대상이 없거나, 대상이
  프로젝트 밖이거나 절대 경로이거나, 잠금 파일·체크아웃에 대상이 없는 링크는 여전히 미평가로 세며(엄격 게이트에서 종료 2), 이제 그 이유를 표시합니다. JSON 보고서
  형태는 바뀌지 않았습니다.

## [0.19.2] - 2026-11-25

### Fixed

- Hummingbird: 피드가 epoch 없이 적은 수정 버전은 버전과 릴리스로 비교합니다(D176). libpng, nodejs20,
  nodejs24-npm, perl-Socket, perl-Storable, xz에는 피드가 빠뜨린 epoch가 있어, 모든 빌드가 그런 수정보다
  위로 판정됐고 취약한 빌드가 깨끗하다고 나왔습니다(libpng 1.6.56에서 CVE 13개). 새 데이터베이스는
  필요 없습니다.

## [0.19.1] - 2026-11-24

### Fixed

- 데이터베이스 빌드: bullseye가 Debian 추적기에서 빠져 OSV가 철회한 Debian 11 권고를 유지합니다(D110 개정).
  2026-11-24 04:42 UTC 데이터베이스(`sha256:b51b9974…`)에서 1,360건이 빠졌고, gpac, asterisk, openjdk-11,
  python2.7 같은 패키지가 깨끗하다고 나왔습니다. 이후의 데이터베이스에는 다시 들어 있습니다.
- Red Hat: RHEL 부 버전을 지목하는 빌드(`.el10_2`)는 그 부 버전의 수정으로 판정합니다(D175). 자기 부 버전의
  수정이 들어 있는 빌드가 이후 부 버전의 빌드보다 낮다는 이유로 보고됐고, RHEL 10.3이 나온 뒤 ubi10에서 56건이
  그랬습니다. 그런 빌드의 발견은 자기 부 버전의 수정을 지목합니다. 데이터베이스도 갱신하세요. 이 버전부터 빌드한
  데이터베이스에는 EUS, E4S, TUS가 같은 부 버전을 다시 고친 빌드도 들어 있으며, 없으면 첫 수정만 있는 빌드에서
  CVE 8개가 깨끗하다고 나옵니다.

## [0.19.0] - 2026-11-24

### Changed

- 일부 사용자에게 **호환되지 않는 변경**입니다(`docs/compatibility.ko.md`). JSON `schemaVersion`은 22 → 24이며 두 번 모두 추가 변경입니다.
  - `--db-max-age`, `--db-max-rating-age`, `--timeout`, `--config`를 두 번 준 경우, SBOM JSON 문서 뒤에
    내용이 더 있는 경우, 같은 플랫폼의 이미지가 둘 있는 `oci-dir:` 레이아웃, 설치된 데이터베이스보다
    오래된 아티팩트(`db update`)는 exit 2입니다.
  - CVE 하나로 면제했던 묶음 권고의 발견이 다시 보고됩니다(D171).
  - 등급이 없던 Ubuntu, Red Hat, Bitnami, GitHub 권고에서 `--fail-on`이 새로 걸릴 수 있습니다.
    데이터베이스도 함께 갱신하세요. v0.18.6도 새 데이터베이스를 읽지만, v0.19.0의 수정 중 "이 버전 이후에
    빌드한 데이터베이스"에 적용되는 것은 2026-11-24 이후 빌드가 필요합니다.

- 여러 CVE를 묶은 errata의 CVE 하나를 지목한 waiver가 더 이상 finding 전체를 억제하지 않습니다
  (D171). ALAS, ELSA, RLSA, ALSA, Bodhi 업데이트는 자신이 고치는 모든 CVE를 대표하는 finding
  하나인데, 그중 하나에 대한 ignore 규칙이나 VEX statement가 finding을, 그리고 다른 CVE까지
  verdict에서 빼냈습니다. 이제 그 CVE는 계속 보고되는 finding에 waive된 것으로 표시되고, 묶인
  CVE가 모두 waive되거나 waiver가 errata id를 지목할 때만 finding이 억제됩니다. **그런 finding을
  CVE 하나로 waive해 둔 파이프라인에서는 그 finding이 다시 보고됩니다.** JSON `schemaVersion`은
  23입니다: `findings[].waived`가 추가됐습니다(추가). 한 errata의 서로 다른 CVE에 대한 VEX
  statement가 순서에 따라 서로를 덮어쓰지 않습니다.

- Amazon Linux 2: 빌드는 그 버전 라인을 발행하는 저장소가 판정합니다(D174). 패치된 core kernel이 kernel
  5.4, 5.10, 5.15의 권고 367건으로 보고됐고 postgresql, php, ruby도 마찬가지로 다른 라인의 수정 버전을
  지목했습니다. **권고를 내는 라인에서 Amazon이 다른 라인에서만 고친 CVE는 더 이상 보고되지 않습니다.**
  권고를 내지 않는 topic(php 7.4, kernel-ng)의 빌드는 보고를 유지합니다. 이 버전 이후에 빌드한
  데이터베이스부터 적용됩니다.

- CVE가 모두 같은 패키지에 대해 보고된 Ubuntu·Debian 공지(USN, DSA, DLA)는 더 이상 등급 없는 두 번째
  finding이 아니며, 그 finding들에 이름이 적힙니다(D172). **Ubuntu와 Debian에서 finding 수와 unknown 수가
  줄어듭니다.** 보고에서 빠지는 취약점은 없습니다. 남는 공지는 errata처럼 CVE별로 waive되고(D171), 접힌
  USN을 지목한 waiver는 아무것도 매칭하지 않습니다. JSON `schemaVersion`은 24입니다:
  `findings[].notices`(추가).

- `assay db update`가 이미 설치된 데이터베이스보다 먼저 빌드된 아티팩트를 exit 2로 거부하고
  설치된 데이터베이스를 그대로 둡니다(D169). 서명에는 만료가 없어서, 오래된 아티팩트를 내주는
  레지스트리나 미러가 더 새로운 데이터베이스를 exit 0으로 교체할 수 있었습니다. 의도적으로
  되돌리려면 `--allow-older`를 주거나 `--from <ref>@sha256:<digest>`로 아티팩트를 다이제스트로
  지목하세요. `db build`로 로컬에서 빌드한 데이터베이스는 발행된 것보다 새로우므로, 발행된
  아티팩트로 돌아갈 때도 이 플래그가 필요합니다.

### Added

- `assay db verify`는 설치된 데이터베이스 전체를 빌드가 기록한 것과 대조하고, `assay scan
  --verify-db`는 스캔 전에 그렇게 합니다. 손상되면 둘 다 exit 2입니다(D173). 기본은 꺼짐입니다:
  3.2 GB 데이터베이스에서 10.5초가 걸렸습니다. 이 버전 이후에 빌드한 데이터베이스가 필요합니다.
  루트 페이지 손상은 이제 크래시가 아니라 `error:`입니다.

### Fixed

- CycloneDX: Trivy가 만든 SBOM의 Debian·Alpine 패키지를 이제 source 패키지를 통해 판정합니다.
  Trivy는 source를 purl이 아니라 `aquasecurity:trivy:SrcName`과 버전 property에 적는데 이를
  읽지 않아, `libssl3`(source `openssl`) 같은 패키지가 취약점 없음으로 보고되고 evaluated로
  집계됐습니다. 이미지를 직접 스캔하는 경로는 영향이 없었습니다. Trivy의 SPDX 출력은 아직
  다루지 않습니다(`docs/deferred-decisions.md`).
- Red Hat provider: Red Hat 피드가 epoch 없이 적은 Hummingbird fix가 이제 피드의 다른 곳에 적힌
  epoch를 받습니다. 피드는 같은 nginx 빌드를 어떤 문서에서는 purl의 `epoch` qualifier 없이, 다른
  문서에서는 붙여서 적습니다. epoch 없는 fix는 설치된 모든 빌드보다 아래로 정렬되어 해당 CVE가
  Hummingbird 이미지에서 보고되지 않았습니다. 이 버전부터 빌드한 데이터베이스에 적용됩니다.
- Oracle provider: Oracle Linux major를 둘 이상 덮는 ELSA를 이제 레코드 하나로 저장합니다.
  이전에는 major마다 같은 id의 레코드를 따로 냈는데 데이터베이스는 id마다 레코드 하나만 남기므로,
  가장 높은 major의 레코드만 살아남고 낮은 major의 패키지는 취약점 없음으로 보고됐습니다(Oracle
  아카이브 기준 affected 항목 4,838개, 그중 Oracle Linux 8이 1,507개). 이 버전부터 빌드한
  데이터베이스에 적용됩니다.
- `db build`: 상류가 일부만 남겨 서비스하는 지원 종료 키는, 상류가 그 키에 레코드를 더해도 carry된
  advisory를 유지합니다(D110 개정). 2026-11-20 이후 OSV Debian export의 그런 변경 하나가 매일 밤
  후보에서 Debian 11 advisory 43,600건을 떨어뜨렸고 발행 게이트가 그때마다 거부해서, 이 수정 전까지
  공개 데이터베이스는 2026-11-19자에 머물렀습니다.
- 이미지 스캔: 두 번째 패키지 데이터베이스를 가진 이미지를 더 이상 잘못된 쪽에서 카탈로그하지
  않습니다(D170). 인벤토리는 고정된 순서로 처음 찾은 데이터베이스였고, 그래서
  `lib/apk/db/installed`가 섞여 들어간 Debian 이미지는 그 apk 레코드 하나로 스캔되어 취약점
  없음으로 보고됐습니다. 이제 이미지 자신의 패키지 형식의 데이터베이스를 읽고, 내용이 있는 다른
  데이터베이스는 읽지 않음으로 보고합니다(stderr, JSON `unread[]`, SARIF, `--fail-on-incomplete`).
- 이미지 스캔: Fedora의 `dpkg` 패키지가 설치하는 빈 `/var/lib/dpkg/status`를 가진 RPM 이미지를
  "none of [...] holds an rpm database"로 실패시키지 않고 rpm 데이터베이스에서 스캔합니다.
- 디렉터리 스캔: `Pipfile.lock`의 `default`와 `develop` 이외의 패키지 카테고리를 읽습니다.
  pipenv는 Pipfile 자신의 카테고리(`[docs]`, `[prod]`)를 lock에 자기 이름으로 기록하는데, 거기에
  있는 패키지가 집계 없이 버려졌습니다.
- Packagist와 crates.io 패키지 이름을 대소문자 구분 없이 매칭합니다. lockfile은 소문자 이름을
  싣고 일부 advisory는 대문자로 등록되어 있어(`KnpLabs/knp-snappy`, `SurrealDB`), 그 패키지들이
  취약점 없음으로 보고됐습니다. 이 버전부터 빌드한 데이터베이스에 적용됩니다.
- 디렉터리 스캔: Java 아카이브를 그것이 쓰는 모든 확장자로 읽습니다(`.jar`, `.war` 외에 `.ear`,
  `.par`, `.sar`, `.nar`, `.hpi`, `.jpi`, `.kar`, `.lpkg`). 디렉터리 안의 `.ear`는 지나쳤고, 같은
  파일을 대상으로 직접 지목하면 읽었습니다.
- 디렉터리 스캔: `requirements-*.txt`, `requirements_*.txt`, `requirements.*.txt`를
  `requirements.txt`와 같은 방식으로 읽습니다.
- 디렉터리 스캔: `pom.xml`, `gradle.lockfile`, 옆이나 위에 lockfile이 없는 `package.json`을 읽지
  않았다고 이유와 함께 stderr에 적습니다. 이 파일들은 읽지 않으며 exit code에도 영향이 없습니다.
  전에는 그런 파일이 있다는 말이 어디에도 없었습니다.
- `--fail-on-kev`와 `--fail-on-epss`는 데이터베이스에 KEV 카탈로그나 EPSS 점수가 없어 게이트가 걸릴
  수 없을 때 stderr에 경고합니다. `--fail-on-eol`이 자기 질문에 대해 하는 것과 같습니다.
  `KEV_ENABLE=0`이나 `EPSS_ENABLE=0`으로 로컬 빌드한 데이터베이스는 모든 스캔을 통과시켰습니다.
- 값을 받는 스캔 플래그가 더 이상 다른 플래그를 값으로 가져가지 않습니다. `--provenance` 바로 뒤에
  게이트가 오면(경로 자리의 셸 변수가 비어 있을 때) 게이트 이름의 sidecar를 쓰고 게이트 없이
  돌았습니다. `--provenance`는 스캔 대상을 지목하는 것도 거부합니다.
- JSON 문서 뒤에 내용이 더 있는 SBOM 파일은 exit 2로 거부합니다. 한 파일에 이어 붙인 두 문서가
  첫 번째만으로 스캔됐습니다.
- 테이블, `--explain`, stderr의 `not read:` 줄은 대상에서 온 텍스트(패키지 이름, 버전, 경로,
  waiver 사유)를 제어 문자를 풀어 적어서 출력합니다. SBOM이 터미널 이스케이프 시퀀스를 쓰거나
  이미지가 stderr의 줄을 시작시킬 수 없습니다.
- Fedora 45를 가져옵니다. 이 릴리스의 패키지는 평가되지 않은 것으로 보고됐습니다.
- Azure Linux 3 스캔이 CBL-Mariner 2.0의 날짜 때문에 `--db-max-age`에서 거부되지 않습니다.
- 데이터베이스 빌드: Red Hat과 SUSE 아카이브의 5xx·429를 재시도합니다. OSV 아카이브가 자기
  ecosystem의 레코드를 내지 않거나, Photon major 하나가 권고를 내지 않거나, Fedora 릴리스의 페이지가
  Bodhi의 total보다 2% 넘게 모자라게 끝나거나, endoflife.date가 `--fail-on-eol`이 게이트하는 배포판을
  빠뜨리면 이제 줄어든 채 성공하지 않고 빌드가 실패합니다. 순회 중 다른 레코드가 창을 벗어나도 NVD
  레코드를 건너뛰지 않습니다.
- 잘린 데이터베이스는 `assay db update` 안내가 붙은 `error:`와 exit 2, provenance sidecar로
  처리합니다. 전에는 런타임 fault로 프로세스가 죽었습니다.
- Bitnami 권고에 심각도가 매겨집니다. OSV는 이를 affected 항목마다 적는데 읽지 않아서, CVSS 9.8이
  unknown으로 보고되고 `--fail-on`에 걸리지 않았습니다. CVSS 벡터가 없는 GitHub 권고는 명시된 심각도
  단어를 씁니다. **둘 다 전에는 걸리지 않던 `--fail-on`을 걸리게 할 수 있습니다.** 이 버전 이후에
  빌드한 데이터베이스부터 적용됩니다.
- 손상된 BerkeleyDB rpm 데이터베이스는 더 짧은 패키지 목록으로 읽지 않고 거부합니다.
- dpkg, apk, pacman 데이터베이스의 한 줄이 64 KiB를 넘어도 이미지를 거부하지 않습니다.
- pnpm: 잠금 파일 항목이 미러나 사설 레지스트리의 tarball을 가리키는 레지스트리 릴리스를 평가합니다.
  그런 잠금 파일의 패키지는 모두 평가되지 않은 것으로 보고됐습니다.
- SPDX: purl을 여러 개 적은 패키지가 평가되지 않은 컴포넌트를 상쇄하지 않으므로, 지나쳤던
  `--fail-on-incomplete`가 걸립니다.
- `dev-` 브랜치로 설치한 Composer 패키지는 대상의 불완전함으로 처리되어
  `--fail-on-incomplete=target`이 걸립니다. 전에는 권고의 탓으로 돌렸습니다.
- CVSS 벡터가 없는 Ubuntu 레코드는 Canonical의 priority를 심각도로 씁니다. 전에는 unknown이었습니다.
  **전에는 걸리지 않던 `--fail-on`이 걸릴 수 있습니다.** 이미 설치된 데이터베이스에도 적용됩니다.
- `--vex`: 주어진 모든 문서를 통틀어 최신 진술이 이깁니다. 한 문서의 새 `affected`가 다른 문서의 옛
  `not_affected`를 취소하지 못했습니다.
- `oci-dir:`는 같은 플랫폼의 서로 다른 이미지가 둘 있는 레이아웃을 거부하고(exit 2),
  `oci-dir:<경로>@<ref 이름 또는 digest>`로 하나를 지목할 수 있습니다. 전에는 조용히 첫 번째를
  스캔했습니다.
- Red Hat 툴체인으로 빌드한 Go 바이너리의 표준 라이브러리를 평가합니다.
- CVSS v2 벡터나 Red Hat 자체 단어만 있는 Red Hat 권고에 등급이 매겨집니다. **전에는 걸리지 않던
  `--fail-on`이 걸릴 수 있습니다.** 이 버전 이후에 빌드한 데이터베이스부터 적용됩니다.
- 오래됨 경고는 `--ratings-only` 재빌드가 아니라 권고가 빌드된 때부터 셉니다.
- 읽지 못한 경로가 있으면 테이블이 깨끗하다고 하지 않고, 아무것도 읽지 못한 디렉터리에서 SARIF의
  `executionSuccessful`은 false입니다.
- 스캔 루트가 심볼릭 링크나 Windows junction이어도 순회합니다. 전에는 exit 2였습니다.
- SPDX `documentDescribes`를 읽으므로 거기 적힌 루트는 purl 없는 패키지가 아닙니다(전에는
  `--fail-on-incomplete=target`에서 exit 2). 버전 없는 Bitnami 패키지는 건너뛴 것으로 셉니다.
- 뒤쪽 문자 앞에 0이 있는 RubyGems 프리릴리스를 rubygems와 같게 비교합니다.
- openSUSE Leap은 수정 없음 진술도 함께 가진 SLE 항목의 수정 버전을 유지합니다.
- `--db-max-age`, `--db-max-rating-age`, `--timeout`, `--config`를 두 번 주면 `--fail-on`처럼
  거부합니다(exit 2). 전에는 마지막 값이 조용히 이겼습니다. **플래그를 반복해 자기 기본값을 덮어쓰던
  명령은 동작하지 않습니다.**
- `manifest.json`이나 config라는 이름의 항목이 둘인 `docker-archive:`는 거부합니다. 어느 쪽이
  이미지인지 리더마다 다르게 읽습니다.
- 한 조상 디렉터리를 두 번(디렉터리와 링크) 적은 레이어는 풀리는 그대로 읽습니다.
- SARIF: 여러 설치가 공유하는 rule은 가장 심한 것의 심각도를 쓰고 모든 수정 버전을 나열합니다.
- NVD: CVE 페이지가 아닌 200 응답은 완료로 끝내지 않고 동기화를 실패시킵니다.
- CycloneDX: `metadata.component` 아래 형제의 순서가 목록이 릴리스에 키로 묶이는지를 정하지 않습니다.

## [0.18.6] - 2026-11-19

Windows용 amd64·arm64 바이너리를 다시 배포합니다. Linux와 macOS로만 배포됐던 0.18.5의 변경
사항도 이 Windows 바이너리에 함께 들어 있습니다.

### Fixed

- CycloneDX: 버전이 없고 이름이 일반적인(예: `syft:distro:id`는 `ubuntu`인데 이름은 `linux`)
  Ubuntu OS 선언이 문서의 코드네임과 모순되는 코드네임을 더 이상 잃지 않습니다. 이 경우
  `distro=JAMMY` 같은 코드네임 범위의 VEX statement는 적용되지 않고 취약점이 보고됩니다. 같은
  선언의 이름이 `ubuntu`일 때는 이미 그렇게 동작했습니다. 이런 선언이 자기 코드네임을
  빌려주지 않는 것은 그대로입니다.
- CycloneDX: OS 컴포넌트가 없을 때, 릴리스 없이 한 번, `debian-sid` 같은 미지원 `distro=`
  한정자와 함께 한 번 나열된 패키지를 다시 하나의 설치로 읽습니다. v0.18.5는 컴포넌트 둘,
  미평가 둘로 셌습니다. `debian-sid`와 `debian-12`가 나란히 있으면 계속 둘입니다.
- `oci-dir:`가 일반 파일을 가리키는 심볼릭 링크인 `index.json`을 다시 읽습니다. v0.18.5는
  blob은 링크를 따라가면서 이것은 "not a regular file"로 거부했습니다. 일반 파일 요건과
  100 MiB 한도는 링크의 대상에 적용됩니다. 디렉터리나 장치를 가리키는 링크, 끊어진 링크는
  거부하고 무엇인지 알려 줍니다.

### Changed

- `oci-dir:` 거부 메시지가 무엇이 잘못됐는지 말합니다. 디스크립터가 선언한 크기(0이거나
  생략된 경우 포함)보다 긴 매니페스트나 중첩 인덱스는, 존재하지 않는 "0 bytes limit" 대신
  "is longer than its descriptor declares (size N)"로 보고합니다. 한 다이제스트에 대해 서로
  다른 디스크립터는 그 다이제스트와 두 선언을 모두 적습니다. 중첩 인덱스나 선택된 이미지에서
  나온 거부도 다른 것들처럼 `read oci layout oci-dir:<dir>: `로 시작합니다. 종료 코드는
  바뀌지 않습니다.
- 두 설치기 모두 기본으로 v0.18.6을 설치합니다. `install.ps1`은 0.18.5 동안 v0.18.4에 머물러
  있었습니다.

## [0.18.5] - 2026-11-18

아래 변경 사항은 Linux와 macOS의 amd64·arm64 바이너리에 반영했습니다. Windows 설치기는 기본으로 [Windows 릴리스 v0.18.4](https://github.com/kun9497/assay/releases/tag/v0.18.4)를 설치합니다.

### Security

- Docker 아카이브의 본문을 읽기 전에 config 16 MiB, 매니페스트 100 MiB 한도를 검사합니다.
  한도 안에서 읽어 보관한 메타데이터를 이후에도 사용해 파일 교체로 검사를 우회하는 것을
  막습니다. 메타데이터 탐색은 취소를 반영하고 링크를 40홉으로 제한합니다.
- 로컬 OCI 레이아웃의 `index.json`, 이미지 매니페스트, 중첩 인덱스 각각을 100 MiB로 제한합니다.
  디스크립터가 선언한 크기를 한 바이트라도 넘으면 읽기를 중단하고, 음수 크기·실제 길이 불일치·
  다이제스트 불일치를 거부합니다. 탐색하며 읽은 인덱스들에서 같은 다이제스트를 반복 참조하는
  디스크립터는 크기와 미디어 타입이 일치해야 합니다.

### Fixed

- Docker 아카이브의 레이어 수와 config의 diff ID 수가 다르면 원인을 설명하는 오류를
  반환합니다. 라이브러리에서 panic이 발생하거나 일부 레이어가 스캔에서 누락되는 것을 막습니다.
- CycloneDX OS 컴포넌트 이름이 `linux`여도 모순되는 Ubuntu 코드네임 증거를 유지해
  VEX 면제가 취약점을 숨기지 못하게 합니다. 숫자 릴리스가 명확하면 advisory 조회에는 계속 사용합니다.
- SBOM에 OS 컴포넌트가 없어도 패키지의 `debian-sid` 같은 미지원 distro 한정자를 보존해
  지원 릴리스의 같은 패키지와 별도 설치로 구분합니다. 중복 제거 중 사라지던 coverage 미평가
  기록이 보고서에 남습니다.
- CI 문서 검사에서 조건부 대입과 `unset`, 확장된 `eval` 인자, 동적인 트랩 시그널을 추적합니다.
  파이프라인의 마지막 단계는 일부 셸에서 부모 안에서 실행되므로 보수적으로 검사합니다.

## [0.18.4] - 2026-11-17

### Changed

- CI 예제에 `--fail-on-incomplete`와 `--config none`을 적용했습니다. 불완전한 스캔은 종료 2이며,
  복사한 파이프라인에서 체크아웃의 `.assay.yaml`로 취약점을 면제할 수 없습니다.
- GitHub Actions 예제는 `github/codeql-action/upload-sarif@v4`를 사용하고, 비공개 저장소의
  업로드에 필요한 `actions: read` 권한을 부여합니다.
- 태그의 두 설치기는 기본으로 v0.18.4를 설치합니다.

### Security

- 소스 설치에 필요한 최소 Go 버전을 1.26.11로 올렸습니다. 이전에는 `go install`이
  Go 1.26.10으로 빌드해 CVE-2026-97054의 영향을 받는 `net/http` 심볼을 포함할 수 있었습니다.
  Go 1.27 계열에서는 1.27.4부터 수정됐습니다. 공개 v0.18.3 바이너리는 Go 1.26.11로 빌드했습니다.

### Fixed

- 로컬 OCI 이미지의 플랫폼을 판정하기 전에 config 블롭의 실제 크기와 다이제스트를 검증합니다.
- 중첩 OCI 인덱스에서 플랫폼을 찾을 때 취소를 반영하고, 같은 다이제스트의 인덱스는 한 번만
  방문합니다. 디스크립터가 4,096개를 넘으면 오류를 반환합니다.
- DB를 업데이트할 때 `--allow-unsigned`를 사용해도 레지스트리 접근 거부는 오류로 처리합니다.
  서명 태그에서 서명 매니페스트가 누락된 경우에만 예외를 허용합니다.
- 태그가 가리키는 커밋의 main CI가 통과하고 두 설치기의 기본 버전이 태그와 일치해야 배포합니다.

## [0.18.3] - 2026-11-17

### Security

- Unix 설치 시 실행 파일을 설치 사용자 소유, 권한 0755로 생성합니다. 이전 설치기를 root로
  실행하면 tar의 빌드 러너 UID가 소유자가 될 수 있었으며, v0.18.0 릴리스 자산에서 비root
  소유자를 확인했습니다. v0.18.3 이전 설치기를 root로 실행했다면 소유자를 확인하고 필요하면
  다시 설치하세요.

### Fixed
- CI 문서 검사에서 GitHub Actions의 각 `run` 단계를 별도 셸로 처리해 설치 변수와
  정리 트랩이 같은 셸에 남는지 검사합니다.
- 태그의 Unix·Windows 설치 스크립트는 기본으로 v0.18.3을 설치합니다. v0.18.2 태그의
  `install.sh`는 여전히 v0.18.1을 기본으로 설치했습니다. 공개 설치 명령은
  raw 호스트에 연결할 수 없으면 GitHub contents API에서 같은 커밋의 스크립트를 받습니다.
  릴리스 파일의 다운로드 연결 시간이 초과되면 커밋을 고정한 Git 체크아웃에서 DNS가 반환한
  다른 주소로 재시도합니다. 같은 TLS·서명·체크섬 검증을 적용합니다.

## [0.18.2] - 2026-11-17

### Fixed
- CycloneDX 패키지 분류와 Ubuntu VEX가 같은 OS 선언을 사용합니다. 22.04와 22.04.5처럼
  서로 양립하는 반복 버전은 같은 릴리스로 처리합니다. OS 선언이 모순되거나 같은 위치에 여러 릴리스가 있고 패키지의 릴리스도
  독립적으로 확인할 수 없으면 원인을 표시하고 `--fail-on-incomplete=target`에서 종료 2를 냅니다.
  Debian sid처럼 DB가 지원하지 않는 릴리스를 OS와 패키지 양쪽에서 확인한 경우, 같은 이름·버전의
  Debian 12 패키지가 있어도 sid 설치를 별도의 미평가 패키지로 표시합니다.
  서로 다른 벤더 네임스페이스의 Debian 패키지 기록을 병합했으면 해당 벤더의 패키지 VEX로 면제하지 않습니다.
- 7 이전 Debian 릴리스를 OSV와 저장소가 적는 대로 — `Debian:3.0`, `3.1`, `4.0`, `5.0`, `6.0` — 키합니다. purl의
  코드네임(`distro=etch`)이나 그 모양의 `VERSION_ID`에서 그렇습니다. etch·lenny·squeeze를 적은 SBOM은 아무것도 없는
  `Debian:4`, `5`, `6`을 조회해 advisory가 있는 DB에서도 미평가(종료 2)였습니다. wheezy 이후는 전과 같이 메이저만, 맨
  `3`은 woody·sarge 중 하나라 거부합니다. (main ef0bc1a QA, 2026-11-13)
- 이미지 스캔: `etc/debian_version`(Debian 포인트 릴리스, D121)을 Debian 이미지에서만, 모든 이미지가 Bitnami 레거시
  마커를 위해 이미 지나는 정확 경로 패스에서 요청합니다. os-release와 같은 첫 패스에서 요청할 때는 모든 이미지에서 읽고
  링크를 따라가고 읽기 예산에 셌습니다 — 그 이름의 파일이 파일 한도(512 MiB)를 넘는 Alpine 이미지는 패키지를 읽기 전에
  실패했고, 그 자리에 심볼릭 링크가 있으면 모든 레이어를 한 번 더 열었습니다; #310은 unread 표시만 제거했습니다. 어떤
  이미지도 전보다 레이어를 더 자주 읽지 않습니다. (main 672fe7a QA, 2026-11-13)
- CycloneDX: 한 릴리스의 맨 최상위 나열이 subject의 다른 릴리스 설치 곁에 있으면 자기가 적은 대로 판정됩니다.
  v0.18.1은 그 나열을 그 설치 곁에 모아 두고 자기 릴리스의 설치를 찾지 못하자 다른 릴리스의 설치로 되돌아가, Debian
  11과 Debian 12에 나열된 이름·버전 하나가 Debian 11 설치만 있을 때 2개 중 1개 평가·"7 and 7" 모순·
  `--fail-on-incomplete=target` 종료 2로 읽혔습니다(v0.18.0은 2개 중 2개·종료 0). 나열이 실제로 모순되는 설치만
  사유에 들며, 진짜 모순("2 and 7")은 전과 같이 보고됩니다. (D165 개정; v0.18.1 Linux QA, 2026-11-13)
- 이미지 스캔: v0.18.1부터 Debian 포인트 릴리스(D121)를 위해 읽는 `etc/debian_version`은 Debian 이미지에서만
  참조합니다. 그 경로를 풀 수 없는(심볼릭 링크 순환) Alpine 같은 비 Debian 이미지가 스캔이 읽지도 않는 파일을
  unread로 적고 `--fail-on-incomplete=target`에서 종료 2가 됐는데, 더는 그러지 않습니다. Debian 이미지의 읽을 수
  없는 `debian_version`은 purl이 메이저만 적게 되므로 계속 보고됩니다. (v0.18.1 Linux QA, 2026-11-13)
- VEX: operating-system 컴포넌트와 패키지 purl이 서로 다른 Debian 포인트 릴리스(12.10 곁의
  `distro=debian-12.11`)를 적은 SBOM은 설치에 대해 스스로 모순되므로 어느 포인트 릴리스 문장도 적용되지 않고
  공통 메이저 문장만 적용됩니다(D121). 범위 타입을 실은 두 릴리스 v0.18.0과 v0.18.1은 OS 컴포넌트의 포인트 릴리스 문장이 finding을
  억제하고 종료 0이 되게 했습니다. 두 선언이 일치하는 SBOM은 변화 없습니다. (v0.18.1 Linux QA, 2026-11-13)
- README와 CI 예제의 Linux/macOS 한 줄 설치가 `install.sh`를 파일로 받은 뒤 다운로드가 성공했을 때만 실행합니다.
  `curl`을 `sh`로 파이프하면 다운로드가 실패해도 아무것도 설치되지 않은 채 0을 반환했습니다 — `sh`가 빈 입력을 읽고
  깨끗이 끝나며 파이프의 상태는 `sh`의 것이라 — CI 단계가 성공으로 보였습니다. `internal/ciguard`가 이제 이 모양을
  지킵니다. (v0.18.1 Linux QA, 2026-11-13)
- `assay` 도움말과 `docs/integrations.md`가 이미지 스캔이 애플리케이션 패키지 중 무엇을 읽는지 — 전역
  `node_modules` 루트 아래의 npm 패키지와 표준 bin 디렉터리 바로 아래의 Go 바이너리(D160) — 와 나머지는 읽지
  않음을 적습니다. 스캔의 stderr 안내가 v0.16.0부터 그렇게 말해 온 것과 같습니다. 도움말은 이미지 안의
  애플리케이션 패키지를 전혀 읽지 않는다고 여전히 적고 있었습니다. (v0.18.1 Linux QA, 2026-11-13)
- README와 CI 예제의 Linux/macOS 한 줄 설치가 `install.sh`를 `mktemp`가 만든 파일로 받고 끝나면 지웁니다. 2026-11-13
  수정판은 작업 디렉터리의 `./assay-install.sh`에 써서 같은 이름의 파일을 덮어썼습니다; 다운로드 실패는 여전히 줄의
  실패이고 종료 상태는 설치의 것입니다. `internal/ciguard`가 이 모양을 지키고 고정 파일명을 거부합니다. (main 672fe7a
  QA, 2026-11-13)
- VEX: 패키지 purl의 `distro=` 한정자에 적힌 Debian·Ubuntu 코드네임(`bookworm`, `debian-bookworm`, `jammy`)을 그것이
  가리키는 릴리스로 읽습니다. 같은 메이저의 OS 컴포넌트 포인트 릴리스를 모순 없이 확인하고 — Debian 12.15 OS 곁의
  `distro=bookworm`이 v0.18.1처럼 다시 12.15 문장을 받으며, 672fe7a는 거부했었음 — 자체 포인트 릴리스는 증명하지
  않습니다: OS가 12이거나 12.14이거나 다른 코드네임이면 12.15 문장에 면제되지 않습니다. 코드네임으로 적은 문장은
  메이저 문장이고, operating-system 컴포넌트 없이 purl에 코드네임을 적은 문서는 미평가로 남는 대신 그 릴리스로 키됩니다.
  (D121; main 672fe7a QA, 2026-11-13)
- VEX: CycloneDX 문서에서 한 설치를 최상위와 subject 아래에 두 번 적고 purl이 서로 다른 Debian 포인트 릴리스를 적으면
  어느 위치든 공통 메이저까지만 적용됩니다. purl이 로컬 OS와 모순되는 나열의 범위는 모순되는 두 나열이 합쳐질 때와 같이
  처음부터 Mixed이므로, 합칠 때 첫 purl의 포인트 릴리스만 남을 수 없습니다: 최상위 12.15·subject 12.14(OS 12.15)로 적힌
  apt가 12.15 문장에 억제되고 반대 순서에선 남았으며, 미평가 advisory 한 건을 담은 소형 DB에서 같은 두 형태를 12.10/12.11로
  적으면 `--fail-on-unknown`에서 종료 0과 1로 갈렸습니다.
  (D121; main 672fe7a QA, 2026-11-13)
- 이미지 스캔: 파일별 패키지 데이터베이스 — distroless 이미지의 `var/lib/dpkg/status.d/<name>`, Arch 이미지의
  `var/lib/pacman/local/<pkg>/desc` — 에서 읽은 패키지는 `locations[].layerDigest`에 자기 파일이 온 레이어를 적습니다.
  첫 파일의 레이어가 모든 패키지에 적용돼 `gcr.io/distroless/static-debian12`의 패키지 5개 중 4개(ca-certificates,
  media-types, netbase, tzdata)가 base-files의 레이어로 보고됐습니다. 단일 파일 데이터베이스(apk, dpkg status, rpm)는
  변화 없습니다. 스키마 변경 없음. (main ef0bc1a QA, 2026-11-13)
- CI 예제(`docs/ci/github-actions.yml`, `docs/ci/gitlab-ci.yml`): 설치가 README와 같은 모양의 `sh -c` 한 줄(sudo 없이)이라
  임시 파일·변수·정리가 작업의 다른 단계에 닿지 않습니다. GitLab은 `before_script`와 `script`를 한 셸에서 실행하므로
  네 줄 형태의 `trap 'rm -f "$t"' EXIT`가 뒤 단계가 `t`에 넣은 `report.txt`를 지우고 설치용 임시 파일을 남겼습니다.
  `internal/ciguard`가 한 모양만 허용하고 호출 셸에 남는 변수·trap을 거부합니다. (main ef0bc1a QA, 2026-11-13)
- VEX: 문장의 `distro=`에 적힌 Ubuntu 코드네임은 철자가 어떻든 같은 증거 규칙을 받습니다 — `jammy`, `JAMMY`,
  `ubuntu-jammy` 모두 스캔에 코드네임 증거(os-release 또는 설치 purl)가 있어야 합니다. ef0bc1a는 소문자 맨 철자는
  거부하고 나머지 둘은 릴리스 정규화로 넘겨 코드네임이 없는 문서에서 advisory 2건을 억제하고 종료 1을 0으로 바꿨습니다;
  숫자 `ubuntu-22.04`는 전과 같이 단독으로 적용되고 `noble`은 여전히 거부됩니다. (main ef0bc1a QA, 2026-11-13)
- VEX: 한 Ubuntu 설치의 두 기록 -- 최상위의 `distro=ubuntu-22.04`와 `metadata.component` 아래의
  `distro=jammy`, 또는 그 반대 -- 는 한 패키지로 병합되고 purl이 코드네임을 유지하므로, `jammy` / `JAMMY` /
  `ubuntu-jammy` 문장에 필요한 코드네임 증거가 어느 기록이 먼저든 병합 뒤에도 남습니다. 67e2cf6는 먼저 온 기록의
  purl을 남겨, 숫자 기록이 먼저면 코드네임이 사라져 문장이 거부됐고(advisory 2건 복귀, 종료 1) 코드네임 기록이
  먼저면 적용됐습니다(종료 0). 숫자 `ubuntu-22.04` 문장은 두 순서 모두 적용되고 `noble`은 둘 다 거부됩니다;
  증거가 아닌 Debian 코드네임은 우선하지 않습니다. (main 67e2cf6 QA, 2026-11-13)
- VEX: CycloneDX operating-system 컴포넌트의 `syft:distro:versionCodename`이 이미지의 os-release
  `VERSION_CODENAME`과 같은 코드네임 증거가 되어, `jammy` / `JAMMY` / `ubuntu-jammy` 문장이 Ubuntu 이미지의
  syft SBOM에도 이미지와 똑같이 적용됩니다. 67e2cf6는 컴포넌트에서 id·version·prettyName만 읽어, 같은 `JAMMY`
  문서가 이미지에서는 advisory 2건을 억제하고 SBOM에서는 0건이었습니다(OS 컴포넌트에 `versionCodename=jammy`가
  있었는데도). OS 버전과 모순되는 코드네임, 코드네임 없는 OS, 문서의 다른 분기에만 선언된 OS(D166)는
  여전히 아무것도 면제하지 않습니다. (main 67e2cf6 QA, 2026-11-13)
- `internal/ciguard`의 CI 예제 가드가 설치 잡만 읽고 EXIT(또는 `0`) trap만 거부합니다(모든 trap이 아니라):
  67e2cf6는 예제의 독립된 GitLab 잡에 넣은 `trap 'echo stopping' TERM`을 설치기의 잔재로 거부했습니다.
  네 줄 설치 형태(호출 셸의 `t=$(mktemp)`와 `trap 'rm -f "$t"' EXIT`)는 설치 잡 안에서 여전히 거부되며,
  예제 자체는 바뀌지 않았습니다. (main 67e2cf6 QA, 2026-11-13)
- VEX: 한 설치의 두 기록이 병합될 때 Ubuntu 코드네임은 같은 vendor(purl namespace)의 기록에서만 가져옵니다.
  f554fb2는 `pkg:deb/ubuntu/apt`(숫자 `distro=`)와 `pkg:deb/debian/apt?distro=jammy`를 병합하며 debian 기록의 코드네임을
  ubuntu 패키지에 넘겨, ubuntu 기록이 먼저면 `JAMMY` 문장이 면제하고(종료 0) 반대면 하지 않았습니다(종료 1).
  (main f554fb2 QA, 2026-11-13)
- VEX: SBOM이 증거로 주는 Ubuntu 코드네임은 그 안의 모든 Ubuntu operating-system 선언 -- 버전이 있든 없든, 어느 깊이든,
  subject 포함 -- 이 말하는 값이며, 둘이 다르면 아무 증거도 아닙니다. 또 그것이 가리키는 릴리스에만 유효합니다. 22.04 OS의
  `kinetic`(22.10 -- 빌드가 kinetic을 몰라 그대로 믿었습니다), 한 OS 컴포넌트의 서로 다른 두 코드네임(CycloneDX는 속성
  이름 반복을 허용하며 마지막 값이 이겼습니다), 분기·부모·형제가 `jammy`와 `noble`을 함께 적은 문서는 이제 어떤 순서나
  중첩이든 아무것도 면제하지 않습니다. f554fb2는 이들 각각에서 코드네임 문장으로 종료 1을 0으로 바꿨습니다. 코드네임만 있는
  OS는 그 코드네임이 가리키는 릴리스입니다. 대상을 가리키는 Ubuntu OS가 없는 SBOM은 전과 같이 코드네임 증거를 주지
  않습니다. (main f554fb2 QA, 2026-11-13)
- lenny 이전 포인트 릴리스의 Debian 아카이브 표기 -- etch의 Release 파일이 적는 `4.0r9`, `3.1r8`,
  `3.0r6` -- 가 `VERSION_ID`, SBOM의 operating-system 버전, purl의 `distro=` 어디서든 해당 릴리스
  (`Debian:4.0`, `3.1`, `3.0`)를 가리킵니다. 67e2cf6는 이를 릴리스가 아니라고 거부해, 아카이브 표기대로
  etch를 적은 SBOM이 `--fail-on-eol`에서 `EOL unknown`·종료 0이 됐습니다(ef0bc1a는 2010-02-15 EOL·종료 1).
  리비전은 릴리스의 포인트입니다(`debian-4.0`이 `debian-4.0r9`를 포함하고, `debian-4.0r9` 문장은 포인트 문장).
  맨 `3`과 sid는 여전히 거부됩니다. (main 67e2cf6 QA, 2026-11-13)
- Debian의 `rN` 포인트 릴리스 표기는 그것을 쓴 키 있는 릴리스인 woody·sarge·etch(`3.0r6`, `3.1r8`, `4.0r9`)에만
  읽습니다(slink·potato도 썼지만 키가 없습니다). lenny와 squeeze는 포인트를 세 숫자로 적습니다(`5.0.10`, `6.0.10`). f554fb2는 `6.0r10`을 `6.0.10`으로 읽어, 이 비공식 별칭으로
  쓴 VEX 문장이 squeeze 설치를 면제했고(DLA-53-1 억제, 종료 1 → 0) `5.0r10`은 lenny 설치를 면제했습니다. 이제 그런
  표기는 어느 릴리스도 가리키지 않습니다. (main f554fb2 QA, 2026-11-13)
- `internal/ciguard`의 CI 예제 가드가 설치 잡의 각 줄을 패턴 대신 sh처럼 읽습니다 -- YAML 따옴표를 벗기고, 따옴표 밖의
  `;` `&&` `||` `&` `|`에서 명령을 나누고, 서브셸과 주석은 건너뛰고, 단어는 sh의 따옴표 제거를 거칩니다. f554fb2의 패턴은
  따옴표로 감싼 신호 이름(`trap 'echo cleanup' "EXIT"`와 `'EXIT'`는 GitLab 공유 셸에 같은 EXIT trap을 설정하며, 67e2cf6는
  이를 거부했습니다)을 통과시켰고, 리뷰에서 양쪽 오류가 더 나왔습니다: `trap --`, 다른 명령 뒤나 복합 명령 본문의 trap, 일부만
  따옴표친 이름은 통과했고, `sh -c '...'`나 서브셸 안의 trap은 거부됐습니다. TERM·INT trap은 여전히 통과합니다. 예제 자체는
  바뀌지 않았습니다. (main f554fb2 QA, 2026-11-13)
- `internal/ciguard`의 CI 예제 가드가 mktemp 할당을 잡 셸에서 실제로 할당하는 곳 -- 따옴표 제거 뒤 명령 앞의 NAME=value 단어 --
  에서만 읽고, 주석은 다음 줄로 이어지지 않습니다. 4d823d1는 격리된 `sh -c 'set -eu; t=$(mktemp); trap "rm -f $t" EXIT; ...'`
  단계와 `t=$(mktemp)`를 언급하는 `printf`를 거부했고, 역슬래시로 끝나는 YAML 주석 다음 줄의 실제 `trap ... EXIT`를 두 줄을
  이어 붙여 놓쳤습니다. 예제 자체는 바뀌지 않았습니다. (main 4d823d1 QA, 2026-11-16)
- VEX: SBOM의 Ubuntu operating-system 선언은 그 자체와 일치하고 대상 릴리스에 귀속될 때만 코드네임 증거가 되며, 문서 전체에
  하나의 규칙을 적용합니다. 한 컴포넌트에 양립할 수 없는 `syft:distro:versionID`나 `syft:distro:id`가 둘 있거나, 표준 `version`이
  syft 값과 다르면(24.04와 22.04) 그 선언은 모순이고 증거를 무효로 합니다. 버전 있는 선언은 자기 릴리스에 대해 셉니다. 버전
  없는 선언은 문서가 선언한 모든 OS가 대상 릴리스의 Ubuntu일 때만 셉니다. 다른 릴리스, 다른 벤더, 릴리스를 가리키지 않는
  버전(`24`)이 있으면 귀속되지 않습니다. 4d823d1는 마지막 속성 값을 취하고 24.04 부모 아래의 버전
  없는 선언을 대상 릴리스로 읽어, 분기의 jammy가 숫자만 있는 22.04 apt를 면제했고(종료 1 → 0) 분기의 noble이 22.04 jammy의
  정상 면제를 취소했습니다(종료 0 → 1). (main 4d823d1 QA, 2026-11-16)
- `db build`의 `osv:` 진행 줄이 D16으로 버린 withdrawn 레코드 수를 영향 생태계별로 보여 줍니다
  (`withdrawn (D16) by affected ecosystem: Echo:Go 241, ...`). Echo가 2026-11-12에 언어 advisory 대부분을 철회했을 때
  nightly 세 번이 push 가드에 거부됐지만(Echo:Go 285 → 2) 어느 로그도 이유를 말하지 않았고, 업스트림 철회와 수집·파싱
  오류를 구분하려면 나중에 아카이브를 다시 받아야 했습니다.
- `--fail-on-eol`이 아카이브 표기(`2.1r5`, `2.2r7`)로 적힌 Debian slink·potato에도 닿습니다. 이 표기는 EOL 주기 조회에만
  쓰입니다. 두 릴리스에는 advisory 키가 없으므로 키나 VEX 별칭을 만들지 않습니다. 4d823d1(#326)는 둘 다 `EOL unknown`·종료
  0으로 두었고, `2.1`·`2.2`는 2000-10-30·2003-06-30 EOL로 거부됐습니다. Debian이 쓰지 않은 lenny의 `5.0r10`은 계속
  미확인이고, hamm의 `2.0`은 `2`가 아닌 자기 주기 `2.0`으로 조회됩니다. (main 4d823d1 QA, 2026-11-16)


## [0.18.1] - 2026-11-12

### Changed
- 이미지 레이어: 일반 whiteout은 OCI image-spec의 changeset 규칙대로 하위 레이어에만 적용되며, 어느 전달 경로에서든
  같습니다 — 같은 레이어에서 쓴 뒤 whiteout된 파일이 이제 남습니다(`usr/lib/node_modules`의 lodash나 패치된 apk
  데이터베이스: 4건 또는 패치된 인벤토리, v0.18.0은 아무것도 읽지 않았음). 2026-11-12 독립 리뷰가 v0.18.0이 지킨
  untar 규칙은 런타임의 naive 경로뿐임을 보였습니다: 운영 경로(moby overlay2 드라이버, containerd overlay applier)는
  그런 레이어를 아예 거부하고, syft·grype·trivy·umoci·go-containerregistry 추출은 모두 파일을 보존하므로 assay만
  패키지를 놓쳤습니다. 그 모양을 쓰는 빌더는 알려진 것이 없어 규칙은 손으로 만든 이미지에만 작용합니다. 스키마 변경
  없음. (D160 개정; `docs/DESIGN.md` "레이어 의미")

### Fixed
- CycloneDX: 판정하지 않은 맨 나열이 지니는 사유가 자기 릴리스의 설치를 듭니다 — Debian 11과 Debian 12가 같은
  이름·버전을 나열할 때 v0.18.0은 Debian 12 설치의 소스 버전을 Debian 11 나열의 사유에 넣었습니다(2와 7의 모순을
  "2 and 2"로). 판정·skip 수·종료 코드는 맞았고 문장만 틀렸습니다. 그리고 자기 릴리스를 적은 맨 나열은 문서에 릴리스가
  몇 개 있든 그 릴리스의 설치들과 놓입니다: Debian 11과 Debian 12에 나열된 이름·버전 하나가 설치 순서 한쪽에선 패키지
  3·종료 0, 다른 쪽에선 패키지 4에 가짜 미평가 나열·`--fail-on-incomplete=target` 종료 2로 읽혔고; Debian 12 설치 곁의
  Debian 12 맨 나열 둘은 한 순서에서만 모순된 소스로 판정됐으며; 두 릴리스의 설치 곁의 키 없는 맨 나열은 이제 어느
  순서든 키 없이 남습니다. (D165 개정; 2026-11-12 v0.18.0 독립 리뷰)
- Debian 이미지의 OS 패키지 purl이 포인트 릴리스를 적습니다(`distro=debian-12.11`): syft가 읽는 대로
  (`supplementDebianVersion`) `/etc/debian_version`에서 읽으며, 전에는 os-release의 메이저 `debian-12`만 적어 D121의
  약속(syft와 같은 철자라서 이미지의 syft SBOM에서 쓴 VEX가 패키지에 닿는다)이 Debian에서 깨져 있었습니다. 근거가
  purl에 있으므로 VEX 매처 규칙은 다시 엄격합니다: 이미지 자신의 포인트 릴리스나 그 메이저의 문장은 적용되고 다른
  포인트 릴리스의 문장은 적용되지 않습니다 — v0.18.0은 메이저만 적은 purl에 그 메이저의 어떤 포인트 릴리스 문장이든
  적용했었습니다(2026-11-12 v0.18.0 독립 리뷰). `/etc/debian_version`이 없는 이미지는 메이저를 적고 포인트 릴리스
  문장은 닿지 않습니다. 생태계 키(`Debian:12`)와 보고서의 `distro` 객체는 그대로이며 스키마 변경은 없습니다. (D121
  보완)

## [0.18.0] - 2026-11-12

### Added
- 스캐너 차등 비교가 프로브된 생태계별 애플리케이션 패키지에 하한을 둡니다: `coverage[].packages`에 거는
  `minApplicationPackages`(`npm`, `Go`)로, 주간 실행과 야간 `-regressions-only` 게이트가 똑같이 판정합니다.
  `ubi8n18` npm 118, Go 대상 셋은 1. 전에는 npm과 Go 패키지를 모두 잃은 후보가 두 모드를 통과했습니다. (D167; QA 2026-11-10)

### Changed
- **JSON `schemaVersion` 20 → 22. Breaking** — `inventoryScope.applicationScope[].state`로 분기하는
  소비자에게만; 그 밖의 독자에게는 추가형입니다. 스키마 21은 `skipped[].cves`를 더합니다(아래). 스키마 22는
  `applicationScope[].state`에 `read`·`none`·`not-read` 곁의 값 `partial`을 더합니다: npm에만, 전역
  `node_modules` 루트 아래 후보가 풀리지 않는 링크(또는 링크된 스코프 디렉터리)였을 때이며, 그 경로는 사유와
  함께 `unread[]`에 있습니다. 상태값을 열거하는 소비자는 `partial`을 받아들여 "npm 패키지를 읽었고, 루트 아래
  경로 하나 이상은 읽지 못했다"로 읽어야 합니다 — 그런 이미지는 전에 `none`으로 읽혔고, 그것이 틀렸습니다. 모르는
  필드를 무시하는 독자는 바꿀 것이 없습니다. truthset 보고서는 스키마 3(D161 개정); provenance 사이드카,
  `status.json`, `db status`, 데이터베이스 스키마(9)는 그대로라 이 릴리스에 `db update`가 필요하지는 않습니다
  — 아래 Amazon Linux 2·SUSE 데이터 보정에는 필요하며, 그것은 2026-11-12부터 공개 `v9` 아티팩트에 들어 있습니다.
  (`docs/compatibility.md`)
- **JSON `schemaVersion` 21**(추가형): `skipped[].cves`가 건너뛴 권고가 이름 붙인 CVE를 나열해, `advisoryId`가
  ALAS나 GHSA id인 skip도 CVE와 이을 수 있습니다. `cmd/truthset`은 판정을 결정할 비교를 스캔이 건너뛴 라벨(그
  CVE를 이름 붙인 skip, 패키지 전체 skip, 식별할 수 없는 skip)을 더 이상 참음성으로 세지 않습니다: 그런 라벨은
  UNEVALUATED이고, 요구한 fix가 그런 skip 너머인 affected 라벨은 FIX-UNKNOWN입니다. truthset 보고서 스키마
  3. (D161 개정, QA 2026-11-10)

### Fixed
- Amazon Linux 2: Mock2 extra의 rpm 4.14.3 권고(ALAS2MOCK2-2026-003, CVE-2026-103242)가 Core 이미지의
  rpm 4.11.3에 더는 닿지 않습니다 — Mock2 범위가 0에서 시작하는 바람에 `rpm`, `python2-rpm`, `rpm-libs`,
  `rpm-build-libs`가 잘못된 수정 버전을 단 오탐 넷이었고, Amazon은 Core rpm을 영향 없음으로 둡니다. Mock2
  토픽의 rpm 바이너리 16개가 이제 Amazon의 x86_64·aarch64 패키지 이력이 보여 주는 하한 `4.14.3`을 지니고,
  `4.14.3-4.amzn2.0.4` 아래의 Mock2 설치는 여전히 영향받습니다; Core, `compat-rpm-411`, 다른 extras는 자기
  범위를 지킵니다. 데이터베이스 빌드(2026-11-12부터 공개 `v9`에 포함): 고정 amazonlinux2 이미지의 패키지·CVE
  조합 48 → 44, 차등 상한 88. (D78 개정; QA 2026-11-12)
- openSUSE Leap 15.6과 SLES 15 SP4–SP7의 `libopenssl3`, CVE-2026-34182: 최초 수정판은 6월 보안 업데이트
  (SP6/Leap 15.6에서 `3.1.4-150600.5.53.1`)이지, 6월 빌드에 이미 있던 보호에 선택적 호환성 설정을 더한 11월
  권고 업데이트(`.70.1`)가 아닙니다 — `.52.1`은 수정판 `.53.1`로 영향받고 `.53.1`과 `.70.1`은 깨끗한데, 스캔은
  6월 빌드를 `.70.1`이 수정판인 취약으로 보고했었습니다. 보안·호환성 공지가 같은 제품·바이너리·빌드를 적은 곳에만
  적용하며, 현재 문서의 명시적 미해결 상태는 지킵니다. 데이터베이스 빌드(2026-11-12부터 공개 `v9`에 포함).
  (D163 개정; QA 2026-11-12)
- `db build`: Ubuntu 트래커의 `git fetch`가 `SSL connection timeout`을 다른 일시 오류처럼 재시도하고, 응답
  헤더가 2분 요청 제한을 넘긴 Fedora Bodhi 페이지는 빌드 자체가 살아 있는 동안 기존 페이지당 3회 한도 안에서
  재시도합니다 — 야간 발행 셋이 연달아 이것으로 push 전에 실패했고 공개 데이터베이스는 그대로였습니다. 취소되거나
  만료된 빌드, 인증·인증서 오류, 형식이 깨진 성공 응답은 여전히 즉시 실패합니다. (D75 개정; ops #292)
- main 19ccdf6 릴리스 점검에 따른 VEX: 포인트 릴리스로 한정한 문장은 두 릴리스가 공유하는 데이터베이스 키가
  아니라 패키지가 실제로 지닌 릴리스에 맞춥니다 — RHEL 9.6 문장이 9.4 설치를 더는 면제하지 않고(68건 유지)
  Alpine 3.20 문장이 3.19 설치를 면제하지 않습니다; Ubuntu 코드네임을 쓴 `distro=`는 릴리스 표와 대조합니다;
  CycloneDX 패키지는 문서의 자기 가지에 선언된 OS를 지키고, 한 설치에 선언된 두 포인트 릴리스는 공유 키만 남깁니다;
  언어 패키지는 자기 purl의 명시적 한정자나 로컬 OS 근거로 OS 한정 제품에 닿고, 충돌하는 형제 OS 계열(Debian
  12 곁의 Photon 5)은 면제를 주지 않습니다; 9.8 곁의 Oracle Linux 9는 더 구체적인 릴리스를 지킵니다. 포인트 릴리스가
  설치 purl이 적은 릴리스에 속하고 설치 쪽이 그보다 세밀한 것을 적지 않은 문장은 적용됩니다: Debian 이미지는
  `distro=debian-12`를, 그 syft SBOM에서 쓴 VEX는 `debian-12.11`을 적는데, 릴리스 리뷰가 모든 Debian 이미지에서 그런
  문장이 전부 떨어지는 것(v0.17.0으로부터의 회귀)을 찾아 다시 맞춥니다. (D121 보완, D165 개정)
- main 19ccdf6 릴리스 점검에 따른 CycloneDX: 구체적인 설치를 먼저 읽은 뒤 arch 없는 나열을 저울질하고, 릴리스는
  맨 기록이 말할 때만 다른 arch에 빌려 주며(릴리스가 ppc64le에만 적힌 Alpine 문서: 2건·미평가 2·
  `--fail-on-incomplete=any`에서 종료 2, 어느 순서든), 설치는 자기 소스 버전을 지키고 모순되는 무한정 소스는
  따로 적으며(Debian amd64 libc6: 모순을 기록한 25건·종료 1), subject는 한 번만 카탈로그합니다. 보관된 실제 CLI
  사례 131개 중 정확히 이 변경을 다루는 넷만 바뀌었습니다. 자기일 수 있는 모든 설치와 모순되는 맨 나열은 문서 순서가
  어떻든 그 설치들이 키된 한 릴리스로 키됩니다 — 릴리스 리뷰가 먼저 만난 설치로 키되는 것을 찾았고, 설치 하나는
  키되고 하나는 아닐 때 그 skip이 한 순서에선 대상의 것(`--fail-on-incomplete=target`에서 종료 2), 다른 순서에선 누구의
  것도 아니었습니다(종료 0). (D166 개정)
- main 19ccdf6 릴리스 점검에 따른 이미지 레이어와 npm 루트: 링크 대상의 `..`는 모든 조상의 보이는 종류를 안 뒤에만
  접으므로, 상위 레이어가 지우고 자식이 다시 만든 디렉터리나 opaque whiteout을 품은 디렉터리도 계속 지나갑니다
  (BusyBox 7건과 SARIF의 Critical, 0건이었음); 심볼릭 링크나 하드링크로 한 매니페스트에 닿는 전역 npm 루트 둘은 두
  논리 경로의 설치 하나이고(4건, 8건이었음) 같은 링크를 두 번 묻는 것은 순환이 아닙니다. 같은 레이어의 whiteout 순서는
  그대로이며 모든 레이어에 한 규칙입니다: 같은 레이어에서 파일 뒤에 오는 whiteout은 moby·containerd의 untar처럼 그
  파일을 지우고, `docker-archive:`와 `oci-dir:`에서 똑같습니다 — 릴리스 리뷰가 순서를 레이어의 media type에 건 첫 판을
  찾았는데 tarball 판독기는 그것을 보존하지 않아 이미지 하나가 `oci-dir:`로는 종료 0, `docker-archive:`로는 종료 2로
  읽혔습니다. (D160 개정; `docs/DESIGN.md` "레이어 의미")
- `scandiff`: 각 도구의 캡처 상태가 그것을 쓴 실행의 id를 지니고, 재판정은 완료된 실행 기록의 캡처만 받습니다 —
  바이트까지 같은 보고서를 낸 두 실행이 더는 하나로 재생되지 않고, 실행 id를 지닌 상태는 자기 기록을 요구하며, 첫
  기록을 쓰지 못한 실행은 도구를 보류로 표시해 뒤의 상태 쓰기가 중단을 드러냅니다. 실행 id 이전의 캡처(주간 보관의
  모양)는 그대로 재생됩니다. (D167 개정)
- main 60c512c 릴리스 점검에 따른 이미지 경로와 npm 루트: 링크 대상 안의 `..`를 구성 요소 하나씩, 각각 그것을 말하는
  가장 새로운 레이어가 결정하는 대로 접습니다(`route`가 심볼릭 링크이거나 하위 디렉터리 위에서 지워지거나 파일로 바뀐
  `/data/marker/../route/../packages`가 이제 링크가 닿는 데이터베이스를 읽음: BusyBox 7건과 SARIF의 Critical, 0건이었음);
  외부 대상 자체가 위에서 옮겨진 npm 루트는 그것이 이끄는 설치를 읽고(0 → 4건) 파일이 대상을 대체한 루트는 아무것도 읽지
  않고 사유와 함께 미읽음입니다(가려진 사본의 4건이었음); 옮겨진 루트 아래 설치의 모든 이름이 레이어를 지닙니다. (D160
  개정)
- main 60c512c 릴리스 점검에 따른 CycloneDX·VEX: 한 패키지의 맨 기록 셋(둘은 다른 소스 버전, 하나는 없음)이 소스
  버전을 말하지 않는 설치를 배치에 따라 판정하거나 미판정으로 남겼습니다; 이제 문서를 다 읽은 뒤 각 설치를 자기일 수
  있는 모든 맨 기록과 함께 저울질하고 모순 쌍을 사유에 적습니다(모든 배치에서 70건·종료 2; 한 배치에서 90건·종료
  0이었음). 맨 쌍둥이의 `distro=alpine-3.20`이 합친 purl에서 설치의 3.19를 더는 덮어쓰지 않고, `distro=`로 한정한 VEX
  문장은 패키지를 평가한 릴리스에 맞추므로 3.20용 문장이 3.19 설치를 면제하지 않습니다(2건 복구·종료 1); `@version`
  없이 쓴 최상위 purl은 합쳐진 나열의 버전을 지킵니다. (D166 개정, D121 보완)
- main 60c512c 릴리스 점검에 따른 `scandiff`: 대상의 모든 실시간 실행이 실행 기록(`<name>.run.json`)을 첫 스캔 전에
  미완료로, 마지막 스캔 뒤 모든 도구의 결과와 함께 완료로 쓰고 재판정이 이를 먼저 읽습니다 — trivy 도중 중단된 실행이
  새 assay·grype 캡처를 이전 실행의 trivy 캡처와 묶어 통과로 재생되지 않고, 상태 파일이 열린 채 실패한 grype 실행이
  이전 성공을 자기 결과로 재생하지 않습니다; 기록 없는 캡처는 전처럼 재생되고, 기록과 어긋나는 상태 파일은 재생을
  거절합니다. (D167 개정)
- main b732cac 릴리스 점검에 따른 이미지 npm 루트와 경로: 물리 루트를 자기 조상의 링크를 거쳐 해석합니다
  (`/opt/active/node_modules`로 링크된 루트 위의 `/opt/active -> /opt/runtime`가 묵은 사본을 읽었음: 0 → 4건, 묵은 사본이
  취약하면 0건); 자기를 포함하는 디렉터리로 링크된 루트를 그 자리에서 매번 같게 읽습니다(0건, 또는 실행마다 불완전 1~8이었음);
  한 설치로 가는 루트 둘은 두 이름을 지닌 한 패키지입니다(8건이었음); 순환하는 루트 부모는 미읽음·엄격 게이트 종료 2입니다;
  링크 대상 안의 `..`는 레이어가 보여 주는 디렉터리 위에서만 접고(`absent`가 없는 `/data/absent/../qa-db`는 이제 다음 apk
  데이터베이스로 물러남: 0 → 7건) 링크 홉으로 세지 않습니다(심볼릭 링크 하나 위의 `a/..` 44회가 더는 스캔을 실패시키지 않음).
  (D160 개정)
- main b732cac 릴리스 점검에 따른 CycloneDX: 문서의 판정이 더는 실행마다 달라지지 않습니다 — 소스 버전을 명시하지 않은
  설치는 맨 기록들을 함께 후보로 삼고, 서로 모순되는 둘은 사유와 함께 설치를 미판정으로 남깁니다(한 SBOM이 실행마다 70건
  또는 65건이었음; 이제 i386 설치를 보고하며 45건, 프로세스 64회 동일); 아키텍처 명시 쌍둥이와 합쳐진 맨 나열은 쌍둥이의
  키가 아니라 자기가 말한 것을 빌려줍니다(키 없는 aarch64 설치는 어느 나열 순서에서도 미평가); 하나뿐인 쌍둥이와 모순되는
  맨 나열은 모순을 표시한 자기 나열이고 설치는 배치와 무관하게 20건을 지킵니다; 합칠 때 두 나열의 purl qualifier를 모두
  지녀 `distro=`로 한정한 VEX 문장이 여전히 설치에 닿습니다. (D166 개정)
- main b732cac 릴리스 점검에 따른 `scandiff`: 도구별 상태 파일(`ok` + SHA-256, `failed`, `unsaved`)이 재판정의 근거이지
  파일 시각이 아닙니다 — ZIP을 거친 실패 캡처가 성공으로 재판정됐고, 잠긴 파일 위에 캡처를 쓰지 못한 성공이 이전 성공을 제
  것으로 남겼었음; trivy의 `SchemaVersion: null` 진단은 0건 측정이 아니라 실패입니다. (D167 개정)
- main 5197df4 릴리스 점검에 따른 `scandiff`: `matches`가 배열이 아닌(진단 객체의 `null`) grype 캡처는 실시간·오프라인
  모두 malformed입니다; trivy의 진단 JSON은 확정 하한에서 hard failure(ERROR; 0으로 측정된 BREACH였음), 정보용 블록에서는
  측정 실패(경고, 붙여 넣을 숫자 없음)입니다; 실패한 실행의 `.failed.json` 마커가 잠긴 성공 캡처보다 오래 남아 다음 성공
  실행까지 재판정이 그 실행처럼 실패합니다; provenance가 빠진 캡처를 보고서 최상위 `image` digest로 식별합니다. (D167 개정)
- main 5197df4 릴리스 점검에 따른 CycloneDX: 다른 아키텍처에만 명시된 릴리스가 릴리스를 명시하지 않은 설치에 더는 키를 주지
  않습니다(aarch64에만 있는 Alpine 3.19가 별개의 x86_64 busybox에 키를 주었음: 이제 두 순서 모두 2건·미평가 1·
  `--fail-on-incomplete=any` 종료 2); 아키텍처를 명시한 설치 옆의 맨 나열은 첫 설치에 합쳐지는 대신 동의하는 모든 설치에
  빌려주고(같은 Debian 11 SBOM이 나열 순서에 따라 45건 또는 모순과 함께 25건이었음; 이제 양쪽 45건), 합쳐진 설치의 purl을
  받아 `arch=`로 한정한 VEX 문장이 닿으며(두 순서 모두 1건 억제; 0 또는 1이었음), 모든 설치와 모순되는 것은 모순을 표시한 자기
  나열입니다. (D166 개정)
- main 5197df4 릴리스 점검에 따른 이미지 레이어와 npm 루트: 위 레이어의 명시적 디렉터리가 같은 이름의 아래 심볼릭 링크를
  대체하므로 옛 링크 뒤의 데이터베이스를 더는 읽지 않습니다(디렉터리로 복원된 `lib/apk/db`가 BusyBox 7건 — Critical 포함 —
  을 JSON·SARIF에서 잃었음; 같은 모양이 삭제된 npm 패키지를 되살렸음); 링크 구성 요소 뒤의 `..`는 그 구성 요소가 알려진 뒤
  적용합니다(`opt/route -> /srv/nested/deep`를 지나는 `/opt/route/../qa-db`가 npm 매니페스트와 apk 데이터베이스 모두에서
  바른 파일을 읽음); 부모가 링크이거나 자체가 모든 루트 밖으로 가는 링크인 npm 루트는 패스 한 번을 더해 물리 위치에서
  읽고 고정 경로로 보고합니다(4건; npm `none`이거나 미읽음이었음); 아무것도 없는 곳으로 가는 부모 링크는 루트를 사유와
  함께 미읽음으로 남깁니다. 같은 레이어의 whiteout 순서는 바뀌지 않았고 그 의미는 이제 명시된 규칙입니다(`docs/DESIGN.md`
  "레이어 의미"). (D160 개정)
- main 42b0c09 릴리스 점검에 따른 `scandiff`: `matches` 필드가 없는 grype 문서(`{"error": …}` 진단)는 malformed이고
  0이 아닌 종료와 함께 오면 hard failure입니다 — 101건의 일치가 0으로 무너져도 게이트가 통과했었음; `summary`가 없는
  assay 문서도 malformed입니다. 실패한 스캔의 캡처는 `<name>.<tool>.failed.json`으로 보관하고 정상 이름은 지우므로
  `-offline`이 실시간 실행이 거부한 것을 승격할 수 없습니다. 인자 필드가 없는 오프라인 캡처는 기록된 digest(assay의
  이미지 digest, grype의 manifest/repo/image digest, trivy의 `Metadata`)로 식별합니다; 둘 다 없는 캡처는 고정 ref
  아래서 경고와 함께 받아들입니다. (D167 개정)
- main 42b0c09 릴리스 점검에 따른 이미지 레이어와 npm 링크: 이미지 해석기가 원하는 경로의 중간 구성 요소에 있는
  심볼릭 링크를 따릅니다(`/opt/current`로 링크된 패키지 디렉터리를 위 레이어가 돌려놓으면 옛 매니페스트를 읽었음;
  RHEL 10의 `var/lib/rpm` 링크가 전통 이름으로 데이터베이스에 닿음); 패키지 디렉터리 위에 놓인 일반 파일이 하위
  레이어의 매니페스트를 숨깁니다(오래된 finding 4건); 매니페스트 자체가 `lib64`와 `..`를 지나는 링크인 링크 설치가
  바른 파일을 읽고(4건 전부 잃었음), 옮겨진 상대 매니페스트 링크는 앞의 링크를 따른 뒤 `..`를 적용합니다; 설치의 각
  별칭이 자기 레이어에 위치하므로 위 레이어에서 바뀐 별칭이나 옮겨진 루트는 소유자가 없습니다; 없는 설치의 모든
  별칭이 미읽음입니다. 같은 레이어에서 이름 대상 파일 뒤에 오는 whiteout은 여전히 그 파일을 지웁니다 — moby와
  containerd의 untar가 하는 일이며 2026-11-11에 다시 읽었습니다. (D160 개정)
- CycloneDX, main 42b0c09 릴리스 점검에 따라: 생태계 키가 ID만으로 정해지는 OS(Wolfi, Arch)를 버전 없이 패키지
  옆에 선언해도 키를 묶습니다(버전 없는 `wolfi`의 형제인 openssl이 84건 중 0건, 종료 0이었음); 릴리스 없이 선언된
  알려진 family 둘은 어느 쪽이 마지막이든 문맥을 거부합니다(`debian 11`, `alpine`, `debian`이 busybox를 Debian으로
  묶어 51건); 아키텍처를 명시하지 않은 키 있는 기록이 아키텍처를 명시한 쌍둥이를 두 순서 모두 키로 묶습니다(25건; 한
  순서는 0건이었음); 한 릴리스의 x86_64·aarch64 설치 옆의 맨 나열은 둘이 아니라 하나와 합쳐집니다(설치 2·4건; 1·2건
  이었음); subject 순회가 다시 선형입니다 — 1,000개 SBOM 파싱이 544 ms·490 MB 대신 4 ms·3.4 MB. (D166 개정)
- `scandiff -offline`은 grype(`source.target.userInput`)와 trivy(`ArtifactName`) 캡처도 assay 캡처처럼 고정 ref에
  묶으므로, assay 캡처만 다시 만든 채 다시 고정한 대상이 옛 이미지의 나머지 둘로 판정되지 않습니다; 정보성 블록의
  trivy 불일치는 경고입니다. (D167 개정; PR #276 리뷰)
- `truthset -offline`: 실행의 DB는 처음 신뢰한 캡처의 것이며 로컬 빌드 DB(digest 없음)도 포함하므로, 로컬 DB
  캡처와 배포 DB 캡처는 어느 순서든 같은 ERROR입니다(전에는 로컬이 먼저 정렬되면 배포 DB의 결과로 통과).
  `scandiff -offline`: 기록된 대상이 floor 파일의 고정 ref가 아닌 캡처는 사유와 함께 ERROR입니다(Alpine으로 다시
  고정한 대상 아래의 BCI 캡처가 통과했었음). (D161, D167 개정; QA 2026-11-11)
- PR #275 리뷰에 따른 이미지 npm 링크: 다른 루트가 링크한 디렉터리 아래에서 자체가 링크인 패키지 디렉터리나
  매니페스트를 논리 경로에서 읽습니다; 한 설치로 가는 여러 링크는 모든 이름에 위치한 한 패키지입니다; 심볼릭
  링크로 바뀐 패키지 디렉터리는 뒤 레이어가 디렉터리를 되돌려 놓아도 하위 레이어를 숨깁니다; 순환 없이 두 번
  지나는 링크는 순환으로 보고하지 않습니다. (D160 개정)
- 이미지 npm 링크(QA 2026-11-11): 다른 루트 아래 디렉터리로 링크된 루트는 거기서 읽은 패키지를 옮겨 판정하고
  (lodash 4건; 전에는 0건·종료 0), 패키지 링크 사슬은 끝으로 묶이며 순환은 모든 링크를 unread로 남깁니다(엄격
  게이트에서 종료 2); `/lib64`를 거치는 매니페스트 링크(`..` 유무 불문)가 맞는 파일을 읽습니다; 위 레이어에서
  심볼릭 링크로 바뀐 패키지 디렉터리는 하위 레이어의 매니페스트를 숨깁니다(2건; 전에는 6건); 위 레이어에서 바뀐
  중간 링크는 경로의 소유자를 없애고, `lib64 -> lib -> usr/lib`는 소유자를 빌려주지만 `/sbin/../usr/lib`는 아닙니다;
  npm의 `.bin` 링크는 패키지가 아닙니다(종료 0; 전에는 2). (D160, D162 개정)
- CycloneDX: 한 패키지의 나열 셋 중 하나만 Debian 11 키가 있고 둘이 동등한 소스 버전을 `0:…`과 `…`로 적은
  문서를 어느 순서든 판정합니다(25건; 한 순서는 `--fail-on low`에서 0건·종료 0이었음): 버전을 비교하기 전에
  식별자의 키를 받아들입니다. 서로 다른 아키텍처(`arch=x86_64`, `arch=aarch64`)를 적은 나열 둘은 설치 둘입니다.
  릴리스 없이 선언된 OS(버전 없는 Alpine, `linux`)는 더 이상 최상위의 Debian으로 패키지 키를 정하지 않고(오탐
  51건), 옆에 있는 purl의 `distro` qualifier를 끄지도 않습니다. (D165, D166 개정; QA 2026-11-11)
- `truthset -offline`은 입증되지 않은 캡처를 실행 전체의 DB 검사보다 먼저 제외합니다: 먼저 정렬된 오래된
  캡처가 더 이상 실행의 DB를 정해 입증된 모든 케이스를 digest 불일치(종료 2)로 실패시키지 않습니다. (D161 개정; PR #268 리뷰 2차)
- PR #271 리뷰에 따른 링크된 npm 설치: 링크의 `..`는 앞의 링크를 따른 뒤 적용합니다; 설치된 패키지의
  매니페스트 링크만 후보입니다(끊긴 `examples/package.json`이 더는 스캔을 불완전하게 만들지 않습니다); 대상은
  설치된 패키지로 인벤토리에 들었을 때만 이미 읽힌 것으로 셉니다(다른 패키지의 리소스로 링크된 lodash를 다시
  읽습니다); 위 레이어가 OS 소유 매니페스트를 링크로 바꾸면 소유자가 없습니다; 자체가 링크인 전역
  `node_modules` 루트는 npm `partial`과 함께 unread로 나열됩니다(전: 0건, npm `none`, 종료 0). (D160 개정)
- 전역 `node_modules` 루트 아래 링크를 통해 설치된 npm 패키지를 읽습니다: 심볼릭 링크나 하드링크인
  `package.json`, 심볼릭 링크인 패키지 디렉터리(`x` 또는 `@s/x`)가 각각 논리 경로의 패키지가 됩니다(전: 0건,
  종료 0, npm `none`). 해석되지 않는 후보와 링크된 스코프 디렉터리는 사유와 함께 `unread[]`에 나열되어
  `--fail-on-incomplete=target`은 종료 2가 되고, npm `applicationScope` 상태는 새 값 `partial`입니다 — 스키마
  22, 그 상태로 분기하는 소비자에게 호환 불가. 디렉터리 링크의 대상은 걷지 않으므로 그 안의 중첩 의존성은
  읽지 않습니다; 이미 루트 아래에서 읽힌 대상(pnpm의 `.pnpm` 배치)은 한 번만 셉니다; 링크된 `package.json`을
  읽다 난 오류는 스캔을 실패시킵니다. (D160 개정; QA 2026-11-10)
- CycloneDX: operating-system 컴포넌트가 자기 자식의 키를 정합니다(최상위에 Debian이 선언되어도
  `metadata.component`인 Alpine 아래 busybox가 Debian finding을 내지 않습니다). 키 없는 나열은 키 있는 쌍둥이가
  유일할 때만 합치며, 릴리스가 둘이면 먼저 온 쪽에 붙지 않고 미평가입니다. (D166 개정; PR #270 리뷰)
- CycloneDX의 배포판 패키지는 문서에서 자기 가지에 선언된 OS로 키를 정합니다: `metadata.component` 아래에
  busybox와 함께 둔 Alpine OS 컴포넌트가 그것의 키가 되고(전: 미평가, `--fail-on-incomplete=target`에서 종료 2),
  최상위에 Debian, subject 아래에 Alpine이 있는 문서가 더 이상 busybox를 `Debian:11`로 키를 정하지 않습니다(공개
  DB에서 오탐 51건). 서로 다른 OS 둘이 나란히 있으면 문맥이 없고, 그때는 purl의 `distro` qualifier가 패키지를
  식별하며, 그것도 없으면 미평가로 보고합니다. (D166, D83 개정; QA 2026-11-10)
- CycloneDX 문서에 두 번 나열된 패키지의 소스 버전 둘이 철자만 다르면(Debian의 `2.31-13+deb11u13`과
  `0:2.31-13+deb11u13`) 판정합니다: 버전을 문자열이 아니라 생태계 자체의 순서로 비교합니다. (D165 개정; PR #269 리뷰)
- CycloneDX SBOM이 `components`와 subject에 함께 나열한 패키지는 어느 기록이 먼저 오든 명시된 소스 버전을 지킵니다(Debian 11
  libc6/glibc: 한 순서 20건·반대 25건이던 것이 둘 다 25건). 서로 다른 소스 버전이나 소스 이름을 명시한 두 기록은 어느 쪽으로도
  판정하지 않고 두 버전을 이름 붙인 target 원인 skip 하나로 남기므로 `--fail-on-incomplete=target`은 종료 2입니다.
  (D165, QA 2026-11-10)
- `truthset -offline`은 각 캡처를 그 케이스 라벨이 생성하는 SBOM에 묶습니다(캡처의
  `provenance.target.sha256`): 다른 대상의 캡처나 대상을 기록하지 않은 캡처는 판정하지 않고 그 케이스의 라벨을
  UNEVALUATED로 둡니다 — v2.0.0 캡처가 v1.0.0 clean 라벨을 TN으로 판정했었습니다. (D161 개정; PR #268 리뷰)
- 위 레이어가 실제 `/lib64`를 지우고 `/usr/lib`로 다시 링크해도, 옛 `/lib64` 파일을 소유한 패키지가 독립된
  `/usr/lib` 사본의 소유자가 되지 않습니다: 최상위 링크는 그 링크보다 오래되지 않은 소유 기록에만 경로 철자를
  줍니다. (D162 개정; PR #267 리뷰)
- `/lib`와 `/usr/lib`(또는 `/bin`과 `/usr/bin`)가 분리된 이미지에서, 한쪽 아래 파일을 소유한 OS 패키지를
  다른 쪽의 독립 사본 소유자로 보고하지 않습니다: `locations[].ownedBy`는 이미지 자체의 최상위 디렉터리가
  `usr/` 안으로 거는 링크(Fedora·Arch의 `sbin -> usr/bin` 포함)를 통해서만 경로를 바꿔 적습니다. (D162 개정, QA 2026-11-10)

### Security
- 릴리스 빌드는 Go 툴체인을 1.26.11(`go.mod`의 `toolchain` 줄), GO-2026-6859(`net/http`)가 고쳐진 첫
  패치에 묶습니다; 릴리스의 빌드 후 `govulncheck` 게이트가 1.26.10 빌드에서 그것을 찾아 릴리스를 멈출 뻔했습니다.
  더 오래된 패치 릴리스의 `go test`·`make build`도 같은 하한 검사에 실패합니다.

## [0.17.0] - 2026-11-10

### Added
- **JSON `schemaVersion` 20**(추가형): `findings[].advisory.related`가 레코드 자체의 related 식별자를
  싣습니다 — Amazon ALAS, Fedora Bodhi, Oracle OVAL, 배포판 작성 OSV 레코드(Rocky, AlmaLinux,
  Chainguard)가 고치는 CVE를 적는 곳입니다. 전에는 JSON이 그 CVE에 `ratings[].advisoryId`로만, 주석
  소스가 매겼을 때만 닿았습니다. `cmd/truthset`은 `related`로 라벨의 CVE를 잇고(rating은 최후 수단),
  Amazon Linux 2023 라벨의 거짓 미탐 네 건을 해결하며, `cmd/scandiff`도 그것으로 CVE 튜플을 만듭니다.
  (D164)
- 프로브된 애플리케이션 패키지의 위치가 그 파일을 소유한 OS 패키지를 이름 붙입니다(D162):
  `findings[].package.locations[].ownedBy`는 그 경로를 파일 목록에 올린 rpm·deb·apk·pacman 패키지의
  `{name, version}`입니다 — rpm의 BASENAMES/DIRNAMES/DIRINDEXES 헤더 태그(세 데이터베이스 백엔드 모두),
  apk의 인라인 `F:`/`R:` 줄, dpkg의 `info/*.list`, pacman의 `files`. 뒤의 둘은 프로브의 기존 레이어
  패스에서 읽습니다(새 패스 없음). 그래서 ubi8/nodejs-18의 `npm`·`nodejs-nodemon` RPM이 번들한
  `usr/lib/node_modules` 아래 npm 트리와 Arch 패키지가 배포한 Go 바이너리는 그렇다고 말하고, 읽는
  사람은 배포판의 사본 — 그 권고는 OS 패키지의 것 — 과 이미지 작성자가 설치한 것을 구별할 수
  있습니다. 파일 단위의 정확한 소유와 레이어 순서를 봅니다: 자기를 이름 붙인 레코드보다 나중 레이어의
  파일(RPM 트리 위의 `npm install -g`)은 소유자 없음입니다. merged-`/usr` deb 목록의 `/bin/foo`는
  프로브의 `usr/bin/foo`를 소유합니다. 어느 OS 패키지도 올리지 않은 위치에는 `ownedBy`가 없고, 읽을
  수 없는 목록은 아무것도 소유하지 않으며 스캔을 실패시키지 않습니다. **JSON `schemaVersion` 19**
  (추가형).

### Changed
- 권고가 출시한 fix 이상인 빌드가 설치돼 있는데 권고의 열린 범위가 여전히 그 패키지를 affected로
  올려 두는 경우(SUSE의 "출시, In progress" 모양, Red Hat의 에라타 뒤 다시 열린 결함), finding의
  evidence는 "with no fixed version recorded" 대신 "`<v>` is at or above the released fix `<X>`; the
  advisory also lists the package as affected at every version, with no fix recorded for that"로 읽힙니다. 판정·
  `evidence.fixed`·fix 상태는 그대로이고 스키마 변경은 없습니다. (D163)
- `cmd/truthset`가 라벨의 `validFrom`을 데이터베이스에 대고 붙듭니다: 키의 `coverage[].dataAsOf`가
  `validFrom`보다 앞선 라벨은 판정하지 않은 것(`PREDATES`)으로 올리고, 보고서에는 세되 판정한 라벨
  수·지표·종료 코드에서는 뺍니다; coverage 날짜가 없는 스캔 문서는 전처럼 판정합니다. `validFrom`은
  `YYYY-MM-DD`여야 합니다(실재하는 날짜). 동결된 키(D110)는 동결일로 날짜를 매깁니다 — 둘 중 이른
  쪽; 모든 라벨이 데이터베이스보다 뒤인 실행은 빈 표를 통과시키지 않고 종료 2입니다. Debian:11 matcher
  라벨은 검증에 쓰인 키 동결일 2026-08-19를 `validFrom`으로 지닙니다. `truthset report` 문서는 **스키마
  2**(추가형: `predates`와 `PREDATES` 결과). (D161)
- `testdata/groundtruth/labels.json`이 라벨 84개에서 140개로, 패밀리 셋에서 아홉으로 늘었습니다: alpine,
  debian, leap에 rhel, alma, amzn, wolfi, npm, go가 합류했고, 새 라벨은 모두 업스트림 자체 권고에서
  조사해 다시 검증했습니다. `expect.fixed`는 제공자 레코드가 fix를 적는 대로 적습니다(Red Hat은 epoch
  포함, OSV Go는 `v` 없이). 로더는 Go purl의 이름을 모듈 경로 전체로, npm 스코프를 이름의 일부로
  읽습니다. 첫 라이브 실행: 126개 판정, 정밀도·재현율 1.000(0.937–1.000); amzn 라벨은 D113 개정 뒤
  처음 빌드되는 데이터베이스부터 판정됩니다. (D161)

## [0.16.0] - 2026-11-09

### Added
- `cmd/truthset`(D161): 커밋된 정답 집합에 대한 정밀도와 재현율. `testdata/groundtruth/labels.json`의
  라벨 — 어떤 버전의 패키지, CVE, 기대 판정, 그리고 읽어 온 업스트림 진술 — 하나하나를 SBOM 경로로
  당겨 온 데이터베이스에 대고 스캔해 판정합니다. 표는 패밀리별·전체 수치를 Wilson 95% 구간과 함께
  내고, 이어서 성립하지 않은 라벨을 전부 보입니다. `class: data` 행(알려진 데이터 공백)은 출력하되
  지표에서는 뺍니다. 종료 코드는 전부 성립 0, 라벨 하나라도 불성립 1, 스캔 불가 2. `-keep`, `-offline`,
  `-out`은 `cmd/scandiff`와 같습니다. 주간 `scanner-diff.yml`이 차분 비교 다음에 실행하고 1 또는 2면
  실패합니다. 2026-11-04 QA 하니스의 점검 84개로 시드했고, 첫 실행에서 라벨 하나를 SUSE 자체 진술로
  고쳤습니다(CVE-2026-34182의 출시 빌드는 여전히 "In progress"). `make build`로 배포하지 않으며
  보고서 스키마 변경은 없습니다.
- 이미지 스캔이 두 고정 위치에서 애플리케이션 패키지를 읽습니다(D160, D70 개정): `usr/lib/node_modules`,
  `usr/local/lib/node_modules`, `opt/app-root/src/node_modules` 아래의 설치된 `package.json`은 `npm`
  패키지가 되고(중첩 사본 포함, 각자 자기 경로에서; 버전 없는 것은 세어지는 skip), `usr/bin`,
  `usr/local/bin`, `bin`, `sbin`, `usr/sbin`, `usr/libexec`, `usr/local/sbin` 바로 아래의 Go 빌드
  정보를 가진 ELF 실행 파일은 `file:` 스캔이 도출하는 `Go` 패키지가 됩니다. 열 위치 전부에 레이어 패스
  하나 추가; ELF가 아닌 실행 파일은 4바이트 뒤 거절; D112의 한도는 그대로. 먼저 차등 타깃 26개 전부에서
  측정했습니다: 그 위치 밖에는 아무것도 없어 ubi8n18의 41건과 bci156의 47건 grype 전용 튜플이 이제
  assay의 판정 대상입니다. Python, Java, 그 밖의 위치의 npm 트리나 Go 바이너리는 읽지 않고 공개됩니다.
  바이너리의 버전 없는 `(devel)` main 모듈은 프로브에서 컴포넌트가 아니고(`file:` 스캔은 계속 셉니다,
  D36), 파일당 한도를 넘는 실행 파일은 읽어서 실패시키는 대신 헤더에서 거절하며, 새 레이어가 바이너리의
  경로에 둔 엔트리는 그것이 무엇이든 아래의 바이너리를 가립니다.

### Changed
- **JSON `schemaVersion` 18 — `inventoryScope.applicationPackages`로 분기하는 소비자에게 breaking**:
  그 필드에 네 번째 값 `partial`이 생기고(이제 모든 이미지 스캔이 이 값을 보고하며 `not-read`는 더 이상
  나오지 않음), `inventoryScope`에 `applicationScope[]`가 생깁니다 — ecosystem마다 `read`,
  `none`(프로브했으나 없음), `not-read`와 프로브가 읽는 `roots`. D141의 stderr 노트와 SARIF
  `assay/inventory-scope` 결과가 이제 무엇을 어디서 읽었고 무엇을 읽지 않았는지 말합니다. (D160)
- `cmd/scandiff`가 `npm`과 `go-module`을 인벤토리화된 타입으로 다루고(어느 쪽의 grype 전용 튜플이든
  floor가 판정, 어느 쪽에 대한 `maxGrypeOnlyApp` ceiling이든 거부), 그 타입이 지고 있던 D117 시드 셋을
  `.github/scanner-diff-targets.json`에서 제거했습니다. archlinux의 `maxFindings` 44 → 106,
  `maxAssayOnlyFixed` 25 → 84: captree의 Go 1.26.1 표준 라이브러리에 grype가 alpm 소유 바이너리에 대해
  보고하지 않는 CVE가 있습니다(브랜치 dispatch에서 53 / 42 측정, D93의 2배). (D160)
- `docs/operating-envelope.md`(와 한국어 쌍): 스캔이 스스로 한정하는 것(D112의 크기, 40 링크 상한,
  `--timeout`의 도달 범위와 그것 없이는 데드라인이 없다는 것), go-containerregistry v0.21.7이
  한정하는 것(manifest 100 MiB, 토큰 본문 64 KiB, 3회 시도, IP 리터럴로의 리다이렉트 거부와 DNS
  이름으로의 리다이렉트 추종, 프록시 환경 변수 준수), 피크 RSS를 미측정으로 표시한 메모리 모델, 자격
  증명 체인, kill 시 exit-2 줄도 `--provenance` sidecar도 남지 않는다는 것, 배포 측이 제공해야 하는
  것, 그리고 명령이 도출됐을 뿐 아직 실행되지 않은 S-2 테스트 리포트 체크리스트.
  `docs/integrations.md`와 `SECURITY.md`에서 링크. (QA 2026-11-04 S-2)
- deferred-decisions 항목 *LTS 이후의 Debian 11*이 QA 이미지 216건에 대한 두 번째 Debian 소스의
  2026-11-09 측정(Freexian ELTS 데이터: 사라질 것 0, ELTS 전용 수정 13, 사유 81, not-affected 오탐 7;
  Debian 자신의 tracker는 더 이상 bullseye를 싣지 않음)과 미루는 이유 — D110 carry 상호작용, 미상의
  약관, 비구독자에게 조치 가능한 이득 없음 — 를 기록합니다. (QA 2026-11-04 P-6)
- 표 각주, SARIF의 `assay/frozen-data`, `--explain`이 공유하는 동결 키 문장이 동결이 치르는 비용을
  말합니다: "…the upstream stopped publishing some or all of it, and fixes it has published
  since may be missing here"("may": 보이는 날짜는 동결 날짜라 데이터 자체의 날짜보다 앞설 수 있고,
  entry 수준 동결은 업스트림이 여전히 서비스하는 키 위에 있습니다). Debian LTS는 `Debian:11` 동결 뒤에도 bullseye
  DLA를 냈고 Freexian ELTS는 그 뒤 모든 bullseye 수정을 냈습니다. 날짜만 읽은 독자는 키를 완전한
  것으로 받아들였고, 옆의 EOL 줄 "still under ELTS until 2031"은 커버리지처럼 읽혔습니다.
  (QA 2026-11-04 P-6)
- `docs/integrations.md`에 "직접 만들지 않은 타깃에 assay 운영하기"가 생겼습니다: 서비스나 공용
  러너의 의무를 그것을 싣는 보고서 필드와 묶어 적었습니다(`--config none`, `summary.components`,
  `eol`, `coverage[]`, 그리고 현재 아티팩트에서 무엇을 거부하는지와 함께 `--db-max-age`). deferred
  항목 "외부에서 공급된 타깃의 안전한 처리"에 재검토를 기록했습니다. (QA 2026-11-04 P-5)
- 주간 스캐너 차등과 nightly D114 gate에 `ubi10` 타깃(`registry.access.redhat.com/ubi10/ubi`,
  digest 고정)을 추가했습니다. D93의 85% / 2배 규칙으로 측정 실행에서 심었습니다(minAgree 326,
  minFindings 333, maxFindings 784, maxAssayOnlyFixed 25). Red Hat의 2026-11-05 코퍼스 재생성이
  RHEL 10의 바이너리 no-fix 진술을 소스 패키지 id로 접었는데 RHEL 10 타깃이 없어 아무도 보지 못했습니다.
  스캔은 영향이 없었지만(전후 392건, `Package.Source`로 매칭) 다음 변화는 보이지 않았을 것입니다. trivy
  블록은 없습니다. trivy가 RHEL 10에 아무것도 보고하지 않습니다. (QA 2026-11-06)

### Fixed
- 키는 provider의 가장 오래된 아카이브가 아니라 자기 아카이브의 날짜로 찍힙니다. 스토어의
  `Provenance`에 `KeyAsOf`가 생겼고(additive Meta JSON, 스토어 스키마 bump 없음), OSV provider는
  키마다 그 키를 선언한 아카이브의 날짜를, Amazon provider는 릴리스마다 자기 활성 저장소 중 가장
  오래된 날짜를, carry-forward는 통째로 동결된 키에 동결 날짜를 기록하며, `--db-max-age`, D110의
  동결 날짜, 보고서의 `coverage[].dataAsOf`가 기록된 그 날짜를 읽습니다. 그 전에는 amazon provider의
  단일 `DataAsOf` — 2026-11-09 아티팩트에서 조용한 Amazon Linux 2 extras 토픽 하나가 정한
  2025-03-06 — 가 `--db-max-age=168h` 아래 모든 Amazon Linux
  2023 이미지 스캔을 거부하면서 도움이 될 수 없는 "run `assay db update`"를 처방했고,
  `Debian:11`의 동결은 Debian이 아니라 CleanStart 아카이브의 `Last-Modified`인 2026-08-19로
  찍혔습니다. 기존 동결은 그대로 carry되므로 `Debian:11`은 (더 오래된, 보수적인) 날짜를 유지하고,
  다음에 동결되는 키부터 자기 아카이브의 날짜로 찍힙니다. **JSON 보고서의 `schemaVersion`은 17**입니다
  (추가형, 새 필드 없음): `coverage[].dataAsOf`는 타입을 유지하지만 더는 항상 `db status`의 provider
  날짜와 같지 않습니다. 그 전에 빌드된 데이터베이스는 키별 날짜가 없어 다음 `db update`까지 이전처럼
  읽힙니다. 그 뒤 AL2023은 core, nvidia, kernel-livepatch 저장소 중 가장 오래된 날짜로 찍히므로 짧은
  게이트는 livepatch가 조용한 주에 여전히 거부할 수 있습니다. (D113 revised)
- Red Hat 리더가 진술(`known_affected` id, 또는 버전 없는 `fixed` id)에 대해
  `cpe:/o:redhat:rhel_els:N`(Extended Life-cycle Support)을 `Red Hat:N`으로 풉니다. Red Hat의
  2026-11-05 코퍼스 재생성이 RHEL 4~7의 모든 bare no-fix 진술이 매달리는 whole-product id를
  `enterprise_linux:N`에서 `rhel_els:N`으로 옮겼고, 2026-11-06 게시는 동결된 Red Hat:4~7 키에서
  (advisory, key) 쌍 4,085건과 no-fix 항목 460,000건을 잃었으며 살아 있는 키는 그대로였습니다. ELS 플랫폼 아래의 버전 있는 `fixed` id는 D47의 이유 — 채널의 fix는
  major에 키잉할 수 없다 — 로 계속 버리되, "non-mainline products"에 섞지 않고 따로 셉니다("fixed
  builds on an ELS channel"). 스캔의 Red Hat 안내는 EUS, AUS, TUS, E4S 옆에 ELS를 적습니다.
  (D47 개정; QA 2026-11-06)

## [0.15.0] - 2026-11-06

### Added
- `--config none` 은 ignore 파일을 전혀 쓰지 않고 스캔합니다. 작업 디렉터리에서 `.assay.yaml` 을 찾지
  않고 아무것도 waive 하지 않으며, 보고서의 provenance 에는 `ignoreFile.path: "none"` 이 기록됩니다.
  발견(discovery)은 스캔을 실행한 디렉터리를 읽으므로, 직접 작성하지 않은 checkout 을 스캔하면 그
  checkout 이 들고 있는 waiver 목록 아래서 실행됐고, 유일한 탈출구는 `ignore: []` 라고 적힌 파일이었습니다.
  (QA 2026-11-02 P3 #23)
- nightly publish 가 boolean `force` dispatch 입력을 받습니다. `true` 면 그 한 번의 실행에서 `db push`
  에 `--force` 를 넘겨, 사람이 거부를 실제 upstream 변화로 판정한 뒤 coverage 와 Ubuntu fix-state(D157)
  거부를 덮습니다. schedule 실행에는 입력이 없어 절대 force 하지 않고, D114 회귀 게이트는 어느 쪽이든
  돌고 거부합니다. 2026-11-03 과 11-04 nightly 가 Canonical 의 resolute 커널 SRU 로 `Ubuntu:26.04:LTS`
  에서 거부됐는데, 유일한 override 는 서명 키를 쥔 워크스테이션에서의 로컬 빌드였습니다.
  `internal/ciguard` 는 `--force` 를 그 입력의 조건문 뒤 한 자리에 붙들어 둡니다.
  (QA 2026-11-04 nightly 후속)

### Changed
- Red Hat 과 SUSE CSAF delta 패스는 변경 문서가 20,000 건을 넘더라도 아카이브가 21 일보다 오래됐을
  때에만 거부합니다. 더 신선한 아카이브 뒤에서는 건수와 아카이브 나이를 progress 줄에 적고 받아옵니다.
  Red Hat 이 2026-11-05 에 코퍼스 전체를 재생성했고(그날 20,514 건) 아카이브는 닷새 된 상태였는데,
  건수만으로는 그것을 멈춘 아카이브로 읽어 빌드를 실패시켰습니다. (QA 2026-11-06, D135 개정)
- 빈 `--config` 값(`--config=`, `--config ""`)은 parse 단계에서 `none` 을 안내하는 메시지와 함께 거부됩니다.
  전에는 조용히 "발견" 을 뜻했습니다. 그 자리에 비어 있는 변수를 넘기던 잡은 이제 작업 디렉터리의 `.assay.yaml`
  아래서 스캔하는 대신 exit 2 로 끝납니다. (QA 2026-11-02 P3 #23)

- 문서는 더 이상 exit `0` 을 "깨끗함" 이라고 부르지 않습니다. README, `docs/integrations.md`,
  `docs/compatibility.md`, `CONTRIBUTING.md` 는 이제 그것이 무엇인지 말합니다: 어떤 `--fail-on*`
  게이트도 걸리지 않았다는 뜻이며, 게이트 없이 실행한 스캔, finding 이 모두 waive 된 스캔, 컴포넌트가
  없는 SBOM 이 모두 이를 만족합니다; 무엇이 발견됐는지는 JSON `summary` 가 말합니다. 두 CI 예제는
  README 처럼 `main` 대신 최신 릴리스를 빌드한 커밋에서 `assay` 를 설치하고(릴리스 잡이 이제 넷을 함께
  고정하며, 넷 중 하나라도 브랜치나 태그를 가리키거나 서로 다르면 `internal/ciguard` 가 실패합니다),
  GitLab 예제는 `install.sh` 가 checksums 서명 검증에 쓰지만 `alpine` 이미지에 없는 `openssl` 을
  설치합니다 -- 그대로 복사하면 설치 스크립트가 설치를 거부했습니다. 한국어 사본도 함께 갱신했습니다.
  (QA 2026-11-04 #6, #8)

- `--db-max-age` 와 `--db-max-rating-age` 가 `=` 꼴뿐 아니라 `--timeout`, `--platform` 처럼 띄어 쓴
  꼴(`--db-max-age 48h`)도 받습니다. `docs/integrations.md` 와 D113 은 두 플래그를
  `--db-max-age <duration>` 으로 적는데, 그대로 베낀 그 표기가 바로 옆의 `=` 꼴은 되는 동안 exit 2 로
  끝났습니다(QA 2026-11-02 #12). 값 없이 끝에 홀로 선 플래그는 여전히 같은 메시지로 거부하고, 띄어 쓴
  꼴의 잘못된 값은 `=` 꼴과 같은 문구로 거부합니다.

- 문서와 도움말의 낡은 서술 여섯 곳(QA 2026-11-02 P3 #10, #13, #14, #15, #20): `--output sarif`
  도움말과 `docs/DESIGN.md`, `docs/deferred-decisions.md` 는 미평가 결과가 모두 note 수준이라고
  했지만, D109 와 D158 이후 읽지 못한 manifest 와 버전이나 purl 이 없는 컴포넌트는 warning 수준입니다;
  README 와 `CLAUDE.md` 는 `dirscan` 이 열세 가지를 읽는 lockfile 형식을 열 가지로 셌습니다; README 와
  `CLAUDE.md` 는 로드맵이 한참 지나친 끝 번호(`D146`, `D79`, `D36`)를 적고 있었고, 이제 끝 번호 없이
  번호 체계만 설명합니다; `docs/deferred-decisions.md` 의 서명 항목은 PR #181(D137 의 둘째 절반)이 검증을 이미
  내보낸 뒤에도 "검증은 둘째 PR 에서" 라고 했습니다; frozen 키 운영 절차는 `db-publish.yml` 의
  `workflow_dispatch` 가 입력을 하나도 선언하지 않는다고 했지만 #142 이후 D110 의 `seed` 입력을
  선언하고 있습니다(force 스위치는 여전히 없음). 한국어 사본도 함께 고쳤습니다.
- `scandiff` 의 표가 `GRYPE` 바로 뒤에 `A_BRIDGED` 와 `G_BRIDGED` 두 열을 새로 찍습니다. bare-advisory
  bridge 가 assay 쪽 집합과 grype 쪽 집합에 각각 더한 튜플 수입니다. 2026-10-13 wolfi 에서 `ASSAY` 가
  46 에서 74 로 오르는 동안 assay 자체 튜플은 45 에서 41 로 줄었는데, grype 데이터베이스가 자라면서 grype
  튜플 33 개가 assay 집합으로 bridge 된 것이었습니다. bridge 되는 target 의 `maxFindings` 위반이 비교 도구
  쪽의 성장일 수 있어 주간 리뷰가 그 분리를 손으로 세야 했습니다. floor 와 ceiling 의 의미는 바뀌지 않고,
  `ERROR` 행은 다른 카운터처럼 `0 0` 을 찍습니다. trivy 비교는 bridge 하지 않으므로 그대로입니다.

- DESCRIBES 관계가 실제 패키지를 지목하는 SPDX 문서가 더 이상 그 패키지를 잃지 않습니다. 파서는
  첫 DESCRIBES 대상을 그것이 문서 루트의 가짜 패키지인지 확인하지 않고 버렸으므로, 자기가 담은
  단 하나의 버전과 purl 이 있는 패키지를 기술하는 문서(프로젝트 자체의 `tiny.spdx.json` 포함)는
  "no components" 로 스캔되어 -- 카탈로그되지 않고, 세어지지 않고, 어느 skip 버킷에도 없이 --
  `--fail-on low --fail-on-incomplete` 아래 exit 0 이었고, DESCRIBES 가 둘이면 두 번째만
  살아남았습니다. 이제 DESCRIBES 대상은 어차피 패키지가 되지 않았을 때에만 제외되고(purl 없음,
  `pkg:oci`, 버전 없음 -- syft 와 Red Hat 이 루트에 쓰는 모양), 첫 번째만이 아니라 모든 DESCRIBES
  대상을 검사하며, 기술된 실제 패키지는 다른 패키지처럼 카탈로그되고 세어집니다(D84 개정).
  ubi9-micro 와 syft-1.51 의 루트 모양은 여전히 세지 않고 버립니다.
- 두 CSAF reader 모두 leaf purl 의 `epoch=N` qualifier 를 저장되는 fixed 버전에 `N:version-release`
  로 실어 나릅니다 -- rpmdb 카탈로거가 설치된 빌드를 쓰는 모양입니다. Red Hat 의 Hummingbird
  reader(D98)는 purl 의 `@version` 만 취하고 `?` 에서 멈췄으므로 nginx(epoch 2)와 tomcat10/11(epoch
  1)은 설치된 모든 빌드가 그 위로 정렬되는 epoch 없는 버전에서 fixed 로 저장됐고, 취약한 빌드가
  깨끗하다고 보고됐습니다 -- 최신 live 문서 160개의 Hummingbird purl 403종 중 67종, 주간 차등이
  스캔하는 바로 그 이미지에서입니다(QA 2026-11-02 #4, P1). Hummingbird reader 가 복사해 온 SUSE 의
  reader(D77)에도 같은 결함이 있었는데, 그 아카이브의 epoch qualifier 가 붙은 purl 은 전부 키 fold 가
  거절하는 Liberty Linux 빌드라 잠복해 있었습니다(#5, P3). 이제 둘 다 purl 을 `pkgmeta.ParsePURL` 과
  `pkgmeta.EVROf` 로 읽습니다 -- D83 이후 스캔 쪽이 SBOM purl 에 적용해 온 규칙입니다: 0 이거나 없는
  epoch 는 붙지 않고, 빈 버전에는 절대 붙지 않으며, 버전 없는 SUSE 빌드를 쪼개는 D131 은 그대로입니다.
  각 provider 의 진행 줄이 epoch 를 가진 fixed 항목을 셉니다(`HummingbirdFixedWithEpoch`,
  `RecommendedWithEpoch`). 발행된 아티팩트의 Hummingbird nginx/tomcat 레코드는 다음 야간 빌드가
  다시 만들 때까지 틀린 채입니다.
- SBOM 의 deb 와 rpm 패키지가 이미지의 것처럼 SOURCE 버전으로 판정됩니다. 두 리더 모두 purl 의
  `upstream` qualifier 에서 source 이름만 남기고 버전을 버렸습니다 -- deb 의
  `util-linux@2.38.1-5+deb12u2` 는 `@` 뒤 절반을 잃었고, rpm 의 `httpd-2.4.62-1.fc40.src.rpm` 은
  이름으로 벗겨졌습니다 -- 그래서 매처의 source 버전 비교(D41)가 SBOM 입력에서는 한 번도 돌지 않았고,
  바이너리 자신의 버전이 epoch 까지 포함해 source 키의 fix 와 비교되었습니다: util-linux
  `2.38.1-5+deb12u2` 에서 빌드된 bsdutils `1:2.38.1-5+deb12u3` 은 이미지의 dpkg status 에서는
  finding 이었고 같은 패키지의 CycloneDX 나 SPDX 에서는 skip 없이 깨끗했습니다(QA 2026-11-02 #1).
  deb 는 버전 절반을 유지하고, CycloneDX 리더는 purl 이 버전 없이 source 를 지목했을 때
  `syft:metadata:sourceVersion` 으로 채웁니다; rpm 은 SRPM 의 version-release 를 유지하고 그 epoch
  를 문서 전체에 대한 D153 의 규칙(main 패키지의 것, 없으면 형제들의 것)으로 놓으므로, httpd 옆의
  mod_ssl `1:2.4.62` 는 httpd 를 통해 발견되고 perl `4:5.32.1` 옆의 perl-B 는 걸리지 않습니다. deb
  source 버전에 대해 쓴 VEX 문장은 이제 그 source 에서 빌드된 SBOM 의 바이너리에 적용됩니다. 보고서의
  기존 `source.version` 필드가 채워지며, 스키마 변경은 없습니다.
- `db status` 가 `covers:` 범위를 출력할 때 Ubuntu LTS 와 SUSE 서비스 팩 릴리스를 읽습니다. 릴리스
  파서가 `.` 에서 자른 뒤 양쪽 모두 순수한 숫자를 요구했기 때문에 `Ubuntu:22.04:LTS` 와 `SLES:15.SP7`
  은 파싱 불가로 분류되어 파싱된 모든 릴리스 뒤로 정렬되었고, 실제 데이터베이스에서 이 줄은 Ubuntu
  14.04:LTS 부터 22.04:LTS 까지와 SLES 16.0/16.1 을 들고 있으면서도 `Ubuntu:23.10..26.04:LTS (11
  releases)` 와 `SLES:11..15.SP7 (21 releases)` 로 읽혀 -- Ubuntu 20.04 나 SLES 16 운영자에게 그
  릴리스가 범위 밖이라고 말했습니다 (QA 2026-11-02, #9). 이제 `:` 접미사는 숫자를 읽기 전에 떼어내고
  `SP` 는 minor 로 읽으므로, 같은 데이터베이스는 `Ubuntu:14.04:LTS..26.04:LTS (11 releases)` 와
  `SLES:11..16.1 (21 releases)` 를 출력합니다. 여전히 파싱되지 않는 형태(`edge`, `stream`,
  `rolling`)는 lexical fallback 을 유지하고, 한 숫자의 두 철자는 문자열로 정렬되어 양 끝이 정렬
  순서에 좌우되지 않습니다. `--output json` 은 키를 그대로 나열해 이미 맞았고, 개수는 처음부터
  바뀐 적이 없습니다.
- 어떤 comparer 도 읽지 못하는 설치 버전(dpkg 의 빈 Version, `(none)`, 잘못된 문자열)은 이제 열린 범위를
  포함한 모든 advisory 에 대해 target 원인으로 건너뜁니다. 전에는 `[0, )` 범위(Debian 의 미수정 집합, 모든
  CSAF no-fix 항목)가 비교 없이 sentinel 을 풀어 패키지를 AFFECTED 로 보고했고, 아무도 하지 않은 비교를 evidence
  가 적었으며, 바로 옆의 fixed 범위 advisory 는 올바르게 건너뛰어졌습니다(D9, D30). (QA 2026-11-02 #2)
- 닫는 경계만 있고 `introduced` 이벤트가 없는 범위는 잘못된 범위로 거부되어 건너뛴 목록에 들어갑니다. 전에는
  조용히 "영향 없음" 으로 걸어갔습니다. 현재 어떤 provider 도 이 꼴을 내지 않으며, OSV 스키마는 범위마다
  `introduced` 를 요구합니다. (QA 2026-11-02 #3)
- `db build` 는 Photon OS 피드 파일을 일시적 실패에 대해 재시도하며, 첫 non-200 응답에 빌드 전체를
  실패시키지 않습니다. 이 provider 는 major 당 GET 을 한 번만 보냈고, 2026-10-17 야간 발행은 고정된 세
  `cve_data_photon<N>.json` URL 중 하나에 Photon CDN 이 돌려준 404 로 죽었으며 그 파일은 다음 날 밤
  돌아와 있었습니다. 이제 각 major 는 Fedora provider 가 쓰는 0.5s/1s backoff 로 최대 세 번 가져오며,
  429, 5xx, 다운로드 도중의 connection reset 이나 잘린 본문, 그리고 -- 이 세 URL 은 고정되어 있고 정상임이
  확인된 것이므로 Fedora 와 달리 -- 404 에 재시도합니다. 그 밖의 4xx, 취소, 온전한 본문의 decode 오류는
  여전히 즉시 실패하고, 정말 사라진 파일은 세 번 시도한 뒤 시도 횟수를 오류에 담아 실패합니다. 모든
  재시도는 빌드의 progress 출력에 URL, 실패 내용, 시도 번호와 함께 알립니다. Last-Modified 읽기는
  바뀌지 않았습니다.
- `--fail-on-eol` 로 실행한 스캔은 데이터베이스의 end-of-life 데이터가 생성된 지 7일이 넘으면 stderr 에
  날짜와 실행할 명령을 들어 경고합니다. `EOL_ENABLE=0` 인 ratings-only 빌드는 시드의 카탈로그를 시드만큼
  오래된 채로 물려받는데, D139 경고는 빌드 시각을 읽으므로 그런 데이터베이스가 최신으로 읽히면서 그 사이
  지원이 끝난 릴리스는 여전히 지원 중으로 판정됐습니다. exit 코드와 stdout 은 그대로이고, 플래그가 없거나
  데이터에 날짜가 없으면 아무 말도 하지 않습니다.
- 야간 발행과 backfill 은 digest 참조가 아닌 것은 서명하지 않습니다. Publish 단계가 `db push` 의 마지막 줄이
  `<repo>@sha256:<64 hex>` 꼴인지 확인하고, 서명·자가 검증 단계는 넘어온 step output 이 비어 있으면 cosign
  을 부르기 전에 종료합니다. 전에는 빈 output(이름이 바뀐 step id, 잘못 적은 output 이름)에 cosign 이 세 번
  실패한 뒤 잡이 "pushed and UNSIGNED" 라고, 아무것도 푸시되지 않은 이름에 대해 보고했습니다.
  `internal/ciguard` 가 이제 step output 을 `env` 로 넘기는 모든 단계에 그런 첫 줄 검사와, 같은 잡의 앞선
  단계가 그 output 을 쓰는지를 요구합니다.
- 야간 발행의 `seed` 입력은 스크립트 본문에 expression 으로 치환되는 대신 `env` 를 통해 빌드에 닿고,
  `ghcr.io/kun9497/assay-db@sha256:<64 hex>` 또는 `ghcr.io/kun9497/assay-db:<tag>` 꼴이 아니면 무엇이든
  빌드되기 전에 두 꼴을 들어 거부됩니다. 전에는 디스패처가 적은 값이 뒤 단계에서 서명 키를 쥐는 잡의 Build
  명령줄에 그대로 렌더링됐고(`db-sign.yml` 이 D137 부터 명시했고 `db-backfill.yml` 이 따르던 규칙), 입력
  설명은 "a ghcr digest" 를 요구해 맨 `sha256:<hex>` 도 만족했는데 go-containerregistry 는 그것을 Docker
  Hub 태그 `index.docker.io/library/sha256:<hex>` 로 해석하므로 그렇게 띄운 D110 복구는 한 시간 뒤에
  실패했습니다. `internal/ciguard` 는 이제 어떤 workflow 의 `run:` 블록에서도 입력을 읽는 expression 을
  거부합니다. (QA 2026-11-02 #16, #17)
- 발행·서명·backfill workflow 의 alert 잡은 성공하지 못한 status 잡 -- 실패했거나, 타임아웃이나 사람 손에
  취소된 -- 을 실패로 읽습니다. 전에는 `failure` 만 세어서, 감시 대상 잡이 통과하고 status 잡이
  GitHub 의 360분 취소까지 멈춰 있으면(`timeout-minutes` 가 없었음) `scripts/ops-alert.sh` 에 성공으로
  닿아 `status.json` 이 갱신되지 않았는데도 실패 이슈를 닫고 고정을 풀었습니다. 스크립트 자신의 머리말은
  취소를 실패라고 적고 있었습니다. 세 status 잡은 `timeout-minutes: 15` 를 갖고, `internal/ciguard` 가
  모든 alert 잡의 `RESULT` expression 과 모든 status 잡의 타임아웃을 요구합니다. (QA 2026-11-02 #19)

- 야간 발행은 `17 5 * * *`(05:17 UTC), 주간 scanner differential 은 `23 20 * * 0`(일요일 20:23 UTC)에
  예약됩니다. GitHub 의 큐가 가장 긴 minute 0 을 피한 것으로, 2026-10-13 부터 11-02 까지 `0 6 * * *` 의
  나이틀리 스무 번은 모두 4.2~7.6시간 늦게(10:12Z~13:38Z), `0 21 * * 0` 의 주간 실행은 2~3.5시간
  늦게(22:57Z~00:30Z) 시작해 월요일 리뷰 루틴에 50분 남짓의 여유만 남겼습니다. 여전히 늦는 실행이 예전
  자리에 떨어지도록 시를 앞당겼고, 예상 시작 구간은 `docs/DESIGN.md` 의 `status.json` 옆에 기록했으며,
  주간 workflow 의 주석은 더 이상 "Monday 06:00 KST" 라고 하지 않습니다. (QA 2026-11-02 #18)

### Security
- `github.com/klauspost/compress` 를 v1.20.2 로 올렸습니다. 2026-11-06 의 v0.15.0 릴리스 시도는 자체
  govulncheck 훅(`scripts/release-vulncheck.sh`)에 멈췄습니다. GO-2026-6865 (CVE-2026-116591,
  2026-11-05 공개)가 Red Hat CSAF 아카이브를 푸는 zstd 리더에서 (govulncheck 가 심볼 7 개를 들었고
  `fse.Decompress` 가 그중 하나) v1.20.2 이전 모든 버전에 닿아 있었고, 조작된 two-block 프레임이 디코더를 panic 시킵니다. 이전 릴리스
  어느 것도 이 수정을 담고 있지 않았고, 멈춘 시도에서 게시된 것은 없습니다.

### Fixed
- CycloneDX 문서의 subject 를 스캔합니다. 리더는 `bom.components` 만 걸었으므로
  `metadata.component` -- 명세가 SBOM 의 대상, 즉 라이브러리 자체의 SBOM 이라면 그 라이브러리를
  두라고 정한 자리 -- 에 적힌 패키지나 그 아래 중첩된 패키지는 카탈로그되지 않았습니다: 스캔되지
  않고, 세어지지 않고, 어느 skip 버킷에도 없이. 거기에 쓴 lodash 4.17.20 은 공개 데이터베이스에 대해
  `--fail-on low --fail-on-incomplete=target` 아래 component 0, finding 0, exit 0 으로 스캔됐고, 같은
  패키지를 `bom.components` 에 두면 CVE-2021-23337 을 포함한 finding 5건이었습니다. 이제 subject 는
  `bom.components` 다음에, SPDX 의 DESCRIBES 가 따르는 규칙으로 카탈로그됩니다: 루트 모양 -- purl
  없음(syft 의 container), `pkg:oci`, 버전 없는 purl -- 은 전처럼 세지 않고, 그 밖에는 후보 또는
  집계된 skip 이 되며, subject 아래 중첩된 components 는 최상위처럼 걷습니다. subject(또는 그 아래)와
  `bom.components` 양쪽에 적힌 패키지는 둘이 아니라 패키지 하나, finding 하나입니다: 동일성은
  type·name·version·ecosystem 키이므로 한정자만 다른 purl 은 패키지 하나, 버전 없는 purl 이 component
  버전 둘에 걸치면 패키지 둘이고, 버린 쪽 항목의 location 과 source 식별자는 보고되는 쪽에 남깁니다.
  중복 제거는 subject 트리 대 `bom.components` 뿐입니다 -- 최상위에 두 번 적힌 것도, subject 아래에
  둘 다 중첩된 것도 둘로 남습니다. subject 이거나 그 아래인 배포판 패키지는 최상위 쌍둥이처럼 문서의
  operating-system component 로 키를 잡습니다. (QA 2026-11-02 "CycloneDX subject", 2026-11-04 재현;
  PR #238 리뷰)
- 표(table) 보고서를 쓸 수 없으면 exit 2 입니다. stdout 이 닫혔거나, 가득 찼거나, 읽기 전용으로
  열린 경우 `--output json` 과 `--output sarif` 는 이미 `error: write report` 와 함께 exit 2 였고,
  나열할 finding 이 있는 표도 그랬습니다. 그러나 나열할 것이 없는 표 -- 깨끗한 스캔, 빈 문서,
  모든 finding 이 waive 된 스캔 -- 는 아무것도 쓰지 않고 exit 0 으로 끝났으며 `reportSha256` 도
  남기지 않았으므로, 기본 출력을 쓸 수 없는 파일로 리다이렉트한 잡은 도착하지 않은 보고서를
  통과로 읽었습니다. 이제 표가 쓰는 모든 줄을 검사하고, 첫 실패를 다른 렌더러와 같은 방식으로
  stderr 에 보고합니다. 릴리스 바이너리로 main 에서 재현했고, 수정은 `scancmd.Run` 과 CLI 진입점
  양쪽에서 테스트로 붙잡습니다. (QA 2026-11-04, 차원 4 #5; QA 2026-11-02 에서 처음 발견)
- `assay scan --help`, `assay scan -h`, `assay db --help`, `assay db -h`, `assay db help` 는
  `assay help` 처럼 usage 를 stdout 에 출력하고 exit 0 입니다. 전에는 `error: unknown flag` /
  `error: unknown db subcommand` 로 exit 2 였고 stdout 에는 아무것도 없었습니다. `db` 는 데이터베이스를
  찾기 전에 help 에 답하므로, 사용자 캐시 디렉터리가 없는 머신(임시 CI 컨테이너, 숫자 uid 와 HOME 없이
  실행한 `docker run`)에서도 `error: locate database` 대신 usage 를 받습니다 -- `scan --help` 는
  거기서 이미 그렇게 답하고 있었습니다. (QA 2026-11-04 #7)
- Ubuntu 26.10 finding 이 Canonical 의 fix state 를 갖게 됩니다. tracker 의 `stonking` 코드명이
  `db build` 가 tracker 행을 해석하는 표에 없어서 모든 `stonking_<pkg>` 행이 unknown-codename
  tuple 로 버려졌고, 2026-11-01 에 게시된 artifact 는 `Ubuntu:26.10` 에 fix 없는 range 16,289 개를
  들고 있으면서 wont-fix/not-fixed state 는 0 개였습니다(`dev.assay.ubuntu-fix-states`). D157 의
  publish guard 는 0 으로 게시된 키를 볼 수 없습니다. 이제 `resolute` 가 `26.04` 로 가듯 `stonking` 은
  `26.10` 으로 갑니다. `tenacious`(27.04, 개발 릴리스)와 `devel` 은 의도적으로 매핑하지 않습니다.
  (QA 2026-11-04)
- jar 의 엔트리는 하나씩만이 아니라 합계로도 상한을 받습니다. cataloger 는 각 엔트리의 압축 해제
  바이트를 512 MiB 파일당 한도로 막았지만 그 합계는 아무것도 막지 않았으므로, deflate 된 64 MiB
  엔트리 열두 개를 담은 784 KB jar 가 768 MiB 를 풀어냈고, 같은 모양을 아카이브 한도까지 키우면 수백
  GiB 에 이릅니다. 이제 `jar.Parse` 한 번에는 모든 엔트리와 모든 중첩 아카이브에 걸쳐 2 GiB 의
  예산 -- D112 의 스캔당 수치, `source.MaxScanBytes` -- 이 있고, 각 읽기가 풀어낸 만큼 차감됩니다.
  예산이 바닥나면 아카이브, 예산, 바닥난 엔트리를 이름으로 대는 오류이며 아카이브에서 아무것도
  돌려주지 않습니다. `jar:` 타깃에서는 exit 2 이고, `dir:` 스캔 안의 jar 에서는 크기 초과 아카이브가
  이미 받는 집계된 failed skip -- JSON `unread[]`, 표의 개수, `--fail-on-incomplete=target` --
  이며, 아카이브의 것인 양 제시되는 부분 인벤토리는 결코 아닙니다. (QA 2026-11-02 #22)
- 레지스트리 경로에서 이미지 config 는 가져오기 전에 선언된 크기로 거부됩니다. 라이브러리는 config
  blob 을 통째로 읽고 그 읽기를 manifest 가 선언한 크기 -- 레지스트리 자신의 말 -- 로만 제한하는데,
  256 MiB config 를 선언한 manifest 는 digest 불일치가 드러나기 전에 256 MiB 를 스트리밍하고 그 두
  배를 할당했습니다. config 가 처음 필요한 시점에 manifest 는 이미 손에 있으므로, 모든 config 읽기
  -- 단일 이미지의 platform 확인, descriptor 가 platform 을 대지 않는 index 항목의 platform, 모든
  이미지 경로가 검증하는 diff id -- 가 이제 16 MiB(`source.MaxConfigBytes`, 상수: 실제 config 는
  킬로바이트 단위) 를 넘는 선언 크기를 선언 크기와 한도를 이름으로 대는 오류로 거부하고, blob 은
  요청되지 않습니다. (QA 2026-11-02 #24)
- `scandiff` 는 `name` 이 평범한 파일 이름이 아닌 타깃 -- `.`, `..`, `/` 나 `\` 가 든 것,
  `filepath.Base` 가 줄일 모든 것 -- 을 floors 파일을 읽을 때 항목을 지목하며 거부합니다. 이름은
  `-capture` 경로에 join 되므로 `"name": "../../x"` 는 capture 디렉터리 밖에 capture 를 썼습니다.
  (QA 2026-11-02 #25)
- `--fail-on-incomplete` / `--fail-on-incomplete=target` 판정은 exit 2 와 함께 stderr 에 개수와 발동한
  플래그 형태를 담은 `error:` 줄을 출력합니다 --
  `error: N package(s) not evaluated and M check(s) incomplete (--fail-on-incomplete)` 또는
  `error: N package(s), check(s) or manifest(s) of the target itself could not be evaluated
  (--fail-on-incomplete=target)`. 그런 줄이 없는 유일한 exit 2 였고, 비공개 reason 으로 쓰이던 provenance
  sidecar 의 `run.error` 는 `=target` 이 발동했을 때도 `--fail-on-incomplete` 라고 적었습니다. 이제
  sidecar 는 다른 모든 exit 2 처럼 출력된 줄을 기록합니다. stdout 과 exit 코드는 그대로입니다.
  (QA 2026-11-02 P3 #7)
- 모든 finding 이 waive 되고 동시에 무언가 평가되지 않은 스캔의 표 headline 이 "No vulnerabilities found
  in N package(s), but ... NOT a clean result" 라고 적혔고, 그 아래 Suppressed 블록은 finding 을 나열했습니다.
  incomplete 문장들은 이제 "No unwaived vulnerabilities found in N package(s) (M suppressed), but ..." 로
  시작하며, waiver 가 없는 스캔은 전과 같은 문장을 출력합니다. 모든 검사가 끝난 스캔의 0.14.0 all-waived
  headline 은 바뀌지 않았습니다. (QA 2026-11-02 P3 #11)
- 서명되지 않은 artifact 에 대한 `db update` 의 안내는 하나뿐인 무해한 원인을 먼저 말합니다. 야간 발행은
  한 단계에서 태그를 푸시하고 다음 단계에서 서명하므로, 그 사이(수 초, 재시도까지 약 1분)에 pull 하면
  "not signed" 를 보게 되고 `--allow-unsigned` 로 안내됐습니다. 이제 publisher 가 방금 푸시했다면 1분 뒤
  재시도하라고 먼저 말하고, 그다음 mirror 절, 마지막에 opt-out 을 말합니다. `db update` 는 여전히 한 번만
  시도합니다. (QA 2026-11-02 P3 #21)

## [0.14.0] - 2026-11-02

### Fixed
- 이미지 layer 하나 안에서 같은 경로의 마지막 항목을 스캔이 읽습니다. 나중 파일, 링크, 타입 변경, whiteout
  이 앞의 것을 대체하며, tar 를 풀었을 때 디스크에 남는 것과 같습니다. 전에는 첫 항목이 이겨서, 조작된 layer
  가 컨테이너가 실제로 쓰는 것과 다른 패키지 데이터베이스를 스캔에 보여줄 수 있었습니다. hardlink 는 여전히
  링크가 쓰인 시점의 대상을 가리킵니다(D130). (감사 2026-10-22 P4, 2026-11-02 재검증)
- 이미지 안의 심볼릭 링크 사슬을 Linux 자체 한도인 40개까지 따라갑니다. 전에는 7개였습니다. 그 뒤에도 링크인
  경로나 링크 순환은 읽지 못한 것으로 보고됩니다. JSON `unread[]`, SARIF `assay/not-read`, 표의 개수에 적히고
  target 의 불완전으로 세어 `--fail-on-incomplete` 와 `=target` 이 exit 2 가 됩니다. 전에는 없는 파일처럼
  보여 이미지가 distro 나 패키지가 없는 것처럼 보였습니다. **JSON 보고서의 `schemaVersion` 은 16** 입니다
  (추가형, 새 필드 없음). `unread[]` 가 이제 이미지 안의 경로도 적을 수 있고, 표의 개수는 "path(s) not read"
  로 읽힙니다. (감사 2026-10-22 P4, 2026-11-02 재검증)

- `db build --ratings-only --seed` 가 EOL source 가 설정되지 않았을 때(`EOL_ENABLE=0`) seed 의 end-of-life
  카탈로그와 enrichment record 의 provenance 를 유지합니다. 전에는 새 metadata 가 그 위에 덮어써져 EOL
  행이 사라지고, 그런 데이터베이스에서 `--fail-on-eol` 은 gate 대신 경고만 했으며, `db status` 는 enrichment
  를 data-as-of 없이 보여줬습니다. EOL source 가 설정되면 여전히 카탈로그를 대체합니다. `EOL_ENABLE=0` 줄은
  seed 의 카탈로그를 seed 만큼 오래된 채로 유지한다고 말합니다. (감사 2026-10-22 P4, 2026-11-02 재검증)

- NVD 가 rate limit 을 넘은 클라이언트에 답하는 HTTP 403 을 429, 5xx 와 같은 유한한 일정으로 재시도합니다.
  전에는 영구 실패로 보아, 한 번 throttling 된 페이지가 몇 시간 돈 sync 를 끝냈습니다. 풀리지 않는
  403(거부된 key, 차단된 주소)은 즉시가 아니라 일정을 다 쓴 뒤 여전히 실패합니다. (감사 2026-10-22 P4,
  2026-11-02 재검증)
- 주간 scanner differential 의 판정 step 이 fail-closed 가 됩니다. nightly publish gate 가 이미 그렇듯
  `exit ${{ steps.diff.outputs.exit_code || 2 }}` 입니다. step output 이 비면 bare `exit` 가 되어 0 을
  돌려주므로, step id 를 바꾸거나 output 이름을 잘못 치면 모든 주간 실행이 초록이 되고 고정 실패 이슈(D138)가
  닫혔을 것입니다. 이제 ciguard 테스트가 모든 workflow 의 `exit ${{ steps.<id>.outputs.<name> }}` 에 shell 이
  0 으로 줄이지 않는 nonzero fallback 이 있고, 그 output 을 쓰는 step 이 같은 job 안에서 먼저 선언되어 있는지
  확인합니다. (감사 2026-10-22 P4, 2026-11-02 재검증)

- `package-lock.json`(v1, v3), yarn v1 의 `yarn.lock`, `Cargo.lock`, `poetry.lock`, `uv.lock` 의 git,
  URL, 경로 의존성이 더는 그 체크아웃이 스스로 선언한 버전으로 카탈로그되지 않습니다. 그 버전은 권고문이
  가리키는 레지스트리 릴리스와 같다는 보장이 없어, 스캔이 오탐과 조용한 미탐을 모두 낼 수 있었습니다.
  이제 이런 항목은 평가되지 않음으로 집계되고 stderr 에 이름이 나옵니다
  (`not pinned: <lockfile>: <name> (<reason>)`). `pnpm-lock.yaml`, yarn berry, `Gemfile.lock`,
  `Pipfile.lock` 이 이미 하던 방식입니다. 체크아웃 자신이 가진 소스(uv 의 `editable` 프로젝트나
  워크스페이스 멤버, yarn v1 의 `file:`/`link:` 항목)는 pnpm 과 berry 의 로컬 항목처럼 이름만 보이고
  집계되지 않습니다. 대체 레지스트리나 사설 레지스트리는 그대로 카탈로그되며, `source` 가 없는 Cargo
  크레이트(워크스페이스 자신의 것)도 마찬가지입니다. `composer.lock` 은 바뀌지 않습니다. 평범한 Packagist
  패키지에도 `source.type = "git"` 을 기록하기 때문입니다. (감사 2026-10-22 P4, 2026-11-02 재확인)
- 한 advisory 의 여러 range 가 설치된 버전을 포함하면, 발견은 그 모두를 벗어나게 하는 fix 를 적습니다. 그
  가운데 가장 높은 fixed bound 이고, 열린 range 보다 bound 가 있는 range 를 우선합니다. range 는 합집합이라
  패키지는 자기를 포함하는 모든 range 를 벗어나야 affected 가 아니게 됩니다. 전에는 파일에서 첫 번째 range 가
  이겨서, 안내되는 fix 가 producer 의 순서를 따라 바뀌었습니다. Red Hat 과 SUSE CSAF provider 는 fixed build
  하나에 range 하나를 lexical 순서로 쓰고, 열린 range 가 먼저 나오면 fix 가 아예 가려졌습니다. 판정은 바뀌지
  않고 보이는 fix 와 `ratings[].fixed` 만 바뀝니다. bound 를 읽을 수 없는 range 가 그 뒤에서 버전을 포함하는
  range 를 더 이상 가리지 않습니다. 이제 skip 이 아니라 발견입니다. (감사 2026-10-22 P4, 2026-11-02 재검증)
- 설치된 버전과 순서를 매길 수 없는 advisory bound 는 패키지가 아니라 advisory 의 결함입니다. Composer 의
  `dev-master`, 그리고 SemVer 와 Bitnami 가 읽지 못하는 fixed/last_affected `"0"` 이 여기에 해당합니다. 전에는
  skip 이 "this package's own version could not be read" 라고 말하고 target 불완전으로 집계되어,
  `--fail-on-incomplete=target` 이 upstream 데이터 때문에 실패했습니다. (감사 P4, 2026-11-02 재검증)
- ignore 규칙이나 VEX statement 가 suppress 한 발견에 `--explain` 을 주면 그 발견을 설명합니다. 첫 줄에 판정에
  세지 않는다는 것과, 어느 waiver 가 왜 그랬는지를 적습니다. 전에는 식별자를 잘못 친 것처럼
  `no finding matches` 와 exit 2 로 답했습니다. 모든 발견이 waive 되면 표의 headline 도 깨끗한 스캔의 문장
  대신 그렇다고 말합니다("No unwaived vulnerabilities found ... N finding(s) suppressed, listed below").
  (감사 P4)
- 버전이 고정된 `requirements.txt` 패키지는 다른 Python reader 의 패키지처럼 purl(`pkg:pypi/<name>@<version>`),
  type, 파일 위치를 가집니다. 전에는 그 purl 을 지목한 VEX statement 가 "matched nothing" 경고도 없이 닿지
  않았고, JSON 보고서는 발견이 어느 파일에서 나왔는지 말하지 못했습니다. (감사 P4, 2026-11-02 재검증)
- SUSE: 문서에 빌드가 하나도 나열되지 않은 패키지의 `known_affected`(또는 not-affected, no-fix
  remediation) id 를 product id 로 저장합니다. 전에는 건너뛰었고, 그것이 문서의 유일한 진술이면 문서
  전체가 사라졌습니다. 2026-11-02 에 표본으로 뽑은 live 문서 688건에서 id 3,478개가 이렇게 버려졌고 문서
  142건은 record 를 하나도 내지 못했습니다. SLES 12 SP5 부터 16.x 와 그 Leap codestream 에 "affected,
  no fix" 항목 2,876개가 추가됩니다(MozillaFirefox, kernel, terraform, apache2 등). fix 버전은 바뀌지
  않습니다. `db build` progress 줄은 읽을 수 있는 purl 이 없는 SUSE leaf 도 찍습니다. 집계만 되고 한 번도
  보이지 않던 값입니다. 데이터베이스 변경이므로 merge 후 nightly 와 함께 `db update` 에 닿습니다.
  (D159, D126 개정, 감사 B2)

## [0.13.0] - 2026-11-02

### Changed
- Canonical 의 Ubuntu CVE tracker 가 tuple 하나 없이 파싱되거나, fix state 없는 Ubuntu range 어디에도 fix state
  를 stamp 하지 못하면 `db build` 가 실패하고, Ubuntu fix state 없이 일부러 빌드하려면
  `UBUNTU_TRACKER_ENABLE=0` 을 설정하라고 알려 줍니다. `db push` 는 어느 Ubuntu 릴리스든 공개된 fix state 의
  80% 미만만 가진 후보를 거부합니다. 건수는 DB 에서 셉니다(`--force` 로 넘길 수 있음). 이전에는 파싱을 멈춘
  tracker 가 Ubuntu 의 wont-fix 와 not-fixed state 를 모두 잃은 artifact 를 공개해도(2026-10-29 기준
  2,094,636 건) 아무것도 실패하지 않았습니다. (D157, D85 개정, 감사 A15)
- CVSS v2 벡터만 가진 평가(NVD 가 다시 채점하지 않은 모든 CVE 의 평가로, 2026-10-27 DB 에서 72,405 건)를,
  `unknown` 이던 것에서 v2 기본 점수로 NVD 의 v2 등급표(Low/Medium/High, Critical 없음)에 따라 등급을
  매깁니다. v2 는 같은 레코드에 점수를 낼 다른 것이 없을 때만 씁니다. unknown 이던 발견이 이제 등급을
  가질 수 있어 `--fail-on` 에 걸릴 수 있습니다. JSON 보고서의 `schemaVersion` 은 15(추가형)이며, 이렇게
  등급을 받은 평가에는 `"cvssV2": true` 가 붙고 `--explain` 은 `(CVSS v2)` 로 표시합니다. 발견의 평가는 이제
  점수보다 등급을 먼저 비교하므로 v2 High 가 다른 출처의 Critical 을 이기지 못하고, SARIF 의
  `security-severity` 는 발견의 등급 안에 머뭅니다. (D156, 감사 A14)

### Security
- 서명 키를 가진 job 이 태그만으로 고정된 코드를 더 이상 실행하지 않습니다. nightly publish 는 grype 를
  릴리스 tarball 로 받아 커밋된 sha256 으로 확인하고(이전에는 `curl get.anchore.io/grype | sh`), trivy 와
  goreleaser action 은 커밋으로 고정합니다. (감사 A18)
- 빌드는 go.mod 의 `toolchain` 줄을 하한으로 지킵니다. 지금은 `go1.26.10` 입니다. v0.12.0 은
  go1.26.9 로 빌드되었고, go1.26.9 에는 GO-2026-6809 (crypto/x509, go1.26.10 에서 수정)가 있습니다.
  `scripts/check-go-toolchain.sh` 는 하한보다 낮은 릴리스나 CI 빌드를 실패시킵니다. GoReleaser 의
  각 빌드는 무엇이든 게시하기 전에 자기 바이너리를 govulncheck 로 검사합니다
  (`scripts/release-vulncheck.sh`). (QA 2026-10-30)

### Fixed
- SARIF 출력이 카탈로거가 쓰지 못한 구성요소(버전 없음, purl 없음, 미지원 생태계)를 건수와 함께
  `assay/not-evaluated` 결과로 보고합니다. 이전에는 표가 평가되지 않았다고 말하는데도 GitHub code scanning
  에는 깨끗한 스캔으로 보였습니다. (D158, 감사 A16)
- 이미지 레이어가 패키지 데이터베이스, `os-release`, dpkg/pacman/Bitnami 레코드를 디렉터리, 장치, FIFO 로
  바꾸면, 실행 중인 컨테이너가 보는 대로 아래 레이어의 파일이 가려집니다. 이전에는 지워진 파일이 그대로
  읽혀 이미지에 없는 인벤토리가 보고되었습니다. 파일을 디렉터리로 바꾸면 `.wh.` 마커가 생기지 않아 whiteout
  규칙이 이를 잡지 못했습니다. (감사 A10)
- Gemfile.lock, Cargo.lock, uv.lock, requirements.txt 나 jar 의 pom.properties 에 64 KiB 가 넘는 줄이
  있어도 그 뒤의 패키지가 더는 사라지지 않습니다. 읽기 코드가 그 줄에서 오류 없이 멈추고, 스캔은 남은
  부분을 파일 전체로 보고했습니다(exit 0, 미완료 없음). (QA 2026-10-30)
- 범위가 open 두 개를 close 두 개보다 먼저 나열해도
  (`[introduced 1, introduced 3, last_affected 1, last_affected 3]`) 단일 버전 window 와 빈 window 를
  따로 판정합니다. 전에는 `[1, 3]` 으로 읽었습니다. (QA 2026-10-30, D154 개정)
- `db update` 와 `db build --seed` 는 HTTP/1 본문이 끊긴 경우처럼 다운로드 중 HTTP/2 스트림 리셋도
  재시도합니다. 취소되었거나 `--timeout` 을 넘긴 pull 은 더는 재시도하지 않습니다.
  (QA 2026-10-30, D140 개정)
- 중첩된 이미지 인덱스의 바깥 인덱스를 지목한 VEX 문장이 그 인덱스를 거쳐 선택된 이미지에
  적용됩니다. 레지스트리 대상과 `oci-dir:` 대상 모두 그렇습니다. (QA 2026-10-30, D121 개정)
- Alpine edge 이미지(`VERSION_ID=3.25.0_alpha20260805`)를 안정판 Alpine 3.25 의 advisory 로 판정하지 않고
  평가되지 않음으로 보고합니다. OSV 에는 edge 생태계가 없습니다. (감사 A11)
- 기본값이 아닌 `GOEXPERIMENT` 로 빌드한 Go 바이너리(`go1.26.7-X:fieldtrack`)의 stdlib 을 릴리스 버전으로
  카탈로그합니다. 이전에는 experiment 목록이 어떤 비교도 받아들이지 않는 prerelease 로 읽혀 stdlib advisory
  가 모두 건너뛰어졌습니다. (감사 A12)
- 한 패키지의 두 발견을 잇는 레코드로 발견이 합쳐질 때, apk provides 조인과 미러된 advisory 의 출처 표시가
  표시되는 레코드를 따라갑니다. (감사 A13, D10)
- `--fail-on-eol` 이 더 이상 하루 일찍 빨간불이 되지 않습니다. 릴리스가 EOLFrom 날의 첫 순간(그 날 KST
  09:00)부터 end of life 로 계산되었는데, D87 은 그 날을 아직 EOL 이 아니라고 약속합니다. 이제 다음 날부터
  EOL 입니다. 연장 지원도 마찬가지로 EOESFrom 날 전체를 덮습니다. 날짜는 UTC 입니다. 같은 비교를 하던
  `db build` 의 frozen 키 carry-forward(D110)도 이제 EOLFrom 다음 날부터만 EOL 이 지난 것으로 봅니다.
  (감사 A9, D87)
- 네이티브 gem 의 플랫폼(Gemfile.lock 의 `nokogiri (1.13.8-x86_64-linux)`, 또는 syft SBOM 의 gem 버전에
  들어간 같은 텍스트)을 더 이상 버전의 일부로 읽지 않습니다. 이전에는 x86_64 빌드에 대한 비교가 모두 불완전
  검사였고, 다른 빌드는 prerelease 로 정렬되어 설치된 버전에서 시작된 advisory 는 놓치고 그 버전에서 수정된 advisory
  는 오탐이 되었습니다. rails/rails 자신의 Gemfile.lock 에서 불완전 검사 130 건이 0 이 되었고, 놓치던 발견
  26 건이 보고되며 오탐 2 건이 사라졌습니다. purl 은 플랫폼을 유지합니다. (D155, 감사 A6)
- 뒤 창을, 그 창이 열리는 버전에서 닫히는 앞 창보다 먼저 적은 버전 range(`introduced 2.0, fixed 3.0,
  introduced 1.0, fixed 2.0`)는 뒤 창 안의 모든 버전을 깨끗하다고 판정했습니다. 이제 같은 버전에서는
  닫는 이벤트가 여는 이벤트보다 먼저 정렬되고, 한 버전에서 열리고 닫히는 창은 자기 경계로 따로 판정합니다.
  공개 데이터베이스에 이 모양의 레코드는 없었고, 동률을 가진 range 536 개를 각자의 경계에서 판정한 결과
  (2,892 건) 판정은 모두 그대로입니다. (D154, 감사 A7)
- rpm 배포판 이미지 스캔이 source 기준 advisory 를 바이너리가 아니라 source rpm 의 버전과 비교합니다.
  이전에는 자기 버전이나 epoch 를 가진 서브패키지가 다른 네임스페이스에서 판정되어, perl 의 서브패키지와
  npm 이 source 의 수정을 결코 통과하지 못했고(ubi9/perl-532 오탐 −342, ubi8/nodejs-18 −46), mod_ssl
  의 epoch 가 source 기준 피드에서 httpd 수정을 가릴 수 있었습니다. 쓸 수 있는 epoch 가 피드에 없는
  Azure Linux 와 Photon 에서는 source 버전에 epoch 를 붙이지 않습니다. (D153, 감사 A4)
- 일반 지원이 끝난 SLES 서비스 팩(12 SP5, 15 SP4–SP6 등 LTSS 트랙이 있는 것): SUSE가 mainline 제품을
  수정 없는 영향받음으로, SP-LTSS 제품을 수정됨으로 적을 때 LTSS 수정을 유지합니다. 이전에는 그 수정이
  버려져, 수정이 설치된 LTSS 이미지가 "영향받음, 수정 없음"으로 스캔되었습니다(2026-10-27 아카이브에서
  14,731개 항목). openSUSE Leap 결과는 바뀌지 않습니다. 데이터베이스 쪽 변경이라 병합 뒤의 야간
  빌드부터 `db update`로 전달됩니다. (D149, D91 수정)
- SPDX SBOM에서 `GENERATES` / `GENERATED_FROM` 관계로 source에 연결된 바이너리 rpm은 source
  이름으로 조회할 때 source의 버전으로 판정됩니다. 이전에는 npm을 nodejs의 수정 버전과 비교해
  (Red Hat CVE-2023-23920에서 수정된 npm에 대한 오탐), Fedora mod_ssl의 epoch이 httpd 수정을
  가릴 수 있었습니다. (D152, D143 수정)
- `install.sh`가 macOS에서 서명을 검증합니다. Apple base64가 거부하는 파일 인자를 더 이상 넘기지
  않으므로, 그곳에서 모든 정상 릴리스가 거부되던 문제가 사라졌습니다. (D151)
- 내려받지 못한 서명 페이로드(403, 404, 503)는 검증되지 않는 서명이 아니라 가져오기 실패로
  보고됩니다. `db update`는 그렇게 알리고 여전히 거부하며, 배포되는 `status.json`은
  `signed: false`를 표시하지 않고 마지막 관측을 유지합니다. (D150)

## [0.12.0] - 2026-10-27

### Added
- 이미지 스캔이 이제 stderr와 SARIF(규칙 `assay/inventory-scope`, note 수준)로, 이미지 안의
  애플리케이션 패키지(npm, Python, Java, Go 바이너리)는 검사하지 않았다는 점을 알려 주고,
  대신 무엇을 스캔해야 하는지 안내합니다. 종료 코드, 표, JSON은 바뀌지 않습니다. (D141)
- 데이터베이스가 7일보다 더 전에 빌드된 경우 스캔이 stderr로 경고합니다. 종료 코드와 stdout은
  바뀌지 않습니다. (D139)
- 나이틀리가 `status.json`(다이제스트, `builtAt`, `dataAsOf`, 서명 상태, 마지막 성공)을
  `status` 브랜치에 게시합니다. 실패 중인 운영 워크플로는 복구될 때까지 고정된 GitHub 이슈 하나를
  열어 둡니다. (D138)
- `assay db status --output json`이 테이블과 같은 사실을 자체 `schemaVersion`(1)을 가진
  JSON 문서 하나로 씁니다. (D147)
- `install.ps1`: PowerShell 5.1과 7용 Windows 설치 스크립트로, `assay.exe`를 설치하기 전에 릴리스
  체크섬 서명을 내장 키로 검증합니다. (D148)
- `SECURITY.md`(GitHub를 통한 비공개 제보), `CONTRIBUTING.md`, 이 변경 이력, 그리고 각 기계 판독용
  출력에서 `schemaVersion` 상향이 무엇을 뜻하는지 밝히는
  [`docs/compatibility.ko.md`](docs/compatibility.ko.md). 보고서 스키마 15부터는 JSON 보고서를 바꾸는
  모든 변경이 `schemaVersion`을 올립니다.

### Changed
- `db status`, `db ref`, `db build --seed <ref>`가 받지 않는 인자를 무시하지 않고 거부합니다
  (exit 2). (D147)
- `assay help`와 설계 문서가 스캔이 읽는 모든 타깃 종류와 락파일을 명시하고, DESIGN.ko.md의 범위
  절은 스캔이 다루지 않는 것을 나열합니다.
- CI 회귀 게이트: `az2023`과 `wolfi`에 실제 하한이 생겼고, 게이트가 `incompleteChecks`와
  `targetIncomplete` 개수도 타깃별 한도와 대조해 검사합니다. 새 타깃별 상한(`maxAssayOnlyFixed`)은
  수정 버전이 달린 assay 단독 finding을 제한합니다. 이 변경은 프로젝트 자체의 CI와 나이틀리 게이트에만
  해당하며 바이너리는 바뀌지 않습니다. (D145, D146)

### Fixed
- 이전 방식인 `.fips.N`과 `<digit>fipsN` 버전 표기를 쓰는 Ubuntu FIPS 호스트가 이제 평가하지 않음으로
  보고됩니다. 이전에는 메인라인 데이터로 판정되어 취약한 상태에서도 깨끗하게 스캔될 수 있었습니다.
  (D142)
- Red Hat의 SBOM 같은 SPDX SBOM에서 바이너리 rpm이 이제 `GENERATES` / `GENERATED_FROM` 관계에서
  소스 패키지를 가져오므로, Red Hat 권고가 `openssl-libs` 같은 패키지에 도달합니다. 이전에는 깨끗하다고
  보고했습니다. (D143)
- Oracle Linux에서, 같은 CVE를 두 ELSA가 고치는 비커널 패키지는 이제 버려지지 않고 자기 릴리스
  트레인의 가장 낮은 수정 버전으로 판정됩니다. openssh CVE-2024-6387, glibc CVE-2023-4911,
  389-ds-base CVE-2025-2487이 이제 매칭됩니다. Oracle Linux 지원(D74) 이후 어느 릴리스도 이들을
  매칭하지 못했습니다. 데이터베이스 쪽 변경이라 2026-10-26 야간 빌드부터 `db update`로 v0.11.0
  바이너리에도 전달됩니다. (D144)
- `db update`와 `db build --seed`가 스트림 중간에 끊긴 데이터베이스 레이어 다운로드를 최대 세 번까지
  재시도합니다. (D140)
- 데이터베이스를 빌드할 때 Ubuntu CVE 트래커의 `git fetch`가 중간에 잘린 응답을 재시도합니다.
  (D 번호 없음; PR #185)

## [0.11.0] - 2026-10-23

### Changed
- `db update`가 받아 온 내용이 이제 데이터베이스 안에 기록됩니다. `<dbPath>.artifact.json` 사이드카는
  더 이상 쓰이지 않으며, 기존 파일은 제거됩니다. (D127)

### Fixed
- 이미지의 하드링크가 그것을 만든 레이어의 파일로 해석됩니다. (D130)
- 접근할 수 없는 레지스트리가 패닉 대신 오류로 보고됩니다. (D 번호 없음; PR #168)
- 파싱할 수 없는 VEX 이미지 참조가 이제 모든 타깃에 적용되는 대신, 경고와 함께 어떤 타깃에도
  적용되지 않습니다. (D124)
- 매칭: npm 별칭이 실제 레지스트리 이름으로 매칭되고, 설치 경로는 JSON의 `locations[].install`에
  보존됩니다 (D132). Ubuntu와 RPM 계보 건너뛰기는 자기 생태계 안에서만 적용됩니다 (D133). 소스와
  이름이 같은 바이너리 패키지는 소스 버전으로 판정됩니다 (D134). `--fail-on-epss=NaN`은 플래그를
  파싱할 때 거부됩니다. 이전에는 게이트를 조용히 꺼 버렸습니다.
- SUSE 데이터: 업데이트 단계가 SUSE의 새 연도 접두사 레이아웃을 읽습니다. 놓치고 있던 여러 SUSE 패키지
  이름과 수정 버전이 이제 매칭되며, 여기에는 16,736개의 kernel-coco 빌드가 포함됩니다. SLE-Leap
  미러가 이제 Leap 자체의 진술을 존중합니다. 수정된 문서가 더 이상 오래된 레코드를 남기지 않습니다.
  (D122, D125, D126, D128, D129, D131, D135)
- openSUSE Leap 16.1이 이제 D108 미러를 통해 SLES 16.1 데이터를 받습니다. (PR #171)
- Red Hat은 업데이트를 적용하기 전에 전체 아카이브를 내려받습니다 (D135). NVD가 철회한 NVD 등급은
  데이터베이스에서 제거됩니다 (D136).

### Security
- 배포되는 데이터베이스가 cosign으로 서명됩니다. `db update`와 `db build --seed`는 아무것도 쓰기 전에
  바이너리에 내장된 키로 서명을 확인합니다. 서명되지 않은 데이터베이스는 `--allow-unsigned`를 주지
  않는 한 거부됩니다(`db update` 한정이며, `--seed`에는 예외가 없습니다). 검증되지 않는 서명은 항상
  거부됩니다. 미러는 `sha256-<digest>.sig` 태그를 함께 복사해야 합니다. (D137)
- 릴리스 체크섬이 서명되며, `install.sh`가 `openssl` 또는 `cosign`으로 서명을 확인합니다. 새 설치
  스크립트는 v0.10.0 이전 릴리스를 거부합니다. (D137)
- 모든 이미지 레이어가 끝까지 읽혀 그 파일을 사용하기 전에 다이제스트와 대조됩니다. `oci-dir:`와
  `docker-archive:` 이미지는 이전에 검증되지 않았습니다. 불일치하면 종료 코드 2입니다. (D123)

## [0.10.0] - 2026-10-13

### Added
- 모든 JSON 및 SARIF 보고서가 `provenance` 객체를 담습니다: 도구 빌드, 데이터베이스, 타깃, 모든 게이트
  설정, 모든 면제. 타임스탬프를 담지 않으므로 같은 입력은 여전히 바이트 단위로 동일한 보고서를
  냅니다. `--provenance <path>`는 인자 파싱 이후의 모든 종료 경로에서 실행 시각과 종료 코드를 담은
  사이드카 파일도 씁니다. `db update`는 이제 받아 온 내용을 기록하는 `<dbPath>.artifact.json`을
  씁니다. **(보고서 schemaVersion 14)** (D120)
- 이미지에서 발견한 OS 패키지(측정된 네임스페이스가 있는 배포판에 한하며, CleanStart는 제외)가 이제
  syft 방식의 purl을 가지므로 `--vex`가 이들에 도달합니다. 이미지를 지명한 VEX 진술은 그 이미지에만
  적용됩니다. `arch=src` 또는 `arch=source`로 표시된 소스 진술은 그 소스에서 빌드된 모든 바이너리를
  포괄합니다. **(보고서 schemaVersion 14)** (D121)

### Changed
- `--vex` 사용자 대상: VEX 문서가 해소하는 finding이 이제 이미지 OS 패키지에서 억제됩니다. 이미지를
  지명한 진술은 더 이상 다른 타깃의 finding을 억제하지 않습니다. (D121)

## [0.9.0] - 2026-10-13

### Added
- 레지스트리 이미지를 스캔할 때 이제 자격 증명을 사용하며, 시도 순서는 `ASSAY_REGISTRY_AUTH_*` 환경
  변수, docker 로그인, podman 로그인입니다. 자격 증명 값은 어디에도 출력되지 않습니다. 절반만 설정된
  자격 증명이나 깨진 docker 또는 podman 설정 파일은 종료 코드 2입니다. (D118)
- `--platform os/arch[/variant]`가 레지스트리, `oci-dir:`, `docker-archive:` 이미지에 대해 containerd와
  같은 방식으로 이미지 플랫폼을 고릅니다. 보고서는 스캔한 플랫폼과 다이제스트를 새 최상위 `image`
  객체에 기록합니다. **(보고서 schemaVersion 13)** (D119)

### Fixed
- 32비트 arm 호스트에서 기본 플랫폼이 인덱스의 첫 arm 항목 대신 `arm/v7`입니다. `arm64/v8`은 이제
  arm64 항목에 variant가 없는 인덱스와 일치합니다. 다른 인덱스 안에 중첩된 인덱스를 레지스트리에서
  받을 때 이제 동작합니다. (D119)

## [0.8.0] - 2026-10-12

### Added
- 프로바이더가 업스트림 생태계 키의 이름이 바뀌었음을 선언할 수 있습니다. 그러면 이전 키는 동결된
  채로 유지되는 대신 폐기됩니다. 첫 사례는 `Echo:PyPi` → `Echo:PyPI`였습니다. `db status`가
  `renamed:` 줄을 보여 줍니다. (D115)

### Fixed
- `db build`와 `db update`가 `<dbPath>.lock`에 운영체제 잠금을 겁니다. 두 번째 쓰기 프로세스는 첫
  번째와 조용히 경합하는 대신 즉시 종료 코드 2로 끝납니다. (D116)

### Security
- 파일당 512 MiB 한도보다 큰 jar는 인덱스를 읽기 전에 거부됩니다. 이전에는 조작된 아카이브가 메모리를
  무제한으로 쓸 수 있었습니다. (D112, 수정)

## [0.7.0] - 2026-10-07

### Added
- 읽기 상한: 이미지 레이어에서 읽는 파일마다, 그리고 SBOM마다 512 MiB, 이미지 스캔 전체에 2 GiB.
  상한에 닿으면 종료 코드 2로 끝나며 파일 이름을 밝힙니다. `--timeout <duration>`은 이미지 스캔을
  종료 코드 2로 멈춥니다. (D112)
- `--db-max-rating-age`가 NVD, EPSS, KEV 데이터의 나이를 따로 게이트합니다. (D113)

### Changed
- `--db-max-age`가 이제 스캔이 실제로 쓰는 데이터의 프로바이더만 판정합니다. 동결된 키는 동결일만큼
  오래된 것으로 칩니다. (D113, D59 수정)
- 나이틀리 데이터베이스는 게시되기 전에 주간 비교와 같은 회귀 하한으로 검사됩니다. (D114)

## [0.6.0] - 2026-10-01

### Added
- JSON 보고서에 스캔이 건드린 생태계 키마다 하나씩, 상태(`live`, `frozen`, `not-in-database`,
  `no-comparer`)를 담은 `coverage[]`가 생깁니다. `distro`와, 이미지 스캔의 경우 `inventoryScope`도
  추가됩니다. 표는 live가 아닌 모든 키를 나열합니다. SARIF는 `coverage`와 동결된 키마다
  `assay/frozen-data` 결과를 담습니다. **(보고서 schemaVersion 12)** (D111)
- 업스트림이 제공을 멈춘 릴리스 키는 사라지는 대신 유지되고 동결로 표시됩니다. 모든 출력 형식이 동결된
  키 아래의 finding을 동결일과 함께 보여 줍니다. (D110)

### Changed
- 읽을 수 없는 매니페스트가 `summary.targetIncomplete`에 계산되므로 `--fail-on-incomplete=target`이
  이때 종료 코드 2로 끝납니다. JSON에 `unread[]`가 추가됩니다.
  **(출시되지 않은 보고서 schemaVersion 11에서 추가됨; 처음 출시된 것은 12)** (D109)

## [0.5.1] - 2026-09-28

### Fixed
- `db push`가 이미 게시된 것보다 커버리지를 잃은 데이터베이스의 게시를 거부합니다(`--force`로
  우회). 같은 릴리스에 데이터베이스 빌드 수정도 포함됩니다: NVD가 시드의 창에서 재개하고,
  `--ratings-only`가 EPSS/KEV를 교체하며, Ubuntu 트래커 `git fetch`가 재시도합니다.
  (D 번호 없음; PR #135)
- 디렉터리 스캔이 이제 열지 못한 하위 트리를 읽지 못한 매니페스트로 보고하고,
  `--fail-on-incomplete` 아래에서 종료 코드 2로 끝납니다. 이전에는 깨끗하다고 보고했습니다.
  (D 번호 없음; PR #136)

## [0.5.0] - 2026-09-15

### Added
- openSUSE Leap 이미지가 자신이 빌드된 기반인 SLE 코드스트림의 권고를 상속하므로, SUSE가 피드에서
  Leap 릴리스를 내린 뒤에도 finding이 유지됩니다. 교차 매핑된 수정은 모든 출력 형식에 표시됩니다(JSON의
  `crossMappedFrom`, 선택 필드; 스키마 버전은 10 그대로). (D108)

## [0.4.1] - 2026-09-07

### Changed
- 성능: 심각도 점수 계산이 스캔 안에서 캐시되고, SARIF 규칙 도움말이 한 번만 만들어지며, PEP 440
  파싱이 빨라지고, 데이터베이스 빌드가 OSV 아카이브를 디스크에 스풀링합니다. 출력은 바이트 단위로
  동일합니다. (D 번호 없음)

### Fixed
- CISA KEV 가져오기가 이름 있는 `User-Agent`를 보냅니다. (D 번호 없음)

## [0.4.0] - 2026-08-30

### Added
- 대화형 터미널에서 표에 심각도 색상. `NO_COLOR`를 존중하며, 파이프로 넘긴 출력은 바이트 단위로
  동일합니다. (D107)

### Fixed
- Azure Linux / CBL-Mariner 데이터가 이제 Microsoft의 OVAL 피드에서 직접 옵니다. OSV.dev 사본은 3월부터
  동결되어 있었고, 누락된 140건의 finding이 모두 복구되었습니다. 직접 빌드한 데이터베이스에 해당하며,
  배포되는 데이터베이스는 이미 복구되어 있었습니다. (D106)

### Security
- 도달 가능한 표준 라이브러리 취약점 여섯 건을 고친 go1.26.7과 `klauspost/compress` v1.18.7로
  빌드합니다.

## [0.3.0] - 2026-08-28

### Added
- `pnpm-lock.yaml`과 yarn berry `yarn.lock`을 읽습니다. (D103)
- `--vex <path>`(반복 가능)가 OpenVEX 문서를 적용합니다. `not_affected`와 `fixed`만 finding을
  억제하며, 모든 억제에는 출처가 표시됩니다.
  **(보고서 schemaVersion 10: 억제된 레코드에 `source` 추가)** (D104)

## [0.2.0] - 2026-08-27

### Added
- `.assay.yaml`(또는 `--config`로 지정한 파일)의 무시 규칙. 사유는 필수이고 만료는 선택입니다. 면제된
  finding은 집계되어 모든 출력 형식에 표시되며 숨겨지지 않습니다.
  **(보고서 schemaVersion 9: `suppressed[]`, `summary.suppressed`)** (D102)

## [0.1.0] - 2026-08-27

### Added
- 첫 태그 릴리스. 이미지, Go 바이너리, 디렉터리, CycloneDX/SPDX SBOM에서 패키지 인벤토리를 만들고,
  assay가 직접 빌드하거나 받아 오는 데이터베이스(`db build`, `db update`)와 매칭합니다. KISA/KNVD
  한국어 권고 데이터가 일급 소스입니다. grype가 프로바이더를 제공하는 모든 OS 계열과 Bitnami 레이어,
  여덟 개 언어 생태계를 다룹니다. CI에 종료 코드 0, 1, 2를 줍니다. 출력은 표, JSON, SARIF입니다.
  **(보고서 schemaVersion 8; 저장소 스키마 9)** (결정 기록 D1–D101)

[Unreleased]: https://github.com/kun9497/assay/compare/v0.21.2...main
[0.21.2]: https://github.com/kun9497/assay/compare/v0.21.1...v0.21.2
[0.21.1]: https://github.com/kun9497/assay/compare/v0.21.0...v0.21.1
[0.21.0]: https://github.com/kun9497/assay/compare/v0.20.0...v0.21.0
[0.20.0]: https://github.com/kun9497/assay/compare/v0.19.2...v0.20.0
[0.19.2]: https://github.com/kun9497/assay/compare/v0.19.1...v0.19.2
[0.19.1]: https://github.com/kun9497/assay/compare/v0.19.0...v0.19.1
[0.19.0]: https://github.com/kun9497/assay/compare/v0.18.6...v0.19.0
[0.18.6]: https://github.com/kun9497/assay/compare/v0.18.5...v0.18.6
[0.18.5]: https://github.com/kun9497/assay/compare/v0.18.4...v0.18.5
[0.18.4]: https://github.com/kun9497/assay/compare/v0.18.3...v0.18.4
[0.18.3]: https://github.com/kun9497/assay/compare/v0.18.2...v0.18.3
[0.18.2]: https://github.com/kun9497/assay/compare/v0.18.1...v0.18.2
[0.18.1]: https://github.com/kun9497/assay/compare/v0.18.0...v0.18.1
[0.18.0]: https://github.com/kun9497/assay/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/kun9497/assay/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/kun9497/assay/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/kun9497/assay/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/kun9497/assay/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/kun9497/assay/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/kun9497/assay/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/kun9497/assay/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/kun9497/assay/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/kun9497/assay/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/kun9497/assay/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/kun9497/assay/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/kun9497/assay/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/kun9497/assay/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/kun9497/assay/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/kun9497/assay/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/kun9497/assay/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/kun9497/assay/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/kun9497/assay/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/kun9497/assay/releases/tag/v0.1.0

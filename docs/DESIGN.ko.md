# assay — design & status

> **컨테이너·바이너리·파일시스템을 위한 취약점 스캐너.**

*[English](DESIGN.md) · 한국어* · [← README](../README.ko.md)

`assay`는 컨테이너 이미지, 바이너리, 디렉터리에서 SBOM을 생성하거나 — 이미 갖고 있는 SBOM을
받아서 — 거기에 영향을 주는 알려진 취약점을 보고합니다.

```
  이미지 / 바이너리 / 디렉터리 / SBOM  ──▶  패키지 인벤토리  ──▶  취약점 매칭  ──▶  판정
```

---

## 현재 상태

🚧 **활발히 개발 중입니다. README에 적힌 배포판 계열과 언어 생태계가 끝에서 끝까지 스캔되며,
[로드맵](#로드맵) 체크박스가 가장 확실한 목록입니다.**

`assay db update`가 배포된 데이터베이스를 받아옵니다 — OSV의 언어 생태계(Go, npm, PyPI,
crates.io, Maven, RubyGems, NuGet, Packagist)와 함께 Alpine, Debian, Ubuntu, Rocky, Alma;
fix 상태를 담은 Red Hat의 CSAF VEX; Amazon의 ALAS(core와 AL2 extras); Oracle의 ELSA;
Fedora의 Bodhi; SUSE의 CSAF VEX; Photon, Arch, Azure Linux 자체 피드까지 — 중앙에서 빌드해 매일 갱신하고 NVD 등급까지
조인한 것입니다 — 그리고 `assay scan`이 컨테이너 이미지, Go 바이너리, 디렉터리, SBOM을
거기에 매칭합니다. 컨테이너 이미지의 운영체제 패키지는 직접 읽으므로, 그 범위에서는 syft가
필요 없습니다. 주간 차등 비교(D93)는 grype의 finding과 튜플 단위로 비교하며 — 개수만 같은
것이 아니라 CVE 집합이 같습니다 — [비교 문서](comparison.ko.md)가 계열별 차이를 모두
분류합니다. 이미지 안에 설치된 애플리케이션 패키지는 어디에 있든 읽습니다(D180,
2026-12-09): 어떤 `node_modules` 아래의 설치된 `package.json`과 애플리케이션 자신의
`package.json`은 npm 패키지가 되고, 어떤 `python3*/site-packages`나 `dist-packages`의 메타데이터는 PyPI 패키지가
되며, Go 빌드 정보를 가진 모든 실행 파일은 Go 패키지가 되어 Bitnami 자체의 `/opt/bitnami`
마커(D99)와 나란히 놓입니다. D187부터는 설치된 Ruby gem, Composer 패키지, NuGet 패키지를 각 생태계가
설치를 기록하는 곳(`specifications/*.gemspec`, `composer/installed.json`, `*.deps.json`)에서 읽습니다.
D193부터 Java 아카이브는 레이어 스트림에서 `pom.properties`로 읽으며, 이미지 스캔에서는 거기에 풀려 있는 애플리케이션도 그렇게 읽습니다. Rust crate는 읽지 않으며, 보고서가 `inventoryScope.applicationScope[]`에 ecosystem별로 그렇게 말합니다(D70 —
[`docs/deferred-decisions.ko.md`](deferred-decisions.ko.md)의 "컨테이너 이미지 안의 애플리케이션
패키지" 항목이 나머지를 쥐고 있습니다). 대상이 디렉터리·jar·바이너리일 때는 같은 파일들을(풀린 애플리케이션의 `pom.properties`는 빼고) 통째로
읽습니다. D160의 동기가 된 대가는 2026-09-27 주간 실행에서 측정됐습니다: grype가 `ubi8/nodejs-18`에서
보고했지만 assay는 보고하지 않은 22개 튜플은 모두 `/usr/lib/node_modules` 아래의 npm 패키지이고, SLE
BCI 15.6의 33개는 모두 하나의 바이너리에 컴파일된 Go 표준 라이브러리였습니다. 2026-11-09에는 그것이
41과 47이었고, 프로브가 둘 다 닫습니다.

배포판 패키지는 **소스 패키지를 거쳐** 매칭됩니다. `openssl` 권고가 설치된 `libssl3`에
도달하고, 리포트가 둘 다 표시합니다. distro 스캐너가 조용히 놓치는 지점이 바로 이 간접 참조입니다.

Go **바이너리**와 **디렉터리**도 읽습니다. 앞은 `debug/buildinfo`로, 뒤는 `go.mod`로 읽으며,
Go 툴체인 자체는 `stdlib` 패키지로 매칭합니다.

finding은 저장된 CVSS 벡터 또는 벤더 자신의 심각도 단어에서 뽑은 심각도 밴드를 갖고, `--fail-on`, `--fail-on-unknown`,
`--fail-on-incomplete`가 그것을 CI가 게이팅할 수 있는 종료 코드로 바꿉니다. `--output json`은
안정된 기계 판독 문서를, `--explain <id>`는 특정 finding이 왜 매칭됐는지를 출력합니다.

finding은 처음 매칭된 하나가 아니라 **모든** 데이터베이스의 평가를 유지하고, 판정은 그중 가장
높은 밴드입니다. 실제 Django 3.2.12 스캔에서는 finding 19건 중 15건을 두 출처가 함께 기술하고,
그중 14건은 둘 중 하나만 평가를 매깁니다. 이 변경 전에는 판정 14건이 패키지 인덱스가 어느
레코드를 먼저 나열했는지에 달려 있었다는 뜻입니다.

assay가 라우팅하지 않는 배포판을 가진 이미지 — CentOS 7(D50)이나 인식하지 못하는
`/etc/os-release` — 도 여전히 읽습니다: 그 안의 모든 OS 패키지를 카탈로그화하고 원인
`coverage`로 미평가 보고합니다. assay가 라우팅은 하지만 데이터베이스에 그 키가 없는
릴리스도 마찬가지입니다 — Fedora provider가 F43부터 F45까지만 가져오므로 Fedora 42가 그렇습니다.
이미지 안에서 그 밖에 평가할 수 있는 것이 전혀 없으면 둘 다 검사한 적 없는 이미지를
깨끗하다고 보고하는 대신 2를 반환합니다("none of the N component(s) could be evaluated;
this result cannot be trusted").

그 아래 내용은 여전히 구현이 아니라 설계 목표입니다.
[`docs/superpowers/specs/2026-07-29-assay-roadmap.ko.md`](superpowers/specs/2026-07-29-assay-roadmap.ko.md)에
전체 설계와 각 결정의 근거가 담겨 있습니다.

## 범위

`assay`는 전체 경로를 한 도구에서 다룹니다 — 패키지 인벤토리 생성, 취약점 데이터베이스 구축,
그리고 둘의 매칭. anchore 생태계에서는 이것이 `syft`, `vunnel` + `grype-db`, `grype`라는 세
개의 별도 프로젝트입니다.

**스캔이 다루지 않는 것.** 깨끗한 결과에 기대기 전에 읽어 주십시오. 각 한계는 의도된 것이며
무엇이 그 결정을 바꿀지와 함께 기록되어 있습니다. 일부는 영향을 받는 스캔이 직접 알립니다(아래
처음 셋). 나머지는 모든 스캔에 해당하며 여기에만 적혀 있습니다.

- **이미지 안의 애플리케이션 패키지**(D70, D160과 D180으로 개정). 이미지 스캔은 운영체제 패키지,
  Bitnami의 `/opt/bitnami` 마커, 그리고 이미지 어디에 있든 npm 패키지, Python 배포본, Go 바이너리를
  검사하고, 설치 기록이 이름 붙이는 Ruby gem, Composer 패키지, NuGet 패키지도, Java 아카이브나 풀려 있는 애플리케이션의 `pom.properties`가 이름 붙이는 Maven 패키지도 검사합니다(D187, D193).
  `pom.properties`가 없는 Java 아카이브는 읽되 평가하지 않은 것으로 세고 `unidentifiedArchives[]`에
  이름을 밝힙니다(D196). Rust crate는 읽지 않으며, 보고서의 `inventoryScope.applicationScope[]`가 어느 것인지 말하고 stderr
  노트와 SARIF 결과가 그것을 반복합니다. 나머지는 애플리케이션의 lockfile, 디렉터리, 바이너리, 또는
  이미지의 SBOM을 스캔하십시오. `dir:` 스캔은 반대로 갑니다 — `node_modules`를 잘라냅니다(D26). 체크아웃의
  설치 트리는 선언된 의존성이 아니기 때문이고, 이미지에는 선호할 lockfile이 없으므로 프로브는 설치된 것을
  읽습니다. [기록](deferred-decisions.ko.md#컨테이너-이미지-안의-애플리케이션-패키지).
- **업스트림이 게시를 멈춘 릴리스**(D110). Debian 11은 2026-08-19부터 동결되어 있습니다 — 키가 동결될
  때 provider의 가장 오래된 아카이브가 가진 날짜이고, seed는 2026-08-30에 빌드됐으므로 Debian 자신의
  아카이브는 많아야 열하루 더 새것이었으며, 오늘 동결되는 키는 자기 아카이브의 날짜로 찍힙니다(D113
  revised). 마지막 권고는 버리지 않고 유지하며, 그 위의 finding에는 표시가 붙고, 새 CVE는 업스트림이
  여전히 게시할 때만 들어오며, 그 데이터 뒤에 Debian LTS가 낸 bullseye DLA(2026-08-31까지)와 그 뒤
  Freexian ELTS의 모든 수정은 데이터베이스에 없습니다. 표, SARIF, `--explain`이 날짜 옆에 그렇게
  말하고, JSON은 날짜를 `frozenSince`로 싣습니다.
- **벤더 계보.** Ubuntu Pro(ESM/FIPS)와 Oracle Ksplice/FIPS 빌드는 메인라인 데이터로 판정하지 않고
  평가되지 않음으로 보고합니다(D53, D79, D142). EUS/AUS/TUS/E4S의 RHEL 호스트는 메인라인 errata로
  검사하며, 측정한 경우의 대부분에서 과경보하고 약 1.3%에서 미경보합니다. stderr 안내가 그렇다고
  말합니다(D47). ELS 호스트의 no-fix 진술은 읽고 ELS 전용 fixed 빌드는 읽지 않으므로, 그 호스트는 그
  CVE에 대해 깨끗하다고 보고됩니다(D47 2026-11-06 개정. 측정은 deferred-decisions 항목에).
- **KISA 한국어 공지는 배포 데이터베이스에 없습니다**(D29). KISA의 이용 조건은 그 데이터로 스캔하는
  것은 허용하되 재배포는 허용하지 않으므로, `assay db build`로 만든 데이터베이스에만 나타나고, 그때도
  finding을 설명할 뿐 새로 만들지 않습니다.
- **CPE 매칭 없음**(D27). 매칭은 패키지 신원(purl 또는 ecosystem, 이름, 버전)으로 합니다. 패키지
  관리자 신원이 없는 소프트웨어는 매칭되지 않으며, NVD는 매칭이 아니라 등급을 보탭니다.
- **실행당 플랫폼 하나, Docker 데몬 소스 없음**(D119). 멀티 플랫폼 이미지는 호스트의 플랫폼이나
  `--platform`이 지정한 것으로 스캔합니다. 로컬 데몬에만 있는 이미지는 `docker save` 후
  `docker-archive:`로 스캔합니다.
- **SBOM의 OS 패키지에는 배포판 릴리스가 필요합니다.** CycloneDX operating-system 컴포넌트,
  `distro=` purl qualifier, Red Hat의 `repository_id` 중 하나면 충분합니다. 하나도 없으면 평가되지
  않음으로 나열됩니다.
- **언어 ecosystem 여덟 개**: Go, npm, PyPI, crates.io, Maven, RubyGems, NuGet, Packagist. SBOM의
  다른 유형의 컴포넌트는 리포트에 지원하지 않는 ecosystem으로 집계됩니다.
- **악성 패키지 보고**(`MAL-*`)는 수집하지 않습니다(D15). 그 부류는 공급망 악성코드 도구를
  쓰십시오.

출발점은 국내 취약점 데이터였습니다 — KISA/KNVD를 일급 provider로 삼는 것. 첫 조사는 성립하지
않는다고 했지만, 틀린 게시판을 잰 결과였습니다. KNVD 자체 공개는 국내 상용 소프트웨어 173건이고,
**보안공지**는 Apache, OpenSSL 같은 소프트웨어의 CVE를 키로 합니다. **그것이 이제 만들어져
있습니다**(슬라이스 ⑤). KISA는 독립 매칭 소스가 아니지만 CVE 기반 보강 조인은 되고, 2026-08-06
라이브 walk가 **공지 2,971건**에서 **서로 다른 CVE 18,524개**를 읽었습니다. 다만 그것은 이동하지
못합니다. KISA의 이용 조건은 그 데이터로 스캔하는 것은 허용하되 재배포는 제한하므로, 보강은
로컬에서 만들어지고 배포 아티팩트에서는 벗겨집니다(D29).

코드가 실제로 좇는 것은 그보다 좁고, 지금까지는 유지되고 있습니다. **자신 있게 틀린 답을 내지
않는 것.** 모든 finding이 그것을 만들어낸 근거를 함께 전달합니다 — 어떤 범위, 어떤 comparer, 어떤
비교 결과였는지. 평가하지 못한 것은 전부 세어서 이름을 밝힙니다. 스캔은 취약점 데이터를 절대
받아오지 않습니다.

설계 목표, 우선순위 순:

1. **설명 가능할 것** — 모든 finding이 매칭되었다는 사실이 아니라 *왜* 매칭되었는지를 말합니다.
2. **오프라인 동작** — 스캔은 취약점 데이터를 절대 받아오지 않고, 이미 디스크에 있는 것을
   스캔할 때는 네트워크 호출이 아예 없습니다. 원격 **대상**만, 그것도 사용자가 원격을 지목했을
   때만 받아옵니다. `assay scan alpine:3.19`는 외부로 나가고
   `assay scan docker-archive:alpine.tar`는 나가지 않습니다.
3. **지루한 출력** — 결정적이고, diff 가능하고, CI 친화적으로.

설정 오류 스캔, 시크릿 스캔, IaC, 쿠버네티스 보안 태세는 **명시적 비목표**입니다. 취약점 매칭과
공유하는 코드가 거의 없습니다.

## 설치

```bash
go install github.com/kun9497/assay/cmd/assay@latest
```

소스에서 빌드:

```bash
git clone https://github.com/kun9497/assay.git
cd assay
make build
```

## 사용법

현재 동작하는 것:

```bash
# 배포된 취약점 데이터베이스 받아오기 — 평상시 경로, 시간이 아니라 초 단위
assay db update

# ...또는 직접 빌드합니다. KISA의 한국어 공지를 얻는 유일한 방법입니다.
# 기본으로 켜져 있고(D37), 배포되는 것에서는 벗겨집니다(D29).
assay db build --seed "$(assay db ref)"

# 데이터베이스에 무엇이 들어 있고 얼마나 최신인지 (모니터에는 --output json)
assay db status

# 레지스트리에서 컨테이너 이미지 스캔
assay scan alpine:3.19

# ...또는 이미 디스크에 있는 것. 둘 다 네트워크를 쓰지 않습니다.
docker save alpine:3.19 -o alpine.tar && assay scan docker-archive:alpine.tar
skopeo copy docker://alpine:3.19 oci:layout && assay scan oci-dir:layout

# SBOM(CycloneDX, 또는 SPDX 2.2/2.3 JSON), Go 바이너리, 소스 트리 스캔
assay scan sbom.cdx.json
assay scan ./bin/app
assay scan ./my-project
```

데이터베이스 쪽에서 네트워크를 건드리는 명령은 `assay db update`, `assay db build`,
`assay db push` 셋뿐입니다 — **스캔 자체는 여전히 네트워크를 전혀 쓰지 않습니다**, 사용자가
지목한 원격 **대상**을 받아오는 것을 빼면요(D14). `assay db build`는 업스트림 provider들로부터
직접 빌드하고, `assay db push`는 그 결과를 배포합니다. 둘 다 이제는 배포자의 명령이지 평상시
경로가 아닙니다 — 누가 어느 쪽이 필요하고 왜인지는 아래 [데이터베이스](#데이터베이스) 절을
보세요.

### 타깃이 될 수 있는 것

```bash
assay scan alpine:3.19                # 레지스트리 참조
assay scan docker-archive:app.tar     # `docker save` 타르볼
assay scan oci-dir:./layout           # OCI 레이아웃 디렉터리
assay scan oci-dir:./layout@2.0       # 그 안의 한 항목, ref 이름 또는 digest로
assay scan sbom.cdx.json              # CycloneDX SBOM
assay scan sbom.spdx.json             # SPDX 2.2/2.3 JSON SBOM
assay scan ./bin/assay                # Go 바이너리
assay scan ./my-project               # 디렉터리: 그 안의 lockfile과 jar
assay scan ./app.jar                  # Java 아카이브(신원은 pom.properties에서)
```

접두사 없는 경로는 **내용으로** 분류합니다. 디렉터리면 디렉터리, `debug/buildinfo`가 읽을 수
있으면 Go 바이너리, 이름이 `.jar`/`.war`이거나 `META-INF/` 항목을 가진 zip 아카이브면 jar,
최상위에 `bomFormat` 키가 있으면 CycloneDX 문서, 최상위에 `spdxVersion` 키가 있으면 SPDX
문서입니다. 무엇도 아닌 파일은 네 가지 파일 종류와 그것을 재정의하는 접두사를 이름 붙인
오류이지 조용한 추측이 아닙니다. 애초에 경로가 아니면 레지스트리
참조입니다.

`file:`, `dir:`, `sbom:`, `jar:` 접두사가 감지를 재정의합니다 — 기존 `docker-archive:`, `oci-dir:`와
나란히 씁니다. 모든 스캔은 타깃을 무엇으로 분류했는지 stderr에 찍으므로, 잘못된 추측은 헷갈리는
파싱 오류에서 유추하는 것이 아니라 출력에 그대로 보입니다.

*Windows의 Git Bash에서는 접두사가 붙은 절대 경로가 변환되지 않습니다.* `dir:/c/project`*는*
`\c\project`*로 전달됩니다. 상대 경로나 네이티브 경로를 쓰세요:* `dir:C:/project`.

### 바이너리와 디렉터리

**바이너리** 스캔은 `debug/buildinfo`를 읽습니다. 메인 모듈, 링커가 실제로 남긴 모든 의존성,
그리고 툴체인 — 툴체인은 `stdlib`이라는 패키지로 매칭되며 Go 취약점 데이터베이스에 159건의
권고가 있습니다.

**디렉터리** 스캔은 찾은 락파일을 모두 읽습니다 — `go.mod`, `package-lock.json`,
`npm-shrinkwrap.json`, `yarn.lock`(v1과 berry), `pnpm-lock.yaml`, `poetry.lock`, `Pipfile.lock`,
`uv.lock`, `Cargo.lock`, `Gemfile.lock`(또는 `gems.locked`), `composer.lock`, `packages.lock.json`(또는
`packages.<project>.lock.json`), 그리고 `requirements.txt`입니다. 표준 라이브러리와, 두 YAML 형식에는
`gopkg.in/yaml.v3`를 쓰고(D103)
`go`·`npm`·`pip`·`uv`·`cargo`를 호출하지 않으므로 오프라인에서 툴체인 없이 동작합니다.

트리에서 찾은 모든 `*.jar`/`*.war`도 함께 읽습니다 — 신원은 `pom.properties` 항목에서 가져오며,
중첩되거나 shade된 아카이브도 포함합니다; `pom.properties`가 없는 jar는 세어서 이름을 밝힐 뿐,
파일명에서 추측하지 않습니다.

하위 디렉터리도 훑으므로 `frontend/package-lock.json`도 찾습니다. `node_modules`, `vendor`,
`.git`은 건너뛰고 여섯 단계까지 읽습니다. 그보다 깊은 곳은 이름만 살피고, 거기 있는 잠금 파일은
읽지 않았다고 밝히며 불완전으로 셉니다. 더 깊은 잠금 파일이 그냥 사라지지 않습니다. `package.json`은
옆의 잠금 파일이나, 그것을 workspace 멤버로 적은 상위 잠금 파일이 해소합니다. `npm-shrinkwrap.json`
옆의 `package-lock.json`은 npm처럼 무시했다고 밝힙니다. **인식했지만 읽지 않은 매니페스트는 이유와 함께
이름을 밝히며**, 쓸 수 없는 줄도 마찬가지입니다. `requirements.txt`는 정확히 한 버전을 고정한
줄만 읽습니다(D38). `Django>=3.2`는 버전이 아니라 제약이며, 범위를 권고의 범위에 맞추면 고정되지
않은 것에 조용히 "취약하지 않음"이라고 답하게 되기 때문입니다. 파싱에 실패한 락파일도 사라지지
않고 그 사실을 말합니다. TOML 락파일 셋은 온전한 TOML로 파싱하므로 올바른 TOML이 아닌 것은 읽지
않으며, 그 생태계가 가질 수 없는 이름이나 놓을 수 없는 출처는 추측하지 않고 셉니다(D200).

`pnpm-lock.yaml`과 yarn berry 락파일은 D103부터 읽습니다(D61 때는 인식하고 이름을 부르며
거부했습니다. 당시 읽으려면 YAML 의존성이 들었을 텐데, D102의 yaml.v3 승격이 그 비용을
없앴습니다). pnpm은 `packages:` 섹션에서만 읽으며, lockfileVersion 5.4/6.0/9.0과 다중 문서
파일 전체를 아우릅니다. berry의 이름은 각 항목의 키가 아니라 `resolution:`에서 가져오는데,
그래야 별칭 붙은 항목이 실제 디스크에 있는 패키지와 맞아떨어집니다. workspace/link 항목은
보여지되 게이트에는 걸리지 않고, git과 malformed 항목은 진짜 불완전성이므로 게이트에
걸립니다. v1 문법도 berry도 아닌 `yarn.lock`은 알 수 없는 방언으로 거부합니다 — v1 파서는
낯선 입력에서 실패하지 않고 성공한 뒤 아무것도 못 찾는데, 이건 이 프로젝트가 어디서나
거부하는 바로 그 혼동입니다. YAML 별칭으로 쓴 `packages:` 맵은 그 별칭이 가리키는 맵으로
읽고, 맵이 아닌 `packages:`는 거부합니다.

로컬 코드는 이름을 빌려 쓴 공개 패키지로 매칭하지 않습니다. 프로젝트 디렉터리를 키로 갖는
npm v2/v3 항목(워크스페이스 멤버, `file:` 대상)과 Composer `path` 저장소에서 온 패키지는
pnpm의 워크스페이스 멤버처럼 보여 주되 집계하지 않습니다. 어떤 항목이 URL로 요청한 npm
의존성은 v1에서 이미 그랬듯 v2/v3에서도 거부합니다 — v2/v3에서 그 사실이 남는 곳은 Node의
해석 규칙으로 찾은 요청 항목의 spec뿐입니다. npm 락파일과 설치된 `package.json`은 npm이
받아들이듯 UTF-8 BOM으로 시작해도 됩니다.

그 공개가 핵심입니다. 읽히지 않은 매니페스트는 패키지를 만들지 않으므로 요약의 "not evaluated"가
셀 대상이 없습니다. 누락을 드러내려고 만든 바로 그 장치에 누락이 보이지 않는 것입니다 (D26).

`go.mod`은 여전히 모듈이 *요구하는* 것을 보고하며, 그것은 빌드가 링크하는 것과 다릅니다.
이 저장소 기준:

| | 패키지 수 |
|---|---|
| 빌드된 바이너리 | **12** — 메인 모듈, 링크된 의존성 10개, `stdlib` |
| `go.mod` | **14** — 어떤 빌드도 링크하지 않는 `gotest.tools/v3` 포함 |
| `go list -m all` | **52** — 모듈 그래프 전체 |

이 차이는 스캔이 스스로 출력에 밝힙니다:

```
$ assay scan dir:.
scanned dir:. as a directory
go.mod names 14 module(s); this is what was requested, not what a build links
  - scan the built binary for that
```

배포되는 것을 알고 싶으면 바이너리를 스캔하세요. 근거는 D23에 기록되어 있습니다.

### 판정

```bash
assay scan alpine:3.19 --fail-on high         # high 이상 finding이면 1
assay scan alpine:3.19 --fail-on-unknown      # 미평가 finding이 있으면 1
assay scan alpine:3.19 --fail-on-incomplete   # 평가하지 못한 것이 있으면 2
assay scan alpine:3.19 --fail-on-incomplete=target  # ...그 원인이 내 데이터일 때만
assay scan ubi8:8.9 --fail-on-unfixable             # 아무도 못 고치는 finding이면 exit 1
assay scan ubi8:8.9 --fail-on-unfixable=wont-fix    # ...그중 영영 안 고쳐질 것만
assay scan alpine:3.19 --output json          # stdout에 JSON 문서 하나
assay scan alpine:3.19 --explain CVE-2025-46394
```

`--fail-on`은 `none`, `low`, `medium`, `high`, `critical`을 받습니다. 밴드는 저장된 CVSS
벡터에서 질의 시점에 뽑으므로, 점수 계산이 틀렸을 때 데이터베이스를 다시 만드는 대신 코드만
고치면 됩니다. CVSS v3.1과 v4.0을 모두 채점합니다. v4는 공식이 아니라 270개짜리 룩업 표와 보간
단계를 거치며, 두 채점기 모두 실제 데이터베이스에 있는 모든 벡터로 검증했습니다.

`--fail-on-incomplete`는 1이 아니라 **2**를 반환하고, `--fail-on`과 함께 걸리면 2가 이깁니다.
신뢰할 수 없는 결과가 결과의 내용보다 앞섭니다. 이 플래그는 패키지를 아예 검사하지 못했을 때
*또는* 검사를 끝내지 못했을 때 발동합니다 — 리포트가 요약 줄과 "Not evaluated"에 항상 표시하는
바로 그 두 카운트이므로, 출력이 보여주지 않은 것 때문에 게이트가 걸리는 일은 없습니다. D109부터는
스캔이 읽지 못한 매니페스트도 함께 집계되지만, "Not evaluated"에 접혀 들어가지 않고 그 자신의
`unread[]` / `not read:` 목록으로 공개됩니다.

플래그 이름은 의미가 같은 한 grype를 따릅니다. grype에서 쓰던 것이 여기서도 같은 뜻이라는
의미입니다. 동작이 다른 부분은 발견하도록 방치하지 않고 문서에 명시합니다:

| | grype | assay |
|---|---|---|
| 최하위 밴드 | `negligible` | `none` |
| 미평가 finding | 순서 안에 접어 넣음 | 순서 밖의 `unknown` — `--fail-on-unknown`으로만 |
| 부분 커버리지 | 게이트 없음 | `--fail-on-incomplete[=any\|target]`, 종료 코드 2 |
| explain | `grype explain` 서브커맨드 | `scan`의 `--explain <id>` 플래그 |
| 심각도 출처 | 항상 CVE alias를 통해 NVD | 저장된 CVSS 벡터와 벤더 심각도 단어 + (활성화 시) NVD |

알아둘 만한 것은 심각도 차이였고, 그것을 메우는 것이 슬라이스 ⑦의 목적이었습니다. 이 저장소의
바이너리로 실측했습니다. assay와 grype는 **같은 finding 세 건**을 찾습니다 — 패키지도, 권고 ID도,
수정 버전도 같습니다. 그런데 grype는 그중 둘을 High와 Medium으로 매기고 assay는 `unknown`이라고
했습니다. 어느 쪽도 틀리지 않았습니다. 세 권고 모두 OSV 데이터에 심각도 항목이 **하나도 없고**,
그러면 `unknown`이 D13과 D17이 요구하는 답이며, grype는 각 권고의 CVE alias를 통해 NVD에 닿아
점수를 찾습니다.

데이터베이스를 만들 때 `NVD_ENABLE=1`을 주면 assay도 이제 같은 둘을 high(7.8)와 medium(5.3)으로
매기고, 한쪽을 다른 쪽으로 **대체하지 않고 둘 다** 보고합니다.

```
severity: high (7.8)   [highest of 2 sources]
  GO     GO-2026-4970    unknown          fixed 1.26.5
  NVD    CVE-2026-39822  high (7.8)       fixed -  https://nvd.nist.gov/vuln/detail/CVE-2026-39822
```

남은 차이는 세 번째 finding이고, 그것은 의도된 것입니다. CVE가 없어 아무것도 조인되지 않으므로
`unknown`으로 남습니다 — 세어지고, 보고되고, `--fail-on-unknown`으로만 게이팅됩니다(D17). NVD는
패키지가 매칭되는지 **여부**는 결코 정하지 않고 CVE가 얼마나 나쁜지만 말합니다(D27). 권고와
매칭된 범위와 수정 버전은 언제나 assay가 실제로 비교한 레코드에서 옵니다.


`--explain`은 권고 자체의 ID뿐 아니라 모든 alias로도 찾습니다. 받은 CVE 번호가 GHSA나 배포판
접두사가 붙은 ID로 기록된 레코드에도 도달합니다.

두 데이터베이스는 흔히 같은 취약점을 서로 다르게 기술합니다. 실제 데이터베이스로 측정한 결과
취약점 그룹 19,715개 중 8,893개(45%)가 레코드를 둘 이상 가지고 있었고, 그중 5,693개는 출처들이
서로 다른 심각도 밴드에 도달했습니다 (D25). 실제로 Django 3.2.12를 스캔하면 취약점
19건이 나오고 그중 15건을 GHSA와 PYSEC가 함께 기술하는데, 그 15건 중 14건은 둘 중 하나만
평가를 매기고 있습니다. finding은 하나만 남기고 나머지를 버리는
대신 모든 소스의 평가를 그대로 유지하며, 게이트는 소스들 중 가장 높은 밴드를 사용합니다 — 한
소스의 `unknown`이 다른 소스가 매긴 `critical`을 희석시키지 않습니다 (D17). 테이블은 finding당
한 행을 유지하되, 소스들의 밴드가 서로 다를 때는 SEVERITY 셀에 `*`를 표시하고 각주로
`--explain <id>`를 가리켜 자세한 내용을 안내합니다. `--output json`은 이긴 하나로 접지 않고
모든 소스를 `ratings` 배열에 담습니다.

D111부터는 `--output json`이 각 생태계 키에 대해 데이터베이스가 낸 finding뿐 아니라
무엇을 할 수 있었는지도 말합니다: `coverage[]` 배열(state `live`, `frozen`,
`not-in-database` 또는 `no-comparer`, provider와 그 데이터의 age, 키가 frozen일 때는
D110 동결 날짜), 인식된 릴리스의 이름을 대거나 인식되지 않았다고 말하는 `distro` 객체,
그리고 이미지 타깃에 한해 — 위의 application-package 한계를 이 문서에 맡기는 대신
직접 명시하는 `inventoryScope` 객체(`osPackages`, `bitnami`, `applicationPackages`)가
그것입니다. `summary.frozenKeys`는 frozen 상태 개수를 세고, `schemaVersion`은 11에서
12로 올라갑니다. 전부 공개일 뿐입니다 — 종료 코드 변경은 없습니다.

### 데이터베이스

권고 데이터는 로컬에 저장되고 스캔과 별개로 갱신됩니다. **스캔은 아무것도 다운로드하지
않습니다.** 데이터베이스가 없거나 스키마가 맞지 않으면 조용히 받아오거나 조용히 빈 결과를
내놓는 대신, 2를 반환하고 `assay db update`를 실행하라고 알려줍니다.

| OS | 위치 |
|---|---|
| Windows | `%LocalAppData%\assay\db\v9\` |
| macOS | `~/Library/Caches/assay/db/v9/` |
| Linux | `~/.cache/assay/db/v9/` |

CI 캐시나 에어갭 환경에서는 `ASSAY_DB_DIR`로 재정의합니다. 경로의 `v9`는 스키마 버전입니다 —
스키마가 바뀌면 제자리에서 마이그레이션하는 대신 새 디렉터리에 다시 빌드합니다.
`ASSAY_DB_DIR`에는 그 성분이 없으므로, 그 경로만 키로 삼은 CI 캐시는 스키마가 바뀐 업그레이드를
넘어 살아남습니다. 그래도 잘못 읽히는 것은 없습니다. 다른 스키마의 데이터베이스를 만난 바이너리는
exit 2로 끝나며 `assay db update`를 실행하라고 알립니다. 다만 그 캐시는 만료될 때까지 매 실행을
실패시킵니다. 대신 `assay db ref`로 키를 만드십시오. 이 명령은 설치된 바이너리가 읽는 스키마의
태그를 출력합니다. 여기에 날짜를 더하면 캐시가 스키마와 야간 배포를 함께 따라갑니다:

```yaml
- name: Name the database cache
  id: assaydb
  shell: bash
  run: |
    echo "ref=$(assay db ref)" >> "$GITHUB_OUTPUT"   # e.g. ghcr.io/kun9497/assay-db:v9
    echo "day=$(date -u +%F)" >> "$GITHUB_OUTPUT"
- uses: actions/cache@v4
  id: dbcache
  with:
    path: ${{ runner.temp }}/assay-db
    key: assay-db-${{ steps.assaydb.outputs.ref }}-${{ steps.assaydb.outputs.day }}
- if: steps.dbcache.outputs.cache-hit != 'true'
  run: assay db update
  env:
    ASSAY_DB_DIR: ${{ runner.temp }}/assay-db
```

스캔 단계에도 같은 `ASSAY_DB_DIR`을 지정하십시오.

Go, npm, PyPI, Alpine으로 빌드하면 **디스크 64 MB에 권고 32,050건**이 담깁니다 — 추정치가
아니라 실제 `db build`를 돌려 측정한 값입니다. 여기까지 오는 데 약 248 MB를 내려받습니다.
OSV는 생태계별로 아카이브 하나씩을 제공할 뿐 서버 측 필터링이 없어서, npm 아카이브의 대부분을
차지하는 악성 패키지 신고는 수집 단계에서 버려지기 때문입니다.

Alpine은 그중 4 MB뿐입니다. OSV가 Alpine을 아카이브 하나로 배포하고 그 안의 레코드가 릴리스를
포함한 생태계 키를 담고 있어서, 한 번 받으면 3.2부터 3.24까지 전부 커버됩니다.

`assay db status`는 provider별로 **업스트림 데이터가 언제 기준인지**를 보고합니다 — 여러분이
언제 내려받았는지가 아닙니다. 3개월 된 스냅샷을 서빙하는 미러가 오늘 아침에 받았다는 이유로
최신처럼 보여서는 안 됩니다.

`db build`는 설정된 평가 출처 — 오늘은 NVD (D27) — 도 권고 provider 바로 뒤에 실행하여 그
CVSS 의견을 같은 데이터베이스에 기록합니다. 스캔 시점에는 아무것도 가져오지 않습니다
(D14). `assay db status`는 하나 이상의 CVE를 평가한 출처를 `databases:`와 같은 모양의
`ratings:` 줄에 나열합니다. `NVD_API_KEY`를 설정하면 NVD 요청 속도 제한이 10배 올라갑니다 —
선택 사항이며 필수가 아닙니다. 키가 없어도 빌드는 NVD를 동기화하되, 더 느릴 뿐입니다.

**배포 (D28).** 데이터베이스는 이제 하루에 한 번 중앙에서 빌드되어 `ghcr.io/kun9497/assay-db`에
OCI 아티팩트로 배포되며, 태그는 스키마 버전입니다 — `assay db ref`가 주어진 바이너리가 읽는
태그를 정확히 출력하므로, 오래된 바이너리는 잘못 해석할 데이터베이스 대신 옛 태그에 대한 깔끔한
"찾을 수 없음"을 받습니다.

- **`assay db update [--from <ref>] [--allow-unsigned]`** — 배포된 아티팩트를 받아옵니다. 평상시
  경로입니다. 시간이 아니라 초 단위이고, CI가 실행해야 할 것도 이것입니다. `--from`은 기본값 대신
  미러나 고정된 다이제스트를 가리킵니다. 아티팩트의 서명은 무엇이든 쓰기 전에 바이너리에 내장된
  키로 검증됩니다(D137): 서명 없는 아티팩트는 미러가 복사해야 할 `.sig` 태그를 내며 거부되고,
  `--allow-unsigned`는 그래도 설치하되 데이터베이스를 미검증으로 기록하며, 서명이 있는데 검증되지
  않으면 플래그와 무관하게 거부됩니다.
- **`assay db build [--seed <ref>]`** — 업스트림 provider들로부터 직접 빌드합니다. 배포자의
  명령이고, `ghcr.io`를 신뢰하는 대신 독립적으로 빌드하고 싶은 사람을 위한 것이기도 합니다.
  Go, npm, PyPI, Alpine, NVD(`NVD_ENABLE=1`)를 전부 도는 전체 패스는 약 **7시간**이 걸립니다
  (측정값, 슬라이스 ⑦ 참고) — `--seed <ref>`는 전체 패스를 반복하는 대신 이전에 배포된
  아티팩트 위에 쌓습니다. **rating**은 가져오지만 **advisory**는 소스에서 매번 다시 빌드하므로,
  업스트림이 나중에 철회하는 advisory는 seed 안에서 영원히 살아남는 대신 여전히 사라질 수
  있습니다. seeding 덕분에 매일 도는 배포(`.github/workflows/db-publish.yml`)가 GitHub
  Actions의 6시간 잡 상한 안에 들어갑니다. 이전 아티팩트에서 seed하고 그 위에 NVD 변경분 3일치를
  쌓을 뿐입니다. 읽을 수 없는 `--seed` 참조는 곧바로 빌드를 실패시킵니다 — 2를 반환하며, 빈
  상태로 조용히 넘어가는 일은 없습니다. 참조가 존재하지 않을 때 이전 스키마의 태그로 넘어가는 것은 그
  참조가 이 바이너리 자신의 스키마 태그일 때, 곧 새 스키마의 첫 빌드일 때뿐입니다(D60). 2026-12-23부터
  존재하지 않는 다른 참조는 모두 빌드를 실패시킵니다. 2026-12-03부터는 내용이 그 빌드가 기록한 다이제스트(D173)와
  다른 seed도 같은 방식으로 거부합니다(`--ratings-only`는 복사본을 대조). 다이제스트가 없는 seed는
  경고와 함께 사용합니다.
- **`assay db push <ref>`** — 로컬 데이터베이스를 OCI 아티팩트로 배포합니다. 성공하면
  `<name>@<digest>`를 출력합니다.

**로컬 전용 보강 (D29).** `db build`에 `KISA_ENABLE=1`을 주면 KISA의 한국어 보안공지도 받아와
CVE로 매칭된 finding에 결합합니다 — 제목, 요약, 링크일 뿐 매칭 소스도 심각도도 아닙니다(D3).
KISA 사이트는 공공누리 표시 없이 모든 권리를 보유하고 있으며, 이는 그 데이터를 재배포하는 것을
제한하지 그것으로 스캔하는 것을 제한하지 않습니다 — 그리고 `db push`는 재배포입니다. 그래서
`db push`는 스테이징된 복사본에서 `enrichment` 버킷을 비운 다음, 그 복사본의 *라이브* 데이터를 새
파일로 복사해 배포할 파일을 만듭니다 — 버킷을 지우면 그 레코드는 해제된 페이지에 그대로 남고,
아티팩트는 파일 전체이기 때문입니다 — 그래서 `db update`는 그것을 결코 전달하지 않습니다.
한국어 텍스트를 원하는 사람은 직접 `db build`를 돌려야 합니다. 라이선스 문제가 풀리면 이를
되돌리는 것은 보강이 어디 사는지를 옮기는 일이 아니라 그 벗겨내기를 지우는 일입니다.

이 중 어느 것도 스캔이 하는 일을 바꾸지 않습니다. **스캔은 여전히 아무것도 받아오지
않습니다**(D14). 데이터베이스 쪽에서 네트워크를 건드리는 명령은 `db update`, `db build`,
`db push` 셋뿐입니다.

**첫 아티팩트 부트스트랩하기.** 매일 도는 워크플로는 이미 존재하는 아티팩트에서 seed하므로,
맨 처음 하나는 사람이 손으로 한 번 만듭니다.

```bash
NVD_ENABLE=1 NVD_SINCE_DAYS=30 assay db build   # 27분, 측정값
assay db status                                 # `ratings: NVD (…)`가 0이 아닌지 확인
assay db push "$(assay db ref)"       # 압축 약 6.8 MB, repo@sha256:… 를 찍음
gh workflow run db-sign.yml -f digest=sha256:…  # D137: db push 가 찍은 digest 에 서명
```

그 뒤로는 예약 워크플로가 스스로 최신으로 유지하고 — push 하는 것에 서명도 합니다. 손으로 push 한
부트스트랩은 아무것도 자동으로 서명하지 않는 유일한 아티팩트입니다: `db-sign.yml` 이 저장소의 키로 게시된
어떤 digest 에든 서명하고, D137 의 후반부(`db update` 와 `db build --seed` 의 검증 호출 지점)가 들어온 뒤에는
그것이 돌기 전까지 새 태그에 대한 첫 pull 이나 seed 빌드가 거부합니다. 손으로 push 한 다른 아티팩트
(`db-backfill.yml` 대신 로컬에서 돌린 backfill 슬라이스, 서명 이전의 D110 복구 seed)도 같습니다: push 한 뒤
그 digest 로 `db-sign.yml` 을 띄우세요.

**태그 위의 서명 없는 digest 는 장애입니다.** D137 후반부부터 `db update` 와 `db build --seed` 는 `.sig`
태그가 없는 아티팩트를 거부합니다. 그래서 실패한 서명 단계(워크플로에서 세 번 재시도)나 손 push 뒤 잊은
`db-sign.yml` 디스패치는 digest 가 서명될 때까지 모든 고객의 `db update` 와 다음 나이틀리의 seed 빌드를
멈춥니다. 빨간 서명 단계나 자기 검사 단계는 결코 겉치레가 아닙니다: 런이 출력한 digest 로 `db-sign.yml` 을
띄우고 태그가 생겼는지 확인하세요(`crane manifest ghcr.io/kun9497/assay-db:sha256-<digest>.sig`). 후반부가
머지되기 전(2026-10-22)에는 아무것도 거부하지 않는 상태로 서명만 하루 돌아서, 어떤 바이너리가 요구하기 전에
첫 서명된 digest 를 게시할 수 있었습니다. D138 부터는 서명 단계가 실패하면 고정 이슈
`ops: db-publish is failing`이 열리고, 고쳐질 때까지 `status.json`이 지금 digest 에 대해
`"signed": false`를 보여줍니다.

**나이틀리가 실제로 도는 시각.** 발행은 `17 5 * * *`(05:17 UTC), 주간 scanner differential 은
`23 20 * * 0`(일요일 20:23 UTC)에 예약되어 있고, 두 cron 모두 시작 시각이 아니라 시작의 하한입니다.
GitHub 은 예약 실행을 큐에 넣었다가 늦게 시작하며, cron 이 정각(minute 0)에 있으면 몇 시간씩
늦습니다. 이전 일정에서 측정하면 2026-10-13 부터 11-02 까지 `0 6 * * *` 의 나이틀리 스무 번이 모두
4.2~7.6시간 뒤(10:12Z~13:38Z)에 시작했고, `0 21 * * 0` 의 주간 실행은 2~3.5시간 늦게(22:57Z~00:30Z)
시작해서, 그 로그를 01:30 UTC 에 읽는 월요일 리뷰 루틴의 여유가 2026-11-02 에는 50분 남짓이었습니다.
둘 다 2026-11-02 에 큐가 가장 긴 minute 0 을 피해 옮기고(QA #18), 여전히 늦는 실행이 예전 자리에
떨어지도록 시(hour)를 앞당겼습니다. `status.json` 의 나이틀리 `builtAt` 과 `lastRun` 은 대략
05:20Z~13:00Z 사이, 주간 실행의 로그는 대략 20:25Z~00:00Z 사이로 예상하십시오. cron 보다 몇 시간 뒤의
`builtAt` 은 스케줄러 탓이지 시계가 밀린 것이 아닙니다. 주간 실행의 로그를 읽는 것(월요일 루틴은 이
저장소 밖에 삽니다)은 주간 cron 보다 적어도 3시간 뒤에 두어야 하고, 나이틀리는 그보다 훨씬 앞에
있습니다.

**첫 패스는 범위를 제한하세요. 전체 피드로 가지 마십시오.** 제한 없는 빌드는 약 7시간이고 재개
지점이 없습니다 — `db build`는 임시 데이터베이스를 만들어 마지막에만 설치하므로, 5시간째의 실패가
5시간을 통째로 버립니다. 넓은 창으로 네 번 그렇게 실패한 뒤 30일 창이 27분 26초에 rating 23,433건으로
성공했습니다.

`NVD_SINCE_DAYS=120`도 보이는 것 같은 절충이 아닙니다. NVD가 재채점·참조 추가로 레코드를 계속
건드려서, 120일치 *수정분*이 37만 2,628건 피드의 대부분을 덮고 창이 없는 것과 비용이 거의 같습니다.

**오래된 등급 백필**(D65)은 창에 *끝*이 생기는 유일한 지점입니다. `NVD_UNTIL_DAYS`가 그 끝을
닫으므로, 전체 피드를 경계가 있는 슬라이스들로 나눠 거꾸로 훑을 수 있습니다. 각 실행은 발행된
아티팩트에서 seed하고 차례로 push합니다 — 아티팩트가 체크포인트이므로, 실패한 슬라이스는 전체
패스가 아니라 슬라이스 하나만 잃습니다.

```bash
# 각 슬라이스: [now-SINCE, now-UNTIL], 120일씩 뒤로 훑습니다.
# --ratings-only(D66)는 시드의 advisory를 그대로 가져오고 NVD 창만 다시 돌리므로,
# 슬라이스 비용은 그 자체의 NVD 시간뿐이고 전체 재빌드가 아닙니다.
NVD_ENABLE=1 NVD_SINCE_DAYS=240 NVD_UNTIL_DAYS=120 assay db build --seed "$(assay db ref)" --ratings-only
assay db push "$(assay db ref)"
NVD_ENABLE=1 NVD_SINCE_DAYS=360 NVD_UNTIL_DAYS=240 assay db build --seed "$(assay db ref)" --ratings-only
assay db push "$(assay db ref)"
# ...db status의 COVERED 범위가 피드의 시작점에 닿을 때까지 반복합니다
```

CI에서는 `gh workflow run db-backfill.yml -f since_days=240 -f until_days=120`가 슬라이스 하나를
실행합니다.

슬라이스는 순서대로 실행하세요. 커버리지는 슬라이스가 이미 커버된 범위에 *닿을* 때만 과거로
확장됩니다 — 순서를 벗어나면 rating은 그대로 들어가지만 주장하는 커버리지는 그 자리에 머뭅니다.
구멍을 건너뛴 주장은 데이터베이스가 조각만 가진 구간을 전부 커버한다고 말하는 셈이기 때문입니다.

좁아진 커버리지는 가정하지 않고 공개합니다. `db status`가 `COVERED` 열에 범위를 출력하므로 30일짜리
데이터베이스가 완전한 것처럼 보일 수 없습니다. push 전에 `ratings:`를 확인하세요 — rating이 0인
아티팩트는 이후 모든 델타 빌드의 seed가 되고, 매일 도는 실행이 빠진 것을 영영 채우지 못합니다.

그 뒤로는 예약된 워크플로가 알아서 최신 상태를 유지합니다.

### DB 빌드 및 배포 보호 장치

seed를 사용하는 일일 NVD 갱신은 마지막 성공 요청의 끝 시점에서 하루를 중첩해 이어받으며,
필요하면 설정된 기간을 늘립니다. 복구 구간이 120일을 넘으면 연결된 API 요청 구간으로 나눕니다.
명시적인 `NVD_UNTIL_DAYS` 백필은 요청한 범위를 유지합니다. 이전 seed는 NVD의 `DataAsOf`를
체크포인트로 사용하며, 시점이 없는 seed는 알 수 없는 기간을 건너뛰는 대신 거부합니다.

레코드가 0건이라는 NVD의 응답은, 그럴 수 없는 곳에서는 창의 내용으로 받아들이지 않습니다(D65 개정
2026-12-23). 실행 전 24시간 안에 끝나는 24시간 이상의 창과, 레코드가 있던 페이지 뒤의 모든
페이지에서는 그 응답을 다시 요청하고, 그래도 비어 있으면 빌드를 실패시킵니다. 그보다 오래전에 닫힌
슬라이스는 첫 요청에서 비어 있을 수 있습니다. NVD는 각 레코드의 현재 `lastModified`로 거르므로,
오래된 기간은 그 레코드들이 다시 수정되면서 비기 때문입니다. 그런 슬라이스는 커버된 것으로 기록하며,
그 덕분에 백필이 피드의 시작점에 닿을 수 있습니다.

`--ratings-only`는 최신 전체 목록을 가져오기 전에 seed의 EPSS·KEV 행을 제거합니다.
해당 annotator를 비활성화한 경우에도 제거하며, NVD rating은 증분으로 유지합니다.

`db push`는 실제 advisory 건수, provider·생태계 목록, 출처별 rating 건수를 비교합니다.
기존 advisory provider·릴리스 누락, 빈 DB로 교체, 전체 또는 생태계별 advisory의 20% 초과 감소는
`--force`가 필요합니다. 작은 삭제는 허용합니다. EPSS·KEV 최신 목록은 5%까지만 줄 수 있고
(`store.CountFell`, 2026-12-14 D190 개정) 0이 될 수는 없습니다. rating 출처 누락은 거부하고, 빌드가
기록한 철회로 설명되지 않는 NVD rating 감소도 거부합니다(D136). 건수 정보가 없는 이전 artifact는 내려받아 비교합니다.
레지스트리 조회 오류도 `--force`로 명시적으로 재정의하지 않으면 배포를 중단하며, 그렇게 강제한 push는
아무것도 비교하지 않았다고 말합니다. 2026-12-17부터 게시된 매니페스트의 주석이 읽히지 않는 것은 그런
오류가 아닙니다. 게시된 레이어에서 푼 기준과 비교하고, 거부(또는 강제한 push의 경고)는 처음 실패한 검사
하나가 아니라 실패한 검사를 모두 이름 댑니다.
2026-12-23부터 각 검사는 찾은 손실을 모두 이름 댑니다(전체 건수, 누락된 provider와 생태계 각각,
줄어든 키 각각).
이 건수 검사는 큰 누락을 감지하며, 모든 의미상의 회귀를 보장하지는 않습니다.
2026-12-03부터 세 가지 손실도 `--force`가 필요합니다: 같은 태그가 가진 아티팩트보다 먼저 빌드된
후보(같은 빌드의 재발행은 더 오래된 것이 아니며, 새 스키마 태그로의 첫 push는 이전 스키마의 빌드와
순서를 비교하지 않습니다), 같은 출처에서 기록된 rating 창의 종료일이 발행본보다 이른 경우
(`dev.assay.ratings-until`), 그리고 발행된 지원 종료 카탈로그에 행이 있던 릴리스의 누락
(`dev.assay.eol-releases`)입니다. 두 annotation 이전에 발행된 태그는 레이어에서 풀어 비교하고,
종료일이 기록되지 않은 창은 비교하지 않습니다. 또한 `db push`는 패키징하는 스냅샷을 빌드가 기록한
다이제스트(D173)와 대조하고, `db update`도 설치 전에 내려받은 파일을 같은 방식으로 대조합니다. 이
거부는 `--force`로 풀리지 않으며, 다이제스트 기록 이전에 빌드된 DB는 경고와 함께 통과합니다.
2026-12-23부터 모든 push는 데이터베이스의 advisory가 언제 빌드됐는지 밝히며
(`dev.assay.advisories-built-at`), advisory가 발행된 artifact의 것보다 이른 후보는 `--force`가
필요합니다. `--ratings-only` 빌드는 seed의 advisory를 자기 빌드 시각 아래 담으므로, 빌드 시각
검사만으로는 오래된 advisory가 새 advisory를 대체할 수 있었습니다. 이 annotation 이전에 발행된
태그와는 이것으로 비교하지 않습니다.
nightly 워크플로는 boolean `force` 입력으로 dispatch 했을 때만 `--force`를 넘깁니다(2026-11-05,
D157이 실제 Canonical 일괄 변경을 두 밤 거부한 뒤). schedule 실행은 절대 넘기지 않으며, D114 회귀
게이트는 어느 쪽이든 돕니다.
2026-12-23부터 `db-publish.yml`, `db-backfill.yml`, `db-sign.yml`은 `main`이 아닌 ref에서 dispatch
하면 첫 단계에서 멈추며, 그런 실행은 `status.json`에 아무것도 쓰지 않고 이슈도 열지 않습니다(D138
개정).

`EPSS_ENABLE=0`이나 `KEV_ENABLE=0`으로 실행한 빌드는 그 출처의 키를 아예 갖지 않습니다 —
해당 행을 쓰는 것은 오직 그 annotator뿐이고, seed 복사본도 `--ratings-only`도 그 행을
보존하지 않기 때문입니다 — 그래서 `db push`는 그 값을 갖고 있던 기준선과 비교해 그 아티팩트를
거부합니다. 이는 `--ratings-only`에 국한되지 않으며, 어떤 빌드든 마찬가지입니다. annotator가
돌았지만 아무것도 평가하지 못한 경우는 건수가 0인 채로 항목이 남는데, 2026-12-14의 D190 개정부터는
이것도 거부합니다. `db push`는 EPSS나 KEV 건수가 게시본보다 5% 넘게 줄어든 후보를
거부하고(`store.CountFell`), 0으로 떨어진 것은 언제나 그런 감소입니다. 그전에는 건수 0인 항목이
허용됐습니다. 두 출처 모두 기본값이 켜짐이므로 nightly는 영향을 받지 않습니다.
`--force`가 명시적인 탈출구이며, 빌드는 이 문제로 더 일찍 실패할 수 없습니다. push 대상
자체를 받지 않으므로 자신이 무엇과 비교될지 알 도리가 없기 때문입니다.

Ubuntu tracker clone·fetch는 일시적 네트워크 오류를 최대 네 번 시도하며, 대기 간격은 1·3·10초,
시도별 제한 시간은 10분입니다. 실패한 clone은 전용 임시 디렉터리에서 정리합니다.
두 DB 워크플로는 `queue: max`를 사용해 새 대기 작업이 이전 대기 작업을 대체하지 않게 합니다.
큐가 가득 찬 경우나 job 제한 시간을 넘긴 경우에는 여전히 실패할 수 있습니다.

**빌드하면서 묻는 두 번째 출처 (2026-12-28).** `db build`는 Fedora 수정마다 그 epoch를 Koji에, 일부 Arch 수정의
epoch를 Arch Linux Archive에 견줍니다(D75, D97). 둘 다 기본으로 켜져 있고 `FEDORA_KOJI_ENABLE=0`과
`ARCH_ARCHIVE_ENABLE=0`이 끕니다. 나가는 연결을 허용 목록으로 제한하는 빌드 환경에는
`https://koji.fedoraproject.org`와 `https://archive.archlinux.org`가 필요합니다. 어느 쪽도 빌드를
실패시키지 못합니다. 실패한 요청은 그 요청이 이름 댄 빌드만 잃고, 연달아 다섯 번 실패하거나 10분이 지나면 더 묻지 않으며, 로그가 답을 받지 못한
수를 말합니다. 스캔은 어느 쪽에도 묻지 않습니다.

**secdb 보충분을 지키는 기준 (2026-12-28).** `db build`는 읽히지 않는 버전 아래의 수정이 10개 이상이면서 5%를 넘는
Alpine secdb 파일을 거부합니다. `db push`는 secdb가 seed에 준 수정을 한 릴리스 아래에서 두 패키지 이상에 걸쳐 5% 넘게 잃은
후보를 거부하며, OSV가 넘겨받은 것과 secdb의 파일이 거두어들였다고 보여 주는 것은 세지 않습니다(D190). 더 작은 손실은 빌드 로그의
한 줄입니다.

### 발행된 데이터가 이전 빌드에서 붙들려 있을 때

`PHOTON_HOLD_MISSING=1`은 provider의 피드 전체가 `404 Not Found`로 답하는 동안 `--seed`가 있는 빌드를
계속하게 합니다(D110). 기본은 꺼져 있고 `db-publish.yml`에서만 켭니다. 그 밖의 것, 곧 5xx, 410, 잘린 본문, 파싱되지 않는
파일, 다른 파일은 답하는데 하나만 없는 경우는 여전히 빌드를 실패시킵니다. 키를 선언하고 그 아래 advisory가 없는 seed도 실패시킵니다.

키를 붙들고 있는 동안 그 스캔은 돌지만, 그 뒤로 벤더가 낸 것을 놓칩니다. 이것은 네 곳에서 보입니다. 스캔의 `frozenSince`, `db
status`, `status.json`의 `published.held`, 그리고 고정 이슈 `ops: published data is held from
an earlier build`입니다. 이 이슈는 `ops: db-publish is failing`과 별개이며, 발행이 성공해도 닫히지 않습니다. 발행된
데이터베이스가 붙든 것이 없어질 때, 곧 피드가 돌아온 밤에 닫힙니다. 그때 키는 다시 live가 되고 되돌릴 것은 없습니다.

단계는 가장 오래된 붙든 데이터의 나이이며, 처음 붙든 밤이 아니라 데이터가 마지막으로 최신이던 날짜부터 셉니다.

| 나이 | 일어나는 일 | 할 일 |
|---|---|---|
| 7일 | 저장소 소유자를 멘션하고 할당합니다. | Build 로그에서 실패한 주소를 읽습니다. 피드가 옮겨 갔는지, 멈췄는지, 철회됐는지 업스트림에서 알아내 이슈에 답을 적습니다. |
| 14일 | 댓글이 대체 출처를 요청합니다. | 붙들기를 계속하면서 하나를 검증합니다. 그 advisory, 수정 버전, epoch를 붙든 데이터, 그리고 각 릴리스의 실제 이미지와 비교합니다. 그 비교를 이슈에 기록하고 검토할 때까지 그것으로 발행하지 않습니다. Photon의 `photon_oval_definitions/`는 검증되지 않았습니다. |
| 30일 | 댓글이 지원을 다시 판정하도록 요청합니다. | 검증한 대체 출처를 채택하거나, 이유와 새 날짜를 적고 붙들기를 유지하거나, 지원 종료를 알리고 검토를 거친 변경으로 키를 퇴역시킵니다. |

출처를 자동으로 바꾸거나 키를 자동으로 퇴역시키는 일은 없습니다. 가장 오래된 것보다 젊은 키는 나이와 함께 나열되며, 이슈가 이미 지난 단계를 그 키에
대해 다시 알리지 않습니다. 무엇을 붙들고 있는지 말하지 않는 아티팩트는 이슈를 그대로 둡니다.

### 종료 코드

| 코드 | 의미 |
|-----:|---------|
| `0` | 스캔 완료, 게이트에 걸린 것 없음 |
| `1` | 스캔 완료, `--fail-on` 이상의 finding, `--fail-on-unknown` 사용 시 미평가 finding, 또는 `--fail-on-unfixable`, `--fail-on-kev`, `--fail-on-epss`, `--fail-on-eol`에 걸림 |
| `2` | 스캔을 완료할 수 없었거나, 결과를 신뢰할 수 없음 — `--fail-on-incomplete`, `--db-max-age`, `--db-max-rating-age` 포함 |

둘 이상이 해당되면 **높은 쪽이 이깁니다**: `2` > `1` > `0`. 신뢰할 수 없는 결과가 결과의 내용보다
우선합니다.

CI에서는 "뭔가 찾았다"와 "돌지 못했다"를 구분하는 것이 중요합니다 — 고장 난 스캐너가 깨끗한
빌드처럼 보여서는 안 됩니다. `assay`가 평가할 수 없는 패키지는 건너뛴 개수로 보고되며, 클린 판정에
조용히 섞이지 않습니다.

D112부터는 타깃이 상한 안에 머무르지 못했을 때도 같은 exit 2가 적용됩니다: 이미지 레이어
파일을 512 MiB 넘게 읽거나, 스캔 전체에서 2 GiB 넘게 읽거나, `--timeout <duration>`을
설정했을 때 데드라인에서도 레이어 walk가 아직 돌고 있는 경우입니다. 각각은 무엇이
걸렸는지(경로, 한도, 또는 플래그)를 stderr에 이름으로 남기는데, 잘린 패키지 데이터베이스를
더 작지만 완전한 인벤토리처럼 보고하는 것이야말로 이 종료 코드가 잡으려는 바로 그 신뢰할
수 없는 결과이기 때문입니다.

D113부터는 `--db-max-age`(D59)에 범위가 생깁니다: 가장 오래된 `DataAsOf`를 보는 검사는
데이터베이스의 모든 provider가 아니라 스캔된 인벤토리가 실제로 가진 ecosystem 키를
선언하는 provider만 봅니다. 그리고 `Provenance.Frozen`이 이름을 댄 키는 provider의
마지막 실행만큼 신선한 것이 아니라 그 동결 시점만큼 오래된 것으로 칩니다. 별도의
`--db-max-rating-age <duration>`이 요청 시 NVD/EPSS/KEV의 노후를 게이트합니다 —
D59는 의도적으로 등급을 `--db-max-age`에서 뺐으므로, 첫 번째 플래그를 넓히는 대신
자신만의 범위를 가진 두 번째 플래그가 그것을 대신 답합니다. 두 플래그 모두 기본값이
없습니다.

## 아키텍처

파이프라인은 다섯 개의 인터페이스입니다. 각각 독립적으로 테스트 가능하며, 새 생태계를 지원한다는
것은 `Cataloger` 하나와 `Comparer` 하나를 쓰는 것을 뜻합니다. 나머지는 바뀌지 않습니다.

**굵은 것이 구현된 것이고, 나머지는 설계 목표입니다.**

| 인터페이스 | 책임 | 구현체 |
|---|---|---|
| `Source` | 타깃을 열어 파일 접근 제공, 레이어 출처를 담음 | **레지스트리**, **`docker save` tarball**, **OCI layout**, **dir**, **binary** |
| `Cataloger` | 파일 → `[]Package` | **apk**, **os-release**, **cyclonedx**, **spdx**, **dpkg**, **rpmdb**, **pacman**, **bitnami**, **go-mod**, **go-binary**, **npm**, **yarn**, **pypi 락파일들**, **cargo**, **gem**, **composer**, **nuget 락파일**, **jar** |
| `Store` | 권고 조회 | **bbolt** |
| `Comparer` | 한 생태계 안에서 `Compare(a, b string) (int, error)` | **semver**, **PEP 440**, **apk**, **deb**, **rpm**, **pacman**, **gem**, **composer**, **nuget**, **maven**, **bitnami** |
| `Provider` | 업스트림 피드 → `[]Advisory` | **OSV**, **Red Hat CSAF VEX**, **SUSE CSAF VEX**, **Amazon ALAS**, **Oracle OVAL**, **Fedora Bodhi**, **Photon**, **Arch**, **Azure Linux OVAL** |

`Provider` 옆에는 두 인터페이스가 더 있습니다. `Provider` 안에 넣지 않은 이유는 이 둘이 finding에
붙이는 것이 `Advisory`가 아니기 때문입니다. `Annotator`는 assay가 이미 매칭한 CVE의 점수를 매기고
(**NVD**, D27), `Enricher`는 그것을 산문으로 설명합니다(**KISA**, D29). 어느 쪽도 패키지가
매칭되는지 여부를 정하지 못합니다. 둘 다 `Provider`가 이미 만들어낸 판정에 덧붙을 뿐입니다.

데이터베이스는 스캔과 직교합니다. `Provider`가 `assay db build`를 통해 채우고, `assay db
update`는 배포된 결과를 받아오며(D28), 스캔은 읽기만 하며, 오래되었거나 없는 데이터베이스를
뒤에서 고쳐주지 않습니다. 오프라인 동작이 플래그가 아니라
기본값인 이유가 이것입니다 — 권고 데이터를 조용히 받아오는 스캐너는 결과를 재현할 수도 감사할
수도 없습니다.

권고는 **OSV 형태**로 저장됩니다 — `affected[].ranges[]`가 `introduced` / `fixed` 이벤트를
담습니다. OSV가 주 provider이며 거의 그대로 통과하고, 다른 소스는 같은 형태로 정규화됩니다. 검증된
정규화 대상을 재사용하는 편이 새로 만드는 것보다 낫고, **스키마를 우리가 소유한다는 점이 애초에
KISA 데이터를 넣을 수 있게 합니다.**

레코드는 **무손실로** 저장하고 파생값은 조회 시점에 계산합니다 — 심각도 밴드는 빌드 시점에 박아
넣는 대신 저장된 CVSS 벡터에서 뽑습니다. 아직 필요 없는 필드도 저장합니다. 나중에 하나 추가하려면
데이터베이스를 다시 빌드해야 하기 때문입니다.

수집 단계에서 버리는 것이 둘 있습니다. **철회된 권고(withdrawn)** — 철회된 권고가 계속 finding을
만들어내면 그냥 오탐이기 때문입니다. 그리고 **악성 패키지 신고(`MAL-*`)** — 덜 중요해서가 아니라
성격이 다른 finding 클래스이기 때문입니다. 심각도가 없고, 수정 버전을 지목하지 않으며, 심각도
밴드가 아니라 "지금 제거하고 침해를 가정하라"를 요구합니다. 원본 데이터의 약 80%를 차지하기도
합니다. 제대로 지원하려면 무엇이 필요한지는
[`docs/deferred-decisions.ko.md`](deferred-decisions.ko.md)에 있습니다.

**전체 권고의 절반가량에는 심각도가 아예 없습니다.** 이것을 "low"로 떨어뜨리면 데이터의 공백이
빌드 통과로 바뀌는데, 종료 코드 체계가 막으려는 것이 정확히 그 실패입니다. 그래서 `unknown`은
`low < medium < high < critical` 순서의 맨 아래가 아니라 **그 바깥에 있는 독립 밴드**입니다:

- unknown finding은 **항상 보고됩니다.** 임계값은 무엇이 빌드를 실패시킬지를 정할 뿐, 무엇이
  출력에 나타날지는 정하지 않습니다. unknown 개수는 항상 요약에 포함됩니다.
- unknown은 `--fail-on <band>` 만으로는 **트립하지 않습니다.** 전체 권고의 절반이 미평가인
  상황에서 그렇게 하면 모든 스캔이 실패합니다.
- `--fail-on-unknown`이 이를 **명시적으로** 게이팅합니다. 위 두 규칙만으로는 평가되지 않은
  critical 취약점이 여전히 0으로 통과하기 때문입니다 — 출력에는 찍히지만, 통과입니다.

### 나중에 틀리기 쉬운 세 가지

- **배포판 패키지는 생태계 키에 릴리스를 포함합니다** — `Alpine`이 아니라 `Alpine:v3.19`.
  수정 버전이 릴리스마다 다르므로 릴리스가 조회 키의 일부입니다.
- **배포판은 패키지가 아니라 타깃에 속합니다.** *이미지*가 Alpine 3.19인 것이지 그 안의 패키지가
  그런 게 아닙니다. `Target.Distro`는 `/etc/os-release`에서 한 번 읽어 내부의 모든 OS 패키지에
  적용됩니다.
- **패키지는 자신의 소스 패키지를 담습니다.** 배포판 권고는 *소스* 패키지 기준으로 작성되지만
  설치된 것은 *바이너리* 패키지입니다 — 소스 `openssl`에 대한 권고는 `libssl1.1`을 조회해서는
  절대 찾을 수 없습니다. 이걸 놓치면 **미탐**이 발생하는데, 미탐은 조용합니다. 그 조회를 위해
  `Package.Source`가 존재합니다. 이는 Debian과 RHEL뿐 아니라 **Alpine에도 적용됩니다** — Alpine의
  OSV 레코드는 purl에 `?arch=source`를 담고 있습니다.

### 왜 버전 비교를 생태계별로 하는가

버전 비교는 보편적이지 않습니다 — Debian의 epoch, RPM의 release 순서, semver의 pre-release
우선순위, Maven의 정렬 규칙이 서로 어긋납니다. 단일 `compareVersions` 함수는 이 설계가 피하려는
바로 그 버그 공장이며, `Comparer`가 생태계별인 이유입니다.

`Comparer`가 순서만이 아니라 에러도 반환하는 이유는, 실제 시스템의 버전 문자열이 때때로 형식이
깨져 있고 **파싱 불가능한 버전을 "취약하지 않음"으로 처리하면 그것이 미탐이기 때문입니다.**

## 로드맵

아키텍처 계층이 아니라 **동작하는 경로**를 따라 잘랐습니다 — 계층 하나만으로는 실행할 수 없고,
실행할 수 없는 설계는 검증할 수 없습니다.

**① 매칭 코어** ✅ — CycloneDX SBOM → OSV 기반 store → matcher → table 출력. Go, npm, PyPI 대상.
핵심 타입과 인터페이스가 여기서 확정됩니다.

- [x] 핵심 타입, `Store` / `Comparer` / `Provider` 인터페이스
- [x] OSV provider와 로컬 bbolt store
- [x] `assay db update`, `assay db status`
- [x] CycloneDX SBOM 수용
- [x] 생태계별 버전 비교와 범위 매칭
- [x] table 출력

**②a distro 매칭** ✅ — SBOM에서 Alpine 패키지 매칭: 릴리스 포함 생태계 키, 소스 패키지
간접 참조, apk 버전 정렬.

- [x] apk `Comparer` — apk-tools 자체 테스트 벡터 738건으로 검증
- [x] `Target.Distro`와 `Alpine:vX.Y` 생태계 키
- [x] `Package.Source` 간접 매칭
- [x] Alpine 권고 수집

**②b 컨테이너** ✅ — 레지스트리 pull, 레이어 추출, whiteout, `/etc/os-release`,
`/lib/apk/db/installed`.

- [x] 레지스트리·`docker save` tarball·OCI layout에서 이미지 읽기
- [x] whiteout과 심볼릭 링크를 처리하는 레이어 순회
- [x] `/etc/os-release`와 `/lib/apk/db/installed` 카탈로거

Docker 데몬은 의도적으로 소스에서 제외했습니다. import하면 링크되는 의존성이 모듈 9개에서
27개로 늘어나고, 로컬에 이미 있는 이미지는 `docker save`로 `assay`에 넘길 수 있습니다.

**③ 파일시스템과 바이너리 타깃** ✅ — ②에도 ④에도 의존하지 않으므로 어디든 끼워 넣을 수 있습니다.

- [x] `debug/buildinfo`를 통한 Go 바이너리 스캔, 툴체인을 `stdlib`으로 포함
- [x] 디렉터리 스캔 (Go 모듈, `go.mod`만 — 툴체인도 네트워크도 쓰지 않음)

**⑥ 디렉터리 스캔이 읽지 않는 것** ✅ — D26이 측정한 공백입니다. `go.mod`과
`package-lock.json`이 함께 있는 디렉터리가 Go 패키지만 보고하고 `0 not evaluated`라고 말한 뒤
0을 반환하는 동안 finding 24건이 언급조차 되지 않았습니다.

- [x] `package-lock.json`과 `poetry.lock` cataloger, 제한된 하위 탐색 위에서
- [x] 인식했지만 읽지 않은 매니페스트를 이름과 이유와 함께 밝히기 (D26)
- [x] `yarn.lock`(v1)·`Pipfile.lock`·`npm-shrinkwrap.json` cataloger (D61). yarn의 별칭
      항목은 로컬 이름이 아니라 실제 설치된 패키지로 해석됩니다
- [x] `pnpm-lock.yaml`과 yarn berry는 인식하고 이름을 부르고 2를 냅니다 (D61)
- [x] pnpm과 yarn berry를 읽습니다 (D103) — pnpm 5.4/6.0/9.0을 `packages:`에서만, berry
      이름은 `resolution:`에서; local 항목은 보여지되 target 게이트 대상은 아니고, git/malformed는
      게이트 대상입니다; 규칙은 실제 항목 약 11,000개에 대고 기계 검증했고 뮤테이션 8/8이 red입니다
- [x] `Cargo.lock`과 OSV crates.io 아카이브 (D62) — 레코드 2,725건, 그중 62%가 등급을 담고
      있으며, 키(`crates.io`)가 purl 타입(`cargo`)과 다른 첫 생태계
- [x] `uv.lock` (D63). TOML 리더가 필요하다던 D61의 주장을 정정합니다 — uv 자신의 락파일에서
      패키지 77개 중 77개, `Cargo.lock`과 스캐너를 공유해 둘이 어긋날 수 없습니다
- [x] Maven, RubyGems, NuGet, Packagist를 OSV에서 (D68) — 정본 소스 comparer 네 개, Drupal
      contrib 폴드, 그리고 끝에서 끝까지 동작하는 SBOM 스캔; lockfile cataloger는 다음
      슬라이스
- [x] `Gemfile.lock`, `composer.lock`, `packages.lock.json` cataloger (D69) — 이제 checkout도
      SBOM이 매칭되는 모든 곳에서 매칭됩니다; Maven은 락파일이 없고, 그 경로는 jar 스캔입니다;
      2026-12-23부터 `gems.locked`와 `packages.<project>.lock.json`도 읽습니다
- [x] jar와 fat-jar 스캔 (D70) — 아카이브 안의 모든 `pom.properties`, 깊이 3까지 중첩
      탐색; 합성 Spring Boot jar 안에서 log4shell을 끝에서 끝까지 찾아냄; 파일명 추측은
      거부
- [x] Rocky Linux를 OSV에서 (D71) — Rocky Linux:8/9/10로 키를 잡고, 네이티브 CVSS 84%,
      module 빌드는 버려서 셈; RPM계 다섯 결정을 기록; OSV.dev 사본에서 두 자리 epoch의 한
      자리를 잃은 수정은 AlmaLinux가 밝히는 epoch를 받음(2026-12-24 개정)
- [x] AlmaLinux를 OSV에서 (D72) — AlmaLinux:8/9/10으로 키를 잡고, CVSS는 어디에도 0%라서
      요약문의 심각도 단어("Important: openssh security update")를 무손실로 저장하고
      밴드화합니다; CVE는 오직 `related`에만 있어 배포판이 직접 쓴 레코드로 범위를 좁혀
      읽습니다; ALBA/ALEA 버그 수정·개선 errata는 수집 시점에 버리고, 취약점을 담는 것은
      ALSA뿐입니다
- [x] Amazon Linux 2/2023을 자기 updateinfo 저장소에서 (D73) — Red Hat 이후 첫 non-OSV
      advisory provider; Medium/대소문자 표기 차이를 측정해 매핑; extras는 못 가져왔다고
      공개
- [x] Oracle Linux 5-10을 ELSA OVAL에서 (D74) — 첫 OVAL criteria-tree 파서; UEK의
      definition을 가로지르는 모호성은 버려서 셈; v2뿐인 definition은 NVD 조인으로 떨어짐;
      ksplice/FIPS 계보는 D79부터 필터링됨
- [x] Fedora 현재 릴리스를 Bodhi에서 (D75) — 산문에서 뽑아내지 못한 CVE는 세어서 표시(2026-08-19
      측정 당시 커버리지 81.7%), EOL 동결을 공개, unspecified 심각도는 Unknown으로 남음;
      빌드 가능한 RPM 계열이 닫힘; Bodhi가 epoch 0을 주는 수정은 그 패키지의 다른 업데이트가
      밝히는 epoch를 받음(2026-12-24 개정)
- [x] ndb rpmdb 백엔드(D76) — openSUSE와 SLES 자신만의 패키지 데이터베이스 컨테이너 포맷으로,
      BerkeleyDB와 SQLite(D44)에 이은 세 번째; 카탈로징만 하며 SUSE advisory 피드는 아직 없음,
      실제 SLES/BCI 이미지로 검증(패키지 138개, skip 0건)
- [x] SLES와 openSUSE Leap을 SUSE CSAF VEX에서 (D77) — advisory 40,221건, RHEL 이후 처음
      나온 fix 상태, 바이트 단위 키 일치를 고정; RPM 계열이 닫힘
- [x] AL2 extras topic을 열거해 가져옴 (D78) — advisory 1,414건으로 AL2가 발행한 전체의
      29.4%(docker, ecs, livepatch, firefox); topic 0개짜리 카탈로그는 모양 변화로 보고
      거부; AL2023 NVIDIA/livepatch는 여전히 공개 상태로 남음
- [x] Ksplice/FIPS 계보 필터 (D79) — 계보 fixed 버전 12,174건을 수집 시점에 떨어뜨리고,
      설치된 계보 패키지는 평가되지 않음으로 보고; UEK 모호성 가드가 버리던 것의 24.4%를
      필터가 되찾음, openssl은 전부
- [x] MODULARITYLABEL 매칭 (D80) — module stream이 끝에서 끝까지 일급 대접을 받음: Red
      Hat module 항목 487,796건을 스트림과 함께 보존, 스트림별 wont-fix, 꼬리를 자른
      비교로 스트림 동등성 매칭; ubi8/nodejs-18은 셋 중 설치된 스트림에만 정확히 매칭됨
- [x] Oracle module stream (D81) — gate가 걸린 fix 17,930건을 Oracle 철자 stream 87개에
      걸쳐 저장, 모호성이 예측 그대로 32,621건→22,939건으로 떨어짐; gate 없는 module EVR
      150개는 계속 시끄러움
- [x] Rocky/Alma module stream을 summary 산문에서 (D82) — 항목 21,540건이 하나-토큰
      규칙 아래 stream을 얻음; 풀리지 않는 레코드 15+96건은 stream 없이 계속 시끄러움;
      MODULARITYLABEL 삼부작이 닫힘
- [x] SBOM의 rpm과 deb purl (D83) — 이미지 경로가 쓰는 것과 같은 Distro.Ecosystem()으로
      키를 잡고, epoch는 자신의 qualifier에서 복원; rockylinux:9는 SBOM과 이미지가
      finding 169건으로 일치하고, 최신 syft SBOM은 더 이상
      --fail-on-incomplete=target에 걸리지 않음; QA 2026-11-02 부터는 `upstream` qualifier 의
      source 버전도 유지(deb 의 `@` 뒤 절반, rpm 의 SRPM version-release)하므로 SBOM 의
      바이너리도 이미지의 것처럼 source 버전으로 판정
- [x] SPDX 2.2/2.3 JSON (D84) — 공유 purl core가 syft와 Red Hat 벤더 SBOM을 똑같이
      읽음(repository_id, rpmmod, arch=src); rocky9는 SPDX와 CycloneDX가 동일하게
      스캔되고, Red Hat 자신의 ubi9-micro SBOM은 20/20으로 키가 잡힘
- [x] Ubuntu fix state를 Canonical의 CVE tracker에서 (D85) — OSV 변환 시점에 D52
      이음매에 찍음; ubuntu:22.04에서 grype와 정확히 일치(같은 wont-fix 쌍 15개), 그리고
      빌드의 첫 도구 의존성(git)은 조용하지 않고 시끄럽게 실패함
- [x] EPSS와 KEV (D86) — 밴드 순서가 볼 수 없는 typed rating 필드, seed에서 제외되고
      매일 다시 fetch됨, --fail-on-kev와 --fail-on-epss; log4j-core는
      2 known-exploited를 그려내고 Log4Shell이 두 게이트 다 건드림
- [x] 배포판 EOL을 endoflife.date에서 (D87) — Meta에 실리고 제품별 phase 라벨을 달며,
      시계에 대고 스캔 시점에 유도, --fail-on-eol; debian:11은 LTS 조건이 붙은 줄을
      그려내고 grype 대비 마지막 보강 격차가 닫힘
- [x] Wolfi와 Chainguard (D88) — Chainguard fetch 한 번이 무-릴리스 키 둘 다를 커버,
      CGA는 related로 조인, usr/lib apk 경로 probe가 하드 exit 2를 wolfi-base의
      15/15 evaluated로 바꿈
- [x] rating 쓰기를 배치로 묶고 tracker 스풀을 캐시 (D89) — EPSS가 11분에서 2.2초로
      (10,000레코드 청크당 fsync 한 번), seed 복사도 함께 빨라짐, 그리고 야간 작업이
      193MB를 다시 clone하지 않게 됨
- [x] CSAF ID 충돌 (D90) — 두 벤더 모두 맨 CVE를 ID로 저장했고 by-id는
      last-writer-wins; 13-타깃 grype 차등이 ubi9 finding의 91%가 조용히 사라진 것을
      잡음; CVE를 alias로 둔 접두사 ID가 38→415로 복원하고, 차등 장부가 기록됨
- [x] SLES LTSS를 mainline-wins 동점 처리로 접음 (D91) — post-EOL fix가 같은 키
      아래서 드러남(bci-base finding 121→286건, curl이 진짜 FIXED IN을 보여줌),
      가려졌던 쌍둥이 385,621건을 버려서 셈
- [x] 모든 이미지 레이어를 config의 diff id와 대조 (D123) — 파일이 쓰이기 전에 EOF까지
      읽어 해시하고, config는 manifest와, manifest(와 중첩 index)는
      자기 digest와 대조; registry, `oci-dir:`, `docker-archive:`를
      모두 덮음(뒤의 둘은 아무것도 검증하지 않았음); 불일치는 보고서 없이 exit 2.
- [x] 파싱되지 않는 VEX 이미지 참조도 자기 문장의 범위를 정함 (D124) — 어떤 대상에도
      맞지 않게, 경고와 함께; 잘못된 digest·tag·repository가 범위를 풀어 다른 이미지의
      finding을 면제했었음.
- [x] SUSE의 연도 접두사 CSAF VEX 구조 (D122) — 2026-10-15부터 `changes.csv`가
      `<year>/cve-….json`을 적고 평면 URL은 404; delta 단계는 그 모양만 받으며(평면 행은
      철회로 집계되어 완료된 것처럼 보임), 어느 정렬 순서든 파일 전체를 읽고, 경로 가드가
      거부하는지 이제 테스트로 확인함.
- [x] 이미지의 OS 패키지는 purl을 갖고, 이미지를 지목하는 VEX 문장은 그 이미지에만
      적용됨 (D121) — 측정한 네임스페이스 표에 따른 syft 표기 purl; 이미지를 지목하는
      문장은 그 문장의 모든 product에 범위를 지정; `arch=src`/`arch=source` 소스 문장은 그
      소스의 모든 바이너리에 도달; Ubuntu는 `distro=<codename>`에도 응답; stderr 한 줄이
      아무것과도 매칭되지 않은 문장 수를 셈.
- [x] 스캔은 자기 판정을 만든 것이 무엇인지 기록한다 (D120) — JSON(스키마 14)과 SARIF의
      결정적 `provenance` 객체: 도구, 데이터베이스(D127부터 데이터베이스 자신의 `Meta`에
      든 아티팩트 digest), 타깃 콘텐츠 식별, 모든 게이트, 해시와 건수를 담은 ignore 규칙과 VEX 문서;
      `--provenance <path>`는 실행 시각, 종료 코드, 보고서 sha256을 더해 모든 종료
      경로에서 기록됨.
- [x] `--platform`과 모든 이미지 경로를 위한 하나의 플랫폼 선택기 (D119) — containerd
      정규화(`arm64/v8` = `arm64`, 맨 `arm` = `arm/v7`), 정확 일치 후 런타임의 호환성
      사다리, 레지스트리에서도 중첩 인덱스 처리; 단일 플랫폼 불일치는 플래그를 준 경우
      종료 코드 2, 호스트 기본값이면 경고; 선택된 플랫폼과 digest는 stderr와 JSON `image`
      객체(스키마 13)에 남음.
- [x] 스캔은 레지스트리 자격증명을 읽는다 (D118) — `ASSAY_REGISTRY_AUTH_*`(authority를
      지정하지 않으면 타깃의 레지스트리에 묶이며, 반쪽만 설정된 자격증명은 종료 코드 2),
      그다음 docker의 규칙으로 읽는 `DOCKER_AUTH_CONFIG`(docker가 거부할 값은 경고를 내고
      지나침), 그다음 docker 로그인(`DefaultKeychain`, helper 포함), 그다음 podman의
      `auth.json`을 직접 읽음; 401/403은 레지스트리와 시도한 출처를 밝힘; stderr 한 줄이 쓰인
      출처를 밝힘; assay의 어떤 메시지도 값을 인용하지 않음; 2026-12-28부터 `db update`,
      `db build --seed`, `db push`, `cmd/dbstatus`도 이 체인을 씀.
- [x] 차등은 애플리케이션 패키지 타입의 grype-only 튜플에 상한을 둔다 (D117) —
      타깃별 `maxGrypeOnlyApp`, grype의 `artifact.type`을 키로 하며(`apk`, `deb`, `rpm`,
      `alpm`, 그리고 이미지 스캔이 인벤토리하는 `bitnami`를 뺀 모든 타입), 이름 없는 타입은 0; ceiling이므로 야간 게이트는 `info:`로
      출력하고 주간 실행이 판정한다. 씨앗은 `ubi8n18` npm 82, `bci156` go-module 92,
      `cleanstart-postgres` go-module 2; D70의 재검토 조건을 무장시킨다.
- [x] 데이터베이스 writer는 한 번에 하나 (D116) — `db build`와 `db update`는
      `<dbPath>.tmp`를 건드리기 전에 `<dbPath>.lock`의 OS 파일 락(`x/sys`를 통한 flock /
      LockFileEx)을 잡고 rename까지 쥔다; 두 번째 writer는 락 이름을 밝히며 즉시 종료 코드 2로
      끝난다; 리더는 락을 보지 않는다; 죽은 writer는 죽으면서 락을 놓는다.
- [x] provider가 upstream의 키 이름 변경을 선언한다 (D115) — provider 안의 정적 테이블에서
      채워지는 `Provenance.Renamed`(`Echo:PyPi` → `Echo:PyPI`가 첫 항목); carry-forward는
      후속 키가 live인, 이름 변경이 선언된 키를 동결하지 않고, publish 가드는 후보의
      annotation이 후속 키를 선언하고 후속 키가 최소한 같은 수의 레코드를 가질 때에만 빠진
      키를 받아들인다. `db status`는 `renamed:`를 출력한다. 순수한 퇴역(후속 키 없음)은
      닫힌 채로 남는다.
- [x] 후보 데이터베이스는 발행되기 전에 회귀 floor를 통과해야 한다 (D114) —
      `db-publish.yml`이 `db build`와 `db push` 사이에서 후보를 대상으로(`ASSAY_DB_DIR`을
      통해) `scandiff -regressions-only`를 실행한다; `minAgree`/`minFindings`/
      `minComponents`/`maxNotEvaluated`/trivy 하한 위반이나 ERROR 판정은 아무것도
      push되기 전에 job을 실패시키고, ceiling은 주간 리뷰의 몫으로 남는다. grype/trivy
      설치는 두 워크플로가 공유하는 composite action 하나다. 타깃 목록은 첫 EOS
      릴리스인 `debian:11`과 `amazonlinux:2`를 얻는데, 측정 실행에서 시드됐다.
- [x] 데이터 나이는 스캔이 쓰는 키들에 대해서만 판단된다 (D113) — `--db-max-age`는
      인벤토리가 가진 ecosystem 키를 선언하는 provider만 접고(그 집합 안에서의 D59
      stalest-wins), 동결된 키는 동결 시점만큼 오래된 것으로 세고 거부 메시지가 그 키를
      이름으로 대며, 새 `--db-max-rating-age`가 요청 시 NVD/EPSS/KEV 나이를 게이트하는
      동안 `--db-max-age`는 advisory 전용 의미를 그대로 유지한다. Amazon provider의
      하한은 가장 오래된 ACTIVE 저장소다: 2년간 조용한 extras 토픽은 closed로 치고
      `db status`가 나열하며, core는 결코 closed되지 않는다. 두 플래그 모두 기본값이 없다.
      2026-11-09부터 아카이브를 여러 개 받는 provider는 키마다 자기 날짜를 기록하고
      (`Provenance.KeyAsOf`, D113 revised) 접기, D110의 동결 날짜, `coverage[].dataAsOf`는
      기록된 키의 날짜를, 없으면 provider의 날짜를 읽는다.
- [x] 스캔이 타깃에서 읽는 모든 바이트는 상한이 있다 (D112; central directory를 읽기 전에
      jar 아카이브에 상한을 두는 것은 2026-10-07 개정부터) — 이미지 레이어에서 읽는
      각 파일과 디코드되는 각 SBOM이 512 MiB 한도(D61부터 jar cataloger가 써온 한도)를
      통과하고, 스캔은 전체 2 GiB를 넘기면 멈추며, 레이어 walk는 스캔의 context를
      따르는데 이제 `--timeout <duration>`이 그것을 제한한다; 한도를 넘는 파일이나
      만료된 timeout은 경로나 플래그를 이름으로 대며 exit 2이고, 완전한 것처럼 보이는
      더 작은 인벤토리를 내놓는 일은 없다. 2026-09-30 서비스 리뷰가 찾아냈다: 상한
      없는 읽기 여섯 곳과 압축 해제 루프까지 닿지 않는 context.
- [x] 스캔은 무엇을 찾았든 아니든 키별로 자신이 커버한 것을 말한다 (D111) — JSON이
      `coverage[]`(ecosystem, packages, evaluated, state live/frozen/not-in-database/no-comparer,
      provider, dataAsOf, frozenSince), `distro`(id, versionId, ecosystem, recognized),
      이미지 타깃을 위한 `inventoryScope`(osPackages, bitnami, applicationPackages),
      `summary.frozenKeys`를 얻는다; 테이블은 finding이 0건이어도 frozen 키에 D110
      각주를 찍고 live가 아닌 모든 상태를 나열한다; SARIF는 invocation properties
      안에 `coverage`를 싣고 frozen 키마다 `assay/frozen-data` result를 하나씩 낸다.
      `scancmd.Run`에서 인벤토리, Meta, `res.Skipped`로부터 계산되며 Matcher는 손대지
      않는다. `schemaVersion` 12. 공개할 뿐 — 종료 코드 변경 없음.
- [x] 상류가 더 이상 서비스하지 않는 릴리스는 사라진 것이 아니라 동결된 것 (D110) — seed로
      지어진 빌드가, seed의 JSON 레코드로부터, 돈 provider가 더 이상 내지 않는 키를
      통째로(whole-key), 그리고 D87 `EOLFrom`을 지났고 이번 실행이 seed에 없던 레코드를 하나도
      더하지 않은(flat — 피드가 정말 조용해진) 릴리스에 대해서는 상류가 여전히 발행
      중인 레코드에서 빠진 키 항목을(entry-level) 이월한다; 살아 있는 키는 결코 복원하지
      않고, 돌지 않은 provider는 아무것도 동결하지 않으며, 다시 나타난 키는 치유된다. ghcr
      스냅샷 세 개로 측정: bullseye의 LTS가 끝나며(2026-08-31) 키는 남은 채
      `Debian:11`이 46,365개 항목 중 43,802개를 잃었고 — 08-30 digest에서 한 번 seed해서
      복구했다(D137 이후 그런 복구 seed 는 먼저 서명한다: `gh workflow run db-sign.yml -f
      digest=…`, 아니면 `db build --seed` 가 거부한다). 동결된 키는 `Provenance.Frozen`을 지니고, 모든 renderer와 `db status`가
      이를 공개하며, 가드에는 예외가 필요 없다.
- [x] 읽지 못한 매니페스트가 target 게이트와 모든 renderer에 닿음 (D109) — parse에
      실패한 lockfile이나 walk가 들어갈 수 없었던 subtree(#136)가 이제
      `summary.targetIncomplete`로 집계되어, `--fail-on-incomplete=target`이 이를 두고
      exit 2를 낸다; JSON은 `unread[]`와 `summary.unreadManifests`를 실어 나르고, SARIF는
      파일마다 `assay/not-read` result를 하나씩 내며, 테이블은 `not read:` 목록을 찍는다 —
      `skipped[]`와 같은, 따로 세는 모양이다. 의도적인 가지치기는 빠진다
      (deferred-decisions). `schemaVersion` 11.
- [x] openSUSE Leap를 SLE codestream으로부터 미러링 (D108) — SUSE가 CSAF에서 Leap
      릴리스를 노후화시키면(재생성된 문서가 Leap product entry를 빼버려서, fix가
      D91이 `SLES:15.SP6`로 접는 SLE-SP6-LTSS 이름 아래에만 남음) Leap 이미지가
      조용히 매칭을 멈춘다; provider는 이제 접힌 `SLES:15.SP{n}` / `SLES:16.{m}`
      항목마다 `openSUSE Leap:15.{n}` / `16.{m}`으로 gap-fill 미러링해서, native
      Leap 항목이 항상 이기고 설치된 패키지의 finding이 사라지지 않게 한다
      (전이 문서 18,769건 측정, native가 이김). 공유된 150600 codestream에서 rpm
      comparer를 재사용(새 comparer 없음, D9); allowlist {15.0–15.6, 16.0, 2026-10-21
      census부터 16.1}가 유령 키를 거부함(SLE 15 SP7 → Leap 15.7 없음);
      `Affected.CrossMappedFrom`이 모든
      renderer에서 SLE(LTSS-channel) fix 버전을 공개함
- [x] Leap 자신의 `known_not_affected`가 D108 미러를 멈춤 (D125) — native Leap의
      not-affected 항목은 부재가 아니라 그 패키지에 대한 SUSE의 판정이다; 미러는 그
      위에 SLE에서 끌어온 "모든 버전에서 affected" 항목을 내보내고 있었다
      (cve-2025-61144의 Leap 15.6 libtiff6 — 그 패키지를 설치한 모든 Leap 이미지에서
      false positive). 거부되는 것은 no-fix 미러뿐이다: SUSE는 "Already fixed"/"Released"
      에도 bare id를 `known_not_affected`에 쓰므로, fixed인 SLE 출처는 그대로 미러링된다
      (겹침 4,463건 중 4,363건; no-fix 100건이 거부됨). 이 bucket에서 저장되는 것은
      없다(D1); 패키지·릴리스 단위, native-wins 다음, progress 줄에 집계
- [x] SUSE의 bare 상태 id는 product_id로 이름을 정함 (D126) — SUSE는 bare product의 purl을
      product_id에서 잘못된 하이픈으로 잘라 만든다(`libwmf-0_2-7` → `libwmf@0_2-7`,
      `libglib-2_0-0` → `libglib@2_0-0`). 그래서 `known_affected`/`known_not_affected`의
      문서·패키지 쌍 11,753개(항목 39,215개, 그중 31,494개는 그 패키지의 유일한 항목)가 어떤 rpm도 갖지
      않는 이름으로 키가 잡혔다: 조용한 false negative. bucket이 정한다 — 상태 id와 no-fix
      remediation id는 product_id를, `recommended` 빌드는 purl 분할을 쓴다 — 양방향 예외
      없이 측정됨; `BareNamedByProductID`가 progress 줄에 나옴
- [x] 아티팩트 기록은 자기가 가리키는 데이터베이스 안에 산다 (D127) — `db update`가 참조,
      digest, pull 시각을 검증된 임시 데이터베이스의 `Meta`에 단 한 번의 설치 rename 전에
      쓰므로, 스캔이 한 pull의 데이터베이스를 다른 pull의 기록과 짝지을 수 없다(sidecar의
      두 번째 rename은 그럴 수 있었고, 중단된 pull은 그 상태를 남겼다); sidecar는 읽지
      않고 지운다; `SetArtifactAt`는 시간이 제한된 read-modify-write 한 번; `db push`는
      발행 레이어에서 기록을 벗겨내고 `db status`는 기록을 찍는다
- [x] fix 없는 native Leap 항목은 SLE 쌍의 fix를 받는다 (D128) — D108 union 하위 사례를
      좁게: 짝지은 SLE 릴리스에 `recommended` fixed@V가 있는 Leap의 bare `known_affected`는
      "모든 버전에서 affected" 대신 SLE의 fixed range를 `CrossMappedFrom`으로 갖는다(저장소가
      fixed 빌드를 출하하는 Leap 16.1의 glibc가 fix 없는 affected로 보고됐었음); 15.6에
      659건, 16.1에 25건, 16.0에 10건, 15.3 아래는 없음; 양쪽 no-fix와 자체 fix를 가진
      native는 그대로
- [x] delta가 먼저 돌고 아카이브 walk는 그것이 받아온 것을 건너뜀 (D129) — 두 CSAF provider
      모두; 아무것도 affected 아닌 것으로 정정된 문서는 이제 레코드를 남기지 않음 — 아카이브
      위의 last-write-wins는 낡은 것을 하루(SUSE)나 이틀(Red Hat) 남겼었음; 올라 있지만 404인
      문서는 아카이브 사본을 유지; progress 줄에 `ArchiveSuperseded`
- [x] hardlink는 링크를 만든 레이어의 inode로 해석된다 (D130) — 대상을 그 레이어와 아래에서만
      찾고 위는 절대 아니며, 나중 whiteout은 적용하지 않음; symlink는 가장 새 것 우선 유지.
      나중 레이어가 다시 쓴 임시 경로에서 hardlink된 패키지 데이터베이스가 다시 쓴 것으로
      돌아왔었음. query 단위 해석은 한 대상의 모든 요청자에게 답함 — 옛 pass는 마지막
      요청자만 남겼음
- [x] purl 버전이 없는 SUSE recommended 빌드는 product_id에서 쪼갠다 (D131) — purl이 NEVR
      전체에 빈 버전이던 SLES:15.SP6의 kernel-coco/qemu/ovmf 빌드 16,736개가 어떤 rpm에도
      없는 이름 아래 unfixed로 놓여 있었음; 이제 rpm 이름 아래 fixed이고, 쪼갠 빌드의
      범위는 Leap으로 건너가지 않음(release 번호 체계가 codestream이 아니라 모듈의 것).
      convert → store → matcher로 검증
- [x] npm 별칭은 레지스트리 identity로 카탈로그한다 (D132) — v3 엔트리 자신의 `name`(그리고
      npm 6의 `npm:<name>@<version>` 표기)이 패키지 이름; 설치 경로는 `Location.Install`로
      보존. `utility-alias: npm:lodash@4.17.20`이 `utility-alias`로 카탈로그돼 Evaluated·clean
      이었음
- [x] 계보·모듈 빌드 skip은 그 관례가 유효한 곳에만 (D133) — Ubuntu의 `+fips`/`+esm`은 Ubuntu
      키에서만, `module+el`은 comparer가 RPM인 곳에서만; Go `1.0.0+fips1`이 coverage 한계로
      skip돼 `--fail-on-incomplete=target`을 통과했었음
- [x] 소스 identity 조회는 바이너리가 같은 이름이라도 소스 버전으로 비교 (D134) —
      `lookupName != p.Name`이 util-linux 자신을 바이너리 분기로 보냈고, epoch이 소스가 아직
      못 미친 fix 위로 정렬시켰음
- [x] 아카이브를 먼저 내려받고 delta를 조회 (D135) — 두 CSAF 프로바이더; SUSE의 기준 시각과
      `DataAsOf`는 바이트를 전달한 GET에서(HEAD 없음); `current_release_date`로 delta 사본보다
      새 아카이브 사본은 유지하고 셈; 재생성된 아카이브로 재개된 다운로드는 0 바이트부터 재시작
- [x] 출처가 철회한 rating은 제거 (D136) — 돌려준 CVE에 대한 NVD의 `metrics={}`가 seed된
      rating을 철회(NVD 키만); `Provenance.Withdrawn`은 이 빌드의 수이고 `db push`는 정확히
      그만큼의 감소만 허용, 0까지는 절대 아님. D136 이전에 철회된 rating은
      `NVD_SINCE_DAYS=120` 빌드 한 번이 필요(deferred-decisions)
- [x] `--fail-on-epss=NaN`은 파싱 단계에서 거절 (2026-10-22 리뷰 #6) — 범위 검사를 통과해
      게이트를 조용히 껐었음; 스캔 전에 exit 2
- [x] 발행된 아티팩트는 서명되고 pull 시 검증 (D137) — 모든 `db push` 뒤 digest 에 대한 cosign
      키 기반 서명(`sha256-<digest>.sig`, 워크플로가 자기 검사; 손 push 는 `db-sign.yml`이 서명),
      무엇이든 쓰기 전에 바이너리에 내장된 키로 stdlib ECDSA-P256 검증; 서명 없음 → 복사할 태그를
      내며 거부, `--allow-unsigned`는 설치하되 `Unverified` 기록, 잘못된 서명은 플래그와 무관하게
      거부, `db build --seed`는 건너뛸 수 없음; 릴리스 체크섬 서명과 설치기의 `openssl` 검증
      (`install.sh`, README 에 커밋으로 고정)
- [x] 실패한 운영 워크플로는 복구될 때까지 고정 이슈 하나를 열어 두고, 나이틀리는 `status.json`
      (마지막 런, 마지막 성공, 지금 태그의 digest·날짜·서명)을 `status` 브랜치에 게시 (D138)
- [x] 데이터베이스가 빌드된 지 7일이 넘으면 모든 스캔이 stderr 에 경고 (D139) — `BuiltAt` 기준이라
      죽은 업스트림 피드가 영원히 경고하지 않음; exit 코드와 stdout 은 그대로. `--fail-on-eol` 아래서는
      end-of-life 데이터 자체가 생성된 지 7일이 넘어도 경고(ratings-only 빌드는 시드의 것을 물려받음), 2026-11-02
- [x] `db update`와 `db build --seed`는 중간에 끊긴 레이어 다운로드를 세 번까지 재시도 (D140);
      아티팩트 자체의 결함은 재시도하지 않음
- [x] 모든 이미지 스캔이 이미지 안의 애플리케이션 패키지를 검사하지 않았음을 밝힘 (D141) — stderr 의
      `note:` 와 SARIF 의 `assay/inventory-scope` note 결과·알림; D70 공백 자체는 열린 채(deferred-decisions)
- [x] `.fips.N` 또는 `<숫자>fipsN` 로 쓴 Ubuntu FIPS 빌드(16.04–20.04 userspace, 22.04 일부)는 lineage
      빌드로 건너뛰고 mainline 으로 판정하지 않음 (D142, 감사 A1) — Ubuntu OSV 전체 덤프 측정: FIPS 출현
      +4,658, mainline·Pro 0
- [x] SPDX SBOM 의 바이너리 rpm 은 purl 에 `upstream` 이 없으면 `GENERATES` / `GENERATED_FROM` 관계에서 source
      rpm 을 얻되 source 의 release 나 RHEL dist 태그를 공유할 때만 (D143, 감사 A3) — Red Hat 의 rhel-9.6.z SBOM:
      source 가 있는 키 있는 rpm 후보 605 → 33,898 중 33,146
- [x] Oracle Linux: 두 ELSA 가 한 CVE 에 대해 고친 비-kernel 패키지를 버리지 않고 자기 트레인의
      가장 낮은 fix 에 맞춰 판정 (D144, 감사 A2) — 실제 아카이브: 그룹 9,090개를 구간으로,
      레코드 9,893 → 10,518; kernel 계열은 D74 의 버림을 유지; KVM 스택의 fix 는 발행일과 저장소에서
      읽은 자기 epoch 라인에서 열림 (2026-12-24 개정)
- [x] 차등의 floor 가 az2023 과 wolfi 를 지키고 불완전 카운터를 읽음 (D145, 감사 A8/A17) — 0 이던
      `minAgree` / `minFindings` 를 2026-10-26 capture 의 85% 로 다시 시딩하되, grype 나 trivy 자신의
      피드를 따르는 floor 는 10-13 이후 모든 야간 capture 가 통과하도록 낮춤(wolfi `minAgree 9`,
      trivy 정보용); 타깃별 `maxIncompleteChecks` / `maxTargetIncomplete`, 생략 = 0, 야간 게이트도 판정
- [x] 차등이 fix 가 있는 assay-only 튜플에 상한을 둠 (D146, 감사 gap 5) — 타깃별
      `maxAssayOnlyFixed` 를 max(2배, x+25) 로, 주간 실행이 판정하는 상한; no-fix 상태 제외(ubi8n18 의
      Red Hat 4,884); 전체 튜플 수와 허용 목록 대신 열두 capture 재생으로 선택(오경보 0)
- [x] `db status --output json`, 그리고 `db` 가 받지 않는 인자를 거부 (D147) — 자체
      `schemaVersion` 을 가진 문서 하나, 테이블의 파생 수 규칙, 바이트 단위로 고정; `db status`,
      `db ref`, `db build --seed` 가 남는 인자를 exit 2 로 거부
- [x] install.sh 와 같은 방식으로 검증하는 Windows 설치 스크립트 (D148) — PowerShell 5.1 과 7 용
      `install.ps1`, 체크섬 서명을 .NET 으로 내장 키에 대해 검증; 하네스가 windows-latest 에서 두
      에디션 모두로 모든 공격 경우를 돌림
- [x] 읽지 못한 서명은 실패한 서명이 아님 (D150, 2026-10-27 리뷰) — 페이로드 blob 의 403/404/503
      은 dbstatus 의 이전 기술을 유지하고 `db update` 에서 "검증되지 않음"이 아님; 다른 레이어는
      계속 시도
- [x] install.sh 가 서명을 stdin 으로 base64 에 넘김 (D151) — Apple base64 는 위치 인자 파일을
      받지 않음; 셸 하네스가 이제 CI 에서 실제 Mac 으로 돈다
- [x] SPDX source 관계가 source 의 EVR 을 유지 (D152, D143 수정) — nodejs 에서 나온 npm 은 자기
      버전이 아니라 nodejs 버전으로 판정; Red Hat 실제 CVE-2023-23920 이 더 이상 수정된 npm 을
      걸지 않음
- [x] LTSS 수정이 mainline 의 수정 없음 항목에 가려지지 않고 그것을 대체 (D149, D91 수정, 감사
      A5) — LTSS 트랙이 있는 모든 SP(12 SP5 4,895, 15 SP6 2,469 …): 실제 아카이브에서 SLE 항목
      14,731 개가 이제 LTSS 수정을 가짐, vunnel 의 CSAF 파서와 같음; Leap 키는 그대로
      (`leapView`)
- [x] 이미지의 rpm source 조회가 SRPM 의 EVR 을 주 패키지의 epoch 와 함께 비교 (D153, 감사 A4) —
      없으면 SRPM 버전의 형제들 중 가장 흔한 epoch, 다음은 다른 빌드의 같은 이름 패키지, 그것도 없으면
      바이너리의 것; Azure Linux 와 Photon 키에는 epoch 없음; ubi9/perl-532 오탐
      −342, ubi8/nodejs-18 −46, 추가 없음; QA 2026-11-02 부터 같은 패스가 SBOM 의 rpm 패키지에도
      돌아(`decodeSBOM`) httpd 옆의 mod_ssl 이 두 리더 모두에서 httpd 를 통해 발견됨
- [x] 같은 버전에서는 닫는 이벤트가 여는 이벤트보다 먼저 정렬되고, 한 버전에서 열리고 닫히는 창은 따로
      판정 (D154, 감사 A7) — 뒤 창을 먼저 적은 range 가 앞 창이 닫히는 버전에서 그 창을 닫아 버리지
      않음; 공개 데이터베이스의 동률 range 전체에 대한 판정 2,892 건이 그대로
- [x] CVSS v2 만 있는 평가는 v2 기본 점수로 등급을 매김, fallback 으로만 (D156, 감사 A14) — NVD 의 v2
      등급표, 한 레코드 안에서 v3/v4/벤더 등급보다 앞서지 않음; NVD 평가 72,405 건이 더 이상 unknown 이
      아님; 서로 다른 벡터 311 개 모두 NVD 가 공개한 점수와 일치; JSON `ratings[].cvssV2`(스키마 15)와
      --explain 의 `(CVSS v2)`
- [x] 카탈로거가 읽지 못한 것을 SARIF 가 말함 (D158, 감사 A16) — 0 이 아닌 카운터마다 `assay/not-evaluated`
      결과 하나(버전 없음, purl 없음: warning; 미지원 생태계: note). 전에는 code scanning 에 깨끗한 스캔으로
      보였음
- [x] leaf 없는 bare SUSE id 는 product_id 로 이름을 정함 (D159, D126 개정, 감사 B2) — live 표본 688건에서
      id 3,478개와 문서 142건 전체가 버려졌었음; "affected, no fix" 항목 2,876개 추가, fix 버전 변경 없음
- [x] 이미지 스캔이 두 고정 위치에서 애플리케이션 패키지를 읽음 (D160, D70 개정) — 세 전역
      `node_modules` 루트 아래의 설치된 `package.json`과 일곱 표준 bin 디렉터리 바로 아래의 Go 바이너리를
      레이어 패스 하나 추가로; `applicationPackages` `partial` + `applicationScope[]`(스키마 18);
      scandiff 에서 `npm`/`go-module` 인벤토리화. 2026-11-09 타깃 26개 전부 측정: 그 위치 밖에는 없음.
- [x] 커밋된 정답 집합에 대한 정밀도/재현율 (D161) — `cmd/truthset`이 라벨된 패키지 하나하나를 SBOM
      경로로 당겨 온 아티팩트에 대고 스캔해 `testdata/groundtruth/labels.json`(matcher 147 + data 6,
      같은 날 확장 뒤 아홉 패밀리)에 대고 판정; 패밀리별 Wilson 95% 구간, 종료 0/1/2; 주간 차분 비교 다음에 실행. 첫 실행
      2026-11-09: 라벨 하나를 SUSE 자체 진술(CVE-2026-34182, 출시 빌드 옆의 "In progress")로 고친 뒤
      78/78
- [x] 프로브된 위치가 그 파일을 소유한 OS 패키지를 이름 붙임 (D162) — `locations[].ownedBy`
      `{name, version}`, rpm의 BASENAMES/DIRNAMES/DIRINDEXES(세 백엔드 모두), apk의 `F:`/`R:` 줄, dpkg의
      `info/*.list`, pacman의 `files`에서; 뒤의 둘은 프로브 자체의 레이어 패스에서; 파일 단위의 정확한
      소유; 스키마 19(추가형). dpkg의 `diversions`를 적용(QA 2026-12-03 I5): 로컬 diversion된 경로는 어떤
      패키지도 소유하지 않고, 패키지가 diversion한 경로는 그 패키지만, diversion 대상 경로는 원래 경로를
      목록에 둔 패키지가 소유; diversions 파일을 읽을 수 없으면 어떤 dpkg 목록도 소유를 주장하지 않음.
      2026-12-24부터 파일의 다이제스트를 명시한 apk나 rpm 레코드는 파일의 내용이 그 다이제스트의 것인
      동안에만 그 파일을 소유함(D162 개정)
- [x] 링크를 통해 설치된 npm 패키지를 논리 경로에서 읽음 (D160 개정) — 링크된 `package.json`이나 패키지
      디렉터리에서 `package.json` 하나씩, 대상은 걷지 않음; 해석되지 않는 후보는 unread, npm은 `partial`;
      스키마 22; QA 2026-11-10
- [x] CycloneDX의 배포판 패키지는 자기 가지에 선언된 OS로 키를 정함 (D166, D83 개정) — 형제, 없으면
      위쪽의 가장 가까운 모호하지 않은 OS, 서로 다른 둘이 나란히면 없음; 대안은 purl qualifier; QA 2026-11-10
- [x] CycloneDX SBOM의 모순되거나 모호한 OS 증거는 해소하지 않고 보고함 (D168, D166 확장) —
      `OSConflict`와 `AmbiguousOS`는 coverage보다 앞선 target 원인 skip; 미지원 릴리스는 별도 나열로 남음;
      모순된 Ubuntu 코드네임은 코드네임 범위의 VEX를 무효로 함; v0.18.2부터 v0.18.6
- [x] `db update`는 태그를 앞으로만 따라감 (D169) — 설치된 데이터베이스보다 먼저 빌드된 아티팩트는
      exit 2로 거부; `--allow-older` 또는 다이제스트 참조로 해제
- [x] 이미지의 인벤토리는 그 이미지 자신의 패키지 형식의 데이터베이스 (D170) — 두 번째 패키지
      데이터베이스는 읽지 않음으로 보고하며, 합치지도 대신 읽지도 않음
- [x] errata의 CVE 하나에 대한 waiver는 그 CVE만 waive함 (D171) — finding은 `waived`에 그 CVE를
      적은 채 보고되고, 묶인 CVE가 모두 waive되어야 억제됨; 스키마 23
- [x] 모든 CVE가 그 패키지에 대해 보고된 USN, DSA, DLA는 그 finding들에 이름으로 남음 (D172) —
      `findings[].notices`, 스키마 24
- [x] 데이터베이스의 내용 전체를 검증할 수 있음 (D173) — `assay db verify`, `scan --verify-db`
- [x] Amazon Linux 2 빌드는 그 버전 라인을 발행하는 저장소가 판정함 (D174)
- [x] RHEL 빌드는 자기 부 버전의 수정으로 판정함 (D175) — 지원 채널이 그 부 버전을 다시 고친 것도 포함
- [x] epoch 없이 적힌 Hummingbird 수정 버전은 설치된 빌드의 epoch로 읽음 (D176)
- [x] 전체 발견 수의 상한은 주간 differential에서도 정보로만 표시함 (D177)
- [x] Alpine 결과는 평가 범위가 Alpine이 기록한 수정임을 밝힘 (D179, 1단계) — stderr `note:`, JSON
      `assessmentScope[]`(스키마 28), SARIF `assay/assessment-scope`, `--explain`의 `scope:` 줄;
      카운터와 종료 코드는 바뀌지 않음
- [ ] Alpine 트래커 후보 (D179, 2단계) — 재배포 가능한 데이터를 기다리며 기본으로 게이트를 걸지 않음
- [x] 이미지 스캔이 npm과 Python 패키지를 어디에 있든 읽음 (D180, 1단계) — 모든
      `node_modules/<pkg>/package.json`, 이름과 버전을 가진 `node_modules` 밖의 `package.json`,
      모든 `python3*/site-packages` 안이나 그 아래의 메타데이터; 하드링크된 매니페스트도 읽고,
      심볼릭 링크는 npm 루트 세 곳 아래에서만 따라가며, OS 소유 매니페스트는 OS 인벤토리에 맡김;
      JSON 스키마 29(`reach`, `osOwned`, `archives`, `unreadable`); `ghost:5` npm 행 118 → 527,
      `apache/airflow:3.4.0` PyPI 행 0 → 53
- [x] 이미지 안 어디에 있든 Go 바이너리 (D180, 2단계) — 모든 실행 파일의 빌드 정보를
      파일을 들고 있지 않고 레이어 스트림에서 읽으므로(`gobinary.ReadStream`) 파일당 한도를 넘는
      바이너리도 읽음; bin 디렉터리 밖에서 OS 패키지가 설치한 바이너리는 OS 인벤토리에 맡기고,
      그 밖에서 Go 1.18 이전에 빌드한 바이너리는 읽지 않은 것으로 나열; kube-state-metrics Go
      행 0 → 39, grafana 0 → 22, vault 0 → 8
- [x] 플랫폼으로 한정된 Go 레코드는 그 플랫폼에만 적용됨 (D181) — Go 데이터베이스의
      import별 `goos`/`goarch`를 저장해 바이너리의 빌드 설정에 대해 읽음; 다른 플랫폼의 매칭은
      finding도 아니고 버려지지도 않으며 이유와 함께 `notApplicable[]`에 담김(스키마 30);
      플랫폼을 모르면 이전과 같이 적용됨; GHSA 쌍둥이는 계속 보고함
- [x] OS 패키지 데이터베이스가 없는 이미지도 담고 있는 것을 기준으로 스캔함 (D183) —
      `scratch`나 busybox 위의 Go 바이너리는 exit 2였음("no supported package database");
      이제 `osPackages: none`으로 스캔하며, 아무것도 읽지 못했을 때만 거부함; 아는 배포판인데
      데이터베이스가 없으면 `not-read`이며 읽지 않은 것으로 나열됨
- [x] USN은 스캔한 릴리스에 대해서만 공지임 (D172 개정 2026-12-11) — Canonical이 밝힌 릴리스별
      CVE 목록(`cves_map`)과 tracker가 여전히 affected로 보는 CVE; jammy 행은 더는 다른 릴리스의
      CVE를 지니거나 그것으로 등급이 매겨지지 않으며, 접힘
- [x] Chainguard나 Wolfi 레코드는 자기 아키텍처로 한정됨 (D184) — purl의 `arch`를
      `Affected.Arches`로; `amd64`/`arm64`는 `x86_64`/`aarch64`로 읽음; 하위 패키지 플래그는 적힌
      대로 따르지 않음(쌍 100,161개가 사라짐); 수정을 밝혔고 다른 아키텍처의 짝이 없는 레코드는 둘
      모두에 대해 읽음(2026-12-24 개정)
- [x] 패키지는 다른 패키지 형식을 쓰는 배포판 아래에서 판정하지 않음 (D198) — Alpine 선언 아래의
      deb에 Alpine 키가 붙어 평가한 것으로 세어졌음; 이제 미평가로 보고하며 strict 게이트는 exit 2
- [x] 아키텍처 게이트는 한 ecosystem 키 안의 CPU 단어를 읽음 (D195) — 관련 없는 SBOM 컴포넌트의
      `arch=all`이 시스템을 정해 범위가 있는 레코드를 모두 조용히 떨어뜨렸음
- [x] `--list-all-pkgs` (D194) — JSON 보고서가 스캔이 카탈로그한 모든 패키지를 나열함; 옵트인, JSON 전용,
      스키마 38
- [x] 이미지 스캔이 Java 아카이브 안의 Maven 패키지를 읽음 (D193) — 레이어 스트림에서
      `pom.properties`로 앞에서 뒤로, 중첩된 아카이브 포함, 붙들지 않음; 신원이 없는 아카이브는
      평가하지 않은 것으로 세고, 읽을 수 없는 것은 읽지 않음으로 올림; 스키마 37; 이미지에 풀려 있는
      애플리케이션의 일반 파일 `pom.properties`도 읽음(2026-12-24 개정, 스키마 44)
- [x] 레이팅은 누구의 점수를 보여 주는지 말함 (D192) — 레코드 자신의 severity 라벨 보존
      (`Severity.Source`), 단어가 band를 정한 곳에는 `vendorWord`, 귀속되지 않은 NVD 레이팅에는 "scorer not
      recorded"; band는 움직이지 않음; 스키마 36
- [x] 이미지 스캔은 OS 패키지가 설치하지 않은 언어 런타임의 이름을 댐 (D191) — Node.js, PHP, Python
      실행 파일을 이름으로, 파일이 밝히는 버전과 함께; 나열만 하고 어떤 advisory와도 비교하지 않음;
      스키마 35
- [x] Alpine의 secdb를 읽어 OSV의 Alpine 피드에 없는 수정을 채움 (D190) — 아카이브에 레코드가 없는
      쌍만, `ALPINE-SECDB-` id 아래; 측정한 날 쌍 631개를 더함
- [x] Red Hat과 SUSE의 심각도 단어는 그 벤더의 등급으로 벡터 옆에 저장됨 (D189) — 벡터가 있든 없든
      저장하며 SUSE의 것은 처음 읽음; 감사한 이미지에서 finding 19개가 오르고 내려가는 것은 없음
- [x] Debian의 추적기가 undetermined라 부르는 CVE는 그 상태를 유지함 (D188) — `db build`에서 추적기를
      읽어, 다섯 번째 `fixState`로 보고하되 `--fail-on`은 넘어감; Debian 12~14의 범위 408개; 스키마 34;
      2026-12-28부터 다른 출처도 이 상태를 씀(아래)
- [x] 이미지 스캔이 설치된 gem, Composer 패키지, NuGet 패키지를 읽음 (D187) — 각 생태계가 설치를
      적어 두는 기록(생성된 gemspec, `composer/installed.json`, `deps.json`)에서; OS가 소유한
      레코드는 OS 인벤토리에 맡김; crates.io는 읽지 않음으로 밝힘; 스키마 33
- [x] 레지스트리 레이어는 스캔당 한 번 내려받음 (D186) — 다섯 번 또는 여섯 번의 패스 사이에 이름 없는
      임시 파일에 압축된 채로 두며 최대 2 GiB, 둘 수 없으면 이전처럼 스트리밍; 레이어 14개 이미지에서
      68.7초에서 14.3초, 보고서는 같음
- [x] finding은 묶인 모든 레코드를 해소하는 수정을 안내함 (D185) — `advisedFix`, 스키마 32;
      finding이 이미 이름 짓는 수정을 올리기만 함
- [x] 자기 모듈에 버전이 없는 프로그램을 세고 이름을 밝힘 (D183) — 소유자 없는 Go 바이너리의
      `(devel)` main 모듈은 `targetIncomplete` 하나이며 `unversioned` 아래에 나열됨(스키마 31);
      OS 패키지의 바이너리는 그대로임
- [ ] 링커 플래그에서 Go main 모듈의 버전 읽기 (D183, 보류) — Trivy는 읽음;
      2026-12-11에 측정했고 만들지 않음: `(devel)` 바이너리 43개 중 16개에 닿으며, 읽은 제품
      버전이 항상 모듈의 버전은 아님 (`docs/deferred-decisions.md`)
- [x] 프로바이더의 문서는 그 URL에 설정된 릴리스에 맞는지 확인함 (D199) — Photon, Amazon Linux,
      Azure Linux는 레코드 하나라도 다른 릴리스를 이름 대는 파일을 거부함; 릴리스를 이름 대지 않는
      레코드는 셈
- [x] 안내하는 수정은 취약점의 모든 레코드에 대해 범위 판정이 해소하는 것 (D197) — 그런 것이 없으면
      `fixUnverified`, 스키마 40; USN의 행은 어떤 순서로도 병합; SARIF는 미결정 finding을 영향받는다고
      하지 않음
- [x] 스캔이 식별하지 못한 Java 아카이브마다 이유와 함께 이름을 댐 (D196) —
      `unidentifiedArchives[]`, 스키마 39; 엄격한 게이트는 여전히 exit 2
- [x] 디렉터리나 jar 스캔의 Java 아카이브는 한 번 읽음 (D196 수정 2026-12-14) — 패키지, 개수,
      식별하지 못한 목록, 기록하는 해시가 한 열린 파일에서 옴; 읽는 도중 바뀐 jar는 읽지 않은 것이며
      exit 2, 전에는 목록과 개수가 어긋났음
- [x] 어떤 도구도 쓰지 않는 매니페스트는 빈 것으로 읽지 않고, 아무것도 이름 붙이지 않은 항목은 셈
      (D200) — deps.json, Composer, 디렉터리 lockfile 여섯 가지, 버전 없는 OS 레코드가 각각 깨끗하게
      스캔되었음; `poetry.lock`의 `package = []`는 빈 것으로 읽음; NuGet 버전 3 lockfile은 읽지 않고
      읽지 않음으로 나열
- [x] 렌더러는 JSON이 밝히는 것을 밝힘 (D201) — `--explain`이 수정 상태, 지원 종료 줄, 위치 하나하나를
      말함(SBOM 자리 표시 경로에는 없음), 패키지의 아키텍처도 말함; 표는 자기가 찍지 않는 값만 다른
      되풀이 행을 셈; 억제된 SARIF 결과는 억제되었다고 말함;
      `unidentifiedArchives[].entryPath`, 스키마 41
- [x] Java 아카이브 이름을 단 파일은 첫 바이트로 읽고, npm 루트 아래의 하드링크는 그것이 무엇인지로 읽음
      (D193 수정 2026-12-14) — bin 디렉터리의 모드 0755와 `node_modules` 아래의 하드링크가 각각 finding을
      exit 0으로 사라지게 했음
- [x] 형식이 잘못되었거나 사라진 Alpine secdb 파일이 조용히 지나가지 않음 (D190 개정 2026-12-14) —
      `db build`는 null, 빈 원소, 이름 없는 원소와 반복된 키를 거부; `db push`는 게시된 빌드가 읽은 파일을
      잃었거나 그 파일이 이름 붙인 패키지의 5%보다 많이, 또는 EPSS나 KEV의 5%보다 많이 잃은 후보를 거부
- [x] rpm의 소스 epoch는 자기 시스템 안에서 정하고, 두 시스템의 항목은 둘로 남음 (D195 개정 2026-12-15) —
      Rocky 8 시스템 둘이 나열 순서에 따라 finding 36개나 1개였고 이제 24개; epoch 둘로 밝힌 소스는 순서로
      고르지 않음; Wolfi zlib 5개에서 15개
- [x] 형식 거부와 함께 보여 주는 purl은 거부된 purl임 (D198 개정 2026-12-15) — SPDX 패키지의 purl이 어느
      순서로 적히든
- [x] null이거나 비었거나 공백이 붙은 secdb 이름, 버전 키, 식별자는 빌드를 실패시킴 (D190 개정 2026-12-15) —
      그런 것 하나가 v3.25 community 보충 행 198개 중 125개를 잃는 동안 문제없이 빌드되었음; 실제 파일
      47개에는 없음
- [x] Photon이나 Amazon 필드 앞뒤의 공백이 릴리스를 가리지 않음 (D199 개정 2026-12-15) — 릴리스 검사와
      변환보다 먼저 잘라 냄; 실제 행에는 없음
- [x] 어떤 도구도 쓰지 않는 lockfile과 필드는 깨끗한 것으로 읽지 않음 (D200 개정 2026-12-15) — 대입이 아닌
      TOML 줄, `[metadata]` 없는 빈 `poetry.lock`, null 카테고리와 프레임워크, NuGet 버전 3, 자리가 정해지지
      않은 deps.json 대상, 비었거나 공백이 붙은 이름과 버전을 각각 그 형식의 규칙으로
- [x] 이미지의 rpm 데이터베이스가 둘이면 패키지가 든 쪽을 읽음 (D170 개정 2026-12-16) — Docker Hub의
      `oraclelinux:9`가 빈 두 번째 데이터베이스 때문에 exit 2로 끝났었음
- [x] 읽지 않은 rpm 데이터베이스는 패키지가 있거나 읽히지 않을 때 읽지 않았다고 보고함 (D170 재개정
      2026-12-16) — 패키지 186개가 든 두 번째 데이터베이스가 언급 없이 지나갔었음
- [x] 조회는 자기 키의 영향 항목만 디코드함 (D67 개정 2026-12-16) — Ubuntu 커널 패키지 하나가 스캔에
      4.5 GiB를 쓰던 것이 0.37 GiB가 됐고 보고서는 그대로
- [x] 패키지는 그대로 두고 CVE 수정을 잃는 secdb 파일은 push에서 거부됨 (D190 개정 2026-12-16) — CVE 수정을
      이름 대는 패키지를 파일별로 기록하고(10,451개 중 10,293개) 5%로 붙듦; 수정 하나를 남기고 다른 것을 잃는
      패키지는 아래 2026-12-28 개정까지 보지 못했음
- [x] 패키지 위치는 중첩 단계를 이름 댐 (D201 개정 2026-12-15) — `locations[].entryPath`, 스키마 42;
      매처의 키, SARIF `logicalLocations`, `--explain`이 `a.jar!b.jar`와 `a.jar` 안의 `b.jar`를 구별함
- [x] 자기 한정자가 다른 배포판을 지목하는 패키지는 선언된 배포판 아래에서 판정하지 않음 (D202) — Alpine
      선언 아래의 Wolfi zlib이 finding 0개, exit 0이었음; 이제 측정한 쌍(RHEL 아래의 Rocky와 AlmaLinux,
      Chainguard/Wolfi, Alpaquita/BellSoft, SLES/Leap. RHEL 아래의 Oracle Linux는 실제 이미지에서 10.5%를
      잃어 제외)을 빼고는 미평가; 실제 도구 SBOM 127개 중 바뀐 것은 없음
- [x] 잠금 파일은 뜻으로 판정함 (D200 개정 2026-12-28) — `poetry.lock`, `uv.lock`, `Cargo.lock`을
      저장소 안의 파서로 온전한 TOML로 파싱; 생태계가 가질 수 없는 이름, 놓을 수 없는 출처, 사라진 npm 요구를 셈; 이스케이프된
      Django 이름이 다시 finding 49건을 냄
- [x] OS 패키지의 소스를 이름 대는 필드들을 함께 견줌 (D83, D153, D166 개정 2026-12-28) — 모순은 순서와 무관하게 미평가;
      판정하지 않는 패키지는 epoch를 빌려주지 않음; 실제 SBOM 87개는 그대로
- [x] VEX 문장에서 읽지 못한 것은 결코 면제를 돕지 않음 (D104와 D121 개정 2026-12-28) — 밝힌 해시를 모두 지키고, 적힌
      variant를 유지하고, 고정된 이미지를 어떤 표기로도 읽고, 한 문서의 가장 새로운 개정판을 전체에서 고름
- [x] 한 finding의 advisory 둘 중 하나를 지목한 면제는 그것만 면제함 (D171 개정 2026-12-28) — 스키마 45; 조건이 빈
      ignore 규칙은 거부함 (D102)
- [x] `--provenance`는 스캔한 프로젝트의 파일을 대체하지 않음 (D120 개정 2026-12-28)
- [x] 레지스트리에 묻는 모든 명령이 자격증명 체인 하나를 쓰고, 오류는 서명된 주소, helper의 출력, 적어 넣은 로그인을 출력하지 않음
      (D118 개정 2026-12-28)
- [x] `pom.properties`에 자기 한도가 있음 (D193 개정 2026-12-28) — 하나에 1 MiB, 스캔에 64 MiB; 넘으면
      한도와 함께 세고 이름을 밝힘
- [x] 두 rpm 데이터베이스는 로그까지 같을 때만 하나임 (D170 개정 2026-12-28)
- [x] Bodhi와 tracker가 빠뜨린 epoch는 Koji와 Arch Linux Archive가 확정함 (D75와 D97 개정
      2026-12-28) — `db build`에서만 묻고, 답하지 않는 출처가 빌드를 실패시키지 않음
- [x] 배포판의 데이터가 자리를 정해 주지 못하는 빌드는 `undetermined` (D188, D96, D144 개정 2026-12-28) —
      Photon sub-release 빌드, 이름 없는 Oracle epoch, Red Hat의 `under_investigation`
- [x] ESM 표식이 없는 Pro 전용 Ubuntu 수정은 Canonical이 나열한 빌드를 보고하고, 표는 수정이 없는 행을 접음 (D53 개정
      2026-12-28)
- [x] 한 아키텍처에 대해 철회된 레코드를 advisory가 아니라 근거로 기억함 (D184 개정 2026-12-28)
- [x] 행을 잃은 secdb 보충분은 push에서 거부함 (D190 개정 2026-12-28) — 두 패키지 이상에 걸쳐 한 릴리스 행의 5% 초과;
      버전이 읽히지 않게 된 파일은 빌드를 실패시킴
- [x] 붙든 데이터는 이월한 뒤에 세고 자기 경보를 가짐 (D110 개정 2026-12-28) — `published.held`, 그리고 붙든 것이
      없어질 때까지 열려 있는 이슈
- [ ] matcher는 레코드에서 첫 조회 이름의 항목 하나만 읽음 (D188) — 하위 패키지 자신의 이름 아래 둔 undetermined 항목은
      소스의 항목을 가리므로 Red Hat provider가 그런 이름을 뺌; undetermined에 맞은 뒤에도 계속 읽으면 되돌릴 수 있음

- [ ] `pom.properties`가 없는 Java 아카이브 (D193) — 피어들처럼 매니페스트, 파일 이름, 해시로
      이름 지을지 결정; Maven Central에 대해 채점하면 Trivy는 50개 중 47개, Grype는 24개를 맞힘;
      그때까지 평가하지 않은 것으로 센다
- [x] 이미지 범위 VEX 문장은 지목한 이미지에만 적용됨 (D121, QA 2026-12-02/03) — 이미지
      제품의 `arch`/`os`/`platform` 한정자를 스캔이 선택한 플랫폼과 대조하므로 인덱스
      다이제스트가 목록의 모든 플랫폼을 면제하지 않음; `@id`와 `identifiers.purl` 중 어느
      쪽이든 다이제스트가 있으면 그것으로 판정하므로 함께 적힌 태그가 같은 태그로 올라온
      다음 이미지까지 면제를 넓히지 않음; `pkg://oci/…`는 `pkg:oci/…`로 읽음; 한정자 키가
      중복된 purl은 거부함; `docker://alpine`은 `docker.io/library/alpine`임; 면제 설정
      파일은 YAML 문서 하나여야 함
- [x] `components`와 subject에 함께 나열된 패키지는 명시된 소스 버전을 지킴 (D165) — 어느 기록이 먼저든;
      서로 어긋나는 두 소스 버전이나 소스 이름은 어느 쪽으로도 판정하지 않고, 둘을 이름 붙인 target 원인 skip
      하나로 남김(엄격 모드에서 종료 2); QA 2026-11-10
- [x] 차등 비교가 프로브된 생태계별 애플리케이션 패키지에 하한을 둠 (D167) — `coverage[].packages`에
      거는 `minApplicationPackages`, 두 모드의 회귀 하한; QA 2026-11-10
- [x] finding의 JSON이 레코드의 related 식별자를 실음 (D164) — `advisory.related`, 스키마 20; ALAS·
      Bodhi·OVAL finding이 고치는 CVE; truthset이 그것과 rating으로 이음
- [x] 권고가 여전히 affected라 부르는 출시 빌드 위의 finding은 그 빌드를 이름 붙임 (D163) — 열린 범위가
      fixed 범위를 넘어선 버전을 붙들 때 evidence reason이 "is at or above the released fix X; the advisory
      also lists the package as affected at every version, with no fix recorded for that"로 읽힘; 판정·fixed·fix 상태 불변,
      스키마 변경 없음
- [x] QA 2026-10-30 수정:
      - 64 KiB 가 넘는 줄이 lockfile 을 더는 잘라 먹지 않음;
      - open 이 먼저 나열된 범위도 단일 버전 window 를 유지함 (D154 개정);
      - pull 도중 HTTP/2 스트림 리셋을 재시도함 (D140 개정);
      - 바깥 인덱스를 지목한 VEX 가 적용됨 (D121 개정);
      - go.mod 의 `go` 지시자가 소스 설치와 릴리스 빌드에 필요한 최소 패치 버전을 지정함.
        릴리스 바이너리마다 게시 전에 govulncheck 로 검사함.
- [x] gem 의 플랫폼은 버전의 일부가 아님 (D155, 감사 A6) — Gemfile.lock 은 bundler 의 문법대로, SBOM
      purl 은 Gem::Platform 이 OS 를 읽어 내거나 purl 의 qualifier 가 말할 때; purl 은 VEX 를 위해 플랫폼을
      유지; rails/rails 의 Gemfile.lock: 불완전 검사 130 → 0, x86_64 빌드에서 놓치던 발견 26 건, 오탐 2 건
      제거
- [x] 빈 Ubuntu tracker 는 빌드를, fix state 를 잃은 릴리스는 publish 를 실패시킴 (D157, D85 개정, 감사
      A15) — tuple 0 개면 `db build` 가 아카이브를 받기 전에, stamp 0 개면 받은 뒤에 멈추고, `db push` 는
      공개된 fix state 의 80% 미만인 Ubuntu 키를 거부 (DB 에서 세므로 D110 carry 는 통과)
- [x] MinimOS와 Echo (D92) — D88 템플릿이 그대로 통함(upstream을 통한 CVE, 조인
      변경 없음); Echo는 deb comparer, 커스텀 접미사 둘, 그리고 우연히 안전한 게
      아닌 "1" not-affected sentinel을 가져옴; reg.mini.dev/nginx는 15/15로 스캔됨
- [x] 차등이 스스로 돎 (D93) — 매주, digest로 고정된 타깃을 당시 13개, 지금은 30개를
      발행된 아티팩트에 대고, 커밋된 floor로 판정(도구는 이제 `cmd/scandiff`에 있음,
      D105; stdlib만 사용); ratings 컬럼을 읽어서 죽어 있던 동의 둘을
      되살림(alma 0→106, oracle 0→37)
- [x] 심각도 색상 (D107) — stdout이 실제 터미널일 때 테이블이 밴드별로 심각도를
      색칠함(NO_COLOR 존중; Windows에서는 x/sys로 VT를 켜거나 아니면 색상을 끔);
      파이프는 바이트 단위로 동일하게 유지되고, tabwriter의 Flush 이후에 색을
      입혀서 정렬이 보존됨
- [x] Azure Linux가 죽은 feed를 벗어남 (D106) — 전용 provider가 Microsoft의
      일일 OVAL(D74의 형태)을 파싱함, 감사가 누락 finding 140건을 Microsoft의
      멈춰 버린 OSV export가 OSV.dev에 의해 얼어붙은 채로 서빙되던 것으로
      추적한 뒤; 140건 전부 회복, 라이브로 검증됨; 양쪽 upstream 모두 통보함
      (AzureLinuxVulnerabilityData#4, osv.dev#5935)
- [x] trivy가 차등에 합류함 (D105) — `cmd/grypediff`가 `cmd/scandiff`로 이름이
      바뀌고, 워크플로는 `scanner-diff.yml`; 23개 타깃 중 16개가 선택적인 `trivy`
      floors 블록을 가짐(나머지 7개는 trivy가 지원하지 않는 distro), 붙여넣기
      가능한 floor를 출력하는 informational 모드를 통해 measure-then-commit으로
      씨앗을 심음
- [x] Azure Linux와 CBL-Mariner (D94) — OSV 계열 하나, os-release ID 둘, 기존 rpm
      comparer; scancmd의 계열 맵은 D43 이후로 두 ID를 테스트 없이 담고 있었음; 오래된
      digest 고정 이미지 둘이 주간 차등에 합류(agree 132/106)
- [x] Alpaquita와 BellSoft Hardened Containers (D95) — fetch 한 번이 두 계열 모두를
      커버하고, apk `p:` provides 다리가 설치된 어떤 패키지도 담지 않는 Liberica
      JDK 이름에 닿음(코퍼스의 10.74%); 그 과정에서 세 번째 apk db 경로(`var/lib`)
- [x] Photon OS (D96) — 새 flat-JSON provider이고 D90의 충돌을 구조적으로 처음부터
      피함(major 셋을 가로질러 CVE당 advisory 하나), Fixed-wins와 BDSA-drop 정책을
      측정하고 셈; 첫 차등이 완벽한 동등성(22/22, 7/7); fix가 둘 이상인 키는 각 fix를 자기
      빌드 라인이 시작하는 곳에서 엶(2026-12-24 개정)
- [x] Arch Linux (D97) — 릴리스 없는 `Arch:rolling` 키, `%BASE%`를 D8의 source로
      쓰는 새 pacman cataloger, 그리고 rpm에 절대 alias되지 못하도록 테스트가
      막는 `Pacman{}` comparer(측정된 tensorflow `2.4.0rc4` 미탐); epoch 없는 tracker
      수정은 앞선 그룹이 밝히는 epoch를 받음(2026-12-24 개정)
- [x] Hummingbird (D98) — Red Hat의 강화 라인이고, assay가 이미 받아오는 CSAF
      피드에서 추출함: CPE 범위, purl로 읽음(stream label이 갈라짐), 맨 rolling
      키; 첫날 차등이 grype 전용 튜플 전부를 grype 자신의 낡은 스냅샷으로 추적함.
      QA 2026-11-02 개정: purl 의 `epoch=` qualifier 가 fixed 버전에 닿음(epoch 2 의
      nginx, epoch 1 의 tomcat 이 깨끗하다고 판정됐었음), 두 CSAF reader 모두
- [x] Bitnami (D99) — 남의 배포판 위에 올라탄 애플리케이션 레이어: purl-type
      라우팅, 리비전을 벗겨내는 SemVer wrapper, 그리고 D84의 SPDX 리더를
      재사용하는 마커 cataloger; 첫날 차등 497/497에 agree 485, 이중 인벤토리를
      증명함; Java 컴포넌트의 뒤에 붙는 숫자 둘과 Java 8의 두 번호 체계는
      2026-12-24의 개정부터 읽음
- [x] AL2023 NVIDIA와 livepatch advisory (D100) — provider가 이미 파싱하는 체인
      위의 고정 저장소 둘(보류의 DNF-module 전제가 틀렸음); advisory +592건,
      다른 모든 피드와 완전히 서로소인 순증 CVE +58건
- [x] CleanStart (D101) — /etc/os-release가 없는 첫 배포판: 신원은 apk db의
      `clnstrt-baselayout` 마커 패키지에서 옴(정확한 이름, os-release가 있으면
      여전히 그것이 이김), 맨 rolling 키; 차등은 grype의 CPE fallback에 대한
      역방향 점검
- [x] Ignore 규칙 (D102) — `.assay.yaml`을 거쳐 finding을 waive함,
      vulnerability/package/ecosystem에 매칭하며 reason은 필수, expiry는 선택;
      waive된 finding은 세어지고, 보여지고, SARIF에서 suppressed로 표시됨,
      결코 조용히 사라지지 않음
- [x] OpenVEX 입력 (D104) — 반복 가능한 `--vex <path>`가 생산자의
      not_affected/fixed statement를 같은 억제 파이프라인을 거쳐 적용함(Source로
      라벨링, 스키마 10); 이유 없는 not_affected는 경고와 함께 건너뛰고, 최신
      statement가 우선하며, go-vex의 이미지 전체 subcomponent 단락 처리는
      의도적으로 베끼지 않음
- [x] `requirements.txt` (D38) — 정확히 한 버전을 지목하는 줄만 패키지가 되고, 나머지는 세고
      이름을 밝힙니다. `*`를 `0`으로 바꾸고 `>=`의 최댓값을 취하는 syft가 아니라 pip-audit를
      따릅니다. 실측: 일곱 줄짜리 파일에서 없던 finding 23건

**④ 판정과 출력** ✅ — 종료 코드 1이 처음으로 도달 가능해지는 지점입니다.

- [x] `--fail-on` 심각도 게이팅, `--fail-on-unknown`과 `--fail-on-incomplete`
- [x] CVSS v3.1과 v4.0 채점, 실제 데이터베이스의 모든 벡터로 검증
- [x] 스키마 버전과 골든 파일 테스트를 갖춘 JSON 출력
- [x] explain 모드 — 특정 finding의 매칭 근거 출력
- [x] 출처별 평가 — finding이 모든 데이터베이스의 평가를 유지하고, 게이트는 그중 가장 높은
      것을 취함 (D25)
- [x] 두 번째 평가 출처로서의 NVD, CVE로 조인 (D27)
- [x] SARIF 출력(D55) — `--output sarif`. 스캔이 평가하지 못한 것은 결과로도, 도구
      알림으로도 나갑니다. GitHub code scanning이 스펙의 `invocations[]` 채널을 무시하고,
      부분 스캔이 온전한 것으로 읽힐 수는 없기 때문입니다. assay 가 아무 판단도 내릴 수
      없는 것(matcher 자체의 스킵, 지원하지 않는 생태계)은 note 수준, 대상 쪽에서 고칠 수
      있는 것(버전이나 purl 이 없는 컴포넌트, D158; 읽지 못한 manifest, D109)은 warning
      수준입니다

**⑦ NVD 심각도** ✅ — assay가 OSV로 이미 매칭한 finding에 NIST가 그 CVE를 몇 점으로 보는지 붙입니다.

2026-08-03 측정: 점수 낼 벡터가 없는 권고 8,029건 중 60건 표본에서 NVD가 93%에 점수를 매기고
**48%를 high 이상**으로 평가했습니다. 조인 키는 CPE가 아니라 CVE입니다. NVD는 매치 데이터를
`vendor:product`로 키잡는데 어떤 purl로도 유도되지 않고, 학습된 사전은 Alpine 85%인 반면 Go는
11%입니다 — 8,029건 중 4,125건이 Go인데도요. 무평가 권고 1,008건은 CVE가 아예 없어 어떤 설계로도
unknown으로 남습니다 (D27).

실제 피드로 검증했습니다. assay 자기 바이너리 스캔, 전후 비교:

| | 이전 | 이후 |
|---|---|---|
| 무평가 | 3건 중 3건 | **3건 중 1건** |
| `--fail-on high` | 0 | **1** |

```
stdlib                          high     GO-2026-4970 unknown + NVD CVE-2026-39822 high (7.8)
stdlib                          medium   GO-2026-5856 unknown + NVD CVE-2026-42505 medium (5.3)
github.com/klauspost/compress   unknown  GO-2026-5841 - CVE가 없어 어떤 조인도 닿지 않음
```

세 번째 행이 1,008건의 축소판입니다. CVE가 없어 아무것도 조인되지 않고, 추측하는 대신 `unknown`으로
남습니다. 밴드는 NVD가 정하지만, 권고와 매칭된 범위와 수정 버전은 여전히 assay가 비교한 레코드에서
옵니다.

- [x] NVD provider — 2.0 API 벌크 동기화, API 키 불필요
- [x] CVE로 조인한 rating, 판정은 최고 밴드 (D25의 메커니즘)
- [x] 옵트인(`NVD_ENABLE`)과 범위 제한(`NVD_SINCE_DAYS`), 그리고 `db status`가 그 범위를 출력

옵트인인 이유는 전체 패스가 약 7시간이기 때문입니다 — 추정이 아니라 측정값입니다. NVD가 2,000건
페이지 하나를 114~136초에 걸쳐 생성하며, 압축도 더 작은 페이지도 총 시간을 바꾸지 못합니다. 기본
활성 상태로 두었다면 흔한 NIST 장애가 데이터베이스를 아예 빌드하지 못하게 만들기도 했습니다.

`NVD_SINCE_DAYS`는 **한 번의 빌드** 범위를 제한할 뿐, 그 자체로 매일의 델타는 아닙니다.
`assay db build`는 seed가 없으면 빈 상태에서 다시 빌드하므로, seed 없이 범위를 제한한 실행의
창은 그 데이터베이스의 전체 NVD 커버리지입니다. `db status`는 그것을 `COVERED` 열로 출력해서,
일부만 담긴 데이터베이스가 완전한 것처럼 보이지 않게 합니다. 진짜 델타는 빌더가 빈 상태 대신
기존 데이터베이스 위에 쌓아야 하고, 그것이 아래 슬라이스 ⑧의 `db build --seed <ref>`입니다.

**⑧ 배포되는 데이터베이스** ✅ — 빌더가 느린 동기화를 돌고, 나머지는 결과를 받습니다.
재검토 조건이 "CI 재빌드 시간이 병목이 될 때"였던 보류 결정이고, 위 측정이 그것을 발동시켰습니다.
grype와 trivy 모두 이렇게 동작합니다.

- [x] 데이터베이스를 중앙에서 빌드하고 OCI 아티팩트로 배포(`assay db push`, D28)
- [x] `assay db update`가 재빌드 대신 배포된 아티팩트를 받아옴
- [x] 이전 아티팩트 위에 매일 델타를 쌓기(`assay db build --seed <ref>`), 이 덕분에 예약 배포가
      위의 7시간짜리 전체 NVD 패스에 맞서 GitHub Actions의 6시간 잡 상한 안에 들어감. seed는
      rating은 가져오지만 advisory는 매번 소스에서 다시 빌드하므로, 업스트림이 철회하는
      advisory는 여전히 제거됨

D110부터는 "advisory는 매번 소스에서 다시 빌드"에 예외가 하나 생겼다: 어떤 provider가 seed에
선언했던 릴리스 키를 이번 실행에서 아무것도 내지 않았다면 그 키는 seed에서 통째로(whole-key)
복사되고, D87 `EOLFrom`을 지났고 이번 실행에 새 레코드가 없던(flat) 릴리스라면 seed가 그 키 아래 갖고 있었지만 이번 실행이 항목
없이 다시 낸 것은 항목 단위(entry-level)로 복원된다. 살아 있는 키의 항목은 결코 복원하지
않는다 — 그건 손실을 되찾는 게 아니라 상류의 정당한 수정을 되돌리는 일이기 때문이다. 복원된
모든 finding은 동결된 것으로 공개되고(테이블, JSON, SARIF, `--explain`), `db status`는
`NVD_SINCE_DAYS`가 덮은 범위와 함께 동결된 키도 나열한다.

**⑤ KISA 보강** ✅ — 매칭된 finding에 CVE로 한국어 제목·설명·조치 정보를 결합합니다.

첫 조사는 이것이 성립하지 않는다고 했습니다. 틀린 게시판을 쟀습니다 — KNVD 자체 공개(173건, 국내
상용 소프트웨어)를 봤고, 국내 기관에 실제로 쓰는 소프트웨어의 CVE를 패치하라고 알리는 **보안공지**를
보지 않았습니다.

공지 2,039건, 고유 CVE **17,003개**의 수집된 코퍼스로 측정한 결과, **413건(2.4%)**이 assay가 이미
가지고 있는 권고입니다 — Alpine 279, Go 56, npm 56, PyPI 37. KISA 코퍼스는 assay가 스캔하지 않는
데스크톱·엔터프라이즈 소프트웨어(MS, Adobe, Cisco)에 몰려 있고, 겹치는 것은 서버 쪽 롱테일입니다 —
OpenSSL, Apache, Exim, Mozilla. Alpine 권고 약 4,405건 대비로는 finding 16건 중 1건 정도가 한국어
제목과 조치 정보를 얻습니다.

미해결로 기록됐던 것이 둘 있었습니다 — TLS 검증, 그리고 의존성 없이 HTML에서 영향/해결 표를
파싱하는 문제입니다. 2026-08-05, 그것에 대한 문서가 아니라 실제 서비스로 측정한 결과 둘 다
사실이 아니었습니다. `knvd.krcert.or.kr`은 엄격하게 검증되고(`Verify return code: 0 (ok)`,
DigiCert 발급 인증서), 목록 응답은 이미 HTML과 나란히 순수 텍스트인 `content_text`를 담고 있어
파서가 아예 필요 없습니다. 참조 크롤러가 HTML 표를 파싱하는 것은 영향/해결 *버전 규칙*을 만들기
위해서일 뿐이고, D3은 이미 보강에는 그것이 필요 없다고 정해 두었습니다.

실제로 남아 있던 것은 라이선스였고, 그것을 정한 것이 D29입니다. KISA 사이트는 공공누리 표시 없이
모든 권리를 보유하고 있으며, 이는 만든 데이터베이스를 재배포하는 것을 제한하지 그것으로 스캔하는
것을 제한하지 않습니다. 그래서 `db build`에 `KISA_ENABLE=1`을 주면 KISA의 한국어 산문을 받아와
로컬에 저장하고, `db push`는 배포 전에 그것을 벗겨냅니다 — `db update`는 그래서 그것을 결코
전달하지 않고, 원하는 사람은 직접 `db build`를 돌립니다. 라이선스 문제가 풀리면 되돌리는 것은 그
벗겨내기를 지우는 일입니다. KISA 자체 count 엔드포인트가 실제로는 동작하지 않는다는 것과 자신의
장애를 어떻게 보고하는지를 포함한 자세한 내용은 로드맵에 있습니다.

- [x] KNVD provider와 CVE 기반 보강 조인

**첫 전체 코퍼스 빌드, 2026-08-05.** 슬라이스 ⑦·⑧·⑤를 창 제한 없이 처음으로 함께 돌렸습니다.
**6시간 31분**, advisory 32,272건, NVD는 등급이 붙은 CVE **354,067**건으로 피드 전체, KISA는 공지
2,971건에서 뽑은 보강 **18,523**건. `ghcr.io/kun9497/assay-db:v7`로 배포했습니다. 그 뒤 배포된
레이어를 다시 받아 바이트로 읽었습니다. 로컬 빌드는 한글 시퀀스 **1,719,126**개를 담고 있고 배포된
아티팩트는 **0**입니다 — D29를 테스트가 아니라 사용자가 내려받는 파일에 대고 확인했습니다.

**⑪ 데비안 패키지** ✅ — `debian:12`가 Alpine처럼 끝에서 끝까지 스캔됩니다.

성립 여부를 가른 질문은 Debian에 Red Hat의 backport 문제가 있는가였고, 측정의 답은 아니오입니다.
Debian은 backport를 버전에 **적습니다**(`7.74.0-1.3+deb11u10`). (CVE, 소스, 릴리스) 삼중항
169,282개를 Debian 자체 보안 트래커와 대조해 불일치가 0입니다.

- [x] dpkg 버전 comparer, CI에서 진짜 `dpkg --compare-versions`와 대조 (D40)
- [x] `/var/lib/dpkg/status`를 RFC822가 아니라 deb822로 읽고, 설치 여부는 `Status`의 셋째
      낱말로 판단 — syft는 `deinstall ok installed`를, trivy는 `purge ok installed`를 버리는데
      둘 다 파일이 디스크에 있는 패키지입니다
- [x] 비교하는 버전이 advisory에 닿은 이름을 따라감 (D41) — Debian 패키지의 13~15%가 바이너리와
      다른 소스 버전을 갖습니다
- [x] Ubuntu(D53) — 메인라인 릴리스로 키를 잡습니다. `Ubuntu:22.04:LTS` 또는 `Ubuntu:25.10`.
      Pro, FIPS, Realtime 계보는 **같은 릴리스**를 가리키므로 수집 시점에 버리고, 설치된
      버전이 `+esmN`이나 `+FipsN`을 달고 있는 패키지는 메인라인 데이터로 판단하는 대신
      평가 불가로 보고합니다. 측정이 예상을 뒤집었습니다 — 오류는 FIPS 호스트에서의 조용한
      **미탐**이지 오탐이 아닙니다. Canonical이 같은 베이스 버전에 `+FipsN`을 붙이고
      dpkg가 그것을 위로 정렬하기 때문입니다. Ubuntu Pro에 대해서만 기록된 CVE는 메인라인 키에 수정이
      없고 추적기의 상태를 담은 항목을 줍니다(2026-12-24 개정)
- [x] distroless 이미지는 데이터베이스를 `var/lib/dpkg/status.d` 디렉터리에 둡니다(D54).
      `Image.FilesUnder`가 이름 지정 경로와 같은 레이어 규칙으로 열거합니다 — 최신 레이어가 이기고,
      whiteout은 아래 레이어를 가리되 자기 레이어는 가리지 않으며, opaque 표식은 디렉터리를
      교체합니다. 그 아래의 심볼링크는 따라가지 않고 세서 불완전 카운트에 더합니다

- [x] **레이어 의미**(2026-11-11 main 5197df4 릴리스 점검에서 명시; 2026-11-12 v0.18.0 독립 리뷰 뒤 개정): 레이어는
      OCI image-spec의 changeset 규칙(`layer.md` "Whiteouts")대로 읽으며, 디스크립터의 media type이 무엇이든 모든
      레이어에 한 규칙이다. 2026-11-11의 명시는 레이어를 untar가 적용하는 대로 — moby `go-archive`와 containerd
      `pkg/archive` — 읽었는데, 리뷰가 그것이 런타임의 *naive* 경로임을 찾았다: 운영 경로(moby overlay2 드라이버,
      containerd overlay applier)는 whiteout을 `mknod`로 바꾸다 같은 tar가 이미 쓴 파일과 충돌해 레이어 적용 자체를
      거부하고(`EEXIST`), 모든 스캐너·추출기 — syft/stereoscope, grype, trivy fanal, umoci 디렉터리 백엔드,
      go-containerregistry `mutate.Extract` — 는 파일을 보존하므로, untar 읽기는 스펙이 있다고 하는 패키지를 assay만
      놓치게 했다. PR #295는 규칙을 media type으로 갈랐고, go-containerregistry의 tarball 판독기는 매니페스트가 무엇을
      말하든 모든 `docker-archive:` 레이어를 Docker 레이어로 보고하므로 이미지 하나가 전달 경로에 따라 두 판정을
      받았다; v0.18.0 릴리스 리뷰가 그것을 한 규칙으로 — 틀린 쪽으로 — 만들었고 이 개정이 스펙의 것을 택했다.
      구체적으로: 레이어 사이에서는 가장 새 항목이 이기고 whiteout은 하위 레이어만 가린다; **한** 레이어 안에서는 한
      이름의 **마지막** 항목이 이기고, 일반 whiteout은 **하위** 레이어에만 적용된다 — 이름 대상 파일 **뒤**의
      whiteout은 이 레이어의 파일을 세워 두고 하위 레이어의 사본만 가리며, **앞**의 것은 그 파일에 덮어써진다
      (`whiteout_format_test.go`가 두 전달 경로에서, `layer_walk_p4_test.go`의 apk·status.d 행과
      `npm_links_rc1111_test.go`의 앞/뒤 행이 고정; 리뷰의 손으로 만든 OCI 이미지 `whiteout-before-current`와
      `whiteout-after-current`는 둘 다 lodash 4건을 읽는다); opaque 마커는 하위 레이어의 자손을 가리며 마커가 들어 있는 디렉터리는 유지한다; 자손 항목은 명시적
      디렉터리 헤더 없이도 지워진 디렉터리를 다시 만든다; 한 이름의 파일이나 링크는 하위 레이어가 그 아래 지닌 것을
      대체하고, 명시적 디렉터리 항목은 하위의 같은 이름 심볼릭 링크를 대체하되 암묵적 디렉터리는 대체하지 않는다;
      하드링크는 만든 레이어의 inode를 지킨다(D130). 실제 빌더가 한 레이어에 파일과 그 whiteout을 함께 쓰는 경우는
      알려진 것이 없어(리뷰에서 BuildKit, docker build, Buildah, kaniko, Jib, apko, ko를 읽음) 이 규칙은 손으로 만든
      이미지에만 작용한다. 구현을 읽어 검증했고, 이미지를 런타임별로 기동해 검증하지는 않았다. 링크 대상 안의 `..`는
      그 앞 구성 요소를 본
      뒤 적용한다: 거기의 심볼릭 링크를 먼저 따르고, 레이어가 보여 주는(명시적이든 암묵적이든) 디렉터리는 오르며, 어느
      레이어도 보여 주지 않는 구성 요소는 커널의 ENOENT처럼 아무 데도 닿지 않는다(main b732cac 릴리스 점검); 구성 요소
      하나씩, 각각 그것을 말하는 가장 새로운 레이어가 결정하므로 상위 레이어가 두 번째 구성 요소에 둔 링크나 파일은 그
      뒤의 `..`가 적용되기 전에 보인다(main 60c512c 릴리스 점검)

**⑫ RHEL 계열 인벤토리** ✅ — `ubi9`, `rocky:9`, `almalinux:9`, `fedora`,
`amazonlinux:2023`를 읽지만, **판정은 따라오지 않습니다**. RHEL 이미지의 패키지는 NEVRA와
함께 나열되고 전부 평가되지 않음으로 보고되므로 스캔은 exit 2입니다. **인벤토리는 끝났고,
매칭은 의도적으로 하지 않습니다.**

기록해 둔 반론 — Red Hat이 버전에 밝히지 않고 fix를 백포트하므로 비교가 오탐을 낸다는 것 —
은 **틀린 것으로 드러났고**, 그 정정은 `docs/deferred-decisions.md`에 있습니다. Red Hat의
OSV export에 있는 fixed 이벤트 588,150건 전부가 epoch와 release를 달고, 95.8%가
`.elN`을 달며, 실제 `ubi9` 이미지에 대고 보면 패치된 패키지 전부가 fixed로 읽힙니다.
매칭을 막는 것은 다른 문제입니다: 그 피드는 **errata 전용**이라 "affected, will not fix"를
표현할 수 없습니다 — CVE 39,372개가 Red Hat의 VEX 피드에만 존재하고, 그중 19,341개가
2023년 이후입니다. 그 피드만으로 매칭하면 전부 clean으로 보고하게 됩니다.

- [x] `rpmdb.sqlite`를 읽는 순수 Go SQLite 리더, overflow 체인 포함 — 새 의존성 없음(D44).
      스캐너는 열거만 하므로 해시 인덱스도 SQL 계층도 사표입니다. `modernc.org/sqlite`는 모듈
      4개와 3.8 MB를 치르고 정작 가장 쓰기 쉬운 백엔드 하나를 사 옵니다
- [x] RPM 헤더 파서, 그리고 D8의 소스 이름 간접 참조로 쓰는 `SOURCERPM`
- [x] 비어있지 않은 write-ahead log와 손상된 페이지는 하드 에러이고, 가드는 **sibling 파일**을
      읽습니다(D45) — rpm은 항상 WAL 모드라 헤더의 버전 바이트에 건 가드는 발화할 수 없습니다
- [x] `/var/lib/rpm`과 `/usr/lib/sysimage/rpm`을 둘 다 살핍니다. 앞의 것은 RHEL 10, Fedora,
      CentOS Stream 10에서 심볼릭 링크이고, RPM 배포판인데 데이터베이스를 못 찾으면 빈 인벤토리가
      아니라 하드 에러입니다(D43)
- [x] `rpmvercmp` comparer, CI에서 실제 `rpm`과 대조(D46). 작성했지만 **등록하지 않았습니다**.
      provider가 없는 상태에서 comparer가 해석되면 빈 조회가 clean으로 보고됩니다
- [x] Red Hat advisory provider(D47–D49). fix 없는 영향 상태를 표현할 수 있는 유일하게 완전한
      출처가 CSAF VEX였고, CPE에서 온 903개 생태계 키는 메인라인만 수집하는 것으로 답했습니다 —
      지원 채널은 파일시스템에 표현이 없으므로 EUS/AUS/E4S 호스트는 메인라인 errata에 맞춰지고
      스캔이 그것을 stderr에 밝힙니다
- [x] RHEL 8과 Amazon Linux 2를 위한 BerkeleyDB(`Packages`)(D44) — 약 300줄, 여전히 의존성
      없음, 그리고 ubi8의 실제 11 MB 데이터베이스로 검증했습니다. 183 패키지, 183건 전부 syft와
      공유, 소스 이름 불일치 0건. 빅엔디언 데이터베이스도 읽습니다. BerkeleyDB가 호스트 순서로 쓰고
      s390x가 지원 플랫폼이기 때문입니다
- [x] openSUSE와 SLES를 위한 ndb(`Packages.db`)(D76) — 카탈로징만 하며 여전히 SUSE
      advisory 출처는 없습니다; 실제 SLES/BCI `Packages.db`로 검증했습니다: 패키지 138개,
      skip 0건, 소스 이름을 정확히 벗겨냈습니다. 그 이미지들은 이제 데이터베이스조차 열지
      못해 exit 2 하는 대신 끝까지 스캔되어 평가되지 않음으로 보고됩니다
- [ ] write-ahead log를 거절하는 대신 재생하기

**⑬ Red Hat advisory provider** ✅ — `assay db build`가 Red Hat의 CSAF VEX 피드를 넣습니다. RHEL
패키지가 취약하고 **수정되지 않을 것**이라고 말할 수 있는 유일한 출처입니다. D51 이후 기본 켜짐이고
**발행되는 아티팩트가 실으므로** `assay db update`로도 받습니다. 다운로드가 20.9 MB에서 28.7 MB가
됩니다.

실제 2026-08-05 아카이브를 89초에 끝에서 끝까지 스트리밍한 측정:

```
67,261 documents -> 28,907 advisories, 1,918,779 affected entries
(1,278,384 with no fix available); skipped 431,985 module builds,
3,234,355 non-mainline products, 216,790 container images, 9,430
whole-product entries naming no package, 0 unreadable products,
0 unreadable documents
```

스키마 변경 없이 D1이 성립합니다. 이것이 말할 값어치가 있는 결과입니다. CSAF의 "fix 없는 affected"는
`introduced` 이벤트만 있고 `fixed`가 없는 OSV range이고, 스토어는 이미 이해하고 있었습니다.

- [x] 스트리밍 CSAF VEX 리더 — 압축 262 MB, 압축 해제 17.1 GB, 최대 단일 문서 94 MB, 디스크에
      아무것도 쓰지 않음(D49)
- [x] **새 의존성 없음.** go-containerregistry가 zstd 레이어 때문에 끌어와서
      `klauspost/compress/zstd`가 이미 링크되어 있었습니다. `go mod tidy`가 옮긴 것은 한 줄이고,
      `go.sum`은 바이트 단위로 동일하며 모듈 수는 52로 그대로입니다
- [x] 생태계 키는 메인라인 major(D47) — CPE 모양이 462가지이고, 그것들이 담은 지원 채널은
      파일시스템에 표현이 없는 구독 속성입니다
- [x] fix 없는 affected를 `fixed` 이벤트 없는 range로 저장(D48)
- [x] CI에서 **실제 피드**로 검증하고, 양이 아니라 모양을 단언합니다. CVE-2024-6387은 여전히 fixed
      `openssh` range를, CVE-2005-2541은 fix 없는 `tar` range를 내야 합니다
- [x] 매칭(D48, D50) — RPM comparer가 등록되고, RPM 패키지가 메인라인 major로 키를 잡으며,
      `--fail-on-unfixable`이 고칠 수 없는 finding을 게이트합니다
- [x] 왜 픽스가 없는지(D52) — Red Hat의 remediation 카테고리가 "안 고칠 것"과 "아직 안 고쳐진
      것"을 가르고, `--fail-on-unfixable=wont-fix`가 앞쁳것에만 걸립니다. 픽스 없는 메인라인
      튜플 1,282,093건 전부가 이유를 실어 있어서 일부가 아니라 전체에 적용됩니다.
      ubi8:8.9에서 505건 중 59건, ubi9:9.3에서 416건 중 11건
- [x] EUS/AUS/E4S 호스트가 메인라인 errata에 맞춰지고, 스캔이 그것을 stderr에 밝힙니다

```
PACKAGE             VERSION          ECOSYSTEM  ADVISORY       FIXED IN
audit-libs (audit)  3.1.5-8.el9      Red Hat:9  CVE-2024-0003  3.1.5-99.el9
openssl-libs        1:3.5.5-6.el9_8  Red Hat:9  CVE-2024-0001  1:3.5.5-8.el9_8
vim-minimal         2:8.2.2637-22    Red Hat:9  CVE-2024-0002  won't fix
python3-libs        3.9.21-2.el9     Red Hat:9  CVE-2024-0004  no fix yet
zlib                1.2.11-40.el9    Red Hat:9  CVE-2005-2541  none
none = no source records a version that fixes this; mitigate or remove the package
```

`none`과 `-`는 다른 사실이고 이 열은 둘을 구별합니다. `none`은 어느 출처도 올라갈 버전을 대지
않는다는 뜻이고, `-`는 이 finding의 심각도를 정한 레코드에는 없지만 다른 출처에는 있다는 뜻입니다.
올릴 수 있는 패키지를 제거하라고 말하는 것은 아무 말도 안 하는 것보다 나쁩니다.

`Red Hat:N`으로 가는 것은 `rhel`뿐입니다(D50); Rocky Linux는 `Rocky Linux:N`으로(D71),
AlmaLinux는 `AlmaLinux:N`으로(D72), Amazon Linux 2/2023은 `Amazon Linux:2` /
`Amazon Linux:2023`으로(D73), Oracle Linux 5–10은 `Oracle Linux:<major>`로(D74), Fedora의
현재 릴리스는 `Fedora:<release>`로(D75), SLES 15.x/16.0과 openSUSE Leap은
`SLES:15.SPn` / `SLES:16.0` / `openSUSE Leap:15.6`로(D77) 갑니다 — 각자 자기만의 advisory
피드만 상대하지, Red Hat의 것도 서로의 것도 상대하지 않습니다 — openSUSE Tumbleweed는
경로를 잡는 대신 이름으로 거부합니다. 롤링 릴리스는 키로 잡을 릴리스 축이 없기 때문입니다.
`centos`는 RHEL을 뒤따른 제품과 앞서 가는 제품을 한 ID로 덮습니다 — 여전히 카탈로그되고
평가되지 않음으로 보고되며, Amazon Linux 1, AL2022, 그리고 13개월 EOL을 지난 Fedora
릴리스도 마찬가지입니다. 시끄러운 skip이지 깨끗한 판정이 아닙니다.

Rocky의 판정은 Rocky가 발행한 것에 한해 깨끗하다는 뜻입니다: 그 피드는 errata뿐이고 RHSA보다
얇게 측정되며(regreSSHion 권고가 아예 없습니다), module 빌드로 얻는 fix는 stream까지 매칭하지
않고 세어서 건너뜁니다. AlmaLinux의 판정도 같은 errata뿐이라는 단서를 지니면서, 자기만의
단서도 하나 더 얹습니다: 그 아카이브는 CVSS 벡터를 하나도(0%) 담고 있지 않아서 모든
AlmaLinux 심각도는 점수가 아니라 벤더 자신의 단어(Critical/Important/Moderate/Low)이고, CVE
연결은 `aliases`나 `upstream`이 아니라 `related`를 통해 이루어집니다 — 둘 다 무손실로
저장되고 올바르게 읽히지만(D72), Rocky 판정과 비교해 유난히 단어 위주로 보일 때
알아 두면 좋습니다. Red Hat이나 SUSE의 등급은 D189 이후 벤더의 단어와 벡터 중 높은 쪽입니다.

이제 Amazon의 판정은 AL2 core에 extras topic 73개 — docker, ecs, 커널 livepatch를
비롯한 나머지 — 를 더해 같은 방식으로 가져오고 매칭한 것을 반영합니다(D78). 대신 공개된
채로 남는 것은 AL2023 쪽입니다: NVIDIA(306건)와 livepatch(286건) advisory가 D78이 닿지
못한 저장소 레이아웃의 AL2023 core 바깥에 살아 있고, `db build`가 그 구멍을 나중에 스캔에서
발견되게 두는 대신 빌드 시점에 찍어 보여줍니다.

Fedora의 판정은 공개된 한계 두 가지를 물려받습니다: Bodhi 업데이트 산문에서 CVE를 뽑아내는
것은 2026-08-19 측정 당시 업데이트의 81.7%에, 2026-12-24에는 표본 600건의 약 65%에 닿았고,
EOL된 릴리스의 advisory는 스캔을 막는 대신 그 자리에서 얼어붙습니다 —
`db build`가 나중에 발견되게 두는 대신 둘 다 빌드 시점에 찍어 보여줍니다.

SUSE에서는 `--fail-on-unfixable`이 동작하지만 `=wont-fix`는 SUSE가 분류해 둔 것만 잡습니다
— fix 없는 항목의 99.96%가 이유를 밝히지 않으며(측정값), 이는 Red Hat과는 정반대입니다.

- [ ] EUS 호스트의 `Red Hat:N` 스캔은 여전히 메인라인 fixed 버전을 인용합니다. 2026-08-11 측정:
      달라지는 155,549개 그룹 중 149,726개(96.3%)에서 오류는 **오탐** 방향 — 시끄러운 쪽 — 이고
      1.3%가 조용한 꼬리로 남습니다. release 접미사로는 닫을 수 없습니다(`.elN_M`은 z-stream을
      뜻하고, 메인라인이 RHEL 9 항목의 92.6%에서 그걸 씁니다). `docs/deferred-decisions.md` 참조

**⑨ comparer가 읽지 못하는 버전** ✅ — 버전이 파싱되지 않는 패키지는 clean이 아니라 skip으로
보고됩니다(D20, D21), 그래서 시끄럽습니다; 그것은 여전히 평가받지 못한 취약점이고, D9는
그것을 miss라고 부릅니다. 2026-08-06 측정, v7 데이터베이스의 모든 범위 경계 기준: semver
경계 29,840개 중 96개, pep440 31,147개 중 45개, apk 53,819개 중 61개 — 패키지 86개에 걸쳐
0.18%. 지배적인 원인은 이색적인 것이 아니라 문법이 요구하는 것보다 구성 요소가 적은 버전입니다
(`lxd`의 `4.0`, `next`의 `13.0`). 실제 스캔이 같은 날 둘을 맞닥뜨렸습니다: `alpine:3.14`가
`libretls 3.3.3p1-r3`를, 그와 함께 CVE-2022-0778을 건너뛰었습니다.

- [x] `affected[].versions`의 읽을 수 없는 항목은 건너뛰고 세지, 치명적이지 않음 (D30) —
      열거 항목 1,309,665개 중 2,411개가 파싱되지 않고, 그중 하나면 읽히는 패키지를 평가
      불가로 보고하기에 충분했습니다
- [x] apk: 문자가 숫자 패치 레벨을 가질 수 있음 (D31) — `libretls 3.3.3p1-r3`,
      `sudo 1.7.4p6-r0`. 출시된 모든 Alpine이 싣는 apk-tools 2.x를 따릅니다. 3.x는 이것들을
      거부하고 `3.3.3p1-r3`와 `-r2`를 EQUAL로 답해 패치되지 않은 호스트를 고쳐진 것으로
      읽습니다. 파싱 안 되는 apk 경계 61 -> 39, 열거 버전 -> 0
- [x] semver: 접미사 없는 짧은 core를 0으로 채움 (D32) — `lxd`의 `4.0`, npm `next`의
      `13.0`. `golang.org/x/mod/semver`가 문서화한 축약형 그대로이고 govulncheck가 이
      경계들에 그것을 씁니다. `4.0-rc1` 같은 접미사 형태는 두 레퍼런스 모두 거부하므로
      에러로 남습니다. 파싱 안 되는 semver 경계 96 -> 40
- [x] 선행 0 core는 거부가 아니라 정규화 (D34) — `19.03.0`이 `19.3.0`과 같고, node-semver의
      loose 모드입니다. 받아들이기와 정규화는 하나의 규칙입니다. `compareNumeric`이 자릿수를
      먼저 보므로 벗기지 않고 받으면 `4.072`가 `4.72`보다 위로 갑니다. 선행 0을 거부하는
      `x/mod`와의 의도적 이탈이며, 대안은 `docker/docker`·`moby/moby`·`docker/cli`가 영구히
      평가 불가로 남는 것입니다. 파싱 안 되는 semver 경계 40 -> 12, 그리고 `assay`가 자기
      바이너리를 평가 못 한 패키지 없이 스캔합니다
- [x] 누구의 데이터가 읽히지 않는지 밝힘 (D35) — 기형인 advisory 경계와 읽히지 않는 설치
      버전이 둘 다 `not evaluated`로 나왔는데, 독자에게 정반대의 뜻입니다. 이제 리포트가
      어느 쪽인지 말합니다
- [x] Alpine의 `.rN`을 `-rN`으로 수집 시점에 수리 (D35) — 11개 경계, 데이터베이스의 apk
      `fixed` 실패 전부. comparer에 가르치지 않았습니다. apk-tools 2.x는 그 오타를 파싱하고
      오타의 원본보다 *위로* 정렬합니다
- [x] 불완전함이 원인을 갖고, `--fail-on-incomplete=target`이 게이트를 호출자가 조치할 수
      있는 것으로 좁힘 (D36) — 기형 advisory 경계 85개가 아니면 넓은 게이트를 영원히
      빨간불로 두고, 꺼진 게이트는 아무것도 지키지 않습니다
- [ ] 경계 하나가 읽히지 않는 range의 부분 평가 — **기각**, D35 참조. Alpine imagemagick이
      `introduced 7.0.0-0`을 `fixed 6.9.6.8-r0` 위에 갖고 있어서, 나쁜 경계를 `0`으로 보면
      창이 넓어지는 게 아니라 뒤집힙니다
- [ ] pep440 관용 — 보류; 2026-08-27에 재측정, 기록해 둔 규칙 하나(`p3`
      패치 접미사)가 여전히 경계 하나만 살립니다(buildbot의 `0.7.11p3`), 변화
      없음. 남은 것에는 이제 `torch`의 맨 문자열 `"NA"` sentinel 경계가
      포함됩니다 — 문법 관용 문제가 아니라 업스트림 데이터 품질 구멍이라서,
      관용을 늘려도 이것들은 구제되지 않습니다
- [x] apk는 apk-tools 자신의 738개 비교 벡터 파일로 CI에서 재생하며 검증
- [x] semver가 npm/node-semver 자신의 비교 픽스처를 재생하고, 그 31개 느슨한 입력 형태를 음성
      픽스처로 거부합니다 (D39)
- [x] 두 명세의 순서 사슬을 오프라인으로 검사 — 이웃뿐 아니라 모든 쌍, 전이성과 반대칭까지
      (55쌍 + 136쌍)
- [x] **측정 결과 손으로 쓴 표는 약점이 아니었습니다.** 적합성 코퍼스는 존재하지 않고,
      `x/mod/semver`는 `v` 접두사를 요구해 `1.2.3`과 `1.2.4`를 같다고 정렬하며(실제 경계의
      20.6%), packaging 코퍼스는 `1.9 > 1.10`이라 말하는 comparer를 통과시킵니다

**⑩ 어느 KISA 공지가 이기는가** ✅ — 처음 실제로 써 보면서 발견했습니다. 보강 버킷이
`(CVE, Source)`로 키를 잡으므로 KISA 공지 둘이 지목한 CVE는 나중에 도착한 쪽만 남습니다.
`convert`가 20,314건을 내보냈고 저장소는 18,523건을 지켰으니 **1,791**건이 페이지 순서로
정해졌습니다 — D25가 금지하는 동점 처리입니다. 그리고 저장된 레코드의 70%가 CVE 20개 초과를
주장하는 공지에서 나왔고(하나는 1,046개를 주장합니다), 그래서 실제 스캔에서 만난 보강된 finding은
전부 마이크로소프트 월간 공지를 마이크로소프트와 무관한 취약점에 붙였습니다. 보강은 판정을 바꾸지
않으므로(D3) ⑨ 뒤에 놓았습니다.

- [x] 가장 좁은 공지가 이김, 동수면 공지 URL로 결정 (D33) — 20,315개 중 1,791개가 페이지 도착
      순서로 정해지고 있었고, D25가 금지하는 동점 처리입니다
- [x] 폭은 제거가 아니라 공개 — 선택 이후에도 레코드의 **70%** 가 CVE 20개 초과를 지목한
      공지에서 나옵니다. 대부분의 CVE에게 월간 공지가 유일한 출처이기 때문입니다.
      `--explain`이 그것을 말하고 JSON이 `claims`를 실어 나릅니다
- [x] 요약 추출은 측정 후 그대로 둠 — 라이브 공지 100건 중 65건에 `□ 개요`가 있고 느슨한
      매칭으로는 67건이며, 나머지 33건은 개요 절이 아예 없습니다

**첫 부트스트랩 뒤에 수동 단계가 하나 있습니다.** 아티팩트는 처음 한 번 개인 토큰으로 손수
푸시되는데, 그러면 ghcr 패키지가 계정 소유가 되고 어떤 저장소에도 연결되지 않습니다. 그리고
워크플로의 `GITHUB_TOKEN`은 **자기 저장소에 연결된** 패키지만 건드릴 수 있습니다. 연결이 생기기
전까지 예약된 배포는 권한을 어떻게 선언하든 `DENIED`로 실패합니다. 패키지 페이지에서 한 번
연결하세요 — *Package settings → Manage Actions access → 저장소를 Write로 추가*. 푸시는
`org.opencontainers.image.source`를 실어 나르므로 워크플로가 만든 패키지는 스스로 연결됩니다.
그 이전에 손으로 만든 것은 그렇지 않습니다.

정확성은 매 단계 **grype 및 trivy와의 대조 테스트**로 검증합니다 — D93부터는 매주
일정으로 돌고, D105에서 trivy로 확장되었습니다(`scanner-diff.yml`: digest로 고정된
타깃 30개, 발행된 아티팩트, 퇴보하면 걸리는 커밋된 floor; 그중 22개 타깃은 trivy와도
비교합니다 — 나머지 8개는 trivy가 지원하지 않거나 아무것도 보고하지 않는 distro입니다. ubi10은 Red Hat 코퍼스
재생성 뒤 2026-11-06에 추가했고 trivy 튜플 0으로 측정됐습니다). 데이터 소스가 다르므로
완전한 일치는 기대하지 않지만, **큰 차이가 나면 우리 매처가 틀린 것입니다.**

**야간 발행은 push하기 전에 같은 floor를 지킵니다 (D114).** `db build`와 `db push`
사이에서 `db-publish.yml`은 `ASSAY_DB_DIR`을 후보로 향하게 하고 같은 타깃과 floor
파일로 `scandiff -regressions-only`를 실행합니다: `minAgree`, `minFindings`,
`minComponents`, `maxNotEvaluated`, `maxIncompleteChecks`, `maxTargetIncomplete`(D145),
`minApplicationPackages`(D167) 또는 커밋된 trivy 하한 위반, 혹은 `ERROR` 판정은
job을 실패시키고 아무것도 push되지 않습니다 — 다음 야간이 마지막으로 정상이었던
아티팩트에서 시드해 다시 시도합니다. exit 2로 끝난 assay 스캔은 먼저 한 번 다시
실행됩니다(2026-10-06 개정, 레지스트리의 `BLOB_UNKNOWN` 일시적 오류가 멀쩡한 후보를
거부한 뒤): 타깃 스캔은 멱등이므로 재시도는 없던 결과를 만들어 낼 수 있을 뿐 있던
결과를 바꿀 수 없고, 두 번째 exit 2는 같은 `ERROR`입니다. 이것이 D90의 모양, 즉 개수는 유지된 채 매치가
움직이는 경우를 잡는데, `db push`의 커버리지 가드는 그것을 보지 못합니다.
ceiling(`maxFindings`)은 거기서 `info:` 줄로만 출력되는데, 사람이 다시 band하는
upstream 성장에 걸리기 때문입니다; 공개 아티팩트에 대한 주간 실행이 ceiling을 판정하는
유일한 곳으로 남습니다. D177 이후 주간 실행도 `maxFindings`와 `trivy.maxFindings`는 `info:` 줄로
출력하고, 불일치를 세는 ceiling(`maxAssayOnlyFixed`, `maxGrypeOnlyApp`)만 판정합니다. 2026-12-28부터 두
워크플로는 그 둘을 실행 페이지의 경고로도 내고 요약에 나열하므로 로그를 열지 않아도 증가가 보입니다. 여전히
어떤 실행도 실패시키지 않습니다. D114의 변경으로 타깃 목록이 첫 EOS 릴리스인 `debian:11`과
`amazonlinux:2`를 얻었으므로, `Debian:11`의 손실(D110) 같은 것에도 걸릴 floor가
생겼습니다. 이들의 floor는 2026-10-02의 측정 실행 한 번(발행된 v9 아티팩트, grype
v0.116.1, trivy v0.74.0)에서 D93의 85% / 2x로 나왔습니다: `debian11`은 assay tuple
216개, grype 226개, 일치 211개로 측정됐고 — grype 자신의 Debian 11 데이터는 퇴화하지
않았으므로 그 타깃의 `minAgree`는 진짜 floor입니다 — 같은 capture를 D110에서 살아남은
비율로 잘라 내면 `minAgree`, `minFindings`, `trivy.minAgree`가 한꺼번에 걸립니다.
`amazonlinux2`는 component 106개에서 17 / 17 / 17로 측정됐으므로, 그 타깃의 무게는
대부분 `minComponents`가 집니다.

**타깃의 다이제스트가 바뀔 때 floor 다시 정하기.** 파일의 모든 floor는 옆에 고정된 다이제스트에
묶여 있으므로, 새 다이제스트는 새 측정을 뜻하지 옛 숫자의 수정이 아닙니다: 그 주의 캡처
(`scanner-diff-*` 아티팩트, 또는 로컬 실행의 `-capture`)에 대고 그 타깃의 블록을 정보성 모양으로
비운 채 `scandiff`를 오프라인으로 돌려 출력된 개수를 읽고, finding floor는 D93의 85% / 2x,
`maxAssayOnlyFixed`(D146)는 max(2x, x+25), `minApplicationPackages`(D167)는 npm 개수의 절반과
Go 1로 커밋합니다 — 개수 자체는 `<target>.assay.json`의 `coverage[]`에서 읽습니다:

```bash
python -c "import json,sys; d=json.load(open(sys.argv[1])); print({c['ecosystem']: c['packages'] for c in d['coverage'] if c['ecosystem'] in ('npm','Go')})" ubi8n18.assay.json
```

슬라이스 ①은 대조한 두 SBOM 모두에서 집합이 정확히 일치했습니다:

| 대상 | assay | grype | 미탐 | 오탐 |
|---|---:|---:|---:|---:|
| PyPI SBOM (대소문자 혼용 이름) | 32 | 32 | 0 | 0 |
| Go 모듈 SBOM | 4 | 4 | 0 | 0 |
| `alpine:3.19` SBOM | 10 | 10 | 0 | 0 |

이미지를 직접 읽는 경로는 grype가 아니라 **SBOM 경로와 대조**합니다. 그래야 데이터베이스·매처·
비교기가 고정되고, 차이가 나면 그것이 전적으로 우리 것이기 때문입니다. 같은 이미지에 이르는 네
경로가 정확히 일치합니다:

| 경로 | findings |
|---|---:|
| syft SBOM | 10 |
| 레지스트리 pull | 10 |
| `docker save` tarball | 10 |
| OCI layout 디렉터리 | 10 |

컴포넌트 총계는 1 차이 나는 것이 정상입니다. syft가 `operating-system` 컴포넌트를 하나 더
내보내고 SBOM 경로가 그것을 세었다가 제외하는데, 이미지를 직접 읽으면 그런 항목이 없습니다.

grype의 **distro 네임스페이스** 발견과 비교한 것입니다. grype의 `nvd:cpe` 매칭은 같은
이미지에서 11건 더 나오지만 `assay`가 구현하지 않는 CPE 휴리스틱에서 오므로, 합쳐서 세면
비교가 아니라 어느 한쪽을 좋아 보이게 만드는 일이 됩니다.

Alpine 발견 10건 중 **6건**은 소스 패키지를 거쳐야만 도달합니다. `busybox-binsh`,
`ssl_client`, `musl-utils`는 각각 `busybox`와 `musl`에 대해 작성된 권고를 지고 있습니다. 그
간접 참조가 없으면 **발견의 절반 이상이** 조용한 미탐이 되고, 그래서 이것이 D8입니다.

바이너리 스캔은 해당 언어가 무엇을 남기느냐에 전적으로 달려 있습니다. Go와 Java는 의존성 목록을
복원할 만큼의 메타데이터를 담고, Rust는 `cargo-auditable`로 빌드된 경우에만 가능하며, 스트립된
C/C++는 신뢰할 만한 것을 남기지 않습니다. 지원 여부는 카테고리로 약속하지 않고 언어별로
판단합니다.

아직 없는 것들 — 컨테이너 이미지 안의 crates.io 패키지(D187이 읽지 않음으로 나열)와 pep440 관용 — 은
의도된 것입니다.
[`docs/deferred-decisions.ko.md`](deferred-decisions.ko.md)에 무엇을 왜 미뤘는지, 무엇이
재검토를 촉발해야 하는지, 어떤 사전 작업이 이미 되어 있는지가 기록되어 있습니다; 초기
항목 대부분(Debian·RHEL 지원, VEX, 사전 빌드된 아티팩트, 나이 강제)은 그 뒤로 구현되었고,
각각을 닫은 결정과 함께 해결됨으로 표시된 채 거기 남아 있습니다.

## 기여

이슈와 PR을 환영합니다. 기능을 제안하기 전에
[`docs/deferred-decisions.ko.md`](deferred-decisions.ko.md)를 확인해 주십시오 — 눈에 띄는
빈틈은 대체로 의도된 것이고, 무엇이 그 결정을 바꿀 수 있는지가 적혀 있습니다.
변경에 필요한 것은 [CONTRIBUTING.ko.md](../CONTRIBUTING.ko.md)에, 취약점을 비공개로 알리는
방법은 [SECURITY.ko.md](../SECURITY.ko.md)에 있습니다.

## 고지

이것은 독립적인 개인 프로젝트입니다. 어떤 고용주의 제품과도 제휴·보증 관계가 없고 파생물도
아니며, 어떠한 종류의 보증도 제공하지 않습니다. 이 도구를 취약점 정보의 유일한 출처로 삼지
마십시오.

## 라이선스

[Apache License 2.0](../LICENSE)

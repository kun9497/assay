package source

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
)

// The variables are grype's GRYPE_REGISTRY_AUTH_* with assay's prefix (D18,
// D118), so a job migrating between the two renames rather than relearns.
const (
	EnvRegistryUsername  = "ASSAY_REGISTRY_AUTH_USERNAME"
	EnvRegistryPassword  = "ASSAY_REGISTRY_AUTH_PASSWORD"
	EnvRegistryToken     = "ASSAY_REGISTRY_AUTH_TOKEN"
	EnvRegistryAuthority = "ASSAY_REGISTRY_AUTH_AUTHORITY"
)

// EnvDockerAuthConfig is docker's own variable: the auths map of a config
// file, as JSON. GitLab CI sets it in every job of a project that has a private
// registry configured.
const EnvDockerAuthConfig = "DOCKER_AUTH_CONFIG"

// CredentialSource names which link of D118's chain answered for a registry.
// It is a name, never a value: the whole point of reporting it is that the
// line saying "the docker config" can be printed and logged where the
// credential itself must never go.
type CredentialSource string

const (
	// CredentialsNone is an anonymous pull — nothing in the chain answered.
	CredentialsNone             CredentialSource = ""
	CredentialsEnvironment      CredentialSource = "the environment"
	CredentialsDockerAuthConfig CredentialSource = "the " + EnvDockerAuthConfig + " variable"
	CredentialsDockerConfig     CredentialSource = "the docker config"
	CredentialsPodmanFile       CredentialSource = "the podman auth file"
)

// Credentials says what a registry pull was offered: the registry, and which
// source supplied the credential. Source is CredentialsNone for an anonymous
// pull, for a pull whose registry never asked, and for every target that is
// not a registry reference at all.
type Credentials struct {
	Registry string
	Source   CredentialSource
	// VariablePassedOver is what to say of a DOCKER_AUTH_CONFIG the chain
	// looked at and passed over; empty when there was none. It quotes nothing.
	VariablePassedOver string
}

// envCredential is D118's first source, read once per Open. The values are
// held only to build an authn.Authenticator; nothing formats this struct.
type envCredential struct {
	username, password, token string
	// authority is the registry the credential is scoped to, already through
	// name.NewRegistry so docker.io and index.docker.io compare equal. Empty
	// means the target's own registry.
	authority string
}

func (e envCredential) set() bool { return e.username != "" || e.token != "" }

// readEnvCredential reads the ASSAY_REGISTRY_AUTH_* variables. A half-set
// credential is an error, never a quiet fall back to the next source or to
// anonymous: degraded, it fails later as a 401 that points at the registry
// rather than at the variable the job got wrong.
//
// An empty variable counts as unset. CI templates routinely export a name with
// an empty value when a secret is not configured, and "set to nothing" is the
// same intent as absent.
func readEnvCredential() (envCredential, error) {
	e := envCredential{
		username: os.Getenv(EnvRegistryUsername),
		password: os.Getenv(EnvRegistryPassword),
		token:    os.Getenv(EnvRegistryToken),
	}
	authority := os.Getenv(EnvRegistryAuthority)

	// Errors name variables only. A username is a value too (D118), so even
	// it is never echoed back.
	switch {
	case e.token != "" && (e.username != "" || e.password != ""):
		return envCredential{}, fmt.Errorf("%s is set together with %s/%s; set the token "+
			"alone or the username and password alone, not both", EnvRegistryToken,
			EnvRegistryUsername, EnvRegistryPassword)
	case e.username != "" && e.password == "":
		return envCredential{}, fmt.Errorf("%s is set without %s; set both, or neither "+
			"to use a docker or podman login", EnvRegistryUsername, EnvRegistryPassword)
	case e.password != "" && e.username == "":
		return envCredential{}, fmt.Errorf("%s is set without %s; set both, or neither "+
			"to use a docker or podman login", EnvRegistryPassword, EnvRegistryUsername)
	case authority != "" && !e.set():
		return envCredential{}, fmt.Errorf("%s is set without a credential; set %s and %s, "+
			"or %s, or unset it", EnvRegistryAuthority, EnvRegistryUsername,
			EnvRegistryPassword, EnvRegistryToken)
	}
	if authority != "" {
		reg, err := name.NewRegistry(authority)
		if err != nil {
			// Not %w: the library quotes the value it refused, and a URL with
			// user:password@ in it is the likeliest thing to be refused here.
			return envCredential{}, fmt.Errorf("%s is not a registry host; set host or "+
				"host:port, with no scheme, user or path", EnvRegistryAuthority)
		}
		e.authority = reg.RegistryStr()
	}
	return e, nil
}

// keychain is D118's chain: the environment, then DOCKER_AUTH_CONFIG, then the
// docker login, then the podman login, first non-anonymous answer wins. It
// records which one answered so the scan can say so — and so a 401 can say
// what was offered.
type keychain struct {
	env envCredential
	// target is the scan target's own registry. An unscoped environment
	// credential is bound to it rather than to every host the process might be
	// asked about, so a job's credential is offered only where the job pointed.
	target string

	// unnamed is set for the repository a command asks without being told to,
	// and an unscoped environment credential is then not offered
	// (NewRegistryAuth).
	unnamed bool

	mu         sync.Mutex
	used       CredentialSource
	passedOver string // see Credentials.VariablePassedOver
	// users and secrets are the values of every credential resolved, to be
	// taken out of a registry's answers (registryauth.go).
	users, secrets map[string]bool
}

func newKeychain(target name.Reference) (*keychain, error) {
	env, err := readEnvCredential()
	if err != nil {
		return nil, err
	}
	return &keychain{env: env, target: target.Context().RegistryStr()}, nil
}

// Resolve implements authn.Keychain.
func (k *keychain) Resolve(r authn.Resource) (authn.Authenticator, error) {
	a, src, err := k.resolve(r)
	if err != nil {
		return nil, err
	}
	k.remember(a)
	k.mu.Lock()
	if k.used == CredentialsNone {
		k.used = src
	}
	k.mu.Unlock()
	return a, nil
}

func (k *keychain) source() CredentialSource {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.used
}

func (k *keychain) variablePassedOver() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.passedOver
}

func (k *keychain) resolve(r authn.Resource) (authn.Authenticator, CredentialSource, error) {
	reg := r.RegistryStr()

	// The environment goes first because it is what a job states for itself.
	// Measured 2026-10-13: with it second, a stale docker login for the same
	// host shadowed the right password and the pull was 401.
	if k.env.set() && !k.heldBack() && reg == k.envScope() {
		if k.env.token != "" {
			return &authn.Bearer{Token: k.env.token}, CredentialsEnvironment, nil
		}
		return &authn.Basic{Username: k.env.username, Password: k.env.password}, CredentialsEnvironment, nil
	}

	// A variable docker's client would refuse is passed over, as that client
	// does: GitLab documents credHelpers and credsStore in it for its runner,
	// and a job that sets them has to scan. It is said on stderr and in a
	// refusal, because the login the job meant to give was not offered.
	a, err := dockerAuthConfigCredential(r)
	if err != nil {
		k.mu.Lock()
		k.passedOver = fmt.Sprintf("%s was passed over, as docker's own client passes it over: %v",
			CredentialsDockerAuthConfig, err)
		k.mu.Unlock()
	}
	if a != nil {
		return a, CredentialsDockerAuthConfig, nil
	}

	// DefaultKeychain is consulted only when a docker config exists. Without
	// one it falls back to podman's file itself, and an answer from there
	// would be reported as the docker config's; with one it never reads
	// podman's file at all — the case the third source below exists for.
	if dockerConfigExists() {
		a, err := resolveDockerLogin(r)
		if err != nil {
			return nil, CredentialsNone, dockerConfigError(err)
		}
		if a != authn.Anonymous {
			return a, CredentialsDockerConfig, nil
		}
	}

	a, err = podmanCredential(r)
	if err != nil {
		return nil, CredentialsNone, err
	}
	if a != nil {
		return a, CredentialsPodmanFile, nil
	}
	return authn.Anonymous, CredentialsNone, nil
}

// dockerEnvMu serialises every use of DOCKER_AUTH_CONFIG in this package.
// resolveDockerLogin takes the variable out of the process's environment for
// the length of a library call, and a read that landed inside that call would
// take a set variable for an unset one.
var dockerEnvMu sync.Mutex

// dockerAuthConfig is what docker/cli accepts in the variable (v29.5.3,
// configfile.parseEnvConfig): the auths map, with auth as the one key of an
// entry. Any other key is refused there, credsStore, credHelpers, username,
// password and identitytoken included, so it is refused here.
type dockerAuthConfig struct {
	Auths map[string]struct {
		Auth string `json:"auth"`
	} `json:"auths"`
}

// dockerAuthConfigCredential returns DOCKER_AUTH_CONFIG's credential for r's
// registry, or nil when the variable is unset, empty or has no entry for it.
// An error is a value docker's client would refuse, and quotes none of it.
//
// docker/cli reads the variable itself, but only on the way to a config file:
// through DefaultKeychain it was used when some config.json happened to exist
// and ignored otherwise, was reported as the docker config, and was complained
// about on os.Stderr with a piece of the value quoted. As a link of the chain
// it is none of those.
func dockerAuthConfigCredential(r authn.Resource) (authn.Authenticator, error) {
	dockerEnvMu.Lock()
	raw := os.Getenv(EnvDockerAuthConfig)
	dockerEnvMu.Unlock()

	entries, err := parseDockerAuthConfig(raw)
	if err != nil {
		return nil, err
	}
	// The keys DefaultKeychain asks docker/cli for, in its order, and matched
	// exactly as docker/cli matches the variable's: Docker Hub is its index
	// URL and nothing else, and no key is normalised. matchAuthKey is podman's
	// more generous rule and would accept entries docker ignores.
	for _, key := range []string{r.String(), r.RegistryStr()} {
		if key == name.DefaultRegistry {
			key = authn.DefaultAuthKey
		}
		if b, ok := entries[key]; ok {
			return &b, nil
		}
	}
	return nil, nil
}

// parseDockerAuthConfig is docker/cli's parseEnvConfig with errors that quote
// nothing. It accepts what that accepts: white space alone is an empty config,
// and one malformed entry refuses the whole value, whichever registry it is
// for. No error names an entry, because a credential pasted in the wrong place
// is a map key.
func parseDockerAuthConfig(raw string) (map[string]authn.Basic, error) {
	if raw == "" {
		return nil, nil
	}
	var c dockerAuthConfig
	d := json.NewDecoder(strings.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		var se *json.SyntaxError
		var te *json.UnmarshalTypeError
		switch {
		case errors.As(err, &se):
			return nil, fmt.Errorf("not valid JSON at byte %d", se.Offset)
		case errors.Is(err, io.ErrUnexpectedEOF):
			return nil, errors.New("not valid JSON: it ends too early")
		case errors.As(err, &te):
			return nil, fmt.Errorf("not docker's format at byte %d", te.Offset)
		}
		// What is left is DisallowUnknownFields' error, which has no type and
		// quotes the key.
		return nil, errors.New("it holds a key docker does not accept there; only auths, " +
			"and auth in each entry, are read")
	}
	if d.More() {
		return nil, errors.New("it holds more than one JSON value")
	}
	entries := make(map[string]authn.Basic, len(c.Auths))
	// Sorted, so that a value broken in two ways reports the same one each run.
	for _, addr := range slices.Sorted(maps.Keys(c.Auths)) {
		auth := c.Auths[addr].Auth
		if auth == "" {
			return nil, errors.New("an entry has no auth")
		}
		dec, err := base64.StdEncoding.DecodeString(auth)
		if err != nil {
			return nil, errors.New("the auth of an entry is not base64")
		}
		user, pass, ok := strings.Cut(string(dec), ":")
		if !ok || user == "" {
			return nil, errors.New("the auth of an entry is not user:password")
		}
		entries[addr] = authn.Basic{Username: user, Password: strings.Trim(pass, string(rune(0)))}
	}
	return entries, nil
}

// resolveDockerLogin asks DefaultKeychain for the docker login with
// DOCKER_AUTH_CONFIG out of the environment, because docker/cli reads the
// variable ahead of the file on every lookup and there is no option to stop
// it. The chain has already asked the variable, so what comes back from here
// is the config file's or its helper's, and named rightly. A helper started by
// this call does not see the variable either.
func resolveDockerLogin(r authn.Resource) (authn.Authenticator, error) {
	dockerEnvMu.Lock()
	defer dockerEnvMu.Unlock()
	if v, ok := os.LookupEnv(EnvDockerAuthConfig); ok {
		if err := os.Unsetenv(EnvDockerAuthConfig); err != nil {
			return nil, err
		}
		defer os.Setenv(EnvDockerAuthConfig, v)
	}
	var a authn.Authenticator
	var err error
	withoutHelperStderr(func() { a, err = authn.DefaultKeychain.Resolve(r) })
	return a, err
}

// The two shapes docker/cli gives a failure of its config file and of a
// credential helper. Neither has an error type.
const (
	dockerConfigParsing = "parsing config file ("
	dockerHelperFailed  = "error getting credentials - err: "
	dockerHelperOutput  = ", out: `"
)

// dockerConfigError reduces DefaultKeychain's error to text that cannot carry
// a credential. It lets through the shapes it knows and nothing else, so a
// library that starts to word a failure differently loses the diagnosis and
// not the secret.
//
// A failure of the file is wrapped by docker/cli around encoding/json's: a
// syntax error quotes the offending character, which in a hand-edited config
// can be a byte of a password or of the encoded auth field, and a type
// mismatch quotes the literal for a number ("number 12345"), so an unquoted
// numeric password would be echoed. Both keep only the offset.
//
// A credential helper's failure quotes the helper's stdout, which is where a
// helper writes the credential. How the program failed comes before that and
// is made of the program's name and the system's words, so it is kept: a
// helper missing from PATH is the commonest of these. The cut is at the first
// separator, so nothing in the output can move it.
func dockerConfigError(err error) error {
	msg := err.Error()
	if rest, ok := strings.CutPrefix(msg, dockerHelperFailed); ok {
		how, _, ok := strings.Cut(rest, dockerHelperOutput)
		if !ok {
			how = "no reason given"
		}
		return fmt.Errorf("read docker config: the credential helper it names failed: %s "+
			"(what the helper printed is not shown, because it can hold the credential)", how)
	}
	// Opening the file failed. The path is the variable's value, and nothing
	// has shown yet that it is a path, so the variable is named instead.
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return fmt.Errorf("read docker config: %s: %w", dockerConfigName(), pe.Err)
	}
	if !strings.HasPrefix(msg, dockerConfigParsing) {
		// A helper that exits 0 has its output decoded as JSON, and that error
		// comes back with nothing around it.
		var se *json.SyntaxError
		var te *json.UnmarshalTypeError
		if errors.As(err, &se) || errors.As(err, &te) ||
			errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return errors.New("read docker config: the credential helper it names did not answer in the helper protocol")
		}
		return errors.New("read docker config: the docker login could not be read")
	}
	var se *json.SyntaxError
	if errors.As(err, &se) {
		return fmt.Errorf("read docker config: not valid JSON at byte %d", se.Offset)
	}
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) {
		return fmt.Errorf("read docker config: not docker's config format at byte %d", te.Offset)
	}
	var be base64.CorruptInputError
	if errors.As(err, &be) {
		return fmt.Errorf("read docker config: the auth of an entry is not base64 at byte %d of it", int64(be))
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return errors.New("read docker config: not valid JSON: the file ends too early")
	}
	return errors.New("read docker config: the auth of an entry is not user:password")
}

// dockerConfigName is where docker/cli loads its config from, in the terms the
// user set it in.
func dockerConfigName() string {
	if os.Getenv("DOCKER_CONFIG") != "" {
		return "$DOCKER_CONFIG/config.json"
	}
	return "~/.docker/config.json"
}

// envScope is the registry the environment credential answers for.
func (k *keychain) envScope() string {
	if k.env.authority != "" {
		return k.env.authority
	}
	return k.target
}

// heldBack reports an environment credential that names no registry in a
// command that asks its built-in repository.
func (k *keychain) heldBack() bool {
	return k.env.set() && k.env.authority == "" && k.unnamed
}

// dockerConfigExists mirrors DefaultKeychain's own test for whether it will
// read a docker config, in its order: ~/.docker/config.json, then
// $DOCKER_CONFIG/config.json. When the first exists the library still loads
// from $DOCKER_CONFIG, so a per-job DOCKER_CONFIG pointed at an empty
// directory isolates the job from the home login (D118's third measurement).
func dockerConfigExists() bool {
	if home, err := os.UserHomeDir(); err == nil && isFile(filepath.Join(home, ".docker", "config.json")) {
		return true
	}
	if d := os.Getenv("DOCKER_CONFIG"); d != "" && isFile(filepath.Join(d, "config.json")) {
		return true
	}
	return false
}

func isFile(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir()
}

// podmanAuthPath is where podman's login writes: $REGISTRY_AUTH_FILE, else
// $XDG_RUNTIME_DIR/containers/auth.json. An unset XDG_RUNTIME_DIR yields no
// path rather than a relative "containers/auth.json", which would read
// whatever file of that name sits in the scan's working directory.
func podmanAuthPath() string {
	if p := os.Getenv("REGISTRY_AUTH_FILE"); p != "" {
		return p
	}
	if d := os.Getenv("XDG_RUNTIME_DIR"); d != "" {
		return filepath.Join(d, "containers", "auth.json")
	}
	return ""
}

// LoginFiles are the files a registry login is read from: docker's config.json
// in both places the chain looks, and podman's auth.json. They need not exist.
// What a credential helper keeps its logins in is not among them: assay does
// not know it.
func LoginFiles() []string {
	var files []string
	if home, err := os.UserHomeDir(); err == nil {
		files = append(files, filepath.Join(home, ".docker", "config.json"))
	}
	if d := os.Getenv("DOCKER_CONFIG"); d != "" {
		files = append(files, filepath.Join(d, "config.json"))
	}
	if p := podmanAuthPath(); p != "" {
		files = append(files, p)
	}
	return files
}

// podmanAuthName is podmanAuthPath in the terms the user set it in.
func podmanAuthName() string {
	if os.Getenv("REGISTRY_AUTH_FILE") != "" {
		return "the file REGISTRY_AUTH_FILE names"
	}
	return "$XDG_RUNTIME_DIR/containers/auth.json"
}

// podmanAuthFile is the slice of podman's auth.json assay reads — docker's
// config format, which is why it is parsed here with encoding/json rather than
// through docker/cli: importing that would make it a direct dependency.
type podmanAuthFile struct {
	Auths map[string]struct {
		Auth string `json:"auth"`
	} `json:"auths"`
}

// podmanCredential returns the podman login for r's registry, or nil when
// there is none. A missing file is no login; a file that exists and cannot be
// read or parsed is an error, because skipping it would turn a broken login
// into an anonymous pull that fails with a 401 naming the registry instead.
func podmanCredential(r authn.Resource) (authn.Authenticator, error) {
	p := podmanAuthPath()
	if p == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		// Not %w: the error quotes the path, and until the file has been read
		// nothing shows that the variable holds a path and not the JSON itself.
		// Windows refuses such a name as invalid, not as missing.
		reason := err
		var pe *fs.PathError
		if errors.As(err, &pe) {
			reason = pe.Err
		}
		return nil, fmt.Errorf("read podman auth file: %s: %w", podmanAuthName(), reason)
	}
	var f podmanAuthFile
	if err := json.Unmarshal(raw, &f); err != nil {
		// Not %v of the decode error: a syntax error quotes the offending
		// character, and in this file that character can be part of a secret.
		var se *json.SyntaxError
		if errors.As(err, &se) {
			return nil, fmt.Errorf("parse podman auth file %s: not valid JSON at byte %d", p, se.Offset)
		}
		return nil, fmt.Errorf("parse podman auth file %s: not docker's config format", p)
	}

	auth, key, ok := matchAuthKey(f, r)
	if !ok {
		return nil, nil
	}
	dec, err := base64.StdEncoding.DecodeString(auth)
	if err != nil {
		return nil, fmt.Errorf("parse podman auth file %s: the auth entry for %s is not base64", p, key)
	}
	user, pass, ok := strings.Cut(string(dec), ":")
	if !ok || user == "" || pass == "" {
		return nil, fmt.Errorf("parse podman auth file %s: the auth entry for %s is not user:password", p, key)
	}
	return &authn.Basic{Username: user, Password: pass}, nil
}

// matchAuthKey finds r's entry in the auths map. Podman writes bare hosts and
// may write repository-scoped keys (host/namespace); older docker-format files
// carry https:// URLs such as https://index.docker.io/v1/. Every key's host is
// normalised through name.NewRegistry so docker.io and index.docker.io are one
// host. A repository-scoped key wins over the bare host, the longest first —
// podman's own precedence.
//
// key is for a message: the host and repository that matched, not the entry's
// text, whose tail after a URL's host is matched against nothing.
func matchAuthKey(f podmanAuthFile, r authn.Resource) (auth, key string, ok bool) {
	reg := r.RegistryStr()
	repo := strings.TrimPrefix(r.String(), reg)
	bestLen := -1
	for k, v := range f.Auths {
		if v.Auth == "" {
			continue
		}
		host, path := k, ""
		schemed := false
		for _, s := range []string{"https://", "http://"} {
			if strings.HasPrefix(host, s) {
				host, schemed = strings.TrimPrefix(host, s), true
			}
		}
		host, path, _ = strings.Cut(host, "/")
		// A URL's path is an API version (/v1/), not a repository.
		if schemed {
			path = ""
		}
		nr, err := name.NewRegistry(host)
		if err != nil || nr.RegistryStr() != reg {
			continue
		}
		if path != "" {
			want := "/" + strings.TrimSuffix(path, "/")
			if repo != want && !strings.HasPrefix(repo, want+"/") {
				continue
			}
		}
		if len(path) > bestLen {
			auth, key, ok, bestLen = v.Auth, strings.TrimSuffix(host+"/"+path, "/"), true, len(path)
		}
	}
	return auth, key, ok
}

// AuthError is a registry's 401 or 403, worded for whoever has to fix it
// (D118): which registry, whether credentials were offered and from where,
// and the two ways to supply them. It names sources, never values.
type AuthError struct {
	// Op is what was refused, "pull" when it is empty.
	Op       string
	Ref      string
	Registry string
	Status   int
	Source   CredentialSource
	// EnvScopedTo is set when an environment credential exists but is scoped
	// by ASSAY_REGISTRY_AUTH_AUTHORITY to another registry — the case where
	// "no credentials were offered" is true and baffling at once.
	EnvScopedTo string
	// EnvHeldBack is set when an environment credential names no registry and
	// the repository is assay's built-in one.
	EnvHeldBack bool
	// VariablePassedOver is Credentials.VariablePassedOver: a login the job
	// gave in DOCKER_AUTH_CONFIG and that was never offered.
	VariablePassedOver string
	Err                error
}

func (e *AuthError) Error() string {
	status := fmt.Sprintf("%d %s", e.Status, http.StatusText(e.Status))
	var what string
	if e.Source == CredentialsNone {
		variable := string(CredentialsDockerAuthConfig) + ", "
		if e.VariablePassedOver != "" {
			variable = ""
		}
		what = fmt.Sprintf("registry %s answered %s and no credentials were offered "+
			"(the environment, %sthe docker config and the podman auth file had none for it)",
			e.Registry, status, variable)
		if e.EnvScopedTo != "" {
			what += fmt.Sprintf("; the environment credential is scoped by %s to %s",
				EnvRegistryAuthority, e.EnvScopedTo)
		}
		if e.EnvHeldBack {
			what += fmt.Sprintf("; the environment credential is set without %s, so it was not offered for "+
				"assay's own database repository: set it to %s if the credential is for that registry", EnvRegistryAuthority, e.Registry)
		}
	} else {
		what = fmt.Sprintf("registry %s answered %s to the credentials offered from %s",
			e.Registry, status, e.Source)
	}
	if e.VariablePassedOver != "" {
		what += "; " + e.VariablePassedOver
	}
	advice := fmt.Sprintf("run `docker login %s`", e.Registry)
	if e.Source == CredentialsDockerAuthConfig {
		// A docker login comes after the variable, so it would change nothing.
		advice = "correct the registry's entry in " + EnvDockerAuthConfig
	}
	op := e.Op
	if op == "" {
		op = "pull"
	}
	return fmt.Sprintf("%s %s: %s; %s, or set %s and %s (or %s): %v",
		op, e.Ref, what, advice, EnvRegistryUsername, EnvRegistryPassword, EnvRegistryToken, e.Err)
}

func (e *AuthError) Unwrap() error { return e.Err }

// asAuthError rewrites a registry's 401/403 into an AuthError and leaves every
// other error to safe. It is applied at every point a registry request can be
// refused, not only the manifest fetch: the config blob is fetched while Open
// lists the layers, and each layer blob is fetched later still, when the
// cataloger opens the layer — after Open has returned. A credential rotated
// mid-scan or a registry that refuses blob pulls by policy answers there, so
// Open wraps each registry layer's opener too.
func asAuthError(err error, ref string, kc *keychain) error {
	err = kc.safe(err)
	te := refusal(err)
	if te == nil {
		return err
	}
	ae := &AuthError{Ref: ref, Registry: kc.target, Status: te.StatusCode, Source: kc.source(),
		VariablePassedOver: kc.variablePassedOver(), Err: err}
	if ae.Source == CredentialsNone && kc.env.set() {
		if ae.EnvHeldBack = kc.heldBack(); kc.envScope() != kc.target {
			ae.EnvScopedTo = kc.envScope()
		}
	}
	return ae
}

// noTokenInAnswer is go-containerregistry's failure when a token server
// answers 200 with neither token nor access_token. The whole answer follows it.
const noTokenInAnswer = "no token in bearer response:"

// withoutTokenAnswer cuts a token server's answer out of err. The library
// prints it when it holds no token under a name it knows, and what it holds
// then is a refresh token, or a token under another name: a live credential,
// issued for the one the scan offered. Every other error is returned as it is.
func withoutTokenAnswer(err error) error {
	before, _, ok := strings.Cut(err.Error(), noTokenInAnswer)
	if !ok {
		return err
	}
	return errors.New(before + "the registry's token server answered without a token " +
		"(its answer is not shown, because it can hold a credential)")
}

// refusal returns the registry's 401 or 403 inside err, or nil when err is
// anything else. It is the one test of "the registry refused", shared by
// asAuthError and by the index walk, which must propagate a refusal it would
// otherwise skip as an unreadable entry (D118, D119).
func refusal(err error) *transport.Error {
	var te *transport.Error
	if !errors.As(err, &te) {
		return nil
	}
	if te.StatusCode != http.StatusUnauthorized && te.StatusCode != http.StatusForbidden {
		return nil
	}
	return te
}

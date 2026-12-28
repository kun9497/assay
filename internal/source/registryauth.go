package source

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
)

// RegistryAuth is D118's chain for a command that is not a scan: `db update`,
// `db build --seed`, `db push` and cmd/dbstatus (decision B5). They resolved
// through the library alone, so a login the scan used was not theirs, and
// what a helper or a registry answered was printed as the library wrote it.
//
// Two halves have to be used together. Options carries the credentials and
// keeps a refusal's body from becoming an error's text; Error rewords what
// comes back. Every error of a request made with Options goes through Error
// before it is printed.
type RegistryAuth struct{ kc *keychain }

// NewRegistryAuth reads the environment for target's registry. A half-set
// credential is an error, before any request.
//
// named says whether the user named the registry. An environment credential
// with no ASSAY_REGISTRY_AUTH_AUTHORITY is bound to the registry the command
// was pointed at; a built-in reference points nowhere the user chose, and a
// job that sets a credential for the image it scans would send it there.
func NewRegistryAuth(target name.Reference, named bool) (*RegistryAuth, error) {
	kc, err := newKeychain(target)
	if err != nil {
		return nil, err
	}
	kc.unnamed = !named
	return &RegistryAuth{kc}, nil
}

// Options are the options of every request to the registry. next is what
// makes them; the caller's own transport, or remote.DefaultTransport.
func (a *RegistryAuth) Options(ctx context.Context, next http.RoundTripper) []remote.Option {
	return a.kc.options(ctx, next)
}

// Error words err for whoever reads the command's output: a 401 or 403 as an
// *AuthError, and any other with nothing in it that can be a secret. op is
// what failed, "pull" or "push", and ref what it was asked of. The original
// is still there for errors.Is and errors.As.
func (a *RegistryAuth) Error(op, ref string, err error) error {
	err = asAuthError(err, ref, a.kc)
	if ae, ok := err.(*AuthError); ok {
		ae.Op = op
	}
	return err
}

// Notes is what the scan says of its credentials, for the other commands to
// say in the same words: which source answered, and a DOCKER_AUTH_CONFIG that
// was passed over. Empty when there is nothing to say.
func (a *RegistryAuth) Notes() []string {
	return Credentials{Registry: a.kc.target, Source: a.kc.source(),
		VariablePassedOver: a.kc.variablePassedOver()}.Notes()
}

// Notes are the lines a command prints about the credentials it used.
func (c Credentials) Notes() []string {
	var out []string
	if c.Source != CredentialsNone {
		out = append(out, fmt.Sprintf("registry credentials for %s: from %s", c.Registry, c.Source))
	}
	if c.VariablePassedOver != "" {
		out = append(out, "warning: "+c.VariablePassedOver)
	}
	return out
}

func (k *keychain) options(ctx context.Context, next http.RoundTripper) []remote.Option {
	return []remote.Option{remote.WithContext(ctx), remote.WithAuthFromKeychain(k),
		remote.WithTransport(&answerTransport{kc: k, next: next})}
}

// minSecret is the shortest value that is looked for in an answer. A shorter
// one is found in ordinary words, and replacing those would leave no message.
const minSecret = 4

const notShown = "[not shown]"

// remember keeps the values a credential is made of, to be taken out of
// whatever a registry answers.
func (k *keychain) remember(a authn.Authenticator) {
	c, err := a.Authorization()
	if err != nil || c == nil {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.users == nil {
		k.users, k.secrets = map[string]bool{}, map[string]bool{}
	}
	if len(c.Username) >= minSecret {
		k.users[c.Username] = true
	}
	for _, s := range []string{c.Password, c.Auth, c.IdentityToken, c.RegistryToken} {
		if len(s) >= minSecret {
			k.secrets[s] = true
		}
	}
}

// withoutSecrets takes the remembered values out of s, and the user names too
// when users is set: a name is also part of a repository's, which an error of
// this package's own has to be able to print.
func (k *keychain) withoutSecrets(s string, users bool, more ...string) string {
	k.mu.Lock()
	var values []string
	for v := range k.secrets {
		values = append(values, v)
	}
	if users {
		for v := range k.users {
			values = append(values, v)
		}
	}
	k.mu.Unlock()
	for _, v := range more {
		if len(v) >= minSecret {
			values = append(values, v)
		}
	}
	// The longest first, so that a value inside another leaves no rest of it.
	slices.SortFunc(values, func(a, b string) int {
		return cmp.Or(cmp.Compare(len(b), len(a)), strings.Compare(a, b))
	})
	for _, v := range values {
		s = strings.ReplaceAll(s, v, notShown)
	}
	return s
}

// answerTransport keeps two answers from reaching the library, which puts
// them into an error whole. It sits below the library because the text is
// then never made, wherever along the way the error is formatted.
//
//   - The body of an answer that is no success. One in the registry format
//     (an errors list) keeps its codes, messages and details, less the
//     credentials this process sent; any other body is dropped, and the
//     status is the diagnosis. A redirect leads to a store whose refusal
//     quotes the signature it was sent, or the string it was made from.
//   - A Location that is not an address, which net/http quotes.
type answerTransport struct {
	kc   *keychain
	next http.RoundTripper
}

func (t *answerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(r)
	if err != nil {
		return resp, err
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		if _, err := r.URL.Parse(loc); err != nil {
			resp.Body.Close()
			return nil, fmt.Errorf("%s answered %d with a Location that is not an address (not shown, because it can hold a credential)",
				r.URL.Host, resp.StatusCode)
		}
	}
	if resp.StatusCode < 300 || r.Method == http.MethodHead || resp.Body == nil {
		return resp, nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxRefusalBytes+1))
	resp.Body.Close()
	if err != nil || len(b) > maxRefusalBytes {
		b = nil
	}
	_, sent, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	b = t.kc.registryErrors(b, sent)
	resp.Body = io.NopCloser(bytes.NewReader(b))
	resp.ContentLength = int64(len(b))
	resp.Header.Del("Content-Length")
	return resp, nil
}

// maxRefusalBytes is the library's own bound on the body of a refusal.
const maxRefusalBytes = 64 << 10

// registryErrors is a refusal's body reduced to its errors list, or nil when
// it has none. It reads the list as the library does, so a caller that tests
// for a code (MANIFEST_UNKNOWN) finds what it found.
func (k *keychain) registryErrors(body []byte, sent string) []byte {
	var a struct {
		Errors []transport.Diagnostic `json:"errors"`
	}
	// The error is ignored as the library ignores it: what was read before a
	// field of another type counts.
	_ = json.Unmarshal(body, &a)
	if len(a.Errors) == 0 {
		return nil
	}
	clean := func(s string) string { return k.withoutSecrets(s, true, sent) }
	for i := range a.Errors {
		d := &a.Errors[i]
		d.Code = transport.ErrorCode(clean(string(d.Code)))
		d.Message = clean(d.Message)
		d.Detail = cleanValue(d.Detail, clean)
	}
	out, err := json.Marshal(a)
	if err != nil {
		return nil
	}
	return out
}

// cleanValue applies clean to every string in a decoded JSON value.
func cleanValue(v any, clean func(string) string) any {
	switch v := v.(type) {
	case string:
		return clean(v)
	case []any:
		for i := range v {
			v[i] = cleanValue(v[i], clean)
		}
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, e := range v {
			out[clean(key)] = cleanValue(e, clean)
		}
		return out
	}
	return v
}

// safeError is a registry error with its text replaced.
type safeError struct {
	msg string
	err error
}

func (e *safeError) Error() string { return e.msg }
func (e *safeError) Unwrap() error { return e.err }

// safe takes out of err's text what answerTransport cannot: the library and
// net/http put the address of a request that failed into their errors, and
// after a redirect that is a signed one. err itself is returned when there is
// nothing to take out.
func (k *keychain) safe(err error) error {
	err = withoutTokenAnswer(err)
	msg := err.Error()
	// A decoder quotes the character it stopped at, or the number: a token
	// server's answer is what it was reading.
	var se *json.SyntaxError
	var te *json.UnmarshalTypeError
	switch {
	case errors.As(err, &se):
		msg = strings.ReplaceAll(msg, se.Error(), fmt.Sprintf("the answer is not valid JSON at byte %d", se.Offset))
	case errors.As(err, &te):
		msg = strings.ReplaceAll(msg, te.Error(), fmt.Sprintf("the answer is not in the format expected at byte %d", te.Offset))
	}
	msg = k.withoutSecrets(withoutAddressSecrets(msg), false)
	if msg == err.Error() {
		return err
	}
	return &safeError{msg, err}
}

// address is a URL in an error's text: quoted, when it can hold a space, or
// bare to the next one.
var address = regexp.MustCompile(`"[A-Za-z][A-Za-z0-9+.-]*://(?:[^"\\]|\\.)*"|[A-Za-z][A-Za-z0-9+.-]*://[^\s"]+`)

// withoutAddressSecrets takes the user, the query and the fragment out of
// every URL in msg. The whole query goes, not the names that look secret:
// which ones are is each store's own business.
func withoutAddressSecrets(msg string) string {
	return address.ReplaceAllStringFunc(msg, func(m string) string {
		if m[0] == '"' {
			return `"` + shownAddress(m[1:len(m)-1]) + `"`
		}
		// What ends a sentence or introduces the next part is not the URL's.
		bare := strings.TrimRight(m, ":;,.)")
		return shownAddress(bare) + m[len(bare):]
	})
}

func shownAddress(s string) string {
	_, invalid := url.Parse(s)
	scheme, rest, _ := strings.Cut(s, "://")
	query := ""
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest, query = rest[:i], "?"+notShown
	}
	host := rest
	if invalid == nil {
		// Only what comes before the path can be a user; in an address that
		// does not parse, a password can hold the slash.
		host, _, _ = strings.Cut(rest, "/")
	}
	if i := strings.LastIndex(host, "@"); i >= 0 {
		rest = rest[i+1:]
	}
	return scheme + "://" + rest + query
}

// digestAfterAt is what follows the @ of a reference that names a digest.
var digestAfterAt = regexp.MustCompile(`^sha\d+:[^@]*$`)

// ShownReference is ref as it may be printed and recorded. It differs from
// ref only for text that is no reference and can hold a credential: a user
// and password before the registry, or the query of a URL.
func ShownReference(ref string) string {
	scheme, rest, isURL := strings.Cut(ref, "://")
	if !isURL {
		scheme, rest = "", ref
	} else {
		scheme += "://"
		if i := strings.IndexAny(rest, "?#"); i >= 0 {
			rest = rest[:i]
		}
	}
	host, digest := rest, ""
	if i := strings.LastIndex(rest, "@"); i >= 0 && digestAfterAt.MatchString(rest[i+1:]) {
		host, digest = rest[:i], rest[i:]
	}
	if !isURL {
		// Without a scheme, app@v2 and a path are likelier than a login:
		// only user:password@ before the first separator is one.
		if i := strings.IndexAny(host, `/\`); i >= 0 {
			host, digest = host[:i], host[i:]+digest
		}
		if i := strings.LastIndex(host, "@"); i < 0 || !strings.Contains(host[:i], ":") {
			return ref
		}
	}
	return scheme + host[strings.LastIndex(host, "@")+1:] + digest
}

// ErrReferenceHoldsMore is why text ShownReference shortens is refused.
var ErrReferenceHoldsMore = errors.New("a reference holds no scheme, user, password or query (what it held is not shown); " +
	"give a login as " + EnvRegistryUsername + " and " + EnvRegistryPassword + ", or with `docker login`")

// ParseReference is name.ParseReference with an error that can be printed.
func ParseReference(ref string) (name.Reference, error) {
	r, err := name.ParseReference(ref)
	if err == nil {
		return r, nil
	}
	if shown := ShownReference(ref); shown != ref {
		return nil, fmt.Errorf("%q is not a valid reference: %w", shown, ErrReferenceHoldsMore)
	}
	return nil, fmt.Errorf("%q is not a valid reference: %w", ref, err)
}

// withoutHelperStderr runs f with the process's stderr closed to what f
// starts, unless a person is reading it. docker's library connects a
// credential helper to os.Stderr directly, past every writer a command was
// given, and a helper that fails says there what it was working with. A
// device login prompts there too, and that has to be seen: so the stream is
// left alone on a terminal, and withheld where it would be kept.
func withoutHelperStderr(f func()) {
	real := os.Stderr
	if real == nil {
		f()
		return
	}
	if fi, err := real.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		f()
		return
	}
	// Failing to open it leaves the helper no stderr at all, which is what is
	// wanted.
	null, _ := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	os.Stderr = null
	defer func() {
		os.Stderr = real
		if null != nil {
			null.Close()
		}
	}()
	f()
}

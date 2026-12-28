// Command dbstatus writes status.json, the public freshness signal for the
// published database (D138). The publish and sign workflows run it after
// every run, success or failure, and commit its output to the `status`
// branch, where it is served at
// https://raw.githubusercontent.com/kun9497/assay/status/status.json.
//
// It answers the two questions nothing else answered for a customer or a
// monitor: is the database still being published (lastSuccess), and what
// is on the tag right now (published: digest, build date, data date,
// signature). It reads the live tag rather than trusting the run it was
// called from, because the tag is what `db update` will fetch: after a
// failed night it is the previous night's artifact, and that is the truth
// to report.
//
// Not shipped by `make build`; the workflows run it with `go run`.
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/kun9497/assay/internal/dbartifact"
	"github.com/kun9497/assay/internal/dbcmd"
	"github.com/kun9497/assay/internal/dbcmd/trust"
	"github.com/kun9497/assay/internal/source"
)

// Status is status.json. Fields are only ever added, so a consumer of an
// earlier schemaVersion keeps working.
type Status struct {
	SchemaVersion int       `json:"schemaVersion"`
	GeneratedAt   time.Time `json:"generatedAt"`
	// LastRun is the most recent nightly publish (db-publish), whatever
	// its result. Other workflows refresh Published only.
	LastRun *Run `json:"lastRun,omitempty"`
	// LastSuccess is the most recent run that succeeded. A monitor alerts
	// when it is older than a day and a half: the nightly runs every 24h.
	LastSuccess *Run `json:"lastSuccess,omitempty"`
	// Published describes what the tag served when it was last read.
	Published *Artifact `json:"published,omitempty"`
	// PublishedError is set when the tag could not be read this time; the
	// previous Published is kept beside it, with its own ObservedAt.
	PublishedError string `json:"publishedError,omitempty"`
}

type Run struct {
	Workflow   string    `json:"workflow"`
	Result     string    `json:"result"`
	FinishedAt time.Time `json:"finishedAt"`
	URL        string    `json:"url"`
}

type Artifact struct {
	Reference      string    `json:"reference"`
	Digest         string    `json:"digest"`
	SchemaVersion  int       `json:"schemaVersion"`
	BuiltAt        time.Time `json:"builtAt"`
	DataAsOf       time.Time `json:"dataAsOf"`
	DataAsOfSource string    `json:"dataAsOfSource,omitempty"`
	// Signed is never omitted: false is the outage D137 made possible,
	// and an absent field would read as "not reported".
	Signed         bool      `json:"signed"`
	SignedBy       string    `json:"signedBy,omitempty"`
	SignatureError string    `json:"signatureError,omitempty"`
	ObservedAt     time.Time `json:"observedAt"`
	// Held is each ecosystem key whose feed was not found when the artifact
	// was built and whose advisories are an earlier build's (D110 revised
	// 2026-12-28), oldest data first. Never omitted: null is an artifact that
	// does not say, [] one that holds nothing.
	Held []Held `json:"held"`
}

// Held is one held key and the date its data was last current.
type Held struct {
	Key   string    `json:"key"`
	Since time.Time `json:"since"`
}

// statusSchemaVersion is status.json's contract version; docs/compatibility.md
// states what a bump means. 2 added published.held.
const statusSchemaVersion = 2

// publishWorkflow is the one workflow whose runs set lastRun/lastSuccess.
const publishWorkflow = "db-publish"

// Seams for tests: the clock, and the keys a signature is verified against
// (the embedded production keys cannot sign anything in a test).
var (
	now         = func() time.Time { return time.Now().UTC() }
	trustedKeys = trust.TrustedKeys
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dbstatus", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ref := fs.String("ref", dbcmd.Ref(dbcmd.DefaultRef), "the published tag to describe")
	prev := fs.String("prev", "", "the previous status.json, if any")
	out := fs.String("out", "status.json", "where to write status.json")
	workflow := fs.String("workflow", "", "the workflow reporting (db-publish, db-sign, db-backfill)")
	result := fs.String("result", "", "the run's result: success, failure or cancelled")
	runURL := fs.String("run-url", "", "the run's URL")
	heldOut := fs.String("held-out", "", "also write the published artifact's held keys here, for scripts/held-alert.sh")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	switch *result {
	case "success", "failure", "cancelled":
	default:
		fmt.Fprintf(stderr, "error: -result %q, want success, failure or cancelled\n", *result)
		return 2
	}
	if *workflow == "" {
		fmt.Fprintln(stderr, "error: -workflow is required")
		return 2
	}

	var s Status
	if *prev != "" {
		b, err := os.ReadFile(*prev)
		switch {
		case err == nil:
			if err := json.Unmarshal(b, &s); err != nil {
				// A corrupt previous status is replaced, not fatal: the
				// next one is written from the live tag either way.
				fmt.Fprintf(stderr, "warning: previous status %s is not JSON (%v); starting fresh\n", *prev, err)
				s = Status{}
			}
		case errors.Is(err, os.ErrNotExist):
		default:
			fmt.Fprintf(stderr, "error: read %s: %v\n", *prev, err)
			return 1
		}
	}

	at := now()
	s.SchemaVersion = statusSchemaVersion
	s.GeneratedAt = at
	// The run fields are the nightly publish's alone: a db-sign dispatched
	// by hand refreshes `published` (so a fixed signature shows at once)
	// but must not move lastSuccess, or one manual success would hide a
	// week of failed nightlies from a monitor alerting on it.
	if *workflow == publishWorkflow {
		r := &Run{Workflow: *workflow, Result: *result, FinishedAt: at, URL: *runURL}
		s.LastRun = r
		if *result == "success" {
			s.LastSuccess = r
		}
	}

	a, err := describe(context.Background(), *ref, at, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "warning: could not read %s: %v (keeping the previous description)\n", source.ShownReference(*ref), err)
		s.PublishedError = err.Error()
	} else {
		s.Published = a
		s.PublishedError = ""
	}

	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "error: encode status: %v\n", err)
		return 1
	}
	if err := os.WriteFile(*out, append(b, '\n'), 0o644); err != nil {
		fmt.Fprintf(stderr, "error: write %s: %v\n", *out, err)
		return 1
	}
	if *heldOut != "" {
		if err := os.WriteFile(*heldOut, []byte(heldLines(s.Published, at)), 0o644); err != nil {
			fmt.Fprintf(stderr, "error: write %s: %v\n", *heldOut, err)
			return 1
		}
	}
	fmt.Fprintf(stdout, "%s\n", b)
	return 0
}

// heldLines is what scripts/held-alert.sh reads: "unknown" when the artifact
// does not say what it holds, "none", or "held" and one line per key -- the
// days its data is old as of at, the date it was last current and the key,
// tab-separated, oldest first. The days are counted from the data's date and
// not from the first held night: what a user is owed is the age of the data.
// They are counted from the published artifact, kept from an earlier status
// when the tag could not be read, so they go on through failed nights.
func heldLines(a *Artifact, at time.Time) string {
	switch {
	case a == nil || a.Held == nil:
		return "unknown\n"
	case len(a.Held) == 0:
		return "none\n"
	}
	var b strings.Builder
	b.WriteString("held\n")
	for _, h := range a.Held {
		fmt.Fprintf(&b, "%d\t%s\t%s\n", int(at.Sub(h.Since)/(24*time.Hour)), h.Since.UTC().Format("2006-01-02"), h.Key)
	}
	return b.String()
}

// heldKeys is held as a list, oldest data first; nil stays nil.
func heldKeys(held map[string]time.Time) []Held {
	if held == nil {
		return nil
	}
	out := []Held{}
	for key, since := range held {
		out = append(out, Held{Key: key, Since: since})
	}
	slices.SortFunc(out, func(a, b Held) int {
		return cmp.Or(a.Since.Compare(b.Since), cmp.Compare(a.Key, b.Key))
	})
	return out
}

// describe reads the tag's manifest and signature. A missing or invalid
// signature is part of the description, not an error: the artifact was
// read, and "unsigned" is what there is to say about it.
//
// The errors go into status.json, which is published, so each is worded by
// the credential chain's own Error (D118).
func describe(ctx context.Context, ref string, at time.Time, stderr io.Writer) (*Artifact, error) {
	r, err := source.ParseReference(ref)
	if err != nil {
		return nil, err
	}
	auth, err := dbcmd.RegistryAuth(r)
	if err != nil {
		return nil, err
	}
	words := func(err error) error { return auth.Error("pull", r.String(), err) }
	opts := auth.Options(ctx, remote.DefaultTransport)
	img, err := remote.Image(r, opts...)
	if err != nil {
		return nil, auth.Fail(stderr, "pull", r.String(), err)
	}
	auth.Say(stderr)
	d, err := img.Digest()
	if err != nil {
		return nil, words(err)
	}
	m, err := dbartifact.MetaOf(img)
	if err != nil {
		return nil, words(err)
	}
	a := &Artifact{
		Reference: r.String(), Digest: d.String(), SchemaVersion: m.SchemaVersion,
		BuiltAt: m.BuiltAt, DataAsOf: m.DataAsOf, DataAsOfSource: m.DataAsOfSource, ObservedAt: at,
		Held: heldKeys(m.Held),
	}
	keyID, err := trust.Verify(ctx, r.Context(), d, trustedKeys(), opts...)
	switch {
	case err == nil:
		a.Signed, a.SignedBy = true, keyID
	case errors.Is(err, trust.ErrNotSigned), errors.Is(err, trust.ErrNoKeyVerifies):
		// A finding about the artifact: published as signed:false.
		a.SignatureError = words(err).Error()
	default:
		// The signature could not be fetched (a 403, a 5xx after retries).
		// That says nothing about whether the artifact is signed, and
		// signed:false is the outage signal, so the read as a whole fails
		// and the previous description is kept beside the error.
		return nil, fmt.Errorf("read signature: %w", words(err))
	}
	return a, nil
}

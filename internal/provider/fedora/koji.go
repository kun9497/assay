package fedora

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/kun9497/assay/internal/advisory"
	"github.com/kun9497/assay/internal/provider/buildepoch"
	"github.com/kun9497/assay/internal/store"
)

// DefaultKojiURL is Fedora's build system, which made every build Bodhi
// ships and answers anonymously.
const DefaultKojiURL = "https://koji.fedoraproject.org/kojihub"

// kojiBatch is how many builds one request asks about. 7,990 fixes were 40
// requests of this size on 2026-12-24.
const kojiBatch = 200

// kojiMaxBytes caps one answer. A build is about 3 KB of XML.
const kojiMaxBytes = 16 << 20

// kojiEpochs asks Koji for the epoch of each build, by its name-version-
// release, which is Koji's own key for a build. A build it does not know, or
// answers about in a shape this does not read, is absent from the result. An
// error comes with what was answered.
func kojiEpochs(ctx context.Context, url string, nvrs []string) (map[string]int, error) {
	out := map[string]int{}
	err := buildepoch.Each(ctx, slices.Collect(slices.Chunk(nvrs, kojiBatch)), func(batch []string) error {
		data, _, err := buildepoch.Request(ctx, url, kojiRequest(batch), kojiMaxBytes)
		if err != nil {
			return err
		}
		if err := readKoji(data, batch, out); err != nil {
			return fmt.Errorf("%s: %w", url, err)
		}
		return nil
	})
	return out, err
}

// kojiRequest is one XML-RPC multiCall of getBuild.
func kojiRequest(nvrs []string) []byte {
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0"?><methodCall><methodName>multiCall</methodName><params><param><value><array><data>`)
	for _, n := range nvrs {
		b.WriteString(`<value><struct><member><name>methodName</name><value><string>getBuild</string></value></member>` +
			`<member><name>params</name><value><array><data><value><string>`)
		_ = xml.EscapeText(&b, []byte(n)) // a bytes.Buffer does not fail
		b.WriteString(`</string></value></data></array></value></member></struct></value>`)
	}
	b.WriteString(`</data></array></value></param></params></methodCall>`)
	return b.Bytes()
}

// rpcValue is the part of an XML-RPC value this reads.
type rpcValue struct {
	Int     *string     `xml:"int"`
	String  *string     `xml:"string"`
	Nil     *struct{}   `xml:"nil"`
	Array   []rpcValue  `xml:"array>data>value"`
	Members []rpcMember `xml:"struct>member"`
}

type rpcMember struct {
	Name  string   `xml:"name"`
	Value rpcValue `xml:"value"`
}

func (v rpcValue) member(name string) (rpcValue, bool) {
	for _, m := range v.Members {
		if m.Name == name {
			return m.Value, true
		}
	}
	return rpcValue{}, false
}

// readKoji adds the epochs one multiCall answer states to out. The answer is
// one element per call, in order: a list holding the build, a list holding
// nil for a build Koji does not know, or a fault. Each build is taken only
// under the name it gives itself, so an answer out of step with the question
// cannot put one build's epoch on another.
func readKoji(data []byte, asked []string, out map[string]int) error {
	var doc struct {
		XMLName xml.Name  `xml:"methodResponse"`
		Fault   *rpcValue `xml:"fault>value"`
		Param   *rpcValue `xml:"params>param>value"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("decode: %w", err)
	}
	if doc.Fault != nil {
		reason := "no reason given"
		if s, ok := doc.Fault.member("faultString"); ok && s.String != nil {
			reason = *s.String
		}
		return fmt.Errorf("koji refused the request: %s", reason)
	}
	if doc.Param == nil || len(doc.Param.Array) != len(asked) {
		return errors.New("koji's answer does not hold one element for each build asked about")
	}
	for i, answer := range doc.Param.Array {
		if len(answer.Array) != 1 {
			continue // a fault: a name Koji cannot read
		}
		build := answer.Array[0]
		if nvr, ok := build.member("nvr"); !ok || nvr.String == nil || *nvr.String != asked[i] {
			continue
		}
		// Koji's states: 1 complete, 2 deleted (built, and its files since
		// removed). The others, a failed build among them, shipped nothing.
		if s, ok := build.member("state"); !ok || s.Int == nil || (*s.Int != "1" && *s.Int != "2") {
			continue
		}
		epoch, ok := build.member("epoch")
		switch {
		case !ok:
		case epoch.Nil != nil:
			out[asked[i]] = 0
		case epoch.Int != nil:
			if n, err := strconv.Atoi(strings.TrimSpace(*epoch.Int)); err == nil && n >= 0 {
				out[asked[i]] = n
			}
		}
	}
	return nil
}

// crossCheck holds every fix against Koji's record of the same build and
// stores the ones it changes. It returns the fixes that are answered, which
// restoreEpochs must leave alone, with whether each may be evidence for
// another build; split is what is to be done once restoreEpochs has read the
// fixes, because a fix whose epoch stays uncertain becomes two ranges.
//
// What an earlier build of the database learned (prior) stands in for a
// build Koji does not answer about tonight. A build's epoch does not change,
// so the answer cannot have gone stale, and without it one night of Koji
// being down would put 19 fixes back below every installed build. A build
// Koji holds without an epoch, as Bodhi says, is remembered where another fix
// of the package has one, because restoreEpochs would put that one on it; for
// the rest, nearly every fix of the feed, there is nothing to put.
func (p *Provider) crossCheck(ctx context.Context, advs []advisory.Advisory, st *stats) (answered map[*string]bool, learned map[string]store.BuildEpoch, split func()) {
	type fix struct {
		aff       *advisory.Affected
		published *string
		epoch     int
		vr        string
	}
	var fixes []fix
	var nvrs []string
	asked := map[string]bool{}
	for i := range advs {
		for j := range advs[i].Affected {
			aff := &advs[i].Affected[j]
			for _, r := range aff.Ranges {
				for k := range r.Events {
					if r.Events[k].Fixed == "" {
						continue
					}
					f := fix{aff: aff, published: &r.Events[k].Fixed}
					f.epoch, f.vr = cutEpoch(*f.published)
					fixes = append(fixes, f)
					if nvr := aff.Name + "-" + f.vr; !asked[nvr] {
						asked[nvr] = true
						nvrs = append(nvrs, nvr)
					}
				}
			}
		}
	}

	koji := map[string]int{}
	if p.kojiURL == "" {
		fmt.Fprintln(p.progress, "fedora: the Koji cross-check is off (FEDORA_KOJI_ENABLE=0): a fix Bodhi states without its epoch stays so unless an earlier build or another update settles it")
	} else {
		kctx, cancel := context.WithTimeout(ctx, buildepoch.Budget)
		var err error
		koji, err = kojiEpochs(kctx, p.kojiURL, nvrs)
		cancel()
		if err != nil {
			fmt.Fprintf(p.progress, "fedora: Koji did not answer for every build; the fixes it did not answer for are kept as Bodhi or an earlier build states them: %v\n", err)
		}
	}
	st.KojiAsked, st.KojiAnswered = len(nvrs), len(koji)

	answered, learned = map[*string]bool{}, map[string]store.BuildEpoch{}
	hasEpoch := map[string]bool{} // packages Bodhi or Koji gives an epoch
	for _, f := range fixes {
		if f.epoch > 0 || koji[f.aff.Name+"-"+f.vr] > 0 {
			hasEpoch[f.aff.Name] = true
		}
	}
	var uncertain []func()
	for _, f := range fixes {
		key := buildepoch.Key(f.aff.Name, *f.published)
		e, change := p.prior[key]
		if epoch, ok := koji[f.aff.Name+"-"+f.vr]; ok {
			e, change = buildepoch.Judge(f.epoch, []int{epoch})
			answered[f.published] = true
			change = change && (e.High > 0 || hasEpoch[f.aff.Name])
		} else if change {
			st.EpochsFromSeed++
		}
		if !change {
			continue
		}
		learned[key] = e
		answered[f.published] = e.Low == e.High
		if e.Low == e.High {
			*f.published = buildepoch.Evr(e.Low, f.vr)
			if e.Low == f.epoch {
				st.EpochsConfirmed++
			} else {
				st.EpochsFromKoji++
			}
			continue
		}
		st.EpochsUncertain++
		uncertain = append(uncertain, func() { f.aff.Ranges = buildepoch.Ranges(e, f.vr) })
	}
	return answered, learned, func() {
		for _, apply := range uncertain {
			apply()
		}
	}
}

// cutEpoch splits a version rpmEVR wrote: a number and a colon, or neither.
func cutEpoch(evr string) (int, string) {
	e, rest, ok := strings.Cut(evr, ":")
	if !ok {
		return 0, evr
	}
	n, _ := strconv.Atoi(e)
	return n, rest
}

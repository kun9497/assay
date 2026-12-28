#!/bin/sh
# Harness for scripts/held-alert.sh (D110 revised 2026-12-28): a fake `gh` on
# PATH records every call. FAKE_FOUND is what the lookup prints: the open
# issue's number and the stage its text last announced.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin"
cat >"$tmp/bin/gh" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" | head -n 1 | cut -c1-60 >>"$FAKE_LOG"
printf '%s\n' "$*" >>"$FAKE_LOG.full"
[ "$1 $2" = "${FAKE_FAILS:-}" ] && { echo "HTTP 502" >&2; exit 1; }
case "$1 $2" in
"issue list")
	# Last argument: the filter gh hands to jq.
	for a in "$@"; do last=$a; done
	printf '%s' "$last" >"$FAKE_LOG.jq"
	[ -n "${FAKE_FOUND:-}" ] && echo "$FAKE_FOUND"
	exit 0
	;;
"issue create") echo "https://github.com/o/r/issues/42" ;;
esac
exit 0
EOF
chmod +x "$tmp/bin/gh"

fail=0
bad() { echo "FAIL $1"; shift; printf '  %s\n' "$@"; fail=1; }
row() { printf '%s\t%s\t%s\n' "$1" "$2" "$3"; }

# run <name> <found> <HELD>: leaves $code, $calls (first three words each)
# and $full (every argument).
run() {
	log="$tmp/$1.log"; : >"$log"; : >"$log.full"
	set +e
	FAKE_LOG="$log" FAKE_FOUND="$2" FAKE_FAILS="${FAILS:-}" HELD="$3" GH_REPO=someone/assay PATH="$tmp/bin:$PATH" \
		sh "$here/held-alert.sh" https://example.test/run/1 >"$tmp/$1.out" 2>&1
	code=$?
	set -e
	calls=$(cut -d' ' -f1-3 "$log")
	full=$(cat "$log.full")
}
# check <name> <found> <HELD> <want-exit> <want calls>
check() {
	run "$1" "$2" "$3"
	if [ "$code" != "$4" ] || [ "$calls" != "$5" ]; then
		bad "$1 (exit $code, want $4)" "calls:" "$calls" "want:" "$5" "$(cat "$tmp/$1.out")"
	else
		echo "ok   $1"
	fi
}
says() { case "$full" in *"$2"*) echo "ok   $1" ;; *) bad "$1" "no '$2' in:" "$full" ;; esac; }
silent() { case "$full" in *"$2"*) bad "$1" "'$2' in:" "$full" ;; *) echo "ok   $1" ;; esac; }

list="issue list --label"
opened="$list
label create ops-alert
issue create --title
issue pin 42"

check nothing-held "" none 0 "$list"
check unknown-leaves-it "7 14" unknown 0 ""
check empty-leaves-it "7 14" "" 0 ""
check nonsense "7 14" nonsense 2 ""
check held-without-rows "7 14" held 2 "$list"
check held-with-a-broken-row "7 14" "held
$(row 8 2026-12-18 'Photon OS:4')
Photon OS:5" 2 "$list"

# The first nights: opened and pinned, no stage reached.
check opened-young "" "held
$(row 6 2026-12-18 'Photon OS:4')" 0 "$opened"
says young-names-the-key '- `Photon OS:4`: data of 2026-12-18, 6 day(s) old'
says young-carries-stage-0 'held-stage: 0'
says young-carries-the-label '--label ops-alert'
silent young-mentions-nobody '@someone'

# An open issue is not commented on by a night that reaches nothing new.
check quiet-night "7 7" "held
$(row 9 2026-12-18 'Photon OS:4')" 0 "$list
issue edit 7"
says quiet-night-refreshes-the-text '9 day(s) old'
says quiet-night-keeps-the-stage 'held-stage: 7'

reached="$list
issue comment 7
issue edit 7
issue edit 7"
check seven "7 0" "held
$(row 7 2026-12-18 'Photon OS:4')" 0 "$reached"
says seven-tells-the-owner '**7 days.** @someone'
says seven-assigns '--add-assignee someone'
says seven-is-recorded 'held-stage: 7'
silent seven-is-not-fourteen '**14 days.**'

# The oldest of several keys decides, whatever the order.
check fourteen "7 7" "held
$(row 2 2026-12-30 'Other:1')
$(row 14 2026-12-18 'Photon OS:4')" 0 "$reached"
says fourteen-asks-for-a-substitute '**14 days.** Verify a substitute source'
silent fourteen-does-not-repeat-seven '**7 days.** @'
check thirteen-is-not-fourteen "7 7" "held
$(row 13 2026-12-18 'Photon OS:4')" 0 "$list
issue edit 7"

check thirty "7 14" "held
$(row 31 2026-12-18 'Photon OS:4')" 0 "$reached"
says thirty-judges-support '**30 days.** Judge support'

# Opened late: every stage already passed is announced, and the issue is
# created at stage 0 so that a comment that failed is asked for again.
check opened-late "" "held
$(row 15 2026-12-18 'Photon OS:4')" 0 "$opened
issue comment 42
issue edit 42
issue edit 42"
says late-seven '**7 days.** @someone'
says late-fourteen '**14 days.**'
says late-created-at-0 'held-stage: 0'
says late-recorded 'held-stage: 14'

# The stages are the issue's, by its oldest key. That key returning takes the
# text's stage down with no comment for one the younger key had passed, and
# the younger key's next stage is announced.
check oldest-returned "7 30" "held
$(row 9 2026-12-18 'Other:1')" 0 "$list
issue edit 7"
says oldest-returned-lowers-the-stage 'held-stage: 7'
says oldest-returned-lists-the-younger '- `Other:1`: data of 2026-12-18, 9 day(s) old'
check younger-reaches-its-next "7 7" "held
$(row 14 2026-12-18 'Other:1')" 0 "$reached"
says younger-next-is-announced '**14 days.**'

# A stage whose comment failed is not recorded as announced.
FAILS="issue comment" run comment-fails "7 7" "held
$(row 14 2026-12-18 'Photon OS:4')"
if [ "$code" != 0 ] && [ "$calls" = "$list
issue comment 7" ]; then echo "ok   comment-fails"; else bad "comment-fails (exit $code)" "$calls"; fi

# Closed by an artifact that holds nothing, and by nothing else.
check released "7 14" none 0 "$list
issue comment 7
issue unpin 7
issue close 7"
for h in none "held
$(row 8 2026-12-18 'Photon OS:4')"; do
	FAILS="issue list" run lookup-fails "7 0" "$h"
	if [ "$code" != 0 ] && [ "$calls" = "$list" ]; then echo "ok   lookup-fails"; else bad "lookup-fails (exit $code)" "$calls"; fi
done

# The lookup's filter, on what gh hands it. gh carries its own jq, so the
# filter is run with the runner's; a developer's machine may have none.
if command -v jq >/dev/null 2>&1; then
	run filter "7 14" none
	got=$(printf '%s' '[{"number":3,"title":"ops: db-publish is failing","body":"held-stage: 30"},
{"number":5,"title":"ops: published data is held from an earlier build","body":"x\n\nheld-stage: 14"},
{"number":6,"title":"ops: published data is held from an earlier build","body":null}]' | jq -r "$(cat "$tmp/filter.log.jq")" | tr -d '\r')
	if [ "$got" = "5 14
6 0" ]; then echo "ok   lookup-filter"; else bad lookup-filter "$got"; fi
elif [ -n "${CI:-}" ]; then
	bad lookup-filter "no jq on a CI runner"
else
	echo "not run: lookup-filter (no jq here)"
fi

[ "$fail" = 0 ] && echo "held-alert harness: all cases passed"
exit "$fail"

#!/bin/sh
# Keeps one pinned issue open while the published database holds any key
# from an earlier build (D110 revised 2026-12-28): a feed that was not found,
# whose advisories stand still behind a publish that succeeds. ops-alert.sh's
# issue closes on that success, so it cannot carry this.
#
#   HELD="$(cat held.txt)" sh scripts/held-alert.sh <run-url>
#
# HELD is what `cmd/dbstatus -held-out` wrote about the artifact on the tag:
#   none      nothing is held: say so on the open issue, unpin and close it.
#   held      then one line per key, "<days>\t<date>\t<key>", the days the
#             key's data is old by its own date, not since the first held
#             night: open the issue, or bring its text up to date.
#   unknown, or empty: the artifact does not say, or no status was read. The
#             issue is left as it is: silence is not a recovery.
#
# The oldest key's age decides the stage, and reaching one adds one comment
# with what is to be done (docs/DESIGN.md): 7 days the repository's owner is
# told and assigned, 14 days a substitute source is verified beside the held
# data, 30 days support is judged again. Nothing here switches a source or
# retires a key: each stage asks a person. The stage last announced is kept
# in the issue's text, so a night that changes nothing notifies nobody and a
# night that was missed is caught up. The stages are the issue's, not each
# key's: a key younger than the oldest is listed with its age and gets no
# comment for a stage the issue has passed or it passed itself while younger.
#
# Needs GH_TOKEN with issues:write and GH_REPO, as ops-alert.sh does.
set -eu

url="${1:?usage: HELD=... held-alert.sh <run-url>}"
title="ops: published data is held from an earlier build"
label="ops-alert"
when=$(date -u +%Y-%m-%dT%H:%MZ)
state=$(printf '%s\n' "${HELD:-unknown}" | head -n 1)
tab=$(printf '\t')

case "$state" in
none | held) ;;
unknown)
	echo "held-alert: the published artifact does not say what it holds; nothing changed"
	exit 0
	;;
*)
	echo "held-alert: HELD begins with '${state}', want none, held or unknown" >&2
	exit 2
	;;
esac

# "<number> <stage last announced>" of the open issue, matched on its whole
# title. Captured on its own for ops-alert.sh's reason: a failed lookup must
# fail this script and never read as "no open issue".
found=$(gh issue list --label "$label" --state open --limit 100 --json number,title,body \
	--jq ".[] | select(.title == \"${title}\") | \"\\(.number) \\([(.body // \"\") | scan(\"held-stage: ([0-9]+)\")] | (.[0][0] // \"0\"))\"")
found=$(printf '%s\n' "$found" | head -n 1)
open=${found%% *}
announced=${found#* }

if [ "$state" = none ]; then
	if [ -z "$open" ]; then
		echo "held-alert: nothing is held; no open issue"
		exit 0
	fi
	gh issue comment "$open" --body "The published database holds nothing from an earlier build any more, as of ${when}: ${url}"
	gh issue unpin "$open" || true
	gh issue close "$open"
	echo "held-alert: closed #${open}"
	exit 0
fi

rows=$(printf '%s\n' "$HELD" | tail -n +2 | grep -E "^[0-9]+${tab}[0-9]{4}-[0-9]{2}-[0-9]{2}${tab}." || true)
if [ -z "$rows" ] || [ "$(printf '%s\n' "$rows" | grep -c .)" != "$(printf '%s\n' "$HELD" | tail -n +2 | grep -c .)" ]; then
	echo "held-alert: HELD says held and its rows do not read" >&2
	exit 2
fi
days=$(printf '%s\n' "$rows" | cut -f1 | sort -rn | head -n 1)
stage=0
for s in 7 14 30; do
	if [ "$days" -ge "$s" ]; then stage=$s; fi
done

owner=${GH_REPO:?GH_REPO is not set}
owner=${owner%%/*}
body="The published database answers for these keys with an earlier build's advisories, because their provider's feed was not found. Every scan of these releases runs, and misses what was published since:

$(printf '%s\n' "$rows" | awk -F '\t' '{printf "- `%s`: data of %s, %s day(s) old\n", $3, $2, $1}')

Last seen ${when}: ${url}

This issue is not closed by a publish that succeeds. It closes when the published database holds nothing, which is the night the feed is back. By the age of the oldest data: 7 days the owner is told, 14 days a substitute source is verified beside the held data, 30 days support for the keys is judged again. The steps are in docs/DESIGN.md; no source is switched and no key retired automatically.

held-stage: ${stage}"

# What each stage newly reached asks for.
steps=""
add() { steps="${steps}${steps:+

}$1"; }
for s in 7 14 30; do
	[ "$stage" -ge "$s" ] && [ "${announced:-0}" -lt "$s" ] || continue
	case "$s" in
	7) add "**7 days.** @${owner}: read the failing addresses in the last run's Build log, find out from the upstream whether the feed moved, is down or was withdrawn, and write the answer here." ;;
	14) add "**14 days.** Verify a substitute source while the hold goes on: compare its advisories, fixed versions and epochs with the held data and with a real image of each release. Do not publish from it until that comparison is recorded here and reviewed." ;;
	30) add "**30 days.** Judge support for these keys again: adopt a verified substitute, keep the hold with a stated reason and a new date, or announce the end of support and retire the keys in a reviewed change." ;;
	esac
done

if [ -z "$open" ]; then
	gh label create "$label" --color B60205 --description "An ops workflow is failing" --force >/dev/null
	# Opened at stage 0, whatever the age: the stage is written once its
	# comment is, so a run that dies between the two asks again.
	new=$(gh issue create --title "$title" --label "$label" --body "$(printf '%s\n' "$body" | sed 's/^held-stage: .*/held-stage: 0/')")
	open=${new##*/}
	gh issue pin "$open" || echo "held-alert: could not pin #${open}" >&2
	echo "held-alert: opened #${open}"
	[ -n "$steps" ] || exit 0
fi
if [ -n "$steps" ]; then
	gh issue comment "$open" --body "$steps"
	# The mention above notifies already; an owner that cannot be assigned
	# (an organization) must not cost the rest.
	gh issue edit "$open" --add-assignee "$owner" >/dev/null || echo "held-alert: could not assign ${owner}" >&2
	echo "held-alert: #${open} reached ${stage} days"
fi
# The text carries the stage of the oldest key held now. When that key returns
# and younger ones stay, it goes down without a comment, and the next stage
# the oldest of them reaches is announced.
gh issue edit "$open" --body "$body" >/dev/null
echo "held-alert: #${open} is up to date (${days} days)"

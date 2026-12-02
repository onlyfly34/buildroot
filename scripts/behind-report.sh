#!/usr/bin/env bash
# Report how many upstream commits each work branch has not picked up yet.
# Read-only: it uses the GitHub compare API and changes nothing.
#
# usage: GH_TOKEN=... GITHUB_REPOSITORY=OWNER/REPO behind-report.sh report.conf
# Config lines: <work-branch> <mirror-branch>
set -uo pipefail

conf=${1:?usage: behind-report.sh report.conf}
: "${GH_TOKEN:?}" "${GITHUB_REPOSITORY:?}"
out=${GITHUB_STEP_SUMMARY:-/dev/stdout}

echo "### Work branches" >>"$out"
echo "| work branch | follows | upstream commits not in it | own commits |" >>"$out"
echo "|---|---|---|---|" >>"$out"

while read -r work mirror; do
	[ -z "${work:-}" ] && continue
	case "$work" in \#*) continue ;; esac
	j=$(curl -fsS -H "Authorization: Bearer $GH_TOKEN" -H "Accept: application/vnd.github+json" \
		"https://api.github.com/repos/$GITHUB_REPOSITORY/compare/$work...$mirror?per_page=1" 2>/dev/null)
	if [ -z "$j" ]; then
		echo "| $work | $mirror | n/a | n/a |" >>"$out"
		continue
	fi
	behind=$(echo "$j" | jq -r .ahead_by)
	own=$(echo "$j" | jq -r .behind_by)
	flag=""
	[ "$behind" != "0" ] && flag=" (rebase due)"
	echo "| $work | $mirror | $behind$flag | $own |" >>"$out"
done <"$conf"

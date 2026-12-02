#!/usr/bin/env bash
# Fast-forward the mirror branches listed in a config file from their upstreams.
#
# usage: PUSH_URL=https://x-access-token:TOKEN@github.com/OWNER/REPO.git sync-mirrors.sh mirrors.conf
#
# Config lines: <branch> <upstream-url> <upstream-branch> <base-tag|-> <tag-glob|->
#   base-tag  only used when <branch> does not exist yet: the first fetch is
#             --shallow-exclude=<base-tag>, so only the commits after that tag are
#             downloaded. The repository must already contain <base-tag>'s commit.
#   tag-glob  upstream tags to mirror too, for example 2026.02*. Existing tags are
#             never moved.
#
# A mirror is only ever fast-forwarded. If upstream rewrote its history, or the
# mirror branch got a commit of its own, the push is refused, the job fails and
# GitHub sends a mail. Nothing here force-pushes.
set -uo pipefail

conf=${1:?usage: sync-mirrors.sh mirrors.conf}
: "${PUSH_URL:?PUSH_URL is not set}"
out=${GITHUB_STEP_SUMMARY:-/dev/stdout}

tmp=$(mktemp -d)
export GIT_DIR="$tmp/mirror.git"
git init -q --bare "$GIT_DIR"

rc=0
note() { echo "| $1 | $2 | $3 | $4 | $5 |" >>"$out"; }
echo "### Mirrors" >>"$out"
echo "| branch | upstream | before | after | result |" >>"$out"
echo "|---|---|---|---|---|" >>"$out"

while read -r branch url ref base tags; do
	[ -z "${branch:-}" ] && continue
	case "$branch" in \#*) continue ;; esac
	[ "${base:--}" = "-" ] && base=""
	[ "${tags:--}" = "-" ] && tags=""
	upname="${url##*/} $ref"
	echo "::group::$branch <- $upname"

	cur=$(git ls-remote "$PUSH_URL" "refs/heads/$branch" | cut -f1)
	up=$(git ls-remote "$url" "refs/heads/$ref" | cut -f1)
	if [ -z "$up" ]; then
		note "$branch" "$upname" "${cur:0:12}" "" "**upstream branch not found**"
		rc=1; echo "::endgroup::"; continue
	fi

	if [ "$cur" != "$up" ]; then
		ok=""
		if [ -z "$cur" ]; then
			# First run: create the branch.
			if [ -n "$base" ]; then
				git fetch -q --no-tags --shallow-exclude="$base" "$url" "+refs/heads/$ref:refs/up/$branch" && ok=1
			else
				git fetch -q --no-tags "$url" "+refs/heads/$ref:refs/up/$branch" && ok=1
			fi
		else
			# Normal run: fetch only the upstream commits newer than the current
			# mirror tip (a stable release can add thousands), then check that
			# the mirror tip is really an ancestor. If not, deepen step by step.
			git fetch -q --no-tags --depth=1 "$PUSH_URL" "+refs/heads/$branch:refs/cur/$branch"
			since=$(( $(git log -1 --format=%ct "$cur") - 30*86400 ))
			if git fetch -q --no-tags --shallow-since="$since" "$url" "+refs/heads/$ref:refs/up/$branch" &&
			   git merge-base --is-ancestor "$cur" "refs/up/$branch" 2>/dev/null; then
				ok=1
			else
				for d in 4096 32768 262144; do
					git fetch -q --no-tags --depth=$d "$url" "+refs/heads/$ref:refs/up/$branch" || break
					if git merge-base --is-ancestor "$cur" "refs/up/$branch" 2>/dev/null; then ok=1; break; fi
				done
			fi
		fi
		if [ -z "$ok" ]; then
			note "$branch" "$upname" "${cur:0:12}" "${up:0:12}" "**not a fast-forward, or fetch failed**"
			rc=1; echo "::endgroup::"; continue
		fi
		new=$(git rev-parse "refs/up/$branch")
		if git push -q "$PUSH_URL" "refs/up/$branch:refs/heads/$branch"; then
			n=""
			[ -n "$cur" ] && n=" (+$(git rev-list --count "$cur..$new" 2>/dev/null || echo '?'))"
			note "$branch" "$upname" "${cur:0:12}" "${new:0:12}" "updated$n"
		else
			note "$branch" "$upname" "${cur:0:12}" "${new:0:12}" "**push refused**"
			rc=1; echo "::endgroup::"; continue
		fi
	else
		note "$branch" "$upname" "${cur:0:12}" "" "up to date"
	fi

	if [ -n "$tags" ]; then
		# Only tags missing here are pushed; a tag that exists with another target is reported.
		have=$(git ls-remote "$PUSH_URL" "refs/tags/$tags" | grep -v '\^{}$' | awk '{print $2}')
		want=$(git ls-remote "$url" "refs/tags/$tags" | grep -v '\^{}$' | awk '{print $2}')
		for t in $want; do
			echo "$have" | grep -qx "$t" && continue
			if git fetch -q --no-tags --depth=1 "$url" "+$t:$t" && git push -q "$PUSH_URL" "$t:$t"; then
				note "$branch" "tag" "" "${t#refs/tags/}" "tag added"
			else
				note "$branch" "tag" "" "${t#refs/tags/}" "**tag push failed**"
				rc=1
			fi
		done
	fi
	echo "::endgroup::"
done <"$conf"

rm -rf "$tmp"
exit $rc

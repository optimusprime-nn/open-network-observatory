#!/bin/bash
# Turns docs/*.md into GitHub wiki pages in a checkout of the wiki
# repository: one page per file, a Home page and a sidebar listing them.
# The wiki is generated: pages edited there are replaced at the next release.
#
#   docs-wiki.sh <docs dir> <wiki checkout> <tag>
set -euo pipefail

src=$1
wiki=$2
tag=$3
repo_url="https://github.com/${GITHUB_REPOSITORY:-optimusprime-nn/open-network-observatory}"
site_url="https://optimusprime-nn.github.io/open-network-observatory"

title_of() {
  grep -m1 '^# ' "$1" | sed 's/^# //; s/`//g'
}

mapfile -t files < <(
  for f in "$src"/*.md; do
    name=$(basename "$f" .md)
    if [ "$name" = USER_GUIDE ]; then key="0"; else key="1 $(title_of "$f")"; fi
    printf '%s\t%s\n' "$key" "$name"
  done | sort -f | cut -f2
)

# Start from an empty set of pages so renamed or removed docs disappear.
find "$wiki" -maxdepth 1 -type f -name '*.md' -delete

list=""
for name in "${files[@]}"; do
  list+="- [$(title_of "$src/$name.md")]($name)"$'\n'
  # Wiki links have no .md; files outside docs/ link to the source on GitHub.
  sed -E \
    -e 's#\]\(([A-Za-z0-9_-]+)\.md(\#[^)]*)?\)#](\1\2)#g' \
    -e "s#\\]\\(\\.\\./([^)]+)\\)#]($repo_url/blob/$tag/\\1)#g" \
    "$src/$name.md" > "$wiki/$name.md"
done

cat > "$wiki/Home.md" <<EOF
# Open Network Observatory

Network map, traffic (NetFlow, IPFIX, sFlow), discovery, monitoring and
alerts, for Windows, Linux, FreeBSD and OPNsense. These pages are the
documentation of release **$tag**, copied from \`docs/\` in the source; edits
made here are replaced at the next release.

- **Start here:** [ONO user guide](USER_GUIDE)
- **OPNsense:** add the package repository and install os-ono from System >
  Firmware > Plugins: [Package repository](PACKAGE_REPO), or the
  [setup page]($site_url/).
- **Docs site:** the same pages as a website: $site_url/docs/

## All pages

$list
EOF

{
  echo "**[Home](Home)**"
  echo
  echo "$list"
} > "$wiki/_Sidebar.md"

echo "wiki: ${#files[@]} pages in $wiki"

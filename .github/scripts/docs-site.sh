#!/bin/bash
# Renders docs/*.md into a static docs site (one HTML page per file, a shared
# sidebar, links between pages kept working) for GitHub Pages.
#
#   docs-site.sh <docs dir> <output dir> <tag>
#
# Needs pandoc (GitHub-flavoured Markdown in, HTML out). Links to files
# outside docs/ point at the source on GitHub, at <tag>.
set -euo pipefail

src=$1
out=$2
tag=$3
repo_url="https://github.com/${GITHUB_REPOSITORY:-optimusprime-nn/open-network-observatory}"
mkdir -p "$out"

title_of() {
  # The first "# " heading, without Markdown backticks.
  grep -m1 '^# ' "$1" | sed 's/^# //; s/`//g'
}

html_escape() {
  sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g'
}

# Pages in sidebar order: the user guide first, then by title.
mapfile -t files < <(
  for f in "$src"/*.md; do
    name=$(basename "$f" .md)
    if [ "$name" = USER_GUIDE ]; then key="0"; else key="1 $(title_of "$f")"; fi
    printf '%s\t%s\n' "$key" "$name"
  done | sort -f | cut -f2
)

nav=""
for name in "${files[@]}"; do
  t=$(title_of "$src/$name.md" | html_escape)
  nav+="<li><a href=\"$name.html\" data-page=\"$name\">$t</a></li>"
done

page() {
  # page <name> <title> <body file>
  local name=$1 title=$2 body=$3
  cat <<EOF
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>$title · ONO docs</title>
<link rel="stylesheet" href="docs.css">
</head>
<body data-page="$name">
<header><a class="home" href="../">Open Network Observatory</a><span class="ver">$tag</span><button class="menu" aria-label="Pages" onclick="document.body.classList.toggle('nav-open')">☰</button></header>
<div class="wrap">
<nav><ul>$nav</ul></nav>
<main>
$(cat "$body")
</main>
</div>
<script>
  var cur = document.body.dataset.page;
  document.querySelectorAll('nav a').forEach(function (a) { if (a.dataset.page === cur) a.setAttribute('aria-current', 'page'); });
</script>
</body>
</html>
EOF
}

tmp=$(mktemp)
for name in "${files[@]}"; do
  pandoc -f gfm -t html --no-highlight "$src/$name.md" -o "$tmp"
  # Links between docs: X.md and X.md#anchor -> X.html.
  # Links outside docs/ (../README.md, ../packaging/...) -> the source on GitHub.
  sed -i -E \
    -e 's#href="([A-Za-z0-9_-]+)\.md(\#[^"]*)?"#href="\1.html\2"#g' \
    -e "s#href=\"\\.\\./([^\"]+)\"#href=\"$repo_url/blob/$tag/\\1\"#g" \
    "$tmp"
  page "$name" "$(title_of "$src/$name.md" | html_escape)" "$tmp" > "$out/$name.html"
done
rm -f "$tmp"

# The docs folder's own index is the user guide.
cp "$out/USER_GUIDE.html" "$out/index.html"

cat > "$out/docs.css" <<'EOF'
:root { --bg: #ffffff; --fg: #1d2330; --muted: #5b6475; --code: #f2f4f8; --line: #dde1e8; --link: #1f5fbf; --side: #f7f8fa; }
@media (prefers-color-scheme: dark) {
  :root { --bg: #11151c; --fg: #e6e9ef; --muted: #9aa3b2; --code: #1b212b; --line: #2a3240; --link: #7fb0ff; --side: #151a22; }
}
* { box-sizing: border-box; }
body { background: var(--bg); color: var(--fg); font: 16px/1.6 system-ui, sans-serif; margin: 0; }
a { color: var(--link); }
header { display: flex; align-items: center; gap: 12px; padding: 10px 16px; border-bottom: 1px solid var(--line); position: sticky; top: 0; background: var(--bg); z-index: 2; }
header .home { color: var(--fg); font-weight: 600; text-decoration: none; }
header .ver { color: var(--muted); font-size: 13px; }
header .menu { margin-left: auto; display: none; background: none; border: 1px solid var(--line); color: var(--fg); border-radius: 6px; font-size: 18px; padding: 2px 10px; }
.wrap { display: flex; max-width: 1240px; margin: 0 auto; }
nav { width: 270px; flex: none; padding: 16px 8px 32px 16px; border-right: 1px solid var(--line); background: var(--side); position: sticky; top: 49px; height: calc(100vh - 49px); overflow-y: auto; }
nav ul { list-style: none; margin: 0; padding: 0; }
nav a { display: block; padding: 5px 8px; border-radius: 6px; color: var(--fg); text-decoration: none; font-size: 14px; line-height: 1.35; }
nav a:hover { background: var(--code); }
nav a[aria-current="page"] { background: var(--code); font-weight: 600; }
main { flex: 1; min-width: 0; padding: 24px 32px 64px; }
main h1 { font-size: 30px; line-height: 1.25; margin-top: 0; }
main h2 { font-size: 22px; margin-top: 36px; padding-bottom: 4px; border-bottom: 1px solid var(--line); }
main h3 { font-size: 18px; margin-top: 28px; }
pre { background: var(--code); border: 1px solid var(--line); border-radius: 6px; padding: 12px 14px; overflow-x: auto; font-size: 14px; line-height: 1.45; }
code { font-family: ui-monospace, Consolas, monospace; font-size: 0.92em; }
:not(pre) > code { background: var(--code); padding: 1px 5px; border-radius: 4px; }
table { border-collapse: collapse; display: block; overflow-x: auto; max-width: 100%; margin: 16px 0; font-size: 14px; }
th, td { border: 1px solid var(--line); padding: 6px 10px; text-align: left; vertical-align: top; }
th { background: var(--code); }
blockquote { margin: 16px 0; padding: 2px 16px; border-left: 4px solid var(--line); color: var(--muted); }
@media (max-width: 860px) {
  header .menu { display: block; }
  nav { display: none; position: fixed; top: 49px; left: 0; right: 0; width: auto; height: calc(100vh - 49px); z-index: 3; border-right: none; }
  body.nav-open nav { display: block; }
  main { padding: 20px 16px 48px; }
}
EOF

echo "docs site: ${#files[@]} pages in $out"

# Strix in Eva

Eva is built on Strix (https://github.com/usestrix/strix), Copyright the Strix authors,
licensed under the Apache License 2.0 (third_party/strix/LICENSE, also strix/LICENSE).

- Source: Strix 1.8.1, upstream commit 0ac7e0ee646a00a29edbd771ef265141e39dc207.
  The copy you supplied (strix-main.zip in bhavyaop7/skills) was compared file by file
  with that commit and is identical.
- Where it is: strix/ (the package), tests_strix/ (its tests), sandbox/strix/ (its
  sandbox image files), third_party/strix/uv.lock and pyproject.upstream.toml (its
  pinned dependencies).
- The first commit that adds these files adds them unchanged. Every change Eva makes
  to Strix's files comes in later commits and is listed below, as section 4(b) of
  the licence asks.

## Changes Eva makes to Strix's files

(kept up to date by each commit that changes a file under strix/)

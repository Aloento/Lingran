# Vendored SPDX license texts

These files are canonical SPDX license texts from the [SPDX license-list-data](https://github.com/spdx/license-list-data) repository. They are vendored so release assembly is offline and deterministic; `assemble.py` copies the text for every SPDX identifier used by a shipped NuGet package and fails if an identifier has no file here.

| File | SPDX identifier | Upstream source | SHA-256 |
| --- | --- | --- | --- |
| `MIT.txt` | `MIT` | https://raw.githubusercontent.com/spdx/license-list-data/main/text/MIT.txt | `b05785f9f18e6716bab63424b11454513b9943a222595b70411009202fc592b5` |
| `LGPL-2.1-only.txt` | `LGPL-2.1-only` | https://raw.githubusercontent.com/spdx/license-list-data/main/text/LGPL-2.1-only.txt | `5749785c8bdefafcb5d798270ed0a967036fe2ca63dcedade1627565dfef81d2` |

Retrieved on 2026-12-31 and normalized to LF. To add a new license identifier, add the corresponding SPDX text file and verify its hash above before enabling a package that declares it.

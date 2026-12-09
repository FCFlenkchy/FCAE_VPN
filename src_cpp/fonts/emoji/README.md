# FCAE Emoji

`FCAE-Emoji.ttf` is a modified, static-weight instance of Google Noto Emoji,
from https://github.com/google/fonts/tree/main/ofl/notoemoji (OFL 1.1; see
`OFL.txt`). The family was renamed, and 258 supported regional-indicator
flag ligatures were additionally mapped into a private-use range for display
by the two lightweight UI text engines, which do not run OpenType shaping.
The Unicode text stored or copied by the app is not changed to private-use
characters. Unsupported sequences and grapheme editing still have limitations.
The accompanying flag coverage table matches the font.

Country flags also have COLR/CPAL colour layers derived from Noto Color Emoji
2.051 (Google Inc. and contributors, SIL OFL 1.1; see ARTWORK-LICENSE.txt).
The raster artwork was resized, palette-reduced and converted to layered vector
runs. FreeType with colour loading is required for these layers; stb-only
builds fall back to monochrome halftone artwork of the flag designs. The
embedded font also provides COLR/CPAL artwork for 1,230 standalone pictographs;
unsupported characters fall back to their monochrome outlines.

Noto Color Emoji 2.051 GSUB ligatures are mapped to private-use glyphs for
rendering only. A longest-match trie covers 4,014 sequences, including ZWJ,
keycap and modifier combinations; selectors are optional. Their COLR/CPAL
artwork is converted to 24-pixel, reduced-palette vector runs. Without color
FreeType, these use corresponding monochrome Noto Emoji outlines. The original
UTF-8 in editors and storage is unchanged. Unsupported/newer sequences fall back.

Nine standalone characters and ten modifier sequences from Noto Color Emoji
2.057 (Unicode 18 data, tag v2026-09-24-unicode18_0) are additionally
included; their artwork is palette-reduced and vectorized by the same process.
See ARTWORK-LICENSE.txt for the font's SIL OFL 1.1 license.

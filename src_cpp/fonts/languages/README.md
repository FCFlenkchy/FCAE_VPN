# Additional shared UI fonts

FCAE-Korean.ttf and FCAE-Hebrew.ttf are renamed static weight-400, script-only
subsets of the Google Fonts Noto Sans KR and Noto Sans Hebrew variable fonts,
respectively. Their corresponding SIL OFL 1.1 licenses are included here.
Sources: https://github.com/google/fonts/tree/main/ofl/notosanskr and
https://github.com/google/fonts/tree/main/ofl/notosanshebrew.
They add precomposed Korean Hangul and Hebrew glyphs; they do not provide full
complex-script shaping or guarantee every language or input method.

FCAE-Scripts.ttf is a renamed merge of static 400-weight script-only subsets
of Noto Sans fonts from Google Fonts. The source-specific OFL licenses and
copyright notices are in scripts-licenses/. The sources are in google/fonts
under the paths named by each license filename (the Tibetan face is Noto Serif
Tibetan; the first 16 Sans source names omit the notosans prefix in filenames).
This provides missing character glyphs for Armenian, Bengali, Devanagari,
Ethiopic, Georgian, Gujarati, Gurmukhi, Kannada, Khmer, Lao, Malayalam,
Myanmar, Sinhala, Tamil, Telugu, Thai, Odia, Tibetan, Syriac, Thaana, Nko,
Mongolian, Cherokee, Canadian Aboriginal syllabics, Yi, Sundanese, Javanese,
Balinese, Tifinagh, Vai, Adlam and Ol Chiki. The shaping face described below
adds partial OpenType shaping for 14 of these scripts; other scripts still use
glyph fallback without OpenType shaping. Logical input remains unchanged.

FCAE-Shaping.ttf is a renamed, static merge of script-only Noto Sans subsets
for Devanagari, Bengali, Gurmukhi, Gujarati, Odia, Tamil, Telugu, Kannada,
Malayalam, Sinhala, Thai, Lao, Khmer and Myanmar. Their OpenType layout tables
are retained and their glyphs additionally mapped to private-use codepoints for
display. Original source font licenses are under scripts-licenses/.
HarfBuzz shapes these runs before display and the stored text remains logical.
RmlUi applies HarfBuzz advances and offsets when drawing these shaped runs.
ImGui applies them in single-line editors, UiText::TextUnformatted (including
wrapped text), and FCAE-painted stock buttons. Other stock-widget labels and
multiline editors do not yet apply all positioning. Other scripts may use older
fallback shaping, and complete cluster-aware multiline editing is not implemented.

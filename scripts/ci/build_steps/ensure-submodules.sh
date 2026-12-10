#!/usr/bin/env bash
git submodule sync --recursive
git submodule update --init --recursive --depth 1

# src_cpp/rmlui's gitlink is an annotated tag for RmlUi 1.3 (2014), which has
# no Include/RmlUi and no Backends. CMakeLists.txt and the host code are
# written against RmlUi 6.3, so check that exact commit out. A shallow submodule
# clone only has the default branch tip, hence the explicit fetch. Once the
# gitlink points at this commit the checkout below changes nothing.
RMLUI_COMMIT=ba95ffe8bfb6370efb2cdcca927eaad4710c5413
git -C src_cpp/rmlui fetch --depth 1 origin "$RMLUI_COMMIT"
git -C src_cpp/rmlui checkout --detach "$RMLUI_COMMIT"

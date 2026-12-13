#!/usr/bin/env bash
git submodule sync --recursive
git submodule update --init --recursive --depth 1

# The gitlink is RmlUi 6.3, and CMakeLists.txt and the host code are written
# against 6.3 (its tree has Include/RmlUi and Backends; 1.3 did not). This is a
# safety net for a clone whose submodule came from a cache or an older gitlink:
# after a normal `git submodule update` the checkout below changes nothing.
RMLUI_COMMIT=ba95ffe8bfb6370efb2cdcca927eaad4710c5413
git -C src_cpp/rmlui fetch --depth 1 origin "$RMLUI_COMMIT"
git -C src_cpp/rmlui checkout --detach "$RMLUI_COMMIT"

#!/bin/sh
# Build the same pinned FreeType release used by the CMake frontend for the
# iOS application (imgui_freetype.cpp). Runs before Xcode compiles the app, in
# DerivedData only.
set -eu
version=2.13.3
sha=0550350666d427c74daeb85d5ac7bb353acba5f76956395995311a9c6f063289
base=${FCAE_FREETYPE_DIR:-}
if [ -z "$base" ]; then base="${DERIVED_FILE_DIR:?}/freetype"; fi
archive="$base/freetype.tar.xz"
source="$base/freetype-$version"
mkdir -p "$base"
if [ ! -f "$archive" ] || [ "$(shasum -a 256 "$archive" | cut -d ' ' -f 1)" != "$sha" ]; then
    rm -f "$archive"
    # Same pinned tarball as the CMake builds, from whichever mirror
    # answers: Savannah's redirect pool hands some hosts a dead mirror,
    # and one dead mirror must not fail the build.
    fetched=
    for url in \
        "https://download.savannah.gnu.org/releases/freetype/freetype-$version.tar.xz" \
        "https://download.savannah.nongnu.org/releases/freetype/freetype-$version.tar.xz" \
        "https://downloads.sourceforge.net/project/freetype/freetype2/$version/freetype-$version.tar.xz"; do
        rm -f "$archive.tmp"
        if curl --fail --location --retry 3 "$url" -o "$archive.tmp" \
            && [ "$(shasum -a 256 "$archive.tmp" | cut -d ' ' -f 1)" = "$sha" ]; then
            mv "$archive.tmp" "$archive"
            fetched=1
            break
        fi
    done
    if [ -z "$fetched" ]; then
        echo "freetype: could not download $version from any mirror" >&2
        exit 1
    fi
fi
if [ ! -f "$source/configure" ]; then tar -xJf "$archive" -C "$base"; fi
if [ ! -f "$source/objs/.libs/libfreetype.a" ]; then
    cd "$source"
    sdk="$(xcrun --sdk iphoneos --show-sdk-path)"
    CC="$(xcrun --sdk iphoneos --find clang) -arch arm64 -isysroot $sdk -miphoneos-version-min=16.0" \
    AR="$(xcrun --sdk iphoneos --find ar)" RANLIB="$(xcrun --sdk iphoneos --find ranlib)" \
    ./configure --build="$(sh ./builds/unix/config.guess)" --host=aarch64-apple-darwin \
      --enable-static --disable-shared \
      --without-zlib --without-bzip2 --without-png --without-harfbuzz --without-brotli
    # FreeType runs one build-machine tool, `apinames`, to write
    # objs/ftexport.sym. With IPHONEOS_DEPLOYMENT_TARGET exported for Xcode,
    # `cc` builds it for iPhone and macOS kills that binary (Killed: 9), so
    # compile it without the iOS settings.
    make -j "${FCAE_BUILD_JOBS:-2}" \
      "CCexe=env -u IPHONEOS_DEPLOYMENT_TARGET -u MACOSX_DEPLOYMENT_TARGET -u SDKROOT cc"
fi

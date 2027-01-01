#!/usr/bin/env bash
# Build the OkHttp capture app without Gradle.
#
#   ANDROID_JAR=<platforms/android-35/android.jar> \
#   BUILD_TOOLS=<build-tools/35.0.0> scripts/capture/android/okhttp/build.sh <new-directory>
#
# Needs a JDK (javac, keytool, jar) on PATH, curl and zip. Downloads the
# libraries named in dependencies.sha256 into <new-directory> and checks them.
set -euo pipefail

source_dir=$(cd "$(dirname "$0")" && pwd)
: "${ANDROID_JAR:?set ANDROID_JAR}" "${BUILD_TOOLS:?set BUILD_TOOLS}"
[[ $# -eq 1 && ! -e $1 ]] || {
  echo "usage: build.sh <new-directory>" >&2
  exit 2
}
mkdir -p "$1"/{deps,classes,dex}
out=$(cd "$1" && pwd)

libraries=()
while read -r digest name url; do
  curl --fail --silent --show-error --location --output "$out/deps/$name" "$url"
  echo "$digest  $out/deps/$name" | shasum -a 256 -c - >/dev/null
  if [[ $name == *.aar ]]; then
    unzip -q -p "$out/deps/$name" classes.jar >"$out/deps/${name%.aar}.jar"
    unzip -q "$out/deps/$name" 'assets/*' -d "$out/aar"
    name=${name%.aar}.jar
  fi
  libraries+=("$out/deps/$name")
done <"$source_dir/dependencies.sha256"

classpath=$(IFS=:; echo "${libraries[*]}")
javac -source 11 -target 11 -classpath "$ANDROID_JAR:$classpath" \
  -d "$out/classes" "$source_dir"/src/*.java
(cd "$out/classes" && jar cf "$out/app.jar" .)
"$BUILD_TOOLS/d8" --min-api 24 --lib "$ANDROID_JAR" --output "$out/dex" \
  "$out/app.jar" "${libraries[@]}"
"$BUILD_TOOLS/aapt2" link -I "$ANDROID_JAR" \
  --manifest "$source_dir/AndroidManifest.xml" -o "$out/unaligned.apk"
(cd "$out/dex" && zip -q "$out/unaligned.apk" classes*.dex)
[[ -d $out/aar/assets ]] && (cd "$out/aar" && zip -q -r "$out/unaligned.apk" assets)
"$BUILD_TOOLS/zipalign" -f 4 "$out/unaligned.apk" "$out/aligned.apk"
keytool -genkeypair -keystore "$out/debug.keystore" -storepass android \
  -keypass android -alias debug -keyalg RSA -keysize 2048 -validity 30 \
  -dname CN=okhttp-capture
"$BUILD_TOOLS/apksigner" sign --ks "$out/debug.keystore" \
  --ks-pass pass:android --out "$out/okhttp-capture.apk" "$out/aligned.apk"
echo "$out/okhttp-capture.apk"

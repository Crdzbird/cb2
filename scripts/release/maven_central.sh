#!/usr/bin/env bash
# Signs the Maven repositories of the Java, Kotlin and Android packages with
# gpg, checks that they have what Maven Central asks for, and uploads them to
# the Central Portal. An upload is only validated there. A person publishes
# it, or drops it, at https://central.sonatype.com/publishing/deployments.
#
# usage: maven_central.sh <maven repository>...
#
# The repositories are bindings/java/build/maven, written by
# `./gradlew publishAllPublicationsToLocalRepository`, and
# bindings/android/build/maven, written by build-aar.sh.
#
# environment:
#   CB2_SIGN_ONLY=1   signs and packs, and uploads nothing
#   CB2_SIGNING_KEY   the key to sign with; default gpg's default key
#
# The Portal token is read from the macOS Keychain, from the entries the
# CipherBird release uses: services cipherbird-central-user and
# cipherbird-central-token, account cipherbird.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="$ROOT/build/central"

die() {
    echo "maven_central.sh: $1" >&2
    exit 1
}

secret() {
    security find-generic-password -s "$1" -a cipherbird -w 2> /dev/null ||
        die "the Keychain has no $1: security add-generic-password -U -s $1 -a cipherbird -w"
}

artifacts() {
    find "$1" -type f \( -name '*.jar' -o -name '*.aar' -o -name '*.pom' -o -name '*.module' \) | LC_ALL=C sort
}

check_pom() {
    local tag
    for tag in name description url license developer scm; do
        grep -q "<$tag>" "$1" || die "$(basename "$1") has no <$tag>"
    done
}

check_files() {
    local base="${1%.pom}" main=jar kind
    [[ -f "$base.jar" ]] || main=aar
    for kind in ".$main" -sources.jar -javadoc.jar; do
        [[ -f "$base$kind" ]] || die "no $(basename "$base")$kind"
    done
}

sign() {
    gpg --batch --yes --armor --detach-sign ${CB2_SIGNING_KEY:+--local-user "$CB2_SIGNING_KEY"} "$1"
    gpg --verify "$1.asc" "$1" 2> /dev/null || die "the signature of $(basename "$1") does not verify"
}

upload() {
    local name="$1" bundle="$2"
    printf 'header = "Authorization: Bearer %s"\n' "$BEARER" |
        curl --config - --silent --show-error --fail --form "bundle=@$bundle" \
            "https://central.sonatype.com/api/v1/publisher/upload?name=$name&publishingType=USER_MANAGED"
}

[[ $# -gt 0 ]] || die "usage: maven_central.sh <maven repository>..."
if tty -s; then
    GPG_TTY="$(tty)"
    export GPG_TTY
fi
if [[ -z "${CB2_SIGN_ONLY:-}" ]]; then
    USER_NAME="$(secret cipherbird-central-user)"
    TOKEN="$(secret cipherbird-central-token)"
    BEARER="$(printf '%s:%s' "$USER_NAME" "$TOKEN" | base64 | tr -d '\n')"
fi
VERSION="$(cat "$ROOT/VERSION")"
mkdir -p "$OUT"

for repository in "$@"; do
    [[ -d "$repository" ]] || die "no $repository"
    repository="$(cd "$repository" && pwd)"
    found=0
    while IFS= read -r pom; do
        found=1
        [[ "$(basename "$(dirname "$pom")")" == "$VERSION" ]] || die "$(basename "$pom") is not version $VERSION; remove $repository and build it again"
        check_pom "$pom"
        check_files "$pom"
    done < <(find "$repository" -type f -name '*.pom')
    [[ "$found" == 1 ]] || die "nothing in $repository"
    while IFS= read -r file; do
        sign "$file"
    done < <(artifacts "$repository")
    name="cb2-$(basename "$(dirname "$(dirname "$repository")")")-$VERSION"
    bundle="$OUT/$name.zip"
    rm -f "$bundle"
    (cd "$repository" && find . -type f ! -name 'maven-metadata.xml*' | sed 's#^\./##' | LC_ALL=C sort | zip -q -X "$bundle" -@)
    echo "signed and packed: $bundle"
    [[ -z "${CB2_SIGN_ONLY:-}" ]] || continue
    id="$(upload "$name" "$bundle")" || die "the Portal refused $name"
    echo "uploaded: $name, deployment $id"
done

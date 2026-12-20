#!/usr/bin/env bash
# Makes a new Flutter app outside the repository, adds cb2_flutter to it,
# and runs an integration test there that issues and checks a cb2.local and
# a cb2.public token. Only the Flutter SDK and what it needs for the
# platform may be needed.
#
# usage: check_app.sh <macos | linux | windows> [device] (default the platform)
set -euo pipefail
PLUGIN="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PLATFORM="${1:?usage: check_app.sh <platform> [device]}"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK:?}"' EXIT
unset CB2_C_LIBRARY
[[ "$PLATFORM" != windows ]] || PLUGIN="$(cygpath -m "$PLUGIN")"

cd "$WORK"
flutter create --no-pub --platforms "$PLATFORM" app > /dev/null
cd app
printf 'dependency_overrides:\n  cb2:\n    path: %s\n' "$PLUGIN/../../dart" > pubspec_overrides.yaml
flutter pub add cb2_flutter --path "$PLUGIN" > /dev/null
flutter pub add dev:integration_test --sdk flutter > /dev/null
mkdir integration_test
cat > integration_test/token_test.dart << 'EOF'
import 'package:cb2_flutter/cb2_flutter.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  const claims = {'iss': 'me', 'aud': 'api', 'exp': '2099-01-01T00:00:00+00:00'};
  const rules = Rules(issuer: 'me', audience: 'api');

  testWidgets('tokens', (tester) async {
    await Cb2Flutter.load();
    final key = LocalKey.generate();
    expect(Token.open(key, Token.seal(key, claims), rules)['iss'], 'me');
    final signer = SecretKey.generate();
    final token = Token.sign(signer, claims);
    expect(Token.verify(signer.publicKey(), token, rules)['aud'], 'api');
  });
}
EOF
flutter test integration_test/token_test.dart -d "${2:-$PLATFORM}"

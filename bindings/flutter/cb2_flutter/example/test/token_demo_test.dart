import 'package:cb2_flutter_example/src/demo/step_outcome.dart';
import 'package:cb2_flutter_example/src/demo/token_demo.dart';
import 'package:flutter_test/flutter_test.dart';

/// Runs the demo on the engine of this machine.
void main() {
  test('every step of the demo ends as it should', () {
    final steps = runTokenDemo();
    expect(steps.where((s) => !s.asExpected), isEmpty);
    final refused = steps.where((s) => s.outcome == StepOutcome.refused);
    expect(refused.map((s) => s.detail), [
      'refused with replayed',
      'refused with invalid',
      'refused with audience_mismatch',
    ]);
  });
}

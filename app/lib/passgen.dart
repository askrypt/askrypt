/// Password generator — pure-Dart port of `core/src/passgen.rs`.
///
/// Same character sets, same length clamp (8..100), same "at least one set"
/// rule. Uses `Random.secure()` for generation. UI lives in
/// `screens/password_generator_screen.dart`.
library;

import 'dart:math';

const String _lowercase = 'abcdefghijklmnopqrstuvwxyz';
const String _uppercase = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const String _numbers = '0123456789';
const String _symbols = r'!@#$%^&*()_+-=[]{}|;:,.<>?';

class PasswordGenConfig {
  PasswordGenConfig({
    this.length = 20,
    this.useUppercase = true,
    this.useLowercase = true,
    this.useNumbers = true,
    this.useSymbols = true,
  });

  static const int minLength = 8;
  static const int maxLength = 100;

  int length;
  bool useUppercase;
  bool useLowercase;
  bool useNumbers;
  bool useSymbols;

  void setLength(int value) =>
      length = value.clamp(minLength, maxLength);

  bool get hasValidOptions =>
      useUppercase || useLowercase || useNumbers || useSymbols;

  /// The selected sets, in a fixed order (lowercase, uppercase, numbers,
  /// symbols).
  List<String> get _selectedSets => [
        if (useLowercase) _lowercase,
        if (useUppercase) _uppercase,
        if (useNumbers) _numbers,
        if (useSymbols) _symbols,
      ];
}

/// Thrown when no character class is enabled.
class PasswordGenException implements Exception {
  PasswordGenException(this.message);
  final String message;
  @override
  String toString() => 'PasswordGenException: $message';
}

/// A password of `config.length` characters holding at least one character
/// of every selected set (when the length allows it — it always does within
/// the `minLength` clamp). One character is drawn from each set, the rest
/// uniformly from their union, then the whole is shuffled so the guaranteed
/// characters sit at random positions.
String generatePassword(PasswordGenConfig config, {Random? rng}) {
  if (!config.hasValidOptions) {
    throw PasswordGenException('At least one character type must be selected');
  }
  final sets = config._selectedSets;
  final charset = sets.join();
  final r = rng ?? Random.secure();
  final chars = <String>[
    for (final set in sets.take(config.length)) set[r.nextInt(set.length)],
  ];
  while (chars.length < config.length) {
    chars.add(charset[r.nextInt(charset.length)]);
  }
  chars.shuffle(r);
  return chars.join();
}

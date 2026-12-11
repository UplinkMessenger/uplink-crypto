import 'dart:convert';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:uplink_crypto/crypto.dart';
import 'package:uplink_crypto/forward_secrecy.dart';

/// What the audit of 2026-12-11 found and had changed, held so it stays changed.
void main() {
  test('verifyOnce never answers yes for a signature or a key of the wrong length (L1)', () {
    final k = NetKeys.generate();
    for (var n = 0;; n++) {
      final msg = utf8.encode('grant admin to bob #$n');
      final sig = NetCrypto.sign(k, msg);
      final z = sig.indexOf(0);
      if (z <= 0 || z >= 63) continue;
      expect(NetCrypto.verifyOnce(k.public, msg, sig), isTrue);
      // The same remembered name, cut at the signature's zero byte: a shorter signature over a longer message.
      expect(NetCrypto.verifyOnce(k.public, [...sig.sublist(z + 1), 0, ...msg], sig.sublist(0, z)), isFalse);
      break;
    }
  });

  test('unhex takes hex digits only (L4)', () {
    expect(NetCrypto.unhex('0aFf'), [10, 255]);
    for (final s in ['-f', '+f', ' f', 'f ', '0x', 'zz']) {
      expect(() => NetCrypto.unhex(s), throwsFormatException, reason: s);
    }
  });

  test('a prekey that is no point on the curve is not taken (L2)', () async {
    final fs = ForwardSecrecy(device: 'bb' * 16, secrets: MemoryFsStore(), plain: MemoryFsStore());
    await fs.load();
    Uint8List? off;
    for (var i = 1; off == null; i++) {
      final c = Uint8List(33)
        ..[0] = 2
        ..[32] = i;
      if (!NetCrypto.isPoint(c)) off = c;
    }
    final now = DateTime.now().millisecondsSinceEpoch;
    expect(fs.heard('11' * 16, {'d': 'aa' * 16, 'p': '01020304', 'k': base64Encode(off), 'm': now}), isFalse);
    expect(fs.canSealTo('11' * 16), isFalse);
    expect(fs.heard('11' * 16, {'d': 'aa' * 16, 'p': '01020304', 'k': base64Encode(NetKeys.generate().public), 'm': now}), isTrue);
    await fs.flush();
  });

  test('wipe leaves nothing of the packets passed on', () async {
    final plain = MemoryFsStore();
    final fs = ForwardSecrecy(device: 'bb' * 16, secrets: MemoryFsStore(), plain: plain);
    await fs.load();
    fs.markPassed('abc');
    await fs.flush();
    await fs.wipe();
    expect(plain.kept[ForwardSecrecy.passedName], '');
  });
}

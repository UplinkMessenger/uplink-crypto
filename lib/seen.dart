import 'dart:async';
import 'dart:convert';

import 'crypto.dart';
import 'forward_secrecy.dart' show FsStore;

/// What became of asking whether an envelope is new ([SeenEnvelopes.take]).
enum Seen {
  /// Not seen before, and of now: taken, and remembered.
  fresh,

  /// Seen before: a second route's copy, or a replay.
  before,

  /// Made, by its sender's clock, longer ago than is remembered: it can't be told from a replay, so it is not taken.
  tooOld,

  /// Made, by its sender's clock, further ahead than a clock may be wrong: it would outlive what is remembered of it.
  tooNew,
}

/// Which envelopes have come before, kept across restarts, so that one sent again by whoever carried it (a relay,
/// anyone on the way) is known for a second copy however long ago the first came (audit 2026-12-11, M2). Until this,
/// forward secrecy remembered the last 5,000 one-off keys while its prekeys opened packets for 38 days, and a packet
/// sealed the old way was held only against the last 2,000 names in memory, forgotten at each start.
///
/// The rule has two halves, and neither holds without the other:
///
/// - an envelope made (by its sender's clock, [Envelope.at]) more than [oldest] ago or more than [ahead] from now is
///   not taken at all;
/// - every envelope taken is remembered for [oldest] and a day after it came.
///
/// So anything young enough to be taken that came before is still remembered. [oldest] is the relay's longest hold
/// (30 days) and a day: what a relay kept for a closed phone still arrives in time.
///
/// Kept by the day it came, a file a day ([name]_day), so only today's is written as envelopes come, and a day's is
/// dropped whole once it is past. Each envelope is a tag of 16 hex digits (the first 8 bytes of the SHA-256 of its
/// name: who it is from and its id), some 16 bytes kept for each.
class SeenEnvelopes {
  SeenEnvelopes({required FsStore store, DateTime Function()? now})
      : _store = store,
        _now = now ?? DateTime.now;

  final FsStore _store;
  final DateTime Function() _now;

  /// How long ago an envelope may have been made, and how far ahead of this device's clock.
  static const oldest = Duration(days: 31);
  static const ahead = Duration(days: 1);

  /// The store's name for the list of days kept, and what each day's file's name starts with.
  static const name = 'seen_env';

  static const _day = 24 * 60 * 60 * 1000;
  static const _keptDays = 32;

  final Map<int, Set<String>> _days = {};
  final Set<int> _changed = {};
  bool _loaded = false;
  bool _stale = false;
  Timer? _timer;

  bool get loaded => _loaded;

  /// Reads what is kept. Envelopes taken before this are held in memory and written with the rest after.
  Future<void> load() async {
    if (_loaded) return;
    final today = _now().millisecondsSinceEpoch ~/ _day;
    try {
      final days = jsonDecode(await _store.read(name) ?? '[]') as List;
      for (final d in days.whereType<int>()) {
        if (today - d > _keptDays || d > today + 1) {
          // Past, or of a day that can't be: its file is emptied, and the list of days written again without it.
          await _store.write('${name}_$d', '');
          _stale = true;
          continue;
        }
        final text = await _store.read('${name}_$d') ?? '';
        final had = _days[d] ??= {};
        for (var i = 0; i + 16 <= text.length; i += 16) {
          had.add(text.substring(i, i + 16));
        }
      }
    } catch (_) {}
    _loaded = true;
    if (_changed.isNotEmpty || _stale) _saveSoon();
  }

  static String _tag(String name) => NetCrypto.hex(NetCrypto.sha256(utf8.encode(name)).sublist(0, 8));

  /// Whether the envelope named [name] (who it is from and its id) and made at [at] (ms, its sender's clock) is new;
  /// one that is, is remembered from now.
  Seen take(String name, int at) {
    final now = _now().millisecondsSinceEpoch;
    if (now - at > oldest.inMilliseconds) return Seen.tooOld;
    if (at - now > ahead.inMilliseconds) return Seen.tooNew;
    final tag = _tag(name);
    for (final d in _days.values) {
      if (d.contains(tag)) return Seen.before;
    }
    final today = now ~/ _day;
    (_days[today] ??= {}).add(tag);
    _changed.add(today);
    _saveSoon();
    return Seen.fresh;
  }

  /// Whether the envelope named [name] was taken before, without taking it.
  bool had(String name) {
    final tag = _tag(name);
    return _days.values.any((d) => d.contains(tag));
  }

  void _saveSoon() {
    if (_loaded) _timer ??= Timer(const Duration(seconds: 2), () => unawaited(flush()));
  }

  /// Writes what is waiting to be written now, and drops the days that are past: for a test and for closing.
  Future<void> flush() async {
    _timer?.cancel();
    _timer = null;
    if (!_loaded) return;
    final today = _now().millisecondsSinceEpoch ~/ _day;
    final gone = [for (final d in _days.keys) if (today - d > _keptDays) d];
    for (final d in gone) {
      _days.remove(d);
      _changed.remove(d);
      await _store.write('${name}_$d', '');
    }
    final changed = _changed.toList();
    _changed.clear();
    for (final d in changed) {
      await _store.write('${name}_$d', _days[d]!.join());
    }
    final stale = _stale;
    _stale = false;
    if (changed.isNotEmpty || gone.isNotEmpty || stale) await _store.write(name, jsonEncode(_days.keys.toList()..sort()));
  }

  /// Forgets everything: for signing out.
  Future<void> wipe() async {
    _timer?.cancel();
    _timer = null;
    for (final d in _days.keys) {
      await _store.write('${name}_$d', '');
    }
    _days.clear();
    _changed.clear();
    await _store.write(name, '');
  }
}

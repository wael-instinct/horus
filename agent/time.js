'use strict';
// Time, in one place: the next daily occurrence of HH:MM, a duration, and the one parser the CLI
// uses to turn `--at` or `--in` into the instant a task runs. Pure, so a test can pin it without
// waiting for a clock.

function nextDailyAt(time, from) {
  const match = String(time || '').match(/^([01]?\d|2[0-3]):([0-5]\d)$/);
  if (!match) throw new Error('SCHEDULE_INVALID: use HH:MM, 24 hours');
  const base = from ? new Date(from) : new Date();
  const next = new Date(base.getTime());
  next.setHours(Number(match[1]), Number(match[2]), 0, 0);
  if (next.getTime() <= base.getTime()) next.setDate(next.getDate() + 1);
  return next;
}

// 90s, 5m, 2h, 1d
function parseDuration(text) {
  const match = String(text === undefined || text === null ? '' : text).trim().match(/^(\d+)\s*(s|m|h|d)?$/i);
  if (!match) throw new Error('SCHEDULE_INVALID: --in takes a duration like 90s, 5m, 2h or 1d');
  const amount = Number(match[1]);
  const unit = (match[2] || 's').toLowerCase();
  const per = unit === 's' ? 1000 : unit === 'm' ? 60000 : unit === 'h' ? 3600000 : 86400000;
  return amount * per;
}

// --in 90s            -> 90 seconds from now
// --at 21:05          -> the next 21:05 local time (today, or tomorrow if it already passed)
// --at 2026-12-14T09:00:00  -> that instant, local, exactly as written
function parseWhen(flags, from) {
  const options = flags || {};
  const base = from ? new Date(from) : new Date();
  if (options.at && options.in) throw new Error('SCHEDULE_INVALID: give --at or --in, not both');
  if (options.in) {
    return new Date(base.getTime() + parseDuration(options.in));
  }
  if (!options.at) throw new Error('SCHEDULE_INVALID: a task needs a time: --at <HH:MM or ISO> or --in <duration>');
  const raw = String(options.at).trim();
  if (/^([01]?\d|2[0-3]):([0-5]\d)$/.test(raw)) return nextDailyAt(raw, base);
  const at = new Date(raw);
  if (!Number.isFinite(at.getTime())) {
    throw new Error('SCHEDULE_INVALID: --at is not a time this build understands: ' + raw);
  }
  return at;
}

module.exports = { nextDailyAt, parseDuration, parseWhen };

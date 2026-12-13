#!/usr/bin/env node
'use strict';
// The one command. Nothing to install, no key needed to watch it work.
//
//   node agent/cli.js "لخّصلي أخبار حوكمة الوكلاء وابعتلي ملخص على demo@example.com"
//   node agent/cli.js "search for AI agent governance, write a report and email it to demo@example.com"
//
// Flags: --lang ar|en --to <email> --query <text> --scripted --model --workspace <dir>
//        --unattended --capability <name> --run-now --schedule HH:MM
//        --grant-id/--grant-actions/--grant-to/--grant-days/--grant-max-uses/--grant-per-day
//        --queue --approve <id> --deny <id> --verify-ledger <path> --help
const { createAgent, nextDailyAt } = require('./agent');
const { createTerminalApproval } = require('./approval');
const { t, detectLang } = require('./i18n');

const VALUE_FLAGS = new Set([
  'lang', 'to', 'query', 'workspace', 'capability', 'mode', 'user',
  'grant-id', 'grant-actions', 'grant-to', 'grant-days', 'grant-max-uses', 'grant-per-day',
  'schedule', 'approve', 'deny', 'verify-ledger'
]);
const BOOLEAN_FLAGS = new Set(['help', 'queue', 'run-now', 'scripted', 'model', 'unattended', 'no-color']);

function parseArgs(argv) {
  const flags = {};
  const words = [];
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token.startsWith('--')) {
      const name = token.slice(2);
      if (VALUE_FLAGS.has(name)) {
        flags[name] = argv[i + 1];
        i += 1;
      } else if (BOOLEAN_FLAGS.has(name)) {
        flags[name] = true;
      } else {
        flags.unknown = name;
      }
    } else {
      words.push(token);
    }
  }
  flags.request = words.join(' ').trim();
  return flags;
}

function helpText(lang) {
  const ar = lang === 'ar';
  const lines = [];
  lines.push(t(lang, 'help_title'));
  lines.push('');
  lines.push(ar ? 'الاستخدام:' : 'usage:');
  lines.push('  node agent/cli.js "<الطلب>" [flags]        ' + (ar ? 'طلب بالعربي أو بالإنجليزي' : 'a request in Arabic or English'));
  lines.push('');
  lines.push(ar ? 'أمثلة:' : 'examples:');
  lines.push('  node agent/cli.js "search for AI agent governance, write a report and email it to demo@example.com"');
  lines.push('  node agent/cli.js "ابحث عن حوكمة وكلاء الذكاء الاصطناعي واكتب تقرير وابعته لـ demo@example.com"');
  lines.push('  node agent/cli.js --run-now --capability morning-summary --grant-days 30 --grant-to demo@example.com "ابحث عن أخبار حوكمة الوكلاء وابعتلي ملخص"');
  lines.push('  node agent/cli.js --queue');
  lines.push('  node agent/cli.js --approve q-1a2b3c4d');
  lines.push('');
  lines.push(ar ? 'الأعلام:' : 'flags:');
  lines.push('  --lang ar|en        ' + (ar ? 'يفرض لغة الخرج (الافتراضي: لغة الطلب)' : 'force the output language (default: the request language)'));
  lines.push('  --to <email>        ' + (ar ? 'المستلم، لو مش مكتوب في الطلب' : 'recipient, if the request does not name one'));
  lines.push('  --query <text>      ' + (ar ? 'كلمة البحث' : 'the search query'));
  lines.push('  --scripted          ' + (ar ? 'مخطط القواعد حتى لو فيه مفتاح' : 'use the rule planner even if a key is set'));
  lines.push('  --model             ' + (ar ? 'استخدم النموذج (محتاج HORUS_MODEL_KEY)' : 'use the model (needs HORUS_MODEL_KEY)'));
  lines.push('  --workspace <dir>   ' + (ar ? 'مجلد العمل (الافتراضي .horus-workspace)' : 'workspace directory (default .horus-workspace)'));
  lines.push('  --unattended --capability <name>   ' + (ar ? 'تشغيل تحت تفويض قائم باسم قدرة' : 'run under a standing grant for a named capability'));
  lines.push('  --run-now           ' + (ar ? 'شغّل مرة واحدة دلوقتي' : 'run once, now'));
  lines.push('  --schedule HH:MM    ' + (ar ? 'حلقة يومية (الطرفية تفضل مفتوحة)' : 'a daily loop (keep the terminal open)'));
  lines.push('  --grant-*           ' + (ar ? 'إنشاء تفويض: --grant-id --grant-actions --grant-to --grant-days --grant-max-uses --grant-per-day' : 'create a standing grant: --grant-id --grant-actions --grant-to --grant-days --grant-max-uses --grant-per-day'));
  lines.push('  --queue / --approve <id> / --deny <id>   ' + (ar ? 'طابور الموافقات' : 'the approval queue'));
  lines.push('  --verify-ledger <path>   ' + (ar ? 'تحقق من سلسلة سجل مصدّر' : 'verify an exported ledger chain'));
  lines.push('');
  lines.push(ar
    ? 'المفتاح: HORUS_MODEL_KEY (أو OPENAI_API_KEY) و HORUS_MODEL_BASE_URL و HORUS_MODEL_NAME. من غير مفتاح، المخطط scripted بيشتغل لوحده.'
    : 'key: HORUS_MODEL_KEY (or OPENAI_API_KEY), plus HORUS_MODEL_BASE_URL and HORUS_MODEL_NAME. With no key, the scripted planner runs on its own.');
  return lines.join('\n');
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function main() {
  const flags = parseArgs(process.argv.slice(2));
  const lang = flags.lang === 'ar' || flags.lang === 'en'
    ? flags.lang
    : (flags.request ? detectLang(flags.request) : 'en');
  const out = (line) => process.stdout.write(String(line) + '\n');

  if (flags.unknown) {
    out('unknown flag: --' + flags.unknown);
    out(helpText(lang));
    process.exitCode = 2;
    return;
  }
  if (flags.help || (!flags.request && !flags.queue && !flags.approve && !flags.deny && !flags['verify-ledger'])) {
    out(helpText(lang));
    return;
  }

  if (flags['verify-ledger']) {
    const agent = createAgent({ userId: flags.user || 'user-wael', workspace: flags.workspace || '.horus-workspace', out });
    const result = agent.verifyLedgerFile(flags['verify-ledger']);
    const chain = result.chain;
    out(chain.ok
      ? t(lang, 'ledger_verify_ok', { n: chain.length, head: String(chain.head || '').slice(0, 16) })
      : t(lang, 'ledger_verify_bad', { seq: chain.seq, reason: chain.reason }));
    process.exitCode = chain.ok ? 0 : 1;
    return;
  }

  const mode = flags.scripted ? 'scripted' : (flags.model ? 'model' : 'auto');
  const approval = (flags.queue || flags.approve || flags.deny || flags['run-now'] || flags.schedule)
    ? null
    : createTerminalApproval({});
  const agent = createAgent({
    userId: flags.user || 'user-wael',
    workspace: flags.workspace || '.horus-workspace',
    out,
    mode,
    approval
  });
  // The human's authority object belongs to the session, not to the agent: the CLI builds it from
  // the owner id. In one process the kernel cannot verify that this object came from a person,
  // which is the same honest limit the README states.
  const authority = { kind: 'human', userId: flags.user || 'user-wael' };

  if (flags.queue) {
    const items = agent.listQueue();
    if (items.length === 0) {
      out(t(lang, 'queue_empty'));
      return;
    }
    out(t(lang, 'queue_heading', { n: items.length }));
    for (const item of items) {
      out(t(lang, 'queue_item', { id: item.id, capability: item.capability || '-', at: item.createdAt, n: (item.steps || []).length }));
      for (const step of item.steps || []) {
        out(t(lang, 'queue_item_step', { action: step.action, risk: step.riskLevel || '?', why: step.why || '' }));
      }
    }
    out('');
    out(lang === 'ar' ? 'للموافقة: --approve <id> · للرفض: --deny <id>' : 'to approve: --approve <id> · to deny: --deny <id>');
    return;
  }

  if (flags.approve) {
    await agent.approveQueued(flags.approve, { authority, lang });
    return;
  }
  if (flags.deny) {
    agent.denyQueued(flags.deny, { authority, lang });
    return;
  }

  const capability = flags.capability || flags['grant-id'] || null;
  const grantRequested = Boolean(flags['grant-id'] || flags['grant-actions'] || flags['grant-to']);

  if (grantRequested) {
    if (!capability) {
      out('a standing grant needs a name: --grant-id <id> (and --capability <name>)');
      process.exitCode = 2;
      return;
    }
    const actions = String(flags['grant-actions'] || 'web.search,files.write,email.send').split(',').map((s) => s.trim()).filter(Boolean);
    const days = Number(flags['grant-days'] || 30);
    const recipient = flags['grant-to'] || flags.to || null;
    const params = {};
    if (recipient) {
      params['email.send'] = {
        to: { allow: [recipient] },
        subject: { any: true },
        body: { any: true }
      };
    }
    try {
      agent.createStandingGrant({
        id: flags['grant-id'] || capability,
        capability,
        actions,
        params,
        budget: {
          maxUses: Number(flags['grant-max-uses'] || 30),
          perDay: flags['grant-per-day'] ? Number(flags['grant-per-day']) : 1
        },
        expiresAt: new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString(),
        note: flags.request ? flags.request.slice(0, 200) : null,
        authority,
        lang
      });
    } catch (err) {
      process.exitCode = 1;
      return;
    }
  }

  if (flags.schedule) {
    if (!capability) {
      out('a schedule needs a capability name: --capability <name>');
      process.exitCode = 2;
      return;
    }
    if (!flags.request) {
      out('a schedule needs the request text');
      process.exitCode = 2;
      return;
    }
    out(t(lang, 'schedule_start', { time: flags.schedule, capability }));
    for (;;) {
      const next = nextDailyAt(flags.schedule);
      out(t(lang, 'schedule_next', { at: next.toString() }));
      out(t(lang, 'schedule_stop'));
      await sleep(Math.max(1000, next.getTime() - Date.now()));
      await agent.run({ request: flags.request, lang, authority, unattended: true, capability, mode, to: flags.to, query: flags.query });
    }
  }

  if (flags['run-now']) {
    if (!capability) {
      out('an unattended run needs --capability <name> and a standing grant');
      process.exitCode = 2;
      return;
    }
    await agent.run({ request: flags.request, lang, authority, unattended: true, capability, mode, to: flags.to, query: flags.query });
    return;
  }

  await agent.run({ request: flags.request, lang, authority, unattended: false, capability: null, mode, to: flags.to, query: flags.query });
}

main().then(() => {
  if (process.exitCode === undefined) process.exitCode = 0;
}).catch((err) => {
  process.stderr.write(String(err && err.stack ? err.stack : err) + '\n');
  process.exitCode = 1;
});

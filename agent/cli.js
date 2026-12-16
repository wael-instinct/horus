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
//
// And three commands with verbs of their own, below:
//   ./horus schedule add|list|remove     a task, its time, and the grant it runs under
//   ./horus daemon [--tick 5] [--once]   stays up and fires what is due
//   ./horus state                        the persisted ledger, grants, schedule and queue
const { createAgent, nextDailyAt } = require('./agent');
const { verifyChain } = require('../src/ledger');
const port = require('../src/crypto-port');
const { createSearch, cliProvider, PROVIDERS } = require('./search');
const { createMailer } = require('./mailer');
const { createTerminalApproval } = require('./approval');
const humanKey = require('./human-key');
const { createPricing } = require('./pricing');
const { createDaemon } = require('./daemon');
const { parseWhen } = require('./time');
const storage = require('./storage');
const { t, detectLang } = require('./i18n');

const VALUE_FLAGS = new Set([
  'lang', 'to', 'query', 'workspace', 'capability', 'mode', 'user',
  'grant-id', 'grant-actions', 'grant-to', 'grant-days', 'grant-max-uses', 'grant-per-day',
  'schedule', 'approve', 'deny', 'verify-ledger', 'search-provider', 'mail',
  // A caller that records an approval before the run starts has to name the run it is for, because
  // an approval is bound to a task id and the kernel will only spend it on that task. The UI server
  // is that caller: it signs and records the approval, then starts this process to execute it.
  'task-id'
]);
const BOOLEAN_FLAGS = new Set(['help', 'queue', 'run-now', 'scripted', 'model', 'unattended', 'no-color', 'enrol-human', 'human-key-status']);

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
  lines.push('  --task-id <id>                     ' + (ar
    ? 'اسم المهمة مقدمًا: اللي بيسجل موافقة قبل التشغيل لازم يعرف اسم المهمة اللي الموافقة هتتصرف عليها'
    : 'name the task up front: a caller that records an approval before the run has to know which task the approval will be spent on'));
  lines.push('  --run-now           ' + (ar ? 'شغّل مرة واحدة دلوقتي' : 'run once, now'));
  lines.push('  --schedule HH:MM    ' + (ar ? 'حلقة يومية (الطرفية تفضل مفتوحة)' : 'a daily loop (keep the terminal open)'));
  lines.push('  --grant-*           ' + (ar ? 'إنشاء تفويض: --grant-id --grant-actions --grant-to --grant-days --grant-max-uses --grant-per-day' : 'create a standing grant: --grant-id --grant-actions --grant-to --grant-days --grant-max-uses --grant-per-day'));
  lines.push('  --search-provider <p>   ' + (ar ? 'مصدر البحث: duckduckgo (افتراضي) | brave | http | offline' : 'search provider: duckduckgo (default) | brave | http | offline'));
  lines.push('  --mail smtp|file    ' + (ar ? 'الإرسال: smtp حقيقي، أو ملف في outbox (الافتراضي: smtp لو مضبوط)' : 'delivery: real smtp, or a file in outbox (default: smtp when configured)'));
  lines.push('  --queue / --approve <id> / --deny <id>   ' + (ar ? 'طابور الموافقات' : 'the approval queue'));
  lines.push('  --enrol-human                            ' + (ar ? 'مفتاحك البشري لهذا الـworkspace (كلمة مرور، مرة واحدة)' : 'your human key for this workspace (passphrase, once)'));
  lines.push('  --human-key-status                       ' + (ar ? 'هل يوجد مفتاح بشري مسجّل' : 'is a human key enrolled'));
  lines.push('  --verify-ledger <path>   ' + (ar ? 'تحقق من سلسلة سجل مصدّر' : 'verify an exported ledger chain'));
  lines.push('');
  lines.push(ar ? 'أوامر:' : 'commands:');
  lines.push('  ./horus schedule add --at "21:05" --capability morning-summary "<الطلب>"   ' + (ar ? 'سجّل مهمة بوقتها' : 'register a task at a time'));
  lines.push('  ./horus ui                                 ' + (ar
    ? 'صفحة على 127.0.0.1 بس، بتقرا السجل والطابور وبتوافق بكلمة السر'
    : 'a page on 127.0.0.1 only: it reads the chain and the queue, and approves with the passphrase'));
  lines.push('  ./horus schedule list | remove <id>');
  lines.push('  ./horus daemon [--tick 5] [--once]   ' + (ar ? 'يفضل شغال ويشغّل اللي معاده جه' : 'stays up and fires what is due'));
  lines.push('  ./horus state   ' + (ar ? 'السجل المستمر والتفويضات والجدول والطابور' : 'the persisted ledger, grants, schedule and queue'));
  lines.push('  ./horus price list | set --service <key> --price <decimal> [--effective yyyy-mm-dd]   ' + (ar ? 'قائمة الأسعار وتغيير سعر (R3: بيسألك وبيتسجل باسمك)' : 'the price list, and a price change (R3: asks you, records who and when)'));
  lines.push('  ./horus anchor [--ots] [--verify <file>]   ' + (ar ? 'ارسِ آخر تجزئة على بلوك بيتكوين عام، أو تحقق من مرساة محفوظة' : 'anchor the head to a public Bitcoin block, or verify a stored anchor'));
  lines.push('  ./horus key [--publish <file>]   ' + (ar ? 'اطبع المفتاح العام ووقع عليه، وانشره مرة واحدة' : 'print the kernel public key, its fingerprint, and publish it once'));
  lines.push('  ./horus verify-export <file> [--key <pem>]   ' + (ar ? 'تحقق من نسخة سجل موقعة من النواة' : 'verify a signed ledger export'));
  lines.push('');
  lines.push(ar
    ? 'المفتاح: HORUS_MODEL_KEY (أو OPENAI_API_KEY) و HORUS_MODEL_BASE_URL و HORUS_MODEL_NAME. من غير مفتاح، المخطط scripted بيشتغل لوحده.'
    : 'key: HORUS_MODEL_KEY (or OPENAI_API_KEY), plus HORUS_MODEL_BASE_URL and HORUS_MODEL_NAME. With no key, the scripted planner runs on its own.');
  lines.push(ar
    ? 'البحث: HORUS_SEARCH_PROVIDER (duckduckgo افتراضي) · HORUS_SEARCH_KEY لمفتاح Brave · HORUS_SEARCH_URL لنقطة بحث بتاعتك'
    : 'search: HORUS_SEARCH_PROVIDER (duckduckgo by default) · HORUS_SEARCH_KEY for Brave · HORUS_SEARCH_URL for your own endpoint');
  lines.push(ar
    ? 'الإرسال الحقيقي: HORUS_SMTP_HOST و HORUS_SMTP_PORT و HORUS_SMTP_SECURE و HORUS_SMTP_USER و HORUS_SMTP_PASS و HORUS_MAIL_FROM. من غيرهم الرسالة بتتكتب في outbox ومش بتتبعت.'
    : 'real mail: HORUS_SMTP_HOST, HORUS_SMTP_PORT, HORUS_SMTP_SECURE, HORUS_SMTP_USER, HORUS_SMTP_PASS, HORUS_MAIL_FROM. Without them the message is written to outbox and not sent.');
  return lines.join('\n');
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// ---- the three commands with verbs -----------------------------------------
// The one-request interface above is unchanged. These parse their own arguments, because they
// have verbs and because a subcommand should not make `--request` mean something new.

function parseSub(argv) {
  const flags = {};
  const words = [];
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token.startsWith('--')) {
      const eq = token.indexOf('=');
      if (eq > 2) {
        flags[token.slice(2, eq)] = token.slice(eq + 1);
        continue;
      }
      const name = token.slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('--')) {
        flags[name] = true;
      } else {
        flags[name] = next;
        i += 1;
      }
    } else {
      words.push(token);
    }
  }
  return { flags, words };
}

function langOf(flags) {
  if (flags.lang === 'ar' || flags.lang === 'en') return flags.lang;
  return 'en';
}

function shownPath(file) {
  const rel = storage.relative(storage.cwd(), file);
  return rel && !rel.startsWith('..') ? rel : file;
}

// Which search the command actually uses. The library defaults to the bundled sample index so the
// tests are deterministic; the command line is where a person expects the real thing, so the CLI
// searches the live web unless something else is configured.
function searchProviderFor(flags, env) {
  if (flags['search-provider']) return String(flags['search-provider']);
  return cliProvider(env);
}

function mailTransportFor(flags) {
  if (flags.mail === 'file' || flags.mail === 'smtp') return flags.mail;
  return 'auto';
}

// The passphrase, read without echoing it. Raw mode on a terminal; a plain line when stdin is a pipe
// (a script, a test), where there is no echo to hide anyway.
function createLineReader() {
  const lines = [];
  let waiter = null;
  let ended = false;
  const stdin = process.stdin;
  stdin.setEncoding('utf8');
  let buffer = '';
  const push = (line) => {
    if (waiter) { const w = waiter; waiter = null; w(line); } else lines.push(line);
  };
  stdin.on('data', (chunk) => {
    buffer += chunk;
    let cut = buffer.indexOf('\n');
    while (cut >= 0) {
      push(buffer.slice(0, cut).replace(/\r$/, ''));
      buffer = buffer.slice(cut + 1);
      cut = buffer.indexOf('\n');
    }
  });
  stdin.on('end', () => {
    ended = true;
    if (buffer.length > 0) { const rest = buffer; buffer = ''; push(rest); }
    if (waiter) { const w = waiter; waiter = null; w(''); }
  });
  return function next() {
    if (lines.length > 0) return Promise.resolve(lines.shift());
    if (ended) return Promise.resolve('');
    return new Promise((resolve) => { waiter = resolve; });
  };
}

let lineReader = null;

function askPassphrase(prompt) {
  return new Promise((resolve) => {
    const stdin = process.stdin;
    const stdout = process.stdout;
    if (!stdin.isTTY || typeof stdin.setRawMode !== 'function') {
      if (!lineReader) lineReader = createLineReader();
      stdout.write(prompt);
      lineReader().then((line) => { stdout.write('\n'); resolve(String(line)); });
      return;
    }
    stdout.write(prompt);
    let value = '';
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');
    const onData = (chunk) => {
      const text = String(chunk);
      for (const ch of text) {
        if (ch === '\r' || ch === '\n' || ch === '\u0004') {
          stdin.setRawMode(false);
          stdin.pause();
          stdin.removeListener('data', onData);
          stdout.write('\n');
          resolve(value);
          return;
        }
        if (ch === '\u0003') {   // ctrl-c
          stdin.setRawMode(false);
          stdin.pause();
          stdin.removeListener('data', onData);
          stdout.write('\n');
          resolve('');
          return;
        }
        if (ch === '\u007f' || ch === '\b') {
          value = value.slice(0, -1);
          continue;
        }
        value += ch;
      }
    };
    stdin.on('data', onData);
  });
}

// The signer the agent calls at a gate. It asks the human for the passphrase, unlocks the key for
// that one signature, and hands the statement back. One passphrase per approval, by design.
function makeHumanSigner(opts) {
  const options = opts || {};
  // One unlock per run. A task asks for a signature several times (a capsule per stage, then the
  // approval at the gate), and asking for the passphrase each time teaches people to type it without
  // reading. The key stays in this closure for the life of the command and is never written
  // anywhere. A cross-run session is a separate decision and is not built.
  let unlocked = null;
  return async (fields) => {
    if (!unlocked) {
      const passphrase = options.secretPrompt
        ? String(await options.secretPrompt(options.prompt || 'passphrase: '))
        : await askPassphrase(options.prompt || 'passphrase: ');
      unlocked = passphrase || null;
    }
    const passphrase = unlocked;
    if (!passphrase) {
      const err = new Error('HUMAN_KEY_NO_PASSPHRASE: no passphrase was entered, so nothing was signed');
      err.code = 'HUMAN_KEY_NO_PASSPHRASE';
      throw err;
    }
    const signed = humanKey.signApproval({
      dir: options.dir,
      passphrase,
      operation: fields.operation || 'approve',
      userId: options.userId || fields.userId,
      taskId: fields.taskId,
      action: fields.action,
      riskLevel: fields.riskLevel,
      params: fields.params,
      policyVersion: fields.policyVersion,
      subjectId: fields.subjectId,
      subject: fields.subject,
      steps: fields.steps,
      agentId: fields.agentId,
      capability: fields.capability
    });
    const body = Object.assign({}, signed.statement);
    delete body.signature;
    return { statement: body, signature: signed.signature };
  };
}

function buildAgent(flags, out, extra) {
  const env = process.env;
  const provider = searchProviderFor(flags, env);
  if (!PROVIDERS.includes(provider)) {
    const lang = langOf(flags);
    throw new Error(t(lang, 'search_provider_unknown', { provider }));
  }
  const mailer = createMailer({ env, transport: mailTransportFor(flags) });
  if (flags.mail === 'smtp' && !mailer.configured()) {
    // Asking for a real send and silently getting a file is the kind of quiet wrong answer this
    // whole repository exists to prevent, so it is an error with the missing variable in it.
    throw new Error('MAIL_NOT_CONFIGURED: --mail smtp needs HORUS_SMTP_HOST and HORUS_MAIL_FROM');
  }
  const workspace = flags.workspace || '.horus-workspace';
  const stateDir = storage.resolve(workspace, 'state');
  // A signer only when this workspace has a human key: without one the gate fails closed and says
  // so, which is better than prompting for a passphrase that can never open anything.
  const signStatement = humanKey.hasHumanKey(stateDir)
    ? makeHumanSigner({
      dir: stateDir,
      userId: flags.user || 'user-wael',
      prompt: 'passphrase for the human key: ',
      // The gate already holds the terminal, so the passphrase is read on the same reader rather
      // than opening a second one on the same stdin.
      secretPrompt: (extra && extra.secretPrompt) || null
    })
    : null;
  return createAgent(Object.assign({
    userId: flags.user || 'user-wael',
    workspace,
    out,
    env,
    search: createSearch({ env, provider }),
    mailer,
    signStatement,
    mode: flags.scripted ? 'scripted' : (flags.model ? 'model' : 'auto')
  }, extra || {}));
}

// Two lines, before anything runs, saying where the search goes and whether the mail really
// leaves. Everything below this is a claim a person can check against the result.
function transportLines(lang, agent) {
  const info = agent.search.describe();
  const searchDetail = info.provider === 'offline'
    ? t(lang, 'search_detail_sample')
    : (info.provider === 'http'
      ? t(lang, 'search_detail_endpoint')
      : (info.provider === 'brave' ? t(lang, 'search_detail_key') : t(lang, 'search_detail_live')));
  const mail = agent.mailer.describe();
  return [
    t(lang, 'search_line', { provider: info.provider, detail: searchDetail }),
    t(lang, 'mail_line', {
      detail: mail.transport === 'smtp'
        ? t(lang, 'mail_detail_smtp', { server: mail.host + ':' + mail.port })
        : t(lang, 'mail_detail_file')
    })
  ];
}

async function scheduleCommand(argv, out) {
  const verb = argv[0];
  const parsed = parseSub(argv.slice(1));
  const flags = parsed.flags;
  const lang = langOf(flags);
  const agent = buildAgent(flags, out, { persist: true, approval: null });
  if (!agent.schedule) {
    out('schedule needs persistence, and persistence is on by default: check the workspace path');
    process.exitCode = 2;
    return;
  }

  if (verb === 'add') {
    const at = parseWhen({ at: flags.at, in: flags.in });
    const task = agent.schedule.add({
      capability: flags.capability,
      request: flags.request || parsed.words.join(' '),
      lang,
      mode: flags.mode || null,
      to: flags.to || null,
      query: flags.query || null,
      runAt: at.toISOString(),
      repeatDaily: typeof flags.daily === 'string' ? flags.daily : null
    });
    out(t(lang, 'schedule_added', { id: task.id, capability: task.capability, at: task.runAt }));
    out(t(lang, 'schedule_needs_daemon'));
    return;
  }

  if (verb === 'remove') {
    const id = parsed.words[0];
    const removed = id ? agent.schedule.remove(id) : null;
    if (!removed) {
      out(t(lang, 'schedule_unknown', { id: id || '-' }));
      process.exitCode = 1;
      return;
    }
    out(t(lang, 'schedule_removed', { id: removed.id }));
    return;
  }

  if (verb === 'list' || verb === undefined || verb === 'ls') {
    const tasks = agent.schedule.list();
    if (tasks.length === 0) {
      out(t(lang, 'schedule_none'));
      return;
    }
    out(t(lang, 'schedule_heading', { n: tasks.length }));
    for (const task of tasks) {
      out(t(lang, 'schedule_line', {
        id: task.id,
        capability: task.capability,
        runAt: task.runAt,
        status: task.status,
        note: task.lastNote ? ' · ' + task.lastNote : ''
      }));
    }
    return;
  }

  out('unknown schedule command: ' + verb + ' (add, list, remove)');
  process.exitCode = 2;
}

async function daemonCommand(argv, out) {
  const parsed = parseSub(argv);
  const flags = parsed.flags;
  const lang = langOf(flags);
  // No approval channel is created here on purpose. A scheduled run cannot ask a person a
  // question, so it must never be able to wait for one.
  const agent = buildAgent(flags, out, { persist: true, approval: null });
  if (!agent.schedule) {
    out('the daemon needs persistence, and persistence is on by default: check the workspace path');
    process.exitCode = 2;
    return;
  }
  const tickMs = flags.tick ? Math.max(1, Number(flags.tick)) * 1000 : 5000;
  for (const line of transportLines(lang, agent)) out(line);
  const daemon = createDaemon({ agent, out, tickMs, lang });

  if (flags.once) {
    daemon.reconcile();
    const result = await daemon.tick();
    if (result.due === 0) out(t(lang, 'daemon_nothing_due'));
    return;
  }

  const stop = () => {
    out(t(lang, 'daemon_stop'));
    daemon.stop();
  };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
  await daemon.start();
}


// ---- anchor and export verification ----------------------------------------
// Two commands that let a person check, later and somewhere else, that this chain is the chain:
//   ./horus anchor [--online]          anchor the current head to a public chain's tip
//   ./horus anchor --verify <file>     check an anchor file against this chain
//   ./horus verify-export <file>       check a signed export: the chain and the kernel's signature
async function anchorCommand(argv, out) {
  const parsed = parseSub(argv);
  const flags = parsed.flags;
  const lang = langOf(flags);
  const agent = buildAgent(flags, out, { persist: true, approval: null });
  const chain = agent.horus.ledger.verifyChain();
  if (!chain.ok) {
    out(t(lang, 'ledger_verify_bad', { seq: chain.seq, reason: chain.reason }));
    process.exitCode = 1;
    return;
  }

  if (flags.verify) {
    const file = flags.verify === true ? parsed.words[0] : flags.verify;
    const anchor = JSON.parse(storage.readText(file));
    const { checkAnchor } = require('./anchor');
    const verdict = checkAnchor(anchor, agent.horus.ledger.allEvents());
    let signatureOk = false;
    if (anchor.attestation) {
      try {
        const published = flags.key ? storage.readText(storage.resolve(storage.cwd(), String(flags.key))) : null;
        signatureOk = port.verify(anchor.attestation.body, port.publicKeyFromPem(published || anchor.attestation.publicKeyPem), anchor.attestation.signature);
        if (signatureOk && published && anchor.attestation.publicKeyPem && published.trim() !== anchor.attestation.publicKeyPem.trim()) {
          signatureOk = false;
          out('the anchor was signed by a key that is not the published one');
        }
      } catch (err) {
        signatureOk = false;
      }
    }
    out('anchor: ' + file);
    out('head: ' + String(anchor.head || '').slice(0, 16) + ' · length ' + anchor.length);
    out('block: ' + (anchor.block ? anchor.block.height + ' · ' + anchor.block.hash.slice(0, 16) + ' · ' + anchor.block.time : 'none'));
    out('chain check: ' + (verdict.ok ? 'ok' : 'FAILED · ' + verdict.problems.join('; ')));
    out('signature: ' + (signatureOk ? 'ok' : 'FAILED'));
    process.exitCode = verdict.ok && signatureOk ? 0 : 1;
    return;
  }

  const record = await agent.anchor.record({ head: chain.head, length: chain.length });
  // OpenTimestamps: the hash is committed to public calendars, not only dated by a block we read.
  // The proof is pending until a Bitcoin transaction confirms, and the record says so.
  let ots = null;
  if (flags.ots) {
    try {
      ots = await agent.ots.stamp(port.sha256(String(chain.head)));
      out('opentimestamps: ' + ots.accepted + ' calendar(s) accepted the digest · pending a Bitcoin confirmation');
    } catch (err) {
      ots = { error: String(err && err.message ? err.message : err) };
      out('opentimestamps: not submitted · ' + ots.error);
    }
  }
  const clock = agent.clockGuard ? agent.clockGuard.check() : null;
  const attestation = await agent.horus.authority.attest({
    what: 'ledger-anchor',
    head: chain.head,
    length: chain.length,
    at: record.block.time,
    block: record.block,
    authority: { kind: 'human', userId: flags.user || 'user-wael' }
  });
  // The last time this workspace saw, next to the anchored hash: a rollback is then visible from
  // outside, not only from a local file the device owner can edit.
  const anchored = Object.assign({}, record, {
    highestSeen: clock && clock.ok ? clock.highestSeen : null,
    attestation,
    ots
  });
  storage.mkdirp(agent.state.anchors);
  const file = storage.resolve(agent.state.anchors, 'anchor-' + chain.length + '-' + String(chain.head).slice(0, 8) + '.json');
  storage.writeText(file, JSON.stringify(anchored, null, 2) + '\n');
  out('anchored ' + chain.length + ' events · head ' + String(chain.head).slice(0, 16));
  out('block ' + record.block.height + ' · ' + record.block.time + ' · ' + record.block.source);
  out('highest time seen: ' + (anchored.highestSeen || '-'));
  out('anchor file: ' + shownPath(file));
  out('keep it somewhere else: ./horus anchor --verify <file> checks it later');
}

async function verifyExportCommand(argv, out) {
  const parsed = parseSub(argv);
  const file = parsed.words[0];
  if (!file) {
    out('usage: ./horus verify-export <file>');
    process.exitCode = 2;
    return;
  }
  const parsedFile = JSON.parse(storage.readText(file));
  // Checking against a published copy is the whole point: a signature verified with the key inside
  // the same file proves nothing about who signed it.
  const publishedPem = parsed.flags && parsed.flags.key ? storage.readText(storage.resolve(storage.cwd(), String(parsed.flags.key))) : null;
  const events = Array.isArray(parsedFile.events) ? parsedFile.events : [];
  const chain = verifyChain(events);
  const attestation = parsedFile.attestation || null;
  let signatureOk = false;
  let headOk = false;
  let lengthOk = false;
  if (attestation) {
    try {
      const verifyKeyPem = publishedPem || attestation.publicKeyPem;
      signatureOk = port.verify(attestation.body, port.publicKeyFromPem(verifyKeyPem), attestation.signature);
      if (signatureOk && publishedPem && attestation.publicKeyPem && publishedPem.trim() !== attestation.publicKeyPem.trim()) {
        // The file was signed by a different key than the one published. That is exactly the case
        // this check exists for, so it is a failure, not a footnote.
        signatureOk = false;
        out('the file was signed by a key that is not the published one');
      }
      const body = JSON.parse(attestation.body);
      const at = Number(body.length || 0);
      headOk = at > 0 && at <= events.length && events[at - 1] && events[at - 1].hash === body.head;
      lengthOk = at === Number(attestation.payload && attestation.payload.length);
    } catch (err) {
      signatureOk = false;
    }
  }
  out('export: ' + file + ' · ' + events.length + ' events');
  out('chain: ' + (chain.ok ? 'ok · head ' + String(chain.head).slice(0, 16) : 'BROKEN at ' + chain.seq + ' · ' + chain.reason));
  out('kernel signature: ' + (signatureOk ? 'ok' : 'FAILED or missing') + (publishedPem ? ' (against the published key)' : ' (against the key inside the file)'));
  out('attested head matches the chain: ' + (headOk && lengthOk ? 'yes' : 'NO'));
  process.exitCode = chain.ok && signatureOk && headOk ? 0 : 1;
}


// The published key. A signature is worth checking only against a key that existed before the
// claim was made, so this prints the public half, its fingerprint, and where it lives, and the
// verify commands take --key <file> to check against a copy kept somewhere else.
async function keyCommand(argv, out) {
  const parsed = parseSub(argv);
  const flags = parsed.flags;
  const agent = buildAgent(flags, out, { persist: true, approval: null });
  if (!agent.kernelKeyInfo) {
    out('this agent has no persisted key: it needs persistence, which is on by default');
    process.exitCode = 2;
    return;
  }
  const keys = agent.kernelKeyInfo;
  out('kernel public key: ' + shownPath(keys.publicPath));
  out('fingerprint: ' + keys.fingerprint);
  out('private key: ' + shownPath(keys.path) + ' (this machine only)');
  if (keys.created) out('created now: publish the public file once, then keep it');
  if (flags.publish) {
    const target = flags.publish === true ? 'kernel-public.pem' : String(flags.publish);
    storage.writeText(storage.resolve(storage.cwd(), target), keys.publicKeyPem);
    out('published to ' + target + ' · commit it, and verify exports with --key ' + target);
  }
  out('');
  out(keys.publicKeyPem.trim());
}

async function stateCommand(argv, out) {
  const parsed = parseSub(argv);
  const flags = parsed.flags;
  const lang = langOf(flags);
  const agent = buildAgent(flags, out, { persist: true, approval: null });
  if (!agent.state) {
    out('state is off for this agent');
    process.exitCode = 2;
    return;
  }
  const chain = agent.horus.ledger.verify();
  out(t(lang, 'state_heading', { dir: shownPath(agent.state.dir) }));
  out(t(lang, 'state_ledger', {
    path: shownPath(agent.state.ledger),
    n: chain.length,
    ok: t(lang, chain.ok ? 'chain_ok' : 'chain_broken'),
    head: String(chain.head || '').slice(0, 16)
  }));
  if (!chain.ok) {
    out(t(lang, 'ledger_verify_bad', { seq: chain.seq, reason: chain.reason }));
    process.exitCode = 1;
  }

  const grants = await agent.horus.authority.listStandingGrants();
  out(t(lang, 'state_grants', { n: grants.length }));
  for (const grant of grants) {
    out(t(lang, 'state_grant_line', {
      id: grant.id,
      capability: grant.capability,
      actions: grant.actions.join(','),
      spent: grant.spent,
      maxUses: grant.budget.maxUses,
      expiresAt: grant.expiresAt,
      revoked: grant.revokedAt ? t(lang, 'state_revoked') : ''
    }));
  }

  const tasks = agent.schedule ? agent.schedule.list() : [];
  out(t(lang, 'state_schedule', { n: tasks.length }));
  for (const task of tasks) {
    out(t(lang, 'state_task_line', {
      id: task.id, capability: task.capability, runAt: task.runAt, status: task.status
    }));
  }
  out(t(lang, 'state_queue', { n: agent.listQueue().length }));
}

// The price list. A price is a decimal string in one file, and a change is R3: the owner answers
// a prompt, and the old value, the new value, who and when go into the ledger.
async function priceCommand(argv, out) {
  const parsed = parseSub(argv);
  const flags = parsed.flags;
  const lang = langOf(flags);
  const verb = parsed.words[0] || 'list';
  const userId = flags.user || 'user-wael';
  const agent = buildAgent(flags, out, { persist: true, approval: null });
  if (!agent.state) {
    out('state is off for this agent');
    process.exitCode = 2;
    return;
  }
  const pricing = createPricing({
    file: storage.resolve(agent.state.dir, 'pricing.json'),
    ledger: agent.horus.ledger,
    approval: verb === 'set' ? createTerminalApproval({}) : null,
    userId,
    lang
  });

  if (verb === 'list') {
    const doc = pricing.load();
    out(t(lang, 'price_heading', { version: doc.version, date: doc.effectiveFrom }));
    for (const key of Object.keys(doc.prices).sort()) {
      out(t(lang, 'price_line', { service: key, price: doc.prices[key] }));
    }
    out(t(lang, 'price_pi_note', { note: String(doc.piMinAmountNote || '') }));
    out(t(lang, 'price_file_line', { path: shownPath(pricing.file) }));
    return;
  }

  if (verb !== 'set') {
    out('usage: ./horus price list | set --service <key> --price <decimal> [--effective yyyy-mm-dd]');
    process.exitCode = 2;
    return;
  }

  const result = await pricing.changePrice({
    service: flags.service,
    price: flags.price,
    effectiveFrom: flags.effective,
    authority: { kind: 'human', userId },
    lang
  });
  if (!result.ok) {
    out(t(lang, 'price_change_refused', { code: result.code, detail: result.detail || '' }));
    process.exitCode = 1;
    return;
  }
  out(t(lang, 'price_changed', {
    service: flags.service,
    from: result.previous,
    to: result.price,
    version: result.version,
    date: result.effectiveFrom
  }));
}

// ./horus ui - the page he actually uses HORUS from. Loopback only, token in the URL, and the
// server is a client of the authority: it holds no tool handler and decides nothing itself.
async function uiCommand(argv, out) {
  const flags = parseArgs(argv);
  const workspace = flags.workspace || '.horus-workspace';
  const { createUiServer } = require('./ui-server');
  const ui = createUiServer({ workspace, userId: flags.user || 'user-wael' });
  const listening = await ui.listen('127.0.0.1');
  // The token is printed once, in the URL, and never written to a log or to disk. Anyone who can
  // read this line can act on this machine's HORUS, which is why it is not logged anywhere else.
  out('HORUS ui on ' + listening.url);
  out(flags.lang === 'ar'
    ? 'افتح الرابط ده على الجهاز ده بس. الصفحة بترد على 127.0.0.1 ومش بتفتح على الشبكة.'
    : 'Open that URL on this machine only. The page answers 127.0.0.1 and does not open on the network.');
  out(flags.lang === 'ar' ? 'اقفل بـ Ctrl+C.' : 'Ctrl+C to stop.');
  await new Promise((resolve) => {
    const stop = async () => { await ui.close(); resolve(); };
    process.on('SIGINT', stop);
    process.on('SIGTERM', stop);
  });
}

// The child of a run that started at the page. It is the same agent code the terminal runs - the
// same planner, the same gate, the same tools - with one difference: its signer asks the server that
// started it for a statement instead of asking a person at a prompt. It holds no passphrase and can
// open no key. Its request arrives on stdin, not in its arguments, because this machine's process
// list is readable by every user on it.
function readStdinAll() {
  return new Promise((resolve, reject) => {
    let text = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => { text += chunk; });
    process.stdin.on('end', () => resolve(text));
    process.stdin.on('error', reject);
  });
}

async function runRemoteCommand(argv, out) {
  const { createRemoteSigner } = require('./remote-signer');
  const url = process.env.HORUS_RUN_URL;
  const token = process.env.HORUS_RUN_TOKEN;
  if (!url || !token) {
    out('a remote run needs HORUS_RUN_URL and HORUS_RUN_TOKEN, which the page server sets when it starts it');
    process.exitCode = 2;
    return;
  }
  let job = {};
  try {
    job = JSON.parse((await readStdinAll()) || '{}');
  } catch (err) {
    out('the run job on stdin is not JSON: ' + err.message);
    process.exitCode = 2;
    return;
  }
  const flags = parseArgs(argv);
  const lang = job.lang === 'ar' ? 'ar' : 'en';
  // A test seam, and only that: when this variable names a path, the child writes down what it can
  // see of itself - its arguments and its environment - so a test can assert the passphrase is not in
  // either. Nothing reads this variable in an ordinary run.
  if (process.env.HORUS_RUN_SELFTEST) {
    try {
      storage.writeText(process.env.HORUS_RUN_SELFTEST, JSON.stringify({
        pid: process.pid, argv: process.argv.slice(), env: Object.assign({}, process.env)
      }, null, 2));
    } catch (err) { /* a self-test that cannot write says so through the test, not the run */ }
  }
  const signStatement = createRemoteSigner({ url, token, runId: job.taskId });
  const agent = buildAgent(
    Object.assign({}, flags, { workspace: flags.workspace || job.workspace || '.horus-workspace', request: job.request }),
    out,
    {
      signStatement,
      // The child's own prompt always answers yes, and that is safe for one reason: the yes that
      // matters is the statement, and the remote signer refuses to produce one without a person. The
      // statement for a step exists only after the server has shown that step with its parameters and
      // someone typed the passphrase for it, so this answer is never the difference between running and
      // not running. Asking on this child's stdin would be asking a pipe.
      approval: { ask: async () => true }
    }
  );
  const authority = { kind: 'human', userId: flags.user || 'user-wael' };
  const result = await agent.run({
    request: job.request,
    lang,
    authority,
    unattended: false,
    capability: null,
    mode: job.mode || 'scripted',
    taskId: job.taskId
  });
  // The last line is the machine-readable account. Everything above it is the agent's own reporting,
  // which is what the person reads in the terminal and what the page shows in the run log.
  out('HORUS_CHILD_RESULT ' + JSON.stringify(result || null));
  return result;
}

async function main() {
  const argv = process.argv.slice(2);
  const out = (line) => process.stdout.write(String(line) + '\n');
  const subcommands = {
    schedule: scheduleCommand,
    daemon: daemonCommand,
    state: stateCommand,
    price: priceCommand,
    anchor: anchorCommand,
    key: keyCommand,
    'verify-export': verifyExportCommand,
    ui: uiCommand,
    'run-remote': runRemoteCommand
  };
  if (subcommands[argv[0]]) {
    try {
      await subcommands[argv[0]](argv.slice(1), out);
    } catch (err) {
      // A bad time, a corrupt state file or a locked chain is a message, not a stack trace.
      out(String(err && err.message ? err.message : err));
      process.exitCode = 2;
    }
    return;
  }
  const flags = parseArgs(argv);
  const lang = flags.lang === 'ar' || flags.lang === 'en'
    ? flags.lang
    : (flags.request ? detectLang(flags.request) : 'en');

  if (flags.unknown) {
    out('unknown flag: --' + flags.unknown);
    out(helpText(lang));
    process.exitCode = 2;
    return;
  }
  // A grant on its own is a complete command: it is the thing that has to survive the process, so
  // it must be creatable without also running a task in the same breath.
  const grantOnly = Boolean(flags['grant-id'] || flags['grant-actions'] || flags['grant-to']);
  if (flags.help || (!flags.request && !flags.queue && !flags.approve && !flags.deny && !flags['verify-ledger'] && !flags['enrol-human'] && !flags['human-key-status'] && !grantOnly)) {
    out(helpText(lang));
    return;
  }

  // The human's key, enrolled once per workspace. This is the one moment the passphrase is chosen;
  // it is never stored, and the key file it protects is the only thing that can sign an approval.
  if (flags['enrol-human']) {
    const workspace = flags.workspace || '.horus-workspace';
    const stateDir = storage.resolve(workspace, 'state');
    const first = await askPassphrase('choose a passphrase for the human key: ');
    if (!first) {
      out(lang === 'ar' ? 'لا كلمة مرور، لا مفتاح.' : 'no passphrase, no key.');
      process.exitCode = 2;
      return;
    }
    const again = await askPassphrase('repeat it: ');
    if (first !== again) {
      out(lang === 'ar' ? 'الكلمتان مختلفتان.' : 'the two passphrases differ.');
      process.exitCode = 2;
      return;
    }
    try {
      const enrolled = humanKey.enrolHumanKey({ dir: stateDir, passphrase: first, force: Boolean(flags.force) });
      out(lang === 'ar'
        ? 'المفتاح البشري جاهز: ' + enrolled.publicPath + ' (بصمة ' + enrolled.fingerprint.slice(0, 16) + ')'
        : 'human key enrolled: ' + enrolled.publicPath + ' (fingerprint ' + enrolled.fingerprint.slice(0, 16) + ')');
      out(lang === 'ar'
        ? 'المفتاح الخاص مشفّر في ' + enrolled.privatePath + ' ولا يُقرأ بدون كلمة المرور.'
        : 'the private half is encrypted at ' + enrolled.privatePath + ' and opens only with that passphrase.');
    } catch (err) {
      out(String(err && err.message ? err.message : err));
      process.exitCode = 1;
    }
    return;
  }

  if (flags['human-key-status']) {
    const workspace = flags.workspace || '.horus-workspace';
    const stateDir = storage.resolve(workspace, 'state');
    if (!humanKey.hasHumanKey(stateDir)) {
      out(lang === 'ar' ? 'لا يوجد مفتاح بشري في هذا الـworkspace.' : 'no human key is enrolled in this workspace.');
      process.exitCode = 1;
      return;
    }
    out(lang === 'ar'
      ? 'مفتاح بشري مسجّل، بصمة ' + humanKey.fingerprintOf(humanKey.readHumanPublicPem(stateDir)).slice(0, 16)
      : 'human key enrolled, fingerprint ' + humanKey.fingerprintOf(humanKey.readHumanPublicPem(stateDir)).slice(0, 16));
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
  let agent;
  try {
    agent = buildAgent(flags, out, {
      approval,
      secretPrompt: approval && typeof approval.secret === 'function' ? (prompt) => approval.secret(prompt) : null
    });
  } catch (err) {
    // A bad provider name is a message, not a stack trace.
    out(String(err && err.message ? err.message : err));
    process.exitCode = 2;
    return;
  }
  // Who is asking, and what proves it. `authority` names the caller for the kernel's
  // self-authorization check; the statements the signer produces are what actually carry a human
  // decision, and they need the passphrase this command asks for. In one process the kernel cannot
  // tell code that can read the key from a person, which is the honest limit the README states.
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
    await agent.approveQueued(flags.approve, { authority, lang, taskId: flags['task-id'] });
    return;
  }
  if (flags.deny) {
    await agent.denyQueued(flags.deny, { authority, lang });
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
      await agent.createStandingGrant({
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
      await agent.run({ request: flags.request, lang, authority, unattended: true, capability, mode, to: flags.to, query: flags.query, taskId: flags['task-id'] });
    }
  }

  if (flags['run-now']) {
    if (!capability) {
      out('an unattended run needs --capability <name> and a standing grant');
      process.exitCode = 2;
      return;
    }
    for (const line of transportLines(lang, agent)) out(line);
    await agent.run({ request: flags.request, lang, authority, unattended: true, capability, mode, to: flags.to, query: flags.query, taskId: flags['task-id'] });
    return;
  }

  if (!flags.request) return;   // a standing grant on its own, recorded and printed above
  for (const line of transportLines(lang, agent)) out(line);
  await agent.run({ request: flags.request, lang, authority, unattended: false, capability: null, mode, to: flags.to, query: flags.query, taskId: flags['task-id'] });
}

main().then(() => {
  if (process.exitCode === undefined) process.exitCode = 0;
}).catch((err) => {
  process.stderr.write(String(err && err.stack ? err.stack : err) + '\n');
  process.exitCode = 1;
});

'use strict';
// Every human-facing string the agent prints, in Arabic and in English.
// Two rules keep this honest:
//   1. Machine-readable things never come from here: error codes, JSON keys, ledger field names
//      and tool ids stay English identifiers, in both languages, because tests and callers match
//      on them. Only what a person reads is translated.
//   2. The language follows the request, not the interface: an Arabic request gets Arabic plans,
//      Arabic approval prompts, Arabic refusals and Arabic errors, start to finish.
const STRINGS = {
  mode_scripted: {
    ar: 'الوضع: SCRIPTED — مخطط حتمي بالقواعد، من غير أي مفتاح نموذج (ده الوضع الافتراضي لما مفيش مفتاح)',
    en: 'mode: SCRIPTED - deterministic rule planner, no model key (the default when no key is set)'
  },
  mode_model: {
    ar: 'الوضع: MODEL — النموذج بتاعك من {baseUrl} · الموديل {model}',
    en: 'mode: MODEL - your model at {baseUrl} · model {model}'
  },
  mode_forced_scripted: {
    ar: 'الوضع: SCRIPTED — انت اللي اخترته بـ --scripted (المفتاح موجود بس مش مستخدم)',
    en: 'mode: SCRIPTED - you chose it with --scripted (a key is present but not used)'
  },
  request: { ar: 'الطلب: {text}', en: 'request: {text}' },
  plan_heading: { ar: 'الخطة ({n} خطوات):', en: 'plan ({n} steps):' },
  plan_heading_one: { ar: 'الخطة (خطوة واحدة):', en: 'plan (1 step):' },
  plan_empty: { ar: 'الخطة فاضية — الطلب ما اتترجمش لخطوات معروفة.', en: 'the plan is empty - the request did not map to any known step.' },
  step_line: {
    ar: '  {i}. {action}  {risk} · الموافقة: {approval} · ليه: {why}',
    en: '  {i}. {action}  {risk} · approval: {approval} · why: {why}'
  },
  step_params: {
    ar: '     {params}',
    en: '     {params}'
  },
  stage_gather: { ar: 'المرحلة 1: جمع المصادر', en: 'stage 1: gather sources' },
  stage_compose: { ar: 'المرحلة 2: التقرير والتنفيذ', en: 'stage 2: write and act' },
  gate_heading: {
    ar: '--- مطلوب موافقة بشرية ---',
    en: '--- APPROVAL REQUIRED ---'
  },
  gate_wants: { ar: 'الوكيل عايز يعمل الخطوة دي باسمك:', en: 'the agent wants to do this as you:' },
  gate_action: { ar: 'الإجراء: {action}   ({risk} · {approval})', en: 'action: {action}   ({risk} · {approval})' },
  gate_param: { ar: '  {name}: {value}', en: '  {name}: {value}' },
  // Provenance. The value above came out of a tool result, not out of the person's request, and
  // the dialog says so next to it instead of leaving them to guess where the text came from.
  gate_param_tainted: {
    ar: '      ⚠ {name} جاي من نتيجة أداة، مش من طلبك ({source})',
    en: '      ⚠ {name} came from a tool result, not from your request ({source})'
  },
  price_heading: {
    ar: 'قائمة الأسعار · النسخة {version} · سارية من {date}',
    en: 'price list · version {version} · effective {date}'
  },
  price_line: { ar: '  {service}: {price}', en: '  {service}: {price}' },
  price_file_line: { ar: 'الملف: {path}', en: 'file: {path}' },
  price_pi_note: { ar: 'الحد الأدنى: لسه مش متحدد — {note}', en: 'minimum amount: not configured yet - {note}' },
  price_changed: {
    ar: 'اتغير السعر: {service} من {from} لـ {to} (النسخة {version}، ساري من {date})',
    en: 'price changed: {service} {from} to {to} (version {version}, effective {date})'
  },
  price_change_refused: {
    ar: 'السعر ما اتغيرش ({code}) {detail}',
    en: 'the price was not changed ({code}) {detail}'
  },
  pricing_change_heading: {
    ar: '--- تغيير سعر ---',
    en: '--- PRICE CHANGE ---'
  },
  pricing_change_line: {
    ar: 'الخدمة: {service} · من {from} (ساري من {from_date}) إلى {to} (ساري من {date})',
    en: 'service: {service} · from {from} (effective {from_date}) to {to} (effective {date})'
  },
  pricing_change_note: {
    ar: 'السعر اللي اتقال قبل كده بيفضل زي ما هو للسعر اللي اتقال عليه، والتغيير بيتسجل في السجل باسمك ووقته.',
    en: 'a price already quoted stays what it was quoted at, and this change is recorded in the ledger with your name and the time.'
  },
  tainted_refused: {
    ar: 'مرفوضة قبل التنفيذ: قيمة {fields} جاية من نتيجة أداة، مش من طلبك، فمش وجهة الوكيل يختارها. القيمة: {values}',
    en: 'refused before running: the value in {fields} came from a tool result, not from your request, so it is not a destination the agent may choose. value: {values}'
  },
  gate_params_hash: {
    ar: 'بصمة المعاملات (sha256): {hash}',
    en: 'parameters fingerprint (sha256): {hash}'
  },
  gate_why: { ar: 'ليه: {why}', en: 'why: {why}' },
  gate_policy: { ar: 'حكم السياسة: {reason} ({code})', en: 'policy: {reason} ({code})' },
  gate_wait: {
    ar: 'مفيش حاجة اتنفذت لحد ما تقول أيوه. الرفض بيتسجل في السجل والمهمة بتقف.',
    en: 'nothing has run. your answer decides: yes runs it, no is recorded and stops the task.'
  },
  gate_prompt: { ar: 'موافق؟ [y/N] ', en: 'approve? [y/N] ' },
  model_risk_ignored: {
    ar: 'النموذج قال إن الخطوة دي خطورتها أقل — الكلام ده اتجاهل، والمستوى جه من جدول المخاطر في وقت التشغيل.',
    en: 'the model claimed a lower risk level - that claim was ignored; the level comes from the runtime risk table'
  },
  approved: { ar: '  الموافقة اتسجلت: {id} (القناة: {channel})', en: '  approval recorded: {id} (channel: {channel})' },
  refused: {
    ar: '  مرفوض. مفيش حاجة اتنفذت، والرفض مسجل في السجل، والمهمة وقفت.',
    en: '  refused. nothing ran, the refusal is in the ledger, and the task stopped.'
  },
  executing: { ar: 'التنفيذ من خلال بوابة التنفيذ:', en: 'executing through the gateway:' },
  step_result: { ar: '  [{i}/{n}] {action}  {status} ({verify}) — {detail}', en: '  [{i}/{n}] {action}  {status} ({verify}) — {detail}' },
  status_line: { ar: 'الحالة: {status}', en: 'status: {status}' },
  ledger_line: {
    ar: 'السجل: {n} حدثاً · السلسلة {ok} · آخر تجزئة {head}',
    en: 'ledger: {n} events · chain {ok} · head {head}'
  },
  chain_ok: { ar: 'سليمة', en: 'ok' },
  chain_broken: { ar: 'مكسورة', en: 'BROKEN' },
  ledger_export_plain: {
    ar: 'نسخة من السجل: {path}',
    en: 'ledger copy: {path}'
  },
  ledger_export: {
    ar: 'نسخة من السجل: {path} — تحقق منها بـ: node agent/cli.js --verify-ledger {path}',
    en: 'ledger exported: {path} - verify it with: node agent/cli.js --verify-ledger {path}'
  },
  ledger_verify_ok: { ar: 'السلسلة سليمة: {n} حدثاً، آخر تجزئة {head}', en: 'chain ok: {n} events, head {head}' },
  ledger_verify_bad: {
    ar: 'السلسلة مكسورة عند الحدث #{seq} ({reason})',
    en: 'chain broken at event #{seq} ({reason})'
  },
  unattended_heading: {
    ar: 'تشغيل من غير إنسان أمامك — القدرة: {capability}',
    en: 'unattended run - capability: {capability}'
  },
  coverage_covered: {
    ar: '  {action} {risk} — مغطاة بتفويض قائم ({grantId})، هتشتغل لوحدها',
    en: '  {action} {risk} - covered by a standing grant ({grantId}), it will run on its own'
  },
  coverage_queued: {
    ar: '  {action} {risk} — مش مغطاة، مش هتشتغل لوحدها: هتستنى موافقتك في الطابور',
    en: '  {action} {risk} - not covered, so it will not run on its own: it waits for you in the queue'
  },
  queued_line: {
    ar: 'اتحط في الطابور ({id}) ومستني موافقتك. السكوت مش موافقة.',
    en: 'queued ({id}) and waiting for your approval. silence is not approval.'
  },
  queue_empty: { ar: 'الطابور فاضي.', en: 'the queue is empty.' },
  queue_heading: { ar: 'طابور الموافقات ({n}):', en: 'approval queue ({n}):' },
  queue_item: {
    ar: '  {id} · {capability} · {at} · {n} خطوة',
    en: '  {id} · {capability} · {at} · {n} step(s)'
  },
  queue_item_step: { ar: '      {action} {risk} — {why}', en: '      {action} {risk} — {why}' },
  queue_approved: { ar: 'تمت الموافقة على {id} وتنفيذها.', en: 'approved {id} and ran it.' },
  queue_denied: { ar: 'تم رفض {id} وتسجيل الرفض.', en: 'denied {id}; the refusal is recorded.' },
  grant_heading: { ar: 'التفويض القائم: {id} · القدرة {capability}', en: 'standing grant: {id} · capability {capability}' },
  grant_line: {
    ar: '  إجراءات: {actions} · الحد: {maxUses} استخدام ({perDay} في اليوم) · ينتهي: {expiresAt}',
    en: '  actions: {actions} · budget: {maxUses} uses ({perDay}/day) · expires: {expiresAt}'
  },
  grant_created: {
    ar: 'التفويض اتسجل ({id}). ده إذن مسبق ضيّق: إجراءات محددة، شروط، ميزانية، وتاريخ انتهاء.',
    en: 'standing grant recorded ({id}). a narrow pre-authorization: named actions, conditions, a budget and an expiry.'
  },
  grant_refused: { ar: 'التفويض اترفض: {reason} ({code})', en: 'grant refused: {reason} ({code})' },
  schedule_next: { ar: 'التشغيل الجاي: {at} (الطرفية لازم تفضل مفتوحة).', en: 'next run: {at} (keep this terminal open).' },
  schedule_stop: { ar: 'للإيقاف: Ctrl-C.', en: 'stop with Ctrl-C.' },
  schedule_start: { ar: 'جدولة يومية الساعة {time} للقدرة {capability}.', en: 'daily schedule at {time} for capability {capability}.' },
  results_found: { ar: '{n} مصادر', en: '{n} sources' },
  results_found_one: { ar: 'مصدر واحد', en: '1 source' },
  results_found_two: { ar: 'مصدرين', en: '2 sources' },
  wrote_file: { ar: '{path} ({bytes} بايت)', en: '{path} ({bytes} bytes)' },
  sent_mail: { ar: 'إلى {to} · {messageId} — ما اتبعتش: الملف في outbox، مفيش إرسال فعلي', en: 'to {to} · {messageId} - not delivered: the message is a file in outbox, nothing was sent' },
  sent_mail_smtp: {
    ar: 'إلى {to} · {messageId} · الخادم قبل الرسالة: {server}',
    en: 'to {to} · {messageId} · the server accepted it: {server}'
  },
  search_line: { ar: 'البحث: {provider} — {detail}', en: 'search: {provider} - {detail}' },
  search_detail_live: { ar: 'الويب الحقيقي، من غير أي مفتاح', en: 'the live web, no key needed' },
  search_detail_key: { ar: 'الويب الحقيقي بمفتاحك', en: 'the live web, with your key' },
  search_detail_endpoint: { ar: 'نقطة بحث خاصة بك', en: 'your own search endpoint' },
  search_detail_sample: { ar: 'فهرس العينة المرفق — مفيش شبكة', en: 'the bundled sample index - no network' },
  mail_line: { ar: 'البريد: {detail}', en: 'mail: {detail}' },
  mail_detail_smtp: {
    ar: 'SMTP حقيقي عبر {server} — الرسالة بتسيب الجهاز فعلاً',
    en: 'real SMTP via {server} - the message really leaves this machine'
  },
  mail_detail_file: {
    ar: 'ملف في outbox — مفيش إرسال فعلي. اضبط HORUS_SMTP_HOST عشان يبعت بجد',
    en: 'a file in outbox - nothing is actually sent. Set HORUS_SMTP_HOST to send for real'
  },
  search_provider_unknown: {
    ar: 'مزوّد بحث غير معروف: {provider} (المتاح: offline, duckduckgo, brave, http)',
    en: 'unknown search provider: {provider} (available: offline, duckduckgo, brave, http)'
  },
  read_file: { ar: '{path} ({bytes} بايت)', en: '{path} ({bytes} bytes)' },
  done_ok: { ar: 'تم', en: 'OK' },
  done_fail: { ar: 'فشل', en: 'FAILED' },
  ledger_persisted: {
    ar: 'السجل المستمر: {path} — سلسلة واحدة على كل التشغيلات',
    en: 'persisted ledger: {path} - one chain across every run'
  },
  state_heading: { ar: 'مجلد الحالة: {dir}', en: 'state directory: {dir}' },
  state_ledger: {
    ar: 'ملف السجل: {path} · {n} حدثاً · السلسلة {ok} · آخر تجزئة {head}',
    en: 'ledger file: {path} · {n} events · chain {ok} · head {head}'
  },
  state_grants: { ar: 'التفويضات القائمة: {n}', en: 'standing grants: {n}' },
  state_grant_line: {
    ar: '  {id} · القدرة {capability} · {actions} · استُخدم {spent}/{maxUses} · ينتهي {expiresAt}{revoked}',
    en: '  {id} · capability {capability} · {actions} · spent {spent}/{maxUses} · expires {expiresAt}{revoked}'
  },
  state_revoked: { ar: ' · ملغي', en: ' · revoked' },
  state_schedule: { ar: 'المهام المجدولة: {n}', en: 'scheduled tasks: {n}' },
  state_task_line: {
    ar: '  {id} · {capability} · معادها {runAt} · {status}',
    en: '  {id} · {capability} · due {runAt} · {status}'
  },
  state_queue: { ar: 'طابور الموافقات: {n} منتظرة', en: 'approval queue: {n} pending' },
  schedule_added: {
    ar: 'اتجدولت {id}: القدرة {capability} هتشتغل {at}',
    en: 'scheduled {id}: capability {capability} runs at {at}'
  },
  schedule_needs_daemon: {
    ar: 'التشغيل محتاج الديمون شغال: ./horus daemon',
    en: 'it fires when the daemon is up: ./horus daemon'
  },
  schedule_none: { ar: 'مفيش مهام مجدولة.', en: 'no scheduled tasks.' },
  schedule_heading: { ar: 'المهام المجدولة ({n}):', en: 'scheduled tasks ({n}):' },
  schedule_line: {
    ar: '  {id} · {capability} · معادها {runAt} · {status}{note}',
    en: '  {id} · {capability} · due {runAt} · {status}{note}'
  },
  schedule_removed: { ar: 'اتشالت {id}.', en: 'removed {id}.' },
  schedule_unknown: { ar: 'مفيش مهمة بالمعرف ده: {id}', en: 'no scheduled task with that id: {id}' },
  daemon_start: {
    ar: 'الديمون شغال · الحالة {dir} · كل {tick} ثانية · السلسلة {ok} ({n} حدثاً) · تفويضات {grants}',
    en: 'daemon up · state {dir} · tick {tick}s · chain {ok} ({n} events) · grants {grants}'
  },
  daemon_nothing_scheduled: {
    ar: 'مفيش مهام مستنية. سجّل واحدة بـ: ./horus schedule add',
    en: 'nothing is scheduled. register one with: ./horus schedule add'
  },
  daemon_late: {
    ar: 'فاتت وهي الديمون مقفول: {id} كان معادها {at} — هتشتغل دلوقتي، مرة واحدة',
    en: 'missed while the daemon was down: {id} was due at {at} - running it now, once'
  },
  daemon_late_flag: { ar: ' · فاتت والديمون كان مقفول', en: ' · missed while the daemon was down' },
  daemon_interrupted: {
    ar: '{id} اتقطعت وهي شغالة عند {at}؛ مش هتتكرر (يمكن أثر جانبي حصل)',
    en: '{id} was interrupted mid-run at {at}; not re-run (a side effect may have landed)'
  },
  daemon_run_started: {
    ar: '[{at}] تشغيل مجدول {runId} · {id} · القدرة {capability}{late}',
    en: '[{at}] scheduled run {runId} · {id} · capability {capability}{late}'
  },
  daemon_run_summary: {
    ar: '  اتنفذ: {ran} · في الطابور: {queued} · فشل: {failed} · الحالة {status} · السلسلة {chain} ({n} حدثاً)',
    en: '  ran: {ran} · queued: {queued} · failed: {failed} · status {status} · chain {chain} ({n} events)'
  },
  daemon_none: { ar: 'مفيش', en: 'none' },
  daemon_stop: { ar: 'الديمون وقف.', en: 'daemon stopped.' },
  daemon_nothing_due: { ar: 'مفيش حاجة معادها جه.', en: 'nothing is due.' },
  daemon_rescheduled: { ar: '  هتتكرر بكرة: {id} · {at}', en: '  repeats: {id} · {at}' },
  help_title: { ar: 'HORUS v0.7 — وكيل واحد فوق بوابة ما يقدرش يفتحها بنفسه.', en: 'HORUS v0.7 - one agent on top of a gate it cannot open by itself.' }
};

const APPROVAL_WORDS = {
  NONE: { ar: 'مش محتاجة', en: 'none' },
  POLICY: { ar: 'السياسة بتسمح', en: 'policy' },
  NOTICE: { ar: 'إشعار بحدود', en: 'notice' },
  EXPLICIT: { ar: 'موافقة صريحة منك', en: 'explicit approval' },
  EXPLICIT_REAUTH_GRANT: { ar: 'موافقة + إعادة مصادقة', en: 'approval + re-auth' }
};

const STEP_WORDS = {
  'web.search': { ar: 'بحث في الويب', en: 'search the web' },
  'files.read': { ar: 'قراءة ملف', en: 'read a file' },
  'files.write': { ar: 'كتابة ملف', en: 'write a file' },
  'email.send': { ar: 'إرسال بريد', en: 'send an email' }
};

const POLICY_REASONS = {
  R3_GATE: {
    ar: 'المستوى R3 معناه نشر أو إرسال باسمك أو تغيير إعدادات، وده ما بيحصلش غير بموافقتك الصريحة',
    en: 'R3 means publishing, sending as you, or changing settings, and that needs your explicit approval'
  },
  R2_NOTICE: {
    ar: 'المستوى R2 معناه خدمة خارجية أو حذف قابل للاسترجاع، ومحتاج إشعارك جوه الحدود',
    en: 'R2 means an external service or a recoverable delete, and needs your notice inside the limits'
  },
  R4_DISABLED: {
    ar: 'المستوى R4 (فلوس، مفاتيح، حذف نهائي) متقفل في النسخة دي بالتصميم',
    en: 'R4 (money, keys, final deletion) is disabled in this version by decision'
  },
  R4_GATE: {
    ar: 'المستوى R4 محتاج موافقة + إعادة مصادقة + تفويض سياسة، ومفيش حاجة منهم تيجي من وكيل',
    en: 'R4 needs approval plus re-authentication plus a policy grant, and none of those may come from an agent'
  },
  NOTICE_LIMIT_EXCEEDED: {
    ar: 'الطلب عدّى حدود الإشعار المسموح بيها، فاترفض',
    en: 'the request goes past the notice limits, so it is refused'
  },
  POLICY_ALLOW: { ar: 'السياسة بتسمح بالخطوة دي', en: 'policy allows this step' },
  UNKNOWN_ACTION: { ar: 'الإجراء ده مش موجود في سجل الأدوات، والمجهول مرفوض', en: 'this action is not in the tool registry, and unknown is refused' },
  UNKNOWN_RISK: { ar: 'مستوى الخطر مش معروف، والمجهول مرفوض', en: 'the risk level is unknown, and unknown is refused' },
  CONSTITUTION_DENY: { ar: 'الدستور بيمنع الإجراء ده', en: 'the constitution denies this action' },
  NOT_ALLOWLISTED: { ar: 'الإجراء برّه قائمة المسموح', en: 'the action is outside the allowlist' },
  FAIL_CLOSED: { ar: 'أحد الفحوصات رمت خطأ، والقاعدة إن أي فشل يعني رفض', en: 'a check threw, and a failure means refusal' }
};

const ERROR_TEXT = {
  CLOCK_WENT_BACKWARDS: {
    ar: 'ساعة الجهاز رجعت لورا عن آخر وقت اتشاف في مساحة العمل دي، فكل تاريخ انتهاء بقى مش موثوق والتشغيل بيترفض',
    en: 'the device clock is behind the highest time this workspace has seen, so every expiry is untrustworthy and the run is refused'
  },
  CLOCK_STATE_CORRUPT: {
    ar: 'ملف الساعة في مساحة العمل مش JSON صالح، فالتشغيل بيترفض بدل ما يفترض إن مفيش وقت سابق',
    en: 'the clock file in the workspace is not valid JSON, so the run is refused instead of assuming there is no earlier time'
  },
  ANCHOR_HTTP_FAILED: {
    ar: 'مصدر المرساة ما ردّش رد صالح',
    en: 'the anchor source did not answer with a valid response'
  },
  ANCHOR_BAD_TIP: {
    ar: 'مصدر المرساة ما رجّعش هاش بلوك صالح',
    en: 'the anchor source did not return a valid block hash'
  },
  ANCHOR_BAD_BLOCK: {
    ar: 'مصدر المرساة ما رجّعش بلوك فيه وقت',
    en: 'the anchor source did not return a block with a time'
  },
  ANCHOR_NO_HEAD: {
    ar: 'المرساة محتاجة آخر تجزئة في السلسلة',
    en: 'an anchor needs the head of a chain'
  },
  NO_STEPS: {
    ar: 'الطلب ما اتترجمش لخطوات معروفة، فمفيش حاجة هتشتغل',
    en: 'the request did not map to any known step, so nothing will run'
  },
  PLAN_INVALID: {
    ar: 'الخطة اللي اتولدت مش صالحة (خطوة من غير إجراء، أو معاملات مش كائن JSON)',
    en: 'the generated plan is not valid (a step with no action, or params that are not a JSON object)'
  },
  PLAN_INCOMPLETE: {
    ar: 'الخطة ناقصة معامل مطلوب',
    en: 'the plan is missing a required parameter'
  },
  POLICY_DENY: {
    ar: 'السياسة رفضت الخطة، فمفيش حاجة اتنفذت',
    en: 'policy refused the plan, so nothing ran'
  },
  FAIL_CLOSED: {
    ar: 'أحد الفحوصات رمت خطأ، والقاعدة إن الفشل يعني رفض',
    en: 'a check threw, and a failure means refusal'
  },
  TOOL_ERROR: {
    ar: 'الأداة رمت خطأ فالتنفيذ وقف',
    en: 'the tool threw, so execution stopped'
  },
  VERIFICATION_FAILED: {
    ar: 'التحقق فشل، فالنتيجة ما اتعتمدتش',
    en: 'verification failed, so the result was not accepted'
  },
  ACTION_NOT_ALLOWED: {
    ar: 'الإجراء مش جوه الكبسولة الموقعة، فالبوابة رفضته',
    en: 'the action is not inside the signed capsule, so the gateway refused it'
  },
  SCOPE_VIOLATION: {
    ar: 'المعاملات برّه نطاق الكبسولة، فالبوابة رفضتها',
    en: 'the parameters are outside the capsule scope, so the gateway refused them'
  },
  MODEL_ERROR: {
    ar: 'النموذج ما ردّش رد سليم',
    en: 'the model did not answer with a usable plan'
  },
  NO_CAPABILITY: {
    ar: 'التشغيل من غير إنسان محتاج تفويض قائم باسم القدرة (--capability)',
    en: 'an unattended run needs a standing grant for a named capability (--capability)'
  },
  MISSING_RECIPIENT: {
    ar: 'مفيش مستلم في الطلب، فخطوة الإرسال ما اتخطتش',
    en: 'no recipient in the request, so the send step was left out'
  },
  GRANT_INVALID: {
    ar: 'التفويض غير صالح',
    en: 'the standing grant is not valid'
  }
};

function t(lang, key, vars) {
  const entry = STRINGS[key];
  const text = entry ? (entry[lang] || entry.en) : key;
  if (!vars) return text;
  return text.replace(/\{(\w+)\}/g, (whole, name) => (vars[name] === undefined ? whole : String(vars[name])));
}

function approvalWord(lang, kind) {
  const entry = APPROVAL_WORDS[kind];
  return entry ? (entry[lang] || entry.en) : String(kind || '');
}

function stepWord(lang, action) {
  const entry = STEP_WORDS[action];
  return entry ? (entry[lang] || entry.en) : String(action);
}

function policyReason(lang, code) {
  const entry = POLICY_REASONS[code];
  return entry ? (entry[lang] || entry.en) : null;
}

function errorText(lang, code, fallback) {
  const entry = ERROR_TEXT[code];
  if (entry) return entry[lang] || entry.en;
  return fallback || code;
}

// The dominant language of the request. Arabic letters against Latin letters; Arabic wins a tie
// only if it has more letters. Mixed input follows the dominant one, as the request asks.
const ARABIC = /[\u0600-\u06FF]/g;
const LATIN = /[A-Za-z]/g;

function detectLang(text) {
  const value = String(text || '');
  const ar = (value.match(ARABIC) || []).length;
  const en = (value.match(LATIN) || []).length;
  return ar > en ? 'ar' : 'en';
}

module.exports = { t, approvalWord, stepWord, policyReason, errorText, detectLang, STRINGS, ERROR_TEXT };

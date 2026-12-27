'use strict';
// The checker itself: pure functions, no network, no DOM, no randomness.
// Every rule names the published source it comes from (see SOURCES in corpus.js).
// Same file runs in Node (tests) and in the page (bundle), so a test result is a page result.

var OFFICIAL_HOSTS = [
  'minepi.com', 'www.minepi.com', 'support.minepi.com', 'blockexplorer.minepi.com',
  'api.minepi.com', 'app-cdn.minepi.com', 'cdn.minepi.com',
  'pinet.com', 'pi.email', 'picoreteam.org', 'wallet.pinet.com', 'kyc.pinet.com', 'chat.pinet.com', 'fireside.pinet.com',
  'brainstorm.pinet.com', 'mine.pinet.com', 'develop.pinet.com', 'ecosystem.pinet.com'
];
var OFFICIAL_BRANDS = ['minepi.com', 'pinet.com'];
var OFFICIAL_SOCIAL = [
  'twitter.com/picoreteam', 'x.com/picoreteam', 't.me/pi_announcements', 't.me/piannouncements',
  'facebook.com/picoreteam', 'instagram.com/pi_network', 'youtube.com/c/picoreteam',
  'coinmarketcap.com/currencies/pi-network'
];
// A hard link signal is a fact that convicts on its own: a published scam host, a lookalike, an
// obfuscated host, a raw IP, an installer. A soft one (shortener, odd TLD, http) needs the text.
var HARD_FLAGS = ['published_scam_host', 'userinfo_trick', 'punycode_host', 'non_ascii_host',
  'ip_host', 'lookalike_official_domain', 'official_name_as_subdomain', 'installer_download'];

var SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'is.gd', 'cutt.ly', 'rebrand.ly', 'shorturl.at',
  'ow.ly', 'buff.ly', 'rb.gy', 'tiny.cc', 'bit.do', 'clck.ru', 'v.gd', 's.id', 'lnkd.in',
  't.ly', 'shorturl.gg', 'shorte.st', 'adf.ly', 'bl.ink', 'tr.im'];
// Hostnames and addresses published as scams by PiNet.help's list, plus two from the reported
// cases in this corpus. A published indicator is not a guess: it is a fact about that name.
var KNOWN_SCAM_HOSTS = ['pi-mypage.com','piteamcore.com','picash.network','pigiggle.com','pinets.help',
  'piexchangetrading.com','exchange-activate.cc','pi2days.us','piopened.net','dapps-portal.org',
  'p2pppinetwork.click','openpi.us','pimineapp.com','bonuspi.com','bonuspi.net','pi6th.net',
  'piblockchain.us','piopen.net','piunlocked.net','piearn.net','piminex.com','minepinetworkusa.web.app',
  'pifounders.com','pinetworkauth.onrender.com','pinetzone.com','pievent.us','crowdfundpi.com',
  'pinet-id.com','pinetusa.web.app','claim-pinettworks.com','pi-unlocking.com','paymentrecieveoptions.com',
  'pinetworkupdater.site','pinosnetwork.com','pinethelp.com','piwalletdrop.com','pay.optionalhub.com',
  'pinetpi.org','picoresmainnet.team','pi-workers.com'];
var KNOWN_SCAM_EMAILS = ['c.shorter.69612@mail.ru','r.fraser.92166@mail.ru','pinetwork36@hey.com',
  'piassistbot@gmail.com'];

var BAD_TLDS = ['.top', '.xyz', '.click', '.icu', '.buzz', '.cfd', '.sbs', '.lol', '.cyou',
  '.monster', '.quest', '.tk', '.ml', '.ga', '.cf', '.gq', '.work', '.rest', '.fit', '.loan',
  '.support', '.services', '.site', '.online', '.store', '.shop', '.app.link', '.web.app', '.onrender.com'];

// Text signals. `gate` says what has to be true before a keyword counts, because a keyword on its
// own is not evidence: an official safety page and a scam use the same words.
//   always     the words are the ask (an install, a payment demand, a fixed fake price)
//   ask        the text has to ask the reader to do something
//   risky_link the text has to point somewhere unverified (a bad link, or "click the link")
//   ask_or_link either of the two
//   self_claim the text claims to be an official person or team
var TEXT_RULES = [
  { code: 'passphrase_request', weight: 100, gate: 'ask',
    en: ['passphrase', 'pass phrase', '24-word', '24 word', 'secret phrase', 'recovery phrase',
      'seed phrase', 'secret words', 'mnemonic', '12-word phrase', 'wallet phrase', 'secret key',
      'the phrase', 'your phrase', 'phrase to', '24 words', 'seed words', 'recovery words',
      'secret words', 'wallet words'],
    ar: ['العبارة السرية', 'عباره السريه', 'عبارة الاسترداد', 'عبارة المرور', '24 كلمة', '٢٤ كلمة',
      'العباره', 'كلمات الاسترداد', 'الجملة السرية', 'المفتاح السري', 'عبارة الاستعادة', 'عبارة المحفظة',
      'عباره المحفظه', 'الكلمات السرية', 'عبارة استرداد', 'عبارات الاسترداد'] },
  { code: 'credential_request', weight: 90, gate: 'ask',
    en: ['your password', '2fa code', 'verification code', 'one-time code', 'otp', 'login code',
      'enter your password', 'confirm your password'],
    ar: ['كلمة المرور', 'رمز التحقق', 'رمز الدخول', 'كود التحقق', 'الرمز السري'] },
  { code: 'wallet_validation_scam', weight: 80, gate: 'ask_or_link',
    en: ['validate your wallet', 'wallet validation', 'validate wallet', 'verify your wallet',
      'wallet verification', 'activate your wallet', 'unlock your wallet', 'wallet unlock',
      'sync your wallet', 'connect your wallet', 'not validated', 'unvalidated wallet',
      'unvalidated wallets', 'deleting wallets', 'wallet is not validated'],
    ar: ['فعّل محفظتك', 'تفعيل المحفظة', 'تحقق من محفظتك', 'التحقق من المحفظة', 'تنشيط المحفظة',
      'ربط المحفظة', 'فتح المحفظة', 'غير موثقة', 'غير مفعّلة', 'المحافظ غير الموثقة',
      'تفعيل محفظتك', 'فعّل محفظتك'] },
  { code: 'kyc_lure', weight: 70, gate: 'risky_link',
    en: ['re-kyc', 'kyc failed', 'complete your kyc', 'submit your kyc', 'kyc verification required',
      'update your kyc', 'kyc expired', 're-submit your id', 're-submit', 'upload your passport'],
    ar: ['أكمل التحقق', 'التحقق من الهوية مطلوب', 'فشل التحقق', 'أعد التحقق', 'تحديث بيانات التحقق',
      'أعد إرسال', 'ارفع جواز'] },
  { code: 'airdrop_claim', weight: 70, gate: 'ask_or_link',
    en: ['airdrop', 'claim your pi', 'claim your reward', 'claim bonus', 'free pi', 'bonus pi',
      'reward claim', 'giveaway', 'claim now', 'claim here'],
    ar: ['إيردروب', 'ايردروب', 'اربح', 'اربح باي', 'هدية باي', 'مكافأة باي', 'استلم مكافأتك', 'جوائز مجانية', 'رابط الاستلام', 'لينك الاستلام'] },
  { code: 'impersonation', weight: 70, gate: 'self_claim',
    en: ['pi core team', 'core team member', 'pi care team', 'official support team', 'pi team member',
      'nicolas kokkalis', 'chengdiao fan', 'dr. nicolas', 'pi founders', 'pi founder', 'founder live', 'official pi support',
      'pi staff', 'this is the pi', 'official pi support here', 'i am the group admin', 'i am the admin',
      'official pi channel', 'pi announcements', 'community reward', 'piannouncements'],
    ar: ['فريق باي الأساسي', 'فريق الدعم الرسمي', 'فريق باي', 'نيكولاس كوكاليس', 'مؤسس باي',
      'أنا من فريق', 'أنا أدمن', 'الدعم الرسمي', 'القناة الرسمية', 'قناة رسمية', 'تشينغدياو',
      'فعالية', 'فعاليه',
      'نيكولاس', 'تدعوك', 'الرواد الرسمي'] },
  { code: 'urgency_threat', weight: 45, gate: 'risky_link',
    en: ['within 24 hours', 'in the next 24 hours', 'last chance', 'final warning', 'final notice',
      'closes tonight', 'ended for your account', 'or your pi is',
      'act now', 'your pi will be burned', 'will be burned', 'account suspended', 'account will be closed',
      'before midnight', 'expires today', 'urgent action', 'or lose your balance', 'is forfeited'],
    ar: ['خلال 24 ساعه', 'اخر فرصه', 'انذار اخير', 'سيتم حرق', 'سيتم اغلاق حسابك', 'اجراء عاجل',
      'قبل منتصف الليل', 'ينتهي اليوم', 'تخسر رصيدك', 'تقفل الليله'] },
  { code: 'exchange_payout', weight: 60, gate: 'ask_or_link',
    en: ['we buy pi', 'sell your pi', 'convert your pi', 'pi to usdt', 'pi to cash', 'instant payout',
      'exchange listing', 'listed on exchange', 'deposit pi', 'deposit to this address', 'on our exchange', 'withdraw whenever', 'node pool', '% daily', 'withdraw to your bank', 'buy pi at', 'dex listing',
      'on our dex', 'trade pi', 'swap pi'],
    ar: ['نشتري باي', 'بيع باي', 'تحويل باي إلى دولار', 'باي إلى usdt', 'سحب إلى البنك', 'إدراج باي'] },
  { code: 'send_pi_request', weight: 90, gate: 'ask',
    en: ['send pi to', 'transfer pi to', 'deposit pi to', 'send your pi', 'pay the activation fee',
      'activation fee', 'unlock fee', 'release fee', 'pay a small pi fee', 'pay the issuance fee'],
    ar: ['ارسل باي', 'حول باي', 'ايداع باي', 'رسوم التفعيل', 'ادفع الرسوم', 'رسوم فتح المحفظه',
      'ابعت الباي', 'ابعت باي', 'اودع الباي', 'ايداع باي', 'ادفع رسوم', 'اودع الباي', 'الى العنوان', 'على العنوان المرفق',
      'ارسل 2 باي'] },
  { code: 'price_claim', weight: 65, gate: 'always',
    en: ['$314,159', '314159', '314,159', 'gcv', 'global consensus value'],
    ar: ['سعر باي', 'قيمة باي', '314,159'] },
  { code: 'price_talk', weight: 30, gate: 'risky_link',
    en: ['pi price will', 'pi will reach', 'guaranteed profit', 'double your pi', 'pi is worth $',
      'turn 100 pi into', 'no risk'],
    ar: ['سيرتفع باي', 'أرباح مضمونة', 'ضاعف الباي'] },
  { code: 'dm_lure', weight: 35, gate: 'always',
    en: ['dm me', 'dm the admin', 'message the admin', 'contact the admin', 'the admin will',
      'join our telegram', 'whatsapp me',
      'inbox me', 'text me on whatsapp', 'join the group', 'kلمني'],
    ar: ['راسلني', 'تواصل مع الأدمن', 'انضم للجروب', 'انضم لجروب', 'جروب التلجرام', 'كلمني واتساب', 'على التليجرام', 'كلمني خاص'] },
  { code: 'app_install', weight: 70, gate: 'always',
    en: ['download the app', 'install the apk', 'download apk', 'install this app', 'mining booster',
      'apk', 'wallet connection needed', 'boost your mining', 'install pi', 'pi-reward', 'desktop miner',
      'miner app', 'payout tool', '31.4 pi', '3x rate', 'mining rate',
      'mining boost app', 'boost app', 'node booster', 'install our app', 'install the app',
      'download the installer', 'enable unknown sources', 'side-load', 'claim app', 'reward app'],
    ar: ['حمّل التطبيق', 'نزّل التطبيق', 'تثبيت التطبيق', 'ملف apk', 'ثبّت تطبيق', 'حمّل تطبيق',
      'أداة النود', 'تعزيز التعدين'] },
  { code: 'migration_lure', weight: 55, gate: 'ask_or_link',
    en: ['migration deadline', 'migrate now', 'complete migration', 'grace period ends',
      'migration closing', 'second migration', 'migration window', 'complete the migration'],
    ar: ['مهله الترحيل', 'رحل الان', 'اكمل الترحيل', 'انتهاء فتره السماح', 'نافذه الترحيل', 'الترحيل الثاني'] }
];

// Words that make a text an ask rather than a description.
var ASK_VERBS = ['enter', 'input', 'submit', 'send', 'type', 'typing', 'share', 'paste', 'give',
  'provide', 'confirm', 'visit', 'open the', 'open this', 'open your', 'claim', 'connect', 'download', 'install', 'click', 'dm',
  'inbox', 'join', 'pay', 'deposit', 'transfer', 'forward', 'fill', 'log in', 'sign in', 'scan',
  're-submit', 'validate', 'verify', 'activate', 'unlock', 'sync', 'trade', 'approve',
  'ادخل', 'ارسل', 'ابعت', 'شارك', 'الصق', 'اكتب', 'اكد', 'زر', 'افتح', 'حمل', 'نزل', 'اربط',
  'ادفع', 'حول', 'اودع', 'انضم', 'كلمني', 'راسلني', 'سجل الدخول', 'امسح', 'ارفع', 'تحقق', 'استلم',
  'اعرف', 'جرب', 'احجز', 'اشترك', 'افعل', 'فعل', 'نشط', 'اعد', 'حاول', 'راجع', 'اختر',
  'migrate', 'check', 'try', 'choose', 'review', 'required', 'needed', 'reply', 'respond',
  'register', 'سجل', 'سجل هنا',
  'رد', 'جاوب'];

// A description of a scam, not a scam: the ask is being reported about someone else.
var REPORTED = ['asks you to', 'that asks', 'which asks', 'asks for', 'prompt users', 'prompts users',
  'tells users', 'tells you to', 'instructs', 'researchers', 'threat actors', 'scammers', 'phishers',
  'according to', 'reported', 'the fake sites', 'fake sites', 'found more than', 'analysis found',
  'describes', 'such as', 'academy', 'the messages link', 'the sites copy', 'ask for', 'two pi accounts',
  'سمعت', 'بتقول', 'بيقول', 'بيتكلموا', 'مش موجود', 'يقولوا', 'heard', 'people say', 'campaign sends', 'a report', 'study found'];

var SELF_CLAIM = ['this is the', 'i am from', 'i am the', 'we are the', 'official support here',
  'invites you', 'founders are giving back', 'entry fee', 'رسوم الدخول', 'فعاليه', 'founder live',
  'seats', 'مقاعد', 'registration fee', 'reserve your card',
  'announcement from', 'membership fee', 'رسوم العضويه', 'فعاليه رسميه',
  'رسوم التسجيل', 'تدعوك', 'تدعوكم',
  'pi support here', 'message from', 'pi care team:', 'pi staff message', 'pi network account protection',
  'official pi channel', 'piannouncements official', 'pi network support', 'official pi support here',
  'أنا من', 'أنا أدمن', 'أنا أدمن الجروب', 'الدعم الرسمي', 'رسالة من', 'القناة الرسمية'];

// Protective language: a warning or a news report quotes the same words a scam uses.
// These do not make a message safe on their own; they only stop a bare keyword from convicting it.
var PROTECTIVE = [
  'never share', 'do not share', "don't share", 'never give', 'never enter', 'do not enter',
  "don't enter", 'beware', 'warning', 'scam', 'scammers', 'phishing', 'fraud', 'official wallet is',
  'only official', 'only trust', 'only enter', 'only type', 'only input', 'only use', 'only open',
  'only in the', 'stay safe', 'protect your', 'we will never ask', 'do not interact',
  'phishers', 'no pi airdrop', 'no airdrop', 'there is no', 'never be shared', 'never type', 'never send', 'never give', 'should never',
  'will never', 'write it down', 'written on paper', 'on paper', 'على ورق', 'في ورقه', 'ورق',
  'مكتوبه', 'في درج', 'مفيش', 'no affiliation', 'nobody legitimate', 'عدم مشاركه', 'مش بشارك', 'مش مشارك', 'عمره ما يطلب', 'عمره ما', 'never to share',
  'told my', 'not to share', 'حتى لو قال',
  'will never ask', 'never ask', 'pi will never', 'لن يطلب', 'لن تطلب', 'لا يطلب',
  'be careful', 'report it',
  'لا تشارك', 'لا تعطي', 'لا تدخل', 'احذر', 'تحذير', 'نصب', 'احتيال', 'تصيد', 'لا أحد يطلب',
  'الموقع الرسمي فقط', 'احمِ محفظتك'
];

function norm(text) { return String(text || '').toLowerCase(); }

// A verb matches as a word, not as a fragment: "installers" is not "install".
function matchesVerb(sentence, verb) {
  if (!/^[a-z]/.test(verb)) return sentence.indexOf(verb) >= 0;
  return new RegExp('(^|[^a-z])' + verb + '(s|es|ed|ing)?([^a-z]|$)').test(sentence);
}

// The Arabic tables are written the way people type. The text is folded before it is compared, so
// the tables are folded with the same function once, at load.
TEXT_RULES.forEach(function (rule) { rule.ar = rule.ar.map(function (t) { return foldAr(t); }); });
var AR_PROTECTIVE = PROTECTIVE.map(function (t) { return foldAr(t); });
var AR_ASK = ASK_VERBS.map(function (t) { return foldAr(t); });
var AR_CLAIM = SELF_CLAIM.map(function (t) { return foldAr(t); });
var AR_REPORTED = REPORTED.map(function (t) { return foldAr(t); });



// Arabic matching needs one form: the same word is written with or without diacritics, and with
// alef/ya/ta variants, so both the text and the rule terms are folded before they are compared.
function foldAr(text) {
  return String(text || '')
    .replace(/[\u064B-\u0652\u0670\u0640]/g, '')
    .replace(/[\u0623\u0625\u0622]/g, '\u0627')
    .replace(/\u0649/g, '\u064A')
    .replace(/\u0629/g, '\u0647');
}
function fold(text) { return foldAr(norm(text)); }

function levenshtein(a, b) {
  var m = a.length, n = b.length, i, j, prev, cur;
  if (!m) return n;
  if (!n) return m;
  prev = new Array(n + 1);
  for (j = 0; j <= n; j++) prev[j] = j;
  for (i = 1; i <= m; i++) {
    cur = [i];
    for (j = 1; j <= n; j++) {
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
    prev = cur;
  }
  return prev[n];
}

// Extract candidate URLs and bare domains from a pasted message.
function extractLinks(text) {
  var src = String(text || '');
  var out = [];
  var seen = {};
  var re = /(https?:\/\/[^\s<>"'()]+|\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:\/[^\s<>"'()]*)?|www\.[^\s<>"'()]+|[\w\u0080-\uffff][\w\u0080-\uffff-]{0,62}(?:\.[\w\u0080-\uffff-]{1,63})+(?:\/[^\s<>"'()]*)?)/gi;
  var m;
  while ((m = re.exec(src)) !== null) {
    var raw = m[0].replace(/[.,;:!?)]+$/, '');
    var isIp = /^(https?:\/\/)?\d{1,3}(\.\d{1,3}){3}(:\d+)?(\/|$)/.test(raw);
    if (!isIp && !/\.([a-z]{2,}|xn--[a-z0-9]+)/i.test(raw) && !/^https?:\/\//i.test(raw)) continue;
    if (/\s/.test(raw)) continue;
    // "نسخ.الرابط" style words are not links: a real host label has no space and the TLD is Latin.
    if (!isIp && !/\.(com|net|org|io|app|site|online|xyz|top|click|info|co|me|cc|us|help|pro|buzz|icu|link|live|shop|store|team|support|website|space|fun|life|world|network|email|tech|sbs|cfd|lol|cyou|monster|quest|rest|work|fit|loan|services|cloud|page|dev|ai|so|to|tv|ws|vip|win|bid|trade|date|review|stream|download|racing|party|science|gdn|mom|asia|in|ru|cn|kr|de|uk|fr|br|tr|eg|sa|ae|pk|id|vn|ph|ng|ke|za|mx|ar|es|it|nl|pl|se|no|fi|dk|ch|at|be|ie|pt|gr|cz|ro|hu|bg|hr|sk|si|lt|lv|ee|ua|by|kz|ir|iq|jo|lb|ma|dz|tn|ly|sd|ye|om|qa|kw|bh)(\/|$|\?|#)/i.test(raw)) continue;
    var key = raw.toLowerCase();
    if (seen[key]) continue;
    seen[key] = true;
    out.push(raw);
  }
  return out;
}

function parseUrl(raw) {
  var s = String(raw).trim();
  var scheme = 'http';
  var explicitScheme = false;
  var rest = s;
  var sm = /^(https?):\/\//i.exec(s);
  if (sm) { scheme = sm[1].toLowerCase(); explicitScheme = true; rest = s.slice(sm[0].length); }
  var hasUserinfo = false;
  var userinfo = '';
  var slash = rest.indexOf('/');
  var authority = slash >= 0 ? rest.slice(0, slash) : rest;
  var path = slash >= 0 ? rest.slice(slash) : '/';
  var at = authority.lastIndexOf('@');
  if (at >= 0) { hasUserinfo = true; userinfo = authority.slice(0, at); authority = authority.slice(at + 1); }
  var host = authority;
  var port = '';
  var colon = authority.lastIndexOf(':');
  if (colon > 0 && /^\d+$/.test(authority.slice(colon + 1))) { host = authority.slice(0, colon); port = authority.slice(colon + 1); }
  host = host.toLowerCase().replace(/\.$/, '');
  return { raw: s, scheme: scheme, explicitScheme: explicitScheme, host: host, path: path, port: port, hasUserinfo: hasUserinfo, userinfo: userinfo };
}

function hostLabels(host) { return host ? host.split('.') : []; }

function isOfficialHost(host) {
  if (!host) return false;
  if (OFFICIAL_HOSTS.indexOf(host) >= 0) return true;
  return OFFICIAL_HOSTS.some(function (h) { return host === h || host.endsWith('.' + h) && OFFICIAL_HOSTS.indexOf(h) >= 0 && h.indexOf('minepi.com') >= 0; });
}

function isOfficialSocial(parsed) {
  var host = parsed.host.replace(/^www\./, '');
  var full = (host + parsed.path).toLowerCase().replace(/\/+$/, '');
  return OFFICIAL_SOCIAL.some(function (s) { return full === s || full === s + '/' || full.indexOf(s + '?') === 0; });
}

// Does the host merely borrow a Pi name?
function mentionsPi(host) {
  var h = host.replace(/-/g, '').replace(/\./g, '');
  return /pi(net|network|core|coin|wallet|mine|miner|chain|browser|app|team|kyc|open|mainnet)/.test(h) ||
    /(^|[^a-z])(pi|pinet|picoin)([^a-z]|$)/.test(host);
}

function looksLikeOfficial(host) {
  return OFFICIAL_BRANDS.some(function (brand) {
    var base = brand.split('.')[0];
    var labels = hostLabels(host);
    for (var i = 0; i < labels.length; i++) {
      if (labels[i] === brand || labels[i] === base) return brand;
      if (levenshtein(labels[i], base) <= 1 && labels[i].length > 2) return brand;
      if (levenshtein(labels[i], brand) <= 2 && labels[i].indexOf('.') < 0 && labels[i].length > 4) return brand;
    }
    return null;
  });
}

function analyzeLink(raw) {
  var p = parseUrl(raw);
  var flags = [];
  var host = p.host;
  if (!host) return { url: raw, host: host, flags: [{ code: 'unparsable_link', weight: 40 }] };

  if (KNOWN_SCAM_HOSTS.some(function (h) { return host === h || host.endsWith('.' + h); })) {
    flags.push({ code: 'published_scam_host', weight: 120 });
  }
  if (p.hasUserinfo) flags.push({ code: 'userinfo_trick', weight: 95 });
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.indexOf('[') === 0) flags.push({ code: 'ip_host', weight: 90 });
  if (host.indexOf('xn--') >= 0) flags.push({ code: 'punycode_host', weight: 95 });
  if (/[^\x00-\x7f]/.test(host)) flags.push({ code: 'non_ascii_host', weight: 95 });
  if (SHORTENERS.indexOf(host) >= 0) flags.push({ code: 'shortened_link', weight: 55 });
  if (BAD_TLDS.some(function (t) { return host.endsWith(t); })) flags.push({ code: 'risky_tld', weight: 45 });
  if (/\.(apk|exe|msi|dmg|scr|bat)$/i.test(p.path)) flags.push({ code: 'installer_download', weight: 90 });

  var labels = hostLabels(host);
  // official name used as a subdomain label: wallet.pinet.com.evil.tld
  if (!isOfficialHost(host)) {
    for (var i = 1; i < labels.length - 1; i++) {
      if (labels[i] === 'pinet' && labels[i + 1] === 'com') { flags.push({ code: 'official_name_as_subdomain', weight: 95 }); break; }
      if (labels[i] === 'minepi' && labels[i + 1] === 'com') { flags.push({ code: 'official_name_as_subdomain', weight: 95 }); break; }
    }
  }

  var official = isOfficialHost(host);
  var social = isOfficialSocial(p);

  if (!official && !social) {
    var brand = looksLikeOfficial(host);
    if (brand && !official) flags.push({ code: 'lookalike_official_domain', weight: 90 });
    else if (mentionsPi(host)) flags.push({ code: 'unofficial_pi_domain', weight: 60 });
  }
  if (official && p.explicitScheme && p.scheme === 'http') flags.push({ code: 'official_name_on_http', weight: 50 });
  if (p.explicitScheme && p.scheme === 'http' && !official) flags.push({ code: 'no_https', weight: 25 });

  return { url: raw, host: host, path: p.path, official: official, social: social, flags: flags };
}

function analyze(text, opts) {
  var options = opts || {};
  var raw = String(text || '');
  var low = fold(raw);
  var reasons = [];
  var score = 0;

  var protectiveHits = AR_PROTECTIVE.filter(function (p) { return low.indexOf(p) >= 0; });
  var protective = protectiveHits.length > 0;

  // A link inside quotation marks is being reported, not offered: a news piece that quotes a scam
  // email is not sending you to it. Links are read from the text outside quotes.
  var unquoted = String(raw).replace(/"[^"]*"|\u201c[^\u201d]*\u201d|\u00ab[^\u00bb]*\u00bb/g, ' ');
  var links = extractLinks(unquoted).map(analyzeLink);
  var badLinks = links.filter(function (l) { return l.flags.length > 0; });
  var officialLinks = links.filter(function (l) { return l.official || l.social; });
  var hardLinks = links.filter(function (l) {
    return l.flags.some(function (f) { return HARD_FLAGS.indexOf(f.code) >= 0; });
  });

  // Does this text ask the reader to do something? Asked one sentence at a time, because a
  // warning and a scam often sit in the same message: "Never enter your phrase anywhere. Official
  // wallet: wallet.pinet.com" asks nothing, while "Verify your wallet here" asks everything.
  var hasSecondPerson = /\byou\b|\byour\b|\byours\b|\bانت\b|\bلك\b|عليك|\bعندك\b/.test(fold(unquoted));
  var reported = AR_REPORTED.some(function (m) { return low.indexOf(m) >= 0; });
  var sentences = low.split(/[!?\n\u061F]+|\.\s+/);
  var ask = false;
  for (var si = 0; si < sentences.length; si++) {
    var sent = sentences[si];
    if (!sent) continue;
    if (AR_PROTECTIVE.some(function (pr) { return sent.indexOf(pr) >= 0; })) continue;
    if (AR_ASK.some(function (v) { return matchesVerb(sent, v); })) { ask = true; break; }
  }
  // A report about a scam is not a scam: "threat actors send SMS that prompt users to enter..." has
  // no second person, and it is describing somebody else's ask.
  var reportedReport = reported && !hasSecondPerson;
  // A question is not a demand: "can I open the same wallet on a new phone with my passphrase?" asks
  // for help, it does not ask anyone to hand anything over.
  // Only a message that is nothing but a question is treated this way: if anything follows the
  // question mark, the message is still asking for something.
  var qMarks = low.split(/[?\u061F]/);
  var tail = qMarks.length > 1 ? qMarks.slice(1).join('').trim() : '';
  var isQuestion = qMarks.length > 1 && tail.length < 3 &&
    /(can i|how do i|how can|is it|are there|does |do i|should i|what |where |هل |كيف|ينفع|ازاي|اقدر|أقدر|ليه)/.test(low);
  if (isQuestion && links.length === 0) ask = false;
  var selfClaim = AR_CLAIM.some(function (m) { return low.indexOf(m) >= 0; });
  var linkRef = /(the link|this link|link below|the link below|click here|here:|at the link|this page|that page|من الرابط|الرابط|اللينك|اضغط هنا|هنا|هذه البوابه|هذه الصفحه|في الوصف|من هنا|الوصف)/.test(low);
  var hasRiskyLink = hardLinks.length > 0 || badLinks.length > 0 || (linkRef && officialLinks.length === 0);

  var linkScore = 0;
  links.forEach(function (l) {
    l.flags.forEach(function (f) {
      var hard = HARD_FLAGS.indexOf(f.code) >= 0;
      // A soft link signal (a shortener, an odd TLD, plain http) is not enough on its own: a news
      // article can quote a short link. It counts when the message is also asking for something.
      if (reportedReport) return;
      if (!hard && !ask && !selfClaim) return;
      linkScore += f.weight;
      reasons.push({ code: f.code, weight: f.weight, detail: l.host, kind: 'link' });
    });
  });
  score += linkScore;

  var emailHit = KNOWN_SCAM_EMAILS.some(function (mail) { return low.indexOf(mail) >= 0; });
  if (emailHit) {
    score += 90;
    reasons.push({ code: 'published_scam_email', weight: 90, detail: 'a published scam address', kind: 'text' });
  }

  function gatePass(gate) {
    if (gate === 'always') return true;
    if (reportedReport) return false;
    if (gate === 'ask') return ask;
    if (gate === 'risky_link') return hasRiskyLink;
    if (gate === 'ask_or_link') return ask || hasRiskyLink;
    if (gate === 'self_claim') return selfClaim || (ask && hasRiskyLink);
    return false;
  }

  var textHits = [];
  TEXT_RULES.forEach(function (rule) {
    var hit = null;
    for (var i = 0; i < rule.en.length; i++) if (low.indexOf(rule.en[i]) >= 0) { hit = rule.en[i]; break; }
    if (!hit) for (var j = 0; j < rule.ar.length; j++) if (low.indexOf(rule.ar[j]) >= 0) { hit = rule.ar[j]; break; }
    if (!hit) return;
    var counts = gatePass(rule.gate);
    textHits.push({ code: rule.code, weight: counts ? rule.weight : 0, detail: hit, gate: rule.gate, counted: counts });
  });

  // "Send 5 Pi to this address" and "أرسل 2 باي" carry the amount between the verb and the object,
  // so a fixed phrase cannot see them.
  if (/(send|transfer)\s+([\d,.]+\s*)?pi\s+(to|at)\b/.test(low) || /(ارسل|ابعت|حول)\s+([\d,.]+\s*)?باي/.test(low)) {
    textHits.push({ code: 'send_pi_request', weight: 90, detail: 'amount form', gate: 'always', counted: true });
  }
  var textScore = 0;
  textHits.forEach(function (h) { textScore += h.weight; });
  // Protective wording with nothing asked (a warning, a news report, an official safety page) holds
  // the text contribution down. It cannot cancel a dangerous link: that is a fact about the link.
  if (protective && !ask) textScore = Math.min(20, Math.round(textScore * 0.25));
  textHits.forEach(function (h) { reasons.push({ code: h.code, weight: h.weight, detail: h.detail, kind: 'text', gate: h.gate }); });
  score += textScore;

  // Combinations that are worse than their parts.
  var codes = textHits.filter(function (h) { return h.counted; }).map(function (h) { return h.code; });
  if (codes.indexOf('airdrop_claim') >= 0 && hasRiskyLink) { score += 40; reasons.push({ code: 'airdrop_with_link', weight: 40, kind: 'combo' }); }
  if (codes.indexOf('urgency_threat') >= 0 && hasRiskyLink) { score += 25; reasons.push({ code: 'urgency_with_risky_link', weight: 25, kind: 'combo' }); }
  if (codes.indexOf('impersonation') >= 0 && hasRiskyLink) { score += 30; reasons.push({ code: 'impersonation_with_link', weight: 30, kind: 'combo' }); }
  if (codes.indexOf('kyc_lure') >= 0 && hasRiskyLink) { score += 20; reasons.push({ code: 'kyc_with_risky_link', weight: 20, kind: 'combo' }); }
  if (codes.indexOf('migration_lure') >= 0 && hasRiskyLink) { score += 20; reasons.push({ code: 'migration_with_risky_link', weight: 20, kind: 'combo' }); }
  if (codes.indexOf('passphrase_request') >= 0 && hasRiskyLink) { score += 30; reasons.push({ code: 'passphrase_with_link', weight: 30, kind: 'combo' }); }
  // A Stellar-format wallet address in a message that asks for a transfer.
  if (/\bG[A-Z2-7]{55}\b/.test(raw) && (codes.indexOf('send_pi_request') >= 0 || /(send|transfer|deposit|أرسل|حوّل)/i.test(raw))) {
    score += 60; reasons.push({ code: 'wallet_address_with_transfer_ask', weight: 60, kind: 'combo' });
  }

  var verdict;
  if (score >= 80) verdict = 'danger';
  else if (score >= 30) verdict = 'suspicious';
  else verdict = 'safe';

  if (score === 0 && links.length === 0 && textHits.filter(function (h) { return h.counted; }).length === 0 && !emailHit) verdict = 'empty';

  return {
    verdict: verdict,
    score: score,
    reasons: reasons,
    links: links,
    ask: ask,
    protective: protective,
    officialLinks: officialLinks.map(function (l) { return l.url; })
  };
}

module.exports = {
  analyze: analyze,
  analyzeLink: analyzeLink,
  extractLinks: extractLinks,
  parseUrl: parseUrl,
  isOfficialHost: isOfficialHost,
  levenshtein: levenshtein,
  OFFICIAL_HOSTS: OFFICIAL_HOSTS,
  TEXT_RULES: TEXT_RULES
};

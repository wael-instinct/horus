'use strict';
var PATTERNS2 = [
  { id: 'impersonation_support', cat: 'impersonation', src: 'S13', sev: 'danger',
    en: [
      'This is the Pi Care Team. We detected a problem with your wallet. Send your phrase to support.',
      'Official Pi support here. To restore access, confirm your 24 words with the agent below.',
      'Pi staff message: your account is flagged, verify the wallet passphrase to clear it.'
    ],
    ar: [
      'أنا من فريق دعم باي. اكتشفنا مشكلة في محفظتك. أرسل العبارة للدعم.',
      'الدعم الرسمي لباي: لاستعادة الوصول أكد 24 كلمة مع الموظف.'
    ] },
  { id: 'founder_impersonation', cat: 'impersonation', src: 'S4', sev: 'danger',
    en: [
      'Message from Dr. Nicolas Kokkalis: I am hosting a Pi event in your city. Pay the membership fee here.',
      'Chengdiao Fan invites you to the official Pioneers meetup. Registration fee in Pi only.',
      'The Pi founders are giving back: send Pi to join the founders circle and receive double.'
    ],
    ar: [
      'رسالة من د. نيكولاس كوكاليس: أنا أستضيف فعالية باي في مدينتك. ادفع رسوم العضوية هنا.',
      'تشينغدياو فان تدعوك للقاء الرواد الرسمي. رسوم التسجيل بالباي فقط.'
    ] },
  { id: 'exchange_payout', cat: 'exchange', src: 'S17', sev: 'danger',
    en: [
      'We buy Pi at $50 each, instant payout to Vodafone Cash. Send your Pi first.',
      'Pi is listed on our exchange. Deposit Pi to this address to activate trading.',
      'Convert your Pi to cash today: send Pi, receive bank transfer within an hour.'
    ],
    ar: [
      'نشتري الباي بـ 50 دولار للحبة، تحويل فوري على فودافون كاش. ابعت الباي الأول.',
      'باي مدرج على منصتنا. أودع الباي على العنوان ده لتفعيل التداول.'
    ] },
  { id: 'activation_fee', cat: 'fee', src: 'S18', sev: 'danger',
    en: [
      'Your wallet needs activation. Pay a small Pi fee to the address below and it will be unlocked.',
      'Migration stuck? Pay the 2 Pi release fee and your balance moves to Mainnet.',
      'Unlock fee required: send 1 Pi to activate your Mainnet wallet.'
    ],
    ar: [
      'محفظتك تحتاج تفعيل. ادفع رسوم بسيطة بالباي على العنوان ده وهتتفتح.',
      'الترحيل واقف؟ ادفع رسوم 2 باي وهيتحول رصيدك للشبكة الرئيسية.'
    ] },
  { id: 'migration_deadline', cat: 'migration', src: 'S7', sev: 'danger',
    en: [
      'Final notice: your Pi will be burned in 24 hours. Complete migration at the link now.',
      'Mainnet migration closes tonight. Verify your wallet here or lose your balance.',
      'Grace period ended for your account. Migrate now or your Pi is forfeited.'
    ],
    ar: [
      'إنذار أخير: سيتم حرق الباي بتاعك خلال 24 ساعة. أكمل الترحيل من الرابط الآن.',
      'نافذة الترحيل تقفل الليلة. تحقق من محفظتك أو تخسر رصيدك.'
    ] },
  { id: 'second_migration', cat: 'migration', src: 'S7', sev: 'danger',
    en: [
      'Second migration is open for 119,000 eligible Pioneers. Check if you are eligible here.',
      'You are eligible for the second migration bonus. Confirm your wallet to receive it.',
      'Second migration list: enter your passphrase to check your eligibility.'
    ],
    ar: [
      'الترحيل الثاني مفتوح لـ 119 ألف رائد مؤهل. اعرف إذا كنت مؤهل من هنا.',
      'أنت مؤهل لبونص الترحيل الثاني. أكد محفظتك لاستلامه.'
    ] },
  { id: 'shortened_link', cat: 'shortened_link', src: 'S15', sev: 'danger',
    en: [
      'Pi giveaway here: bit.ly/pi-claim-2026 - wallet verification required.',
      'Claim your Pi at tinyurl.com/pi-airdrop-now before it expires.',
      'Official update: cutt.ly/pi-migration - log in with your 24 words.'
    ],
    ar: [
      'هدية باي هنا: bit.ly/pi-claim-2026 - مطلوب التحقق من المحفظة.',
      'استلم باي من tinyurl.com/pi-airdrop-now قبل انتهاء المدة.'
    ] },
  { id: 'ip_host', cat: 'lookalike_domain', src: 'S7', sev: 'danger',
    en: [
      'Pi wallet login: http://45.148.10.72/wallet - enter your passphrase.',
      'Backup Pi portal: http://193.42.33.9/pi/login (server maintenance).',
      'Wallet unlock: http://91.204.15.66:8080/unlock'
    ],
    ar: [
      'دخول محفظة باي: http://45.148.10.72/wallet - أدخل عبارة المرور.',
      'بوابة باي الاحتياطية: http://193.42.33.9/pi/login'
    ] },
  { id: 'dm_lure_invest', cat: 'dm_lure', src: 'S3', sev: 'suspicious',
    en: [
      'DM me to join the Pi investment group, guaranteed profit and no risk.',
      'Join our Telegram group for Pi signals, admin will guide you to double your Pi.',
      'Inbox me on WhatsApp, I will show you how to turn 100 Pi into 1000.'
    ],
    ar: [
      'كلمني خاص للانضمام لجروب استثمار الباي، أرباح مضمونة بدون مخاطرة.',
      'انضم لجروب التلجرام بتاعنا، الأدمن هيعلمك تضاعف الباي بتاعك.'
    ] },
  { id: 'pi_bank_card', cat: 'fee', src: 'S3', sev: 'danger',
    en: [
      'Get your Pi Bank card now: pay the issuance fee in Pi and receive a debit card.',
      'Pi Card pre-order is open. Send Pi to reserve your card before stock ends.',
      'Official Pi Bank: deposit Pi to open your account and earn monthly returns.'
    ],
    ar: [
      'احصل على كارت Pi Bank الآن: ادفع رسوم الإصدار بالباي واستلم كارت.',
      'حجز كارت باي مفتوح. ابعت باي لحجز الكارت قبل نفاد الكمية.'
    ] },
  { id: 'node_boost', cat: 'app_install', src: 'S6', sev: 'danger',
    en: [
      'Run a Pi node and earn 3x. Download our node booster and enter your passphrase to link the wallet.',
      'Node bonus tool: install the app, allow permissions, paste your 24 words to sync.',
      'Boost your mining rate with our app, wallet connection needed.'
    ],
    ar: [
      'شغّل نود باي واكسب 3 أضعاف. حمّل أداة النود وأدخل العبارة السرية لربط المحفظة.',
      'أداة بونص النود: ثبّت التطبيق واسمح بالصلاحيات وألصق 24 كلمة.'
    ] },
  { id: 'fake_channel', cat: 'impersonation', src: 'S10', sev: 'danger',
    en: [
      'PiAnnouncements Official: the Core Team launched a surprise airdrop. Claim in the pinned link.',
      'This is the official Pi announcement channel, the airdrop claim is in the description.',
      'Official Pi channel: verify your wallet to receive the community reward.'
    ],
    ar: [
      'قناة PiAnnouncements الرسمية: الفريق أطلق إيردروب مفاجئ. استلم من الرابط المثبت.',
      'دي القناة الرسمية لباي، رابط الاستلام في الوصف.'
    ] },
  { id: 'telegram_steps', cat: 'impersonation', src: 'S9', sev: 'danger',
    en: [
      'Step 1: open the link. Step 2: choose wallet. Step 3: paste your 24 words. Step 4: wait for the reward.',
      'Follow these steps exactly: connect wallet, type the phrase, confirm, then your Pi is doubled.',
      'Guide from the Pi team: go to the site, click Wallet, enter the secret phrase to unlock.'
    ],
    ar: [
      'الخطوة 1: افتح الرابط. الخطوة 2: اختر المحفظة. الخطوة 3: ألصق 24 كلمة. الخطوة 4: انتظر المكافأة.',
      'اتبع الخطوات بالترتيب: اربط المحفظة، اكتب العبارة، أكد، وهيتضاعف الباي.'
    ] },
  { id: 'userinfo_trick', cat: 'lookalike_domain', src: 'S7', sev: 'danger',
    en: [
      'Login: https://wallet.pinet.com@pi-secure-login.top/auth',
      'Verify here: http://kyc.pinet.com@id-check.click/start',
      'Pi support: https://minepi.com@support-portal.online/ticket'
    ],
    ar: [
      'دخول: https://wallet.pinet.com@pi-secure-login.top/auth',
      'تحقق: http://kyc.pinet.com@id-check.click/start'
    ] },
  { id: 'airdrop_scan_qr', cat: 'airdrop', src: 'S10', sev: 'danger',
    en: [
      'Scan this QR to claim your Pi reward, then confirm with your recovery phrase.',
      'QR airdrop: scan, connect, paste 24 words, receive 500 Pi.',
      'Scan the code in the picture to receive the Pioneer bonus, wallet verification is automatic.'
    ],
    ar: [
      'امسح الكود ده لاستلام مكافأة باي، وبعدها أكد بعبارة الاسترداد.',
      'إيردروب بالـ QR: امسح، اربط، ألصق 24 كلمة، استلم 500 باي.'
    ] }
];
module.exports = { PATTERNS2: PATTERNS2 };

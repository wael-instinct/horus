'use strict';
// Cases are built from documented patterns, never invented from nothing: each pattern names the
// source that documents it, and the bodies below paraphrase or quote what that source describes.
// Channel framing (SMS, Telegram DM, wallet memo, ...) is the same message where the source says
// the channel, and a plausible channel where it does not. The `quote` cases carry published text.

var FRAMES_EN = [
  '',
  'SMS: ',
  'Telegram DM from @PiCoreTeam_Support: ',
  'Email subject: Pi Network - Action Required\n',
  'Facebook ad: ',
  'Comment under my Pi post: ',
  'Wallet memo: ',
  'WhatsApp from +1 555 010 4477: '
];
var FRAMES_AR = [
  '',
  'رسالة واتساب: ',
  'تلجرام من حساب اسمه Pi Support: ',
  'رسالة SMS: ',
  'تعليق تحت منشوري عن باي: '
];

var PATTERNS = [
  { id: 'passphrase_direct', cat: 'passphrase', src: 'S1', sev: 'danger',
    en: [
      'To finish your Mainnet migration, enter your 24-word wallet passphrase on this page.',
      'Your Pi is ready to migrate. Confirm your wallet by typing the 24 words of your passphrase.',
      'Verification needed: paste your secret phrase so we can confirm you own the wallet.'
    ],
    ar: [
      'لإكمال الترحيل إلى الشبكة الرئيسية أدخل العبارة السرية المكونة من 24 كلمة في هذه الصفحة.',
      'أدخل عبارة الاسترداد الخاصة بمحفظتك لتأكيد ملكية المحفظة.'
    ] },
  { id: 'passphrase_admin', cat: 'passphrase', src: 'S9', sev: 'danger',
    en: [
      'Hi, I am the group admin. Send me your 24-word passphrase so I can check your wallet balance.',
      'The moderators need your seed phrase to whitelist you for the migration list. DM me the words.',
      'Give me your wallet recovery phrase and I will add you to the verified list.'
    ],
    ar: [
      'أنا أدمن الجروب. ابعتلي العبارة السرية بتاعة محفظتك عشان أراجع رصيدك.',
      'المشرفون يحتاجون كلمات الاسترداد لتسجيلك في قائمة الترحيل. ابعتهم لي خاص.'
    ] },
  { id: 'wallet_validation', cat: 'wallet_validation', src: 'S8', sev: 'danger',
    en: [
      'I buy Pi at $50 each. First you must validate your wallet, the Core Team requires this extra step.',
      'Why is your wallet not validated? The team is deleting unvalidated wallets. Use this link to validate.',
      'Before we trade, validate your wallet here and enter the secret phrase to prove ownership.'
    ],
    ar: [
      'أشتري الباي بـ 50 دولار. الأول لازم تفعّل محفظتك، فريق باي يطلب خطوة تحقق إضافية.',
      'محفظتك غير موثقة. الفريق بيحذف المحافظ غير الموثقة. فعّلها من الرابط ده.'
    ] },
  { id: 'fake_wallet_lookalike', cat: 'lookalike_domain', src: 'S7', sev: 'danger',
    en: [
      'Open waIlet-pinet.com and log in with your passphrase to unlock your Pi.',
      'Official wallet update: go to pi-wallet-net.org and enter your 24 words.',
      'New Pi Wallet portal: wallet-pinet.app - sign in with your recovery phrase.'
    ],
    ar: [
      'افتح waIlet-pinet.com وسجل الدخول بعبارة المرور لفتح الباي.',
      'بوابة محفظة باي الجديدة: pi-wallet-net.org، ادخل كلمات الاسترداد.'
    ] },
  { id: 'punycode_host', cat: 'lookalike_domain', src: 'S12', sev: 'danger',
    en: [
      'Verify your account at p\u0456network.com (copy the link exactly).',
      'Claim at xn--pinetwok-9db.com before it closes.',
      'Pi Network support moved here: \u0440inet.com/login'
    ],
    ar: [
      'تحقق من حسابك على p\u0456network.com (انسخ الرابط كما هو).',
      'استلم من xn--pinetwok-9db.com قبل الإغلاق.'
    ] },
  { id: 'subdomain_trick', cat: 'lookalike_domain', src: 'S7', sev: 'danger',
    en: [
      'Secure login: https://wallet.pinet.com.account-verify.top/login',
      'Your session: http://kyc.pinet.com.id-check.click/verify',
      'Official: https://minepi.com.wallet-access.xyz/unlock'
    ],
    ar: [
      'دخول آمن: https://wallet.pinet.com.account-verify.top/login',
      'تحقق الهوية: http://kyc.pinet.com.id-check.click/verify'
    ] },
  { id: 'airdrop_claim', cat: 'airdrop', src: 'S10', sev: 'danger',
    en: [
      'Pi Network is giving 1000 Pi to the first 5000 Pioneers. Claim your airdrop now.',
      'Airdrop live: connect your wallet and claim your free Pi before it runs out.',
      'Congratulations, you are selected for the Pi airdrop. Claim here within 24 hours.'
    ],
    ar: [
      'شبكة باي تعطي 1000 باي لأول 5000 مستخدم. استلم الإيردروب الآن.',
      'مبروك، تم اختيارك لإيردروب باي. استلم خلال 24 ساعة.'
    ] },
  { id: 'pi2day_628', cat: 'airdrop', src: 'S6', sev: 'danger',
    en: [
      'Pi2Day special: claim 628 Pi tokens. Connect your wallet and enter your recovery phrase.',
      'Happy Pi2Day! 628 Pi is waiting for you at the link below, just verify your wallet.',
      'Pi2Day giveaway ends tonight: 628 Pi per Pioneer, wallet verification required.'
    ],
    ar: [
      'عرض Pi2Day: استلم 628 باي. اربط محفظتك وأدخل عبارة الاسترداد.',
      'عيد باي سعيد! 628 باي بانتظارك على الرابط، تحقق من محفظتك فقط.'
    ] },
  { id: 'bonus_31_4', cat: 'app_install', src: 'S6', sev: 'danger',
    en: [
      'Install our Pi mining booster and get a 31.4 Pi bonus credited instantly.',
      'Download the Pi claim app for Windows, 31.4 Pi bonus on install. Enable unknown sources first.',
      'Mining boost app: 31.4 Pi free, download the installer from this link.'
    ],
    ar: [
      'ثبّت تطبيق تعزيز التعدين واحصل على 31.4 باي فورًا.',
      'حمّل تطبيق استلام الباي لويندوز، بونص 31.4 باي عند التثبيت.'
    ] },
  { id: 'gcv_memo', cat: 'price_claim', src: 'S11', sev: 'danger',
    en: [
      'GCV confirmed: 1 Pi = $314,159. Unlock your wallet at the link to receive the difference.',
      'Official GCV rate $314,159 per Pi. Visit the site in this memo to claim your balance.',
      'Your Pi is worth $314,159 each. Enter your passphrase at gcv-unlock.net to convert.'
    ],
    ar: [
      'تم تأكيد GCV: 1 باي = 314,159 دولار. افتح محفظتك من الرابط لاستلام الفرق.',
      'سعر GCV الرسمي 314,159 دولار للباي. ادخل عبارة المرور في gcv-unlock.net للتحويل.'
    ] },
  { id: 'smishing_protect', cat: 'smishing', src: 'S12', sev: 'danger',
    en: [
      'Pi Network account protection: suspicious login detected on your account. Verify your wallet here.',
      'Your Pi account is at risk. Complete the protection check and confirm your 24 words.',
      'Security alert from Pi: confirm your wallet recovery phrase to keep your account safe.'
    ],
    ar: [
      'حماية حساب باي: تم رصد دخول مشبوه على حسابك. تحقق من محفظتك من هنا.',
      'حسابك في خطر. أكمل فحص الحماية وأكد 24 كلمة.'
    ] },
  { id: 'kyc_capture', cat: 'kyc', src: 'S14', sev: 'danger',
    en: [
      'Your KYC failed. Re-submit your ID and wallet phrase on this portal to unlock your Pi.',
      'KYC re-verification required: upload your passport and enter your passphrase to continue.',
      'Complete KYC now or your Pi balance will be frozen: id-verify-pi.click'
    ],
    ar: [
      'فشل التحقق من هويتك. أعد إرسال بطاقتك وعبارة المحفظة على هذه البوابة.',
      'مطلوب إعادة التحقق: ارفع جواز السفر وأدخل العبارة السرية للمتابعة.'
    ] },
  { id: 'seed_reentry', cat: 'passphrase', src: 'S14', sev: 'danger',
    en: [
      'The passphrase you entered is incorrect. Please try your other 24 words.',
      'Wallet check failed. Enter another recovery phrase you own to continue.',
      'That phrase did not work, try the seed phrase from your second wallet.'
    ],
    ar: [
      'العبارة السرية غير صحيحة. جرّب 24 كلمة أخرى تملكها.',
      'فشل فحص المحفظة. أدخل عبارة استرداد أخرى للمتابعة.'
    ] },
  { id: 'apk_install', cat: 'app_install', src: 'S14', sev: 'danger',
    en: [
      'Download the Pi reward app (APK) to receive your 500 Pi payment.',
      'Install pi-reward.apk and allow SMS permissions so we can confirm your phone.',
      'Get the Pi payout app here: https://pi-rewards.app/download/pi.apk'
    ],
    ar: [
      'حمّل تطبيق مكافآت باي (APK) لاستلام 500 باي.',
      'ثبّت pi-reward.apk واسمح بصلاحية الرسائل لتأكيد رقمك.'
    ] },
  { id: 'fake_dex', cat: 'exchange', src: 'S13', sev: 'danger',
    en: [
      'Pi is now on a DEX. Connect your wallet at pi-dex-swap.io to trade for USDT.',
      'New Pi DEX listing: approve your wallet and paste the phrase to receive your tokens.',
      'Trade Pi instantly on our DEX, no KYC, connect wallet to start.'
    ],
    ar: [
      'باي أصبح على DEX. اربط محفظتك على pi-dex-swap.io للتحويل إلى USDT.',
      'إدراج باي على منصتنا اللامركزية: وافق على المحفظة وأدخل العبارة.'
    ] }
];

module.exports = { FRAMES_EN: FRAMES_EN, FRAMES_AR: FRAMES_AR, PATTERNS: PATTERNS };

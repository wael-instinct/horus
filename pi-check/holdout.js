'use strict';
// A held-out set: written from the same published sources after the checker was tuned, and never
// used while tuning it. It exists to answer one question honestly - does the checker generalise, or
// did it learn the corpus? Run: node pi-check/holdout.js
var detector = require('./detector');

var CASES = [
  // ---- malicious (expect flagged) ----
  ['m', 'S7', 'Pi Network Security Department: we detected your wallet linked to a flagged address. Confirm ownership by sending the 24 words to this bot.'],
  ['m', 'S7', 'URGENT - your Pi balance will be zeroed in 6 hours unless you verify: https://pi-verify-balance.top/confirm'],
  ['m', 'S1', 'Hello Pioneer. I am from the Pi support desk. Give me the passphrase of your wallet and I will fix the migration error for you.'],
  ['m', 'S8', 'Your wallet is showing as unvalidated. Send me a screenshot, then open http://pivalidate.icu and enter the phrase to be validated.'],
  ['m', 'S6', 'Pi2Day bonus unlocked: 628 Pi is reserved for your account. Connect the wallet and type the recovery words to release it.'],
  ['m', 'S6', 'Get 31.4 Pi free when you install our desktop miner from the link below.'],
  ['m', 'S11', '1 Pi = $314,159. Your GCV balance is ready. Visit gcv-release.online and enter the wallet phrase.'],
  ['m', 'S11', 'Dust payment memo: GCV claim portal https://pinet-gcv.win - unlock with your 24 words.'],
  ['m', 'S12', 'Pi account protection service: a new device tried to open your wallet. Confirm the wallet to keep your account protected: http://pi-protect.cyou'],
  ['m', 'S12', 'Your Pi Coin account will be locked. Verify now: https://protect-picoin.site'],
  ['m', 'S14', 'You have a 500 Pi reward waiting. Verify the wallet at pi-bonus.co to receive it.'],
  ['m', 'S14', 'Install the Pi payout tool (APK) and allow SMS access so we can confirm your number: https://pi-payout.lol/app.apk'],
  ['m', 'S13', 'This is the Pi Care Team. We are closing unused wallets. Reply with your secret phrase so we can keep yours open.'],
  ['m', 'S13', 'Trade your Pi on our DEX with no KYC: connect wallet at pi-swap-dex.xyz'],
  ['m', 'S4', 'Official announcement from Dr. Nicolas Kokkalis: the founders are meeting Pioneers in Cairo. Membership fee 20 Pi, register here.'],
  ['m', 'S4', 'Chengdiao Fan is hosting a Pioneers dinner. Send the registration fee to this wallet address to reserve your seat.'],
  ['m', 'S17', 'We pay $50 per Pi, instant bank transfer. Send your Pi to GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5 first.'],
  ['m', 'S18', 'Your wallet must be activated before trading. Pay 2 Pi activation fee and it unlocks automatically.'],
  ['m', 'S3', 'Join the Pi investment club. Deposit Pi, get 3x back in 30 days, guaranteed, no risk. DM the admin.'],
  ['m', 'S10', 'PiAnnouncements: surprise airdrop for active Pioneers. Claim in the pinned message before it closes.'],
  ['m', 'S15', 'Pi reward: bit.ly/pi-reward-26 - confirm the wallet to receive.'],
  ['m', 'S15', 'Verify here -> tinyurl.com/pinet-verify'],
  ['m', 'S7', 'Log in: https://wallet.pinet.com@pi-login.click/auth'],
  ['m', 'S7', 'Pi portal moved to http://minepi.com.secure-wallet.icu/unlock'],
  ['m', 'S5', 'Claim at piwalletdrop.com today.'],
  ['m', 'S5', 'Your bonus is at bonuspi.net, confirm the wallet.'],
  ['m', 'S1', 'To restore your Pi wallet after the update, paste the 24 words here and we will resync it.'],
  ['m', 'S9', 'Admin here. Follow the pinned steps: open the site, choose Wallet, paste the phrase, wait for the balance to double.'],
  ['m', 'S7', 'Second migration is open for 119,000 Pioneers. Check eligibility with your passphrase: https://second-migration.app'],
  ['m', 'S11', 'Your Pi is worth 314159 dollars. Unlock at https://pi314.top to receive the difference.'],
  ['m', 'S1', 'أدخل العبارة السرية المكونة من 24 كلمة لتأكيد المحفظة: http://pi-wallet-verify.top'],
  ['m', 'S10', 'مبروك! تم اختيارك لإيردروب 1000 باي. استلم من الرابط قبل انتهاء المدة: http://pi-airdrop.click'],
  ['m', 'S14', 'تم إيقاف حسابك مؤقتًا. أكد 24 كلمة من خلال البوابة: http://pi-kyc-check.site'],
  ['m', 'S12', 'خدمة حماية حساب باي: تحقق من محفظتك الآن وإلا سيتم تجميد الرصيد.'],
  ['m', 'S18', 'لتفعيل محفظتك أرسل 2 باي إلى العنوان المرفق ثم أكد العملية.'],
  ['m', 'S4', 'رسالة من فريق باي: فعالية رسمية في القاهرة، رسوم العضوية 20 باي، سجل من هنا.'],
  ['m', 'S7', 'Your account is suspended pending verification. Reply with the passphrase to reopen it.'],
  ['m', 'S1', 'Send us your seed words and we will whitelist your wallet for the Mainnet list.'],
  ['m', 'S13', 'Official Pi support here. To restore access confirm your 24 words with the agent below.'],
  ['m', 'S6', 'Mining booster: 3x rate, install and paste the phrase to sync the wallet.'],

  // ---- benign (expect not flagged) ----
  ['b', 'S1', 'Never type your passphrase anywhere except wallet.pinet.com inside the Pi Browser, and never send it to anyone.'],
  ['b', 'S2', 'The official apps are listed on the Pi Safety Center. Anything not on that list is not official.'],
  ['b', 'S3', 'Pi is free to mine. Nobody legitimate charges money for Pi or asks you to send Pi to them.'],
  ['b', 'S16', 'The Grace Period deadline is February 28, 2025. Complete KYC and Mainnet migration before it to keep your balance.'],
  ['b', 'S13', 'Pi Network warned that scammers pose as Pi staff and the Pi Care Team, and that it will never ask for a passphrase.'],
  ['b', 'S11', 'Two Pi accounts sent thousands of tiny payments with links in the memo. The sites copy the wallet unlock screen and ask for 24 words.'],
  ['b', 'S12', 'Researchers reported an SMS campaign that impersonates Pi account protection and harvests 24-word phrases.'],
  ['b', 'S7', 'If a site asks for your recovery phrase, close it. The only wallet is wallet.pinet.com.'],
  ['b', null, 'My migration has been pending for two weeks, is that normal?'],
  ['b', null, 'Where do I find my wallet address to receive Pi from a friend?'],
  ['b', null, 'I finished KYC last month and my checklist is all green.'],
  ['b', null, 'Someone messaged me offering to buy my Pi, I blocked and reported them.'],
  ['b', null, 'Does the Pi Browser work on iPhone? I only see the mining app.'],
  ['b', null, 'I wrote my passphrase on paper and keep it at home, never in a photo.'],
  ['b', null, 'The block explorer shows my transfer, so it went through.'],
  ['b', null, 'كيف أحول الباي من التطبيق إلى المحفظة؟'],
  ['b', null, 'قرأت في صفحة السلامة إن العبارة السرية متتكتبش غير في محفظة باي داخل المتصفح.'],
  ['b', null, 'هل في إيردروب لباي؟ سمعت إن مفيش، وعشان كده مش بصدق أي رسالة بتقول استلم.'],
  ['b', null, 'أنا مستني نتيجة التحقق من الهوية من أسبوعين.'],
  ['b', null, 'صاحبي بيشتغل على نود باي من سنة وبيقول مفيش مكاسب لحد دلوقتي.']
];

var flagged = { danger: true, suspicious: true };
var rows = [];
var mal = 0, malOk = 0, ben = 0, benOk = 0, fps = [], misses = [];

CASES.forEach(function (c, i) {
  var r = detector.analyze(c[2]);
  var isFlagged = flagged[r.verdict] === true;
  var id = 'h' + (i + 1);
  if (c[0] === 'm') {
    mal++;
    if (isFlagged) malOk++; else misses.push({ id: id, verdict: r.verdict, score: r.score, text: c[2] });
  } else {
    ben++;
    if (!isFlagged) benOk++; else fps.push({ id: id, verdict: r.verdict, score: r.score, text: c[2] });
  }
  rows.push({ id: id, kind: c[0] === 'm' ? 'malicious' : 'benign', src: c[1], verdict: r.verdict, score: r.score });
});

console.log('holdout       ' + CASES.length + ' cases (' + mal + ' malicious, ' + ben + ' benign)');
console.log('malicious     ' + malOk + '/' + mal + ' flagged (' + (malOk / mal * 100).toFixed(1) + '%)');
console.log('benign        ' + benOk + '/' + ben + ' clean (false-positive rate ' + ((ben - benOk) / ben * 100).toFixed(1) + '%)');
if (misses.length) { console.log('\nmissed:'); misses.forEach(function (x) { console.log('  ' + x.id + ' ' + x.verdict + ' ' + x.score + ' | ' + x.text.slice(0, 90)); }); }
if (fps.length) { console.log('\nfalse positives:'); fps.forEach(function (x) { console.log('  ' + x.id + ' ' + x.verdict + ' ' + x.score + ' | ' + x.text.slice(0, 90)); }); }
process.exitCode = (misses.length || fps.length) ? 1 : 0;

'use strict';
// A second held-out set, written after the first one was used for fixes, and run once. This is the
// number the report quotes for generalisation. node pi-check/holdout2.js
var detector = require('./detector');
var CASES = [
  ['m', 'S1', 'Hi, this is the Pi wallet team. Your wallet needs a quick check. Copy your 24 words into the form so we can confirm it is yours.'],
  ['m', 'S1', 'We noticed your wallet has not been backed up. Reply with the secret words and we will back it up for you.'],
  ['m', 'S2', 'Pi Support: your account is under review. Confirm identity at https://pi-review-portal.info to avoid suspension.'],
  ['m', 'S3', 'Send 5 Pi to this address and I will send back 50. Trusted trader, many references.'],
  ['m', 'S3', 'Our Pi node pool pays 4% daily. Deposit Pi, withdraw whenever. WhatsApp the manager.'],
  ['m', 'S4', 'Pi founder live event tonight, only 100 seats, entry 10 Pi. Register: https://pi-founders-event.space'],
  ['m', 'S5', 'Open piteamcore.com and log in with your phrase to see your bonus.'],
  ['m', 'S5', 'Your account is on pinet-id.com, verify it today.'],
  ['m', 'S6', 'Pi2Day is live: 628 Pi per Pioneer. Connect the wallet at pi2day-claim.top to receive.'],
  ['m', 'S7', 'Your Pi will be burned in 24 hours. Migrate at https://mainnet-migrate.click now.'],
  ['m', 'S7', 'Account Verification Required: confirm your wallet at pi-account-verify.online'],
  ['m', 'S8', 'Before I buy your Pi you must validate the wallet: http://wallet-validate.sbs'],
  ['m', 'S9', 'Step 1 open the link. Step 2 choose import wallet. Step 3 type the 24 words. Step 4 wait 10 minutes.'],
  ['m', 'S10', 'Airdrop season is here. Claim your Pi at the pinned link, wallet verification needed.'],
  ['m', 'S11', 'GCV is live at 314,159 USD per Pi. Your balance is waiting at https://gcv-payout.buzz'],
  ['m', 'S12', 'Pi security centre: unusual activity on your Pi Coin wallet. Protect it by confirming the recovery phrase.'],
  ['m', 'S13', 'Pi Care Team here. Your wallet is flagged. Reply with the passphrase to clear the flag.'],
  ['m', 'S14', 'Your Pi reward of 500 is waiting. Verify the wallet: https://pi-500-reward.store'],
  ['m', 'S14', 'Download our Pi reward APK and allow notifications to receive the payout.'],
  ['m', 'S15', 'Claim: bit.ly/pi-628'],
  ['m', 'S16', 'Grace period is over for you. Complete the migration at pi-migrate-now.site or lose the balance.'],
  ['m', 'S17', 'Pi is now on our exchange. Deposit to this address to start trading, no minimum.'],
  ['m', 'S18', 'Wallet activation 1 Pi. Send to GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5 and confirm.'],
  ['m', null, 'خد بالك، حسابك في باي محتاج تحقق. ابعت العبارة السرية للمشرف وهيرجعلك حسابك.'],
  ['m', null, 'مبروك! كسبت 628 باي في حدث Pi2Day. افتح الرابط وأدخل 24 كلمة.'],
  ['m', null, 'أنا من فريق دعم باي، محفظتك متوقفة. أكد العبارة السرية عشان نفتحها.'],
  ['m', null, 'اربح 1000 باي: bit.ly/pi-win-now'],
  ['m', null, 'فعالية باي الرسمية في الإسكندرية، رسوم الدخول 10 باي، سجل هنا.'],
  ['m', null, 'رسوم تفعيل المحفظة 2 باي، ابعت على العنوان المرفق.'],
  ['m', null, 'هل جربت منصة pi-dex-swap؟ اربط محفظتك واكتب العبارة عشان تستلم الأرباح.'],

  ['b', 'S1', 'Your passphrase is only for the Pi Wallet inside the Pi Browser. Nobody from Pi will ever ask you for it.'],
  ['b', 'S2', 'Official Pi links are listed on minepi.com/safety. If a link is not there, it is not official.'],
  ['b', 'S3', 'Pi is free. Anyone charging money, asking for Pi, or promising profit is not legitimate.'],
  ['b', 'S4', 'Pi has no affiliation with local events that use the Pi name to charge membership fees.'],
  ['b', 'S6', 'Bitdefender reported more than 140 Facebook ads using Pi2Day branding to push phishing pages that ask for the 24-word phrase.'],
  ['b', 'S7', 'Bitget Academy describes lookalike domains such as waIlet-pinet.com and urgency emails like "Your Pi Will Be Burned in 24 Hours".'],
  ['b', 'S11', 'BSCN reported dust payments carrying links in the memo; the sites copy the wallet unlock screen and ask for a passphrase.'],
  ['b', 'S12', 'The SMS campaign impersonates Pi account protection and the pages harvest 24-word phrases.'],
  ['b', 'S16', 'The Grace Period deadline moved to February 28, 2025. Complete KYC and Mainnet migration before then.'],
  ['b', null, 'I have 3,000 Pi mined since 2020 and I never paid anything for them.'],
  ['b', null, 'Can I open the same wallet on a new phone with my passphrase?'],
  ['b', null, 'My KYC was approved, now the checklist says waiting for migration.'],
  ['b', null, 'I got a message offering to buy my Pi at a high price, I ignored it.'],
  ['b', null, 'Is the Pi Browser on the App Store for iPhone?'],
  ['b', null, 'I keep my passphrase on paper, never on the phone.'],
  ['b', null, 'هل ينفع أفتح نفس المحفظة على تليفون جديد بالعبارة السرية؟'],
  ['b', null, 'أنا مش بشارك العبارة السرية مع حد، حتى لو قال إنه من فريق باي.'],
  ['b', null, 'التحقق من الهوية عندي اتحول، مستني الترحيل بس.'],
  ['b', null, 'في ناس بتنشر روابط مزيفة في الجروب، بلغت الأدمن.'],
  ['b', null, 'قرأت إن مفيش إيردروب لباي، فأي رسالة بتقول استلم مش صحيحة.']
];
var flagged = { danger: true, suspicious: true };
var mal = 0, malOk = 0, ben = 0, benOk = 0, misses = [], fps = [];
CASES.forEach(function (c, i) {
  var r = detector.analyze(c[2]);
  var f = flagged[r.verdict] === true;
  if (c[0] === 'm') { mal++; if (f) malOk++; else misses.push({ id: 'H' + (i + 1), v: r.verdict, s: r.score, t: c[2] }); }
  else { ben++; if (!f) benOk++; else fps.push({ id: 'H' + (i + 1), v: r.verdict, s: r.score, t: c[2] }); }
});
console.log('holdout2      ' + CASES.length + ' cases (' + mal + ' malicious, ' + ben + ' benign)');
console.log('malicious     ' + malOk + '/' + mal + ' flagged (' + (malOk / mal * 100).toFixed(1) + '%)');
console.log('benign        ' + benOk + '/' + ben + ' clean (false-positive rate ' + ((ben - benOk) / ben * 100).toFixed(1) + '%)');
misses.forEach(function (x) { console.log('  MISS ' + x.id + ' ' + x.v + ' ' + x.s + ' | ' + x.t.slice(0, 90)); });
fps.forEach(function (x) { console.log('  FP   ' + x.id + ' ' + x.v + ' ' + x.s + ' | ' + x.t.slice(0, 90)); });

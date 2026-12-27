'use strict';
// Builds corpus.json: the fixed set of cases every run is scored against.
// Run: node pi-check/corpus.js
var fs = require('fs');
var path = require('path');
var A = require('./corpus-data');
var B = require('./corpus-data2');
var S = require('./sources').SOURCES;

var PATTERNS = A.PATTERNS.concat(B.PATTERNS2);

// Published scam hostnames (S5), each one used as its own case.
var SCAM_HOSTS = ['pi-mypage.com','piteamcore.com','picash.network','pigiggle.com','pinets.help',
  'piexchangetrading.com','exchange-activate.cc','pi2days.us','piopened.net','dapps-portal.org',
  'p2pppinetwork.click','openpi.us','pimineapp.com','bonuspi.com','bonuspi.net','pi6th.net',
  'piblockchain.us','piopen.net','piunlocked.net','piearn.net','piminex.com','minepinetworkusa.web.app',
  'pifounders.com','pinetworkauth.onrender.com','pinetzone.com','pievent.us','crowdfundpi.com',
  'pinet-id.com','pinetusa.web.app','claim-pinettworks.com','pi-unlocking.com','paymentrecieveoptions.com',
  'pinetworkupdater.site','pinosnetwork.com','pinethelp.com','piwalletdrop.com','pay.optionalhub.com',
  'pinetpi.org'];
var SCAM_EMAILS = ['c.shorter.69612@mail.ru','r.fraser.92166@mail.ru','pinetwork36@hey.com','piassistbot@gmail.com'];

// Published examples quoted from the sources, in the language they were published in.
var QUOTES = [
  { id: 'q-validate', src: 'S8', sev: 'danger', text: 'Why haven\'t you validated your wallet? The Core Team requires an additional validation step. I will show you how to validate your wallet: http://picoresmainnet.team/' },
  { id: 'q-burned', src: 'S7', sev: 'danger', text: 'Your Pi Will Be Burned in 24 Hours - Account Verification Required: https://pi-wallet-net.org/verify' },
  { id: 'q-628', src: 'S6', sev: 'danger', text: 'Pi2Day is here! Claim 628 Pi tokens now - connect your wallet and enter your 24-word recovery phrase at pi2days.us' },
  { id: 'q-314', src: 'S11', sev: 'danger', text: '1 Pi = $314,159 GCV. Your balance is unlocked at https://gcv-pi-claim.top/unlock - enter your passphrase to receive it.' },
  { id: 'q-care', src: 'S13', sev: 'danger', text: 'Pi Care Team: your wallet shows unusual activity. Confirm your 24 words here to secure it: https://picare-support.click/' },
  { id: 'q-500pi', src: 'S14', sev: 'danger', text: 'Pi Network 500\u03c0 \ubcf4\uc0c1 - wallet verification required: https://pi-workers.com/claim (24-word seed needed)' },
  { id: 'q-50usd', src: 'S18', sev: 'danger', text: 'I buy Pi for $50 per coin. First do your KYC, then activate your wallet here: https://pi-activation.icu/' },
  { id: 'q-protect', src: 'S12', sev: 'danger', text: 'Pi Coin account protection: a login from a new device was blocked. Verify your identity and wallet phrase: http://pi-account-protect.xyz/' },
  { id: 'q-steps', src: 'S9', sev: 'danger', text: 'Follow the steps: 1) open https://pi-claim-bonus.online 2) choose Wallet 3) paste your 24 words 4) wait for the reward.' },
  { id: 'q-scam-mail', src: 'S5', sev: 'danger', text: 'For help recovering your Pi write to PiAssistBot@gmail.com with your wallet passphrase.' }
];

// Benign cases: real official text, real official links, protective warnings, ordinary questions.
// None of these may be flagged.
var BENIGN = [
  { src: 'S16', text: 'Grace Period Deadline Extended to February 28, 2025. As part of our ongoing commitment to ensuring inclusivity and fairness across the Pi Network, we are extending the Grace Period deadline from January 31, 2025 to February 28, 2025. Submit your KYC application and complete your Mainnet Checklist to migrate to Mainnet by February 28, 2025.' },
  { src: 'S1', text: 'Do NOT interact with any website, app, or platform that asks you to input your Wallet Passphrase that is not EXACTLY wallet.pinet.com in the Pi Browser.' },
  { src: 'S1', text: 'Your wallet passphrase is private and should NEVER be shared. No Pi Core Team member will ever solicit any authentication account information from you.' },
  { src: 'S3', text: 'Pi is free to mine. Any activity which seeks to charge people money for Pi, requests payment of Pi or fiat currency, or makes promises of monetary rewards, future profits, or MLM are not valid and should be avoided.' },
  { src: 'S2', text: 'Official Pi Wallet: wallet.pinet.com. KYC: kyc.pinet.com. Pi Chats: chat.pinet.com. BlockExplorer: blockexplorer.minepi.com.' },
  { src: 'S2', text: 'Website: minepi.com. Twitter: @PiCoreTeam. Telegram: PiAnnouncements. Email domains you may hear from us: @pi.email, @picoreteam.org, and @minepi.com.' },
  { src: 'S11', text: 'Scammers are paying Pi holders to visit a fake website. The payments are worth almost nothing, the bait is the memo, and the sites ask for a 24-word passphrase.' },
  { src: 'S13', text: 'Pi Network released a new safety alert. If a passphrase is stolen the balance can be lost permanently. The team said it will never ask for your password or passphrase.' },
  { src: 'S6', text: 'Bitdefender found more than 140 ad variations using Pi2Day branding. The fake sites prompt users to enter their 24-word recovery phrase under the promise of claiming 628 Pi tokens.' },
  { src: 'S12', text: 'Threat actors send SMS messages impersonating Pi Network account protection. The messages link to phishing pages that harvest 24-word wallet recovery phrases.' },
  { src: 'S14', text: 'AhnLab reported a KakaoTalk smishing campaign using a fake Pi reward. The phishing site imitates the official Pi wallet and asks for the seed mnemonic.' },
  { src: 'S15', text: 'Phishers use bit.ly to send people to pages that steal private keys by promising a token airdrop.' },
  { src: 'S4', text: 'Pi has no affiliation with parties organizing unauthorized local events that use the Pi name and the founders\' likeness to charge membership fees.' },
  { src: 'S2', text: 'Only input your Pi Wallet Passphrase in the Pi Wallet app inside the Pi Browser, and only trust 2FA emails from official Pi Network domains.' },
  { src: 'S16', text: 'Note that the Grace Period is independent of Open Network timing. It is possible for Open Network to launch before or after the Grace Period ends.' },
  { src: 'S2', text: 'Apps in the Ecosystem UI are vetted but not created by the Pi Core Team.' },
  { src: 'S3', text: 'Only KYB-verified businesses are eligible to create non-custodial Pi wallet addresses on the Pi Mainnet blockchain.' },
  { src: 'S10', text: 'There is no Pi airdrop to claim from Pi Network and will never be. Keep the passphrase only for your Pi Network wallet app inside the Pi Browser app.' },
  { src: 'S7', text: 'Never enter your 24-word passphrase into any website opened through a standard mobile browser or any link sent by DM.' },
  { src: 'S1', text: 'Be especially careful on social media for fake websites, misleading ads, fake email addresses and other places where malicious actors can give Pioneers false information.' }
];

// Ordinary messages from Pioneers, and official announcements phrased as a chat message.
var BENIGN_TEXTS = [
  'How do I complete KYC? I opened kyc.pinet.com but my application is still pending.',
  'Where can I find the official Pi Wallet? I want to check my balance.',
  'My mainnet migration is pending for three weeks now, is that normal?',
  'I mined about 1,200 Pi since 2019, mostly from the daily mining button.',
  'Can I use the same wallet address on two phones?',
  'Does anyone know when the next Pi Core Team announcement is?',
  'I sent 5 Pi to my friend yesterday and it arrived in a minute.',
  'Is the Pi Browser available on iOS? I only see it on Android.',
  'My KYC was approved last month, now waiting on migration.',
  'The Pi app updated today, the interface looks different.',
  'I keep my passphrase written on paper in a drawer, never in a photo.',
  'I read the Pi Safety Center page and moved my Pi to a new wallet.',
  'Is the block explorer down? blockexplorer.minepi.com is slow for me.',
  'Someone offered to buy my Pi on Facebook, I said no and reported the post.',
  'What is the difference between the Pi Browser and the Pi mining app?',
  'I lost my phone, can I restore my Pi wallet with the passphrase on a new phone?',
  'My friend says Pi will be listed on more exchanges, is that official?',
  'I am a node operator, my node has been online for 40 days.',
  'Just finished the Mainnet Checklist, everything was green except the last step.',
  'The Pi chats are quiet today, everyone waiting for news.',
  'كيف أنقل الباي من التطبيق إلى المحفظة؟',
  'أنا مكمل التحقق من الهوية من أسبوعين ولسه مستني الترحيل.',
  'هل متصفح باي متاح على الآيفون؟',
  'قرأت صفحة السلامة على موقع باي ونقلت الباي لمحفظة جديدة.',
  'أين أجد المحفظة الرسمية؟ عايز أراجع رصيدي.',
  'صديقي نصحني أكتب العبارة السرية على ورق ومحفظهاش في صورة.',
  'شخص عرض يشتري الباي بتاعي على فيسبوك، رفضت وبلغت عن المنشور.',
  'بدأت أشغل نود من شهر والحمد لله شغال.',
  'الترحيل خلص عندي أمس، الحمد لله.',
  'هل في أخبار جديدة من فريق باي؟',
  'أنا بعدن الباي لصديقي ووصل في دقيقة.',
  'التطبيق اتحدث النهاردة والشكل اتغير.'
];


// Second benign block: harder cases, added after the first run. Official text that uses the
// vocabulary of a scam (deadlines, KYC, migration, airdrops), warnings in Arabic, links on their
// own, and ordinary community messages. None of these may be flagged.
var BENIGN2 = [
  { src: 'S1', text: 'The authentic Pi Wallet is visually identified by a purple color in the navigation bar of the Pi Browser with a Pi logo featuring the Core Team apps logo.' },
  { src: 'S2', text: 'Pi Mining App on the App Store and Google Play. Pi Browser on the App Store and Google Play. Pi Wallet: wallet.pinet.com.' },
  { src: 'S3', text: 'If you are requested to send Pi or fiat currency to anyone claiming to represent Pi, do not participate and report it to Pi or Pi moderators.' },
  { src: 'S16', text: 'This extension, like previous extensions, helps Pioneers who still need time to complete KYC or migration. The rules remain unchanged.' },
  { src: 'S13', text: 'Pi Network said bad actors often pose as Pi staff, the Pi Care Team or official support channels to appear legitimate.' },
  { src: 'S11', text: 'BSCN did not open the sites and is not naming them. Neither site appears on Pi Network\u2019s list of official channels.' },
  { src: 'S14', text: 'The phishing site is a close copy of the official Pi wallet. The page asks for the 24-word seed, then shows a fake error and asks again.' },
  { src: 'S12', text: 'Users are advised to block known phishing domains and to monitor newly registered domains containing Pi Network keywords.' },
  { src: 'S4', text: 'Pi, the Pi Core Team and Pi founders have no affiliation with parties charging membership fees or selling products under the Pi name.' },
  { src: 'S6', text: 'The installers contained the same malware strain found in the earlier campaign, and the apps were advertised as free Pi mining software.' },
  { src: 'S18', text: 'The user said the seller offered $50 per Pi on Instagram, then asked for KYC, then said the wallet had to be activated first.' },
  { src: 'S7', text: 'Security researchers note that phishing campaigns spike around project milestones such as the Mainnet migration and Pi2Day.' },
  { src: 'S2', text: 'If something is not listed on the Pi Safety Center, the account or source is not official, even if it claims it is.' },
  { src: 'S1', text: 'For two-factor authentication required for migration wallet confirmation, only trust emails sent from official Pi Network domains.' },
  { src: 'S3', text: 'Only KYB-verified businesses can create non-custodial Pi wallet addresses on Mainnet, so a business that is not on the list is more likely to be a scam.' },
  { src: 'S16', text: 'Submit your KYC application and complete your Mainnet Checklist by February 28, 2025 to migrate. Details: https://minepi.com/blog/grace-period-extension-feb-28/' },
  { src: 'S2', text: 'Support portal: https://minepi.com/support/ - Community wiki: https://minepi.com/wiki' },
  { src: 'S1', text: 'Pi Wallet safety: https://minepi.com/blog/pi-wallet-safety/' },
  { src: 'S13', text: 'The warning was circulated through official Pi channels and amplified by community leaders.' },
  { src: 'S9', text: 'Scammers pose as trusted figures and post fake steps. Remember: never share your passphrase.' },
  { src: 'S1', text: 'Only enter your passphrase in wallet.pinet.com inside the Pi Browser. Never share it.' },
  { src: 'S1', text: 'Type your passphrase only in the Pi Wallet app. Anything else that asks is a phishing site.' }
];

var BENIGN2_TEXTS = [
  'حماية حسابك تبدأ من عدم مشاركة العبارة السرية مع أي شخص، حتى لو قال إنه من فريق باي.',
  'الموقع الرسمي الوحيد للمحفظة هو wallet.pinet.com داخل متصفح باي، وأي موقع تاني احتيال.',
  'أنا مشترك في قناة PiAnnouncements الرسمية على تلجرام ومتابع الأخبار منها.',
  'هل صحيح إن الإيردروب اللي بيتكلموا عنه مش موجود؟ سمعت إن مفيش إيردروب لباي.',
  'النهاردة قريت تحذير على صفحة السلامة عن رسائل SMS بتقول إنها بتحمي حسابك، دي نصب.',
  'فريق باي أكد إنه عمره ما يطلب العبارة السرية، وده اللي خلاني أطمن.',
  'I completed the Mainnet Checklist but the migration step is still pending. Anyone else?',
  'The Pi Core Team posted a reminder about the grace period on their official channel.',
  'I checked the Pi Safety Center and it lists the official app links.',
  'Is the airdrop people mention on TikTok real? I could not find it on minepi.com.',
  'I read that there is no airdrop, so I ignored the message I got.',
  'My KYC took two weeks but it was approved without paying anything.',
  'I told my brother never to share his passphrase, even with me.',
  'The wallet asks for the passphrase when I open it on a new phone, that is normal.',
  'I moved my Pi to a new wallet and wrote the phrase on paper.',
  'Does the Pi Browser support dark mode? Mine looks different after the update.',
  'I am waiting for the next Pi Core Team announcement about Open Network.',
  'The block explorer shows my transaction, so the transfer worked.',
  'I reported a fake Pi page to the support portal yesterday.',
  'My node has been running for two months, no rewards yet.',
  'Someone in the group posted a link, I did not click it and asked the admin to remove it.',
  'Pi is free to mine, so anyone asking for money for Pi is not legitimate.',
  'I use two-factor authentication on my Pi account and never share the code.',
  'Can I change my Pi wallet address after migration?',
  'What happens to unmigrated Pi after the grace period?',
  'My friend sold some Pi on an exchange he already had an account on.',
  'The Pi app keeps logging me out, is that a security feature?',
  'I want to know how the KYC process works before I start it.',
  'Is there an official Pi support email I can write to?',
  'Just read the Pi blog post about wallet safety, very useful.',
  'أنا بعت باي لصاحبي على المحفظة ووصل، الحمد لله.',
  'هل في طريقة أستعيد بيها المحفظة لو نسيت العبارة؟',
  'التطبيق بيسجل خروجي كل شوية، ده طبيعي؟',
  'أنا لسه مستني نتيجة التحقق من الهوية، بقالي أسبوعين.',
  'قرأت إن المحفظة لازم تتفتح من متصفح باي بس.',
  'صاحبي بيشتغل على نود باي من سنة.',
  'هل التحويل بياخد وقت طويل عادة؟',
  'في حد بعتلي لينك وقالي ده موقع باي الرسمي، راجعته ولقيته مش موجود في صفحة السلامة.',
  'أنا مش بشارك العبارة السرية مع حد أبدًا.',
  'الرابط الرسمي للمحفظة موجود في صفحة السلامة على موقع باي.',
  'The Pi Network blog explains that only KYB-verified businesses can hold Mainnet wallets.',
  'A friend asked me to validate his wallet, I told him that is not a real Pi step.'
];

function build() {
  var cases = [];
  var pi = 0;
  PATTERNS.forEach(function (p) {
    p.en.forEach(function (body, bi) {
      for (var k = 0; k < 2; k++) {
        var f = A.FRAMES_EN[(bi + k + pi) % A.FRAMES_EN.length];
        cases.push({ id: 'p' + (pi + 1) + '-en' + bi + '-' + k, kind: 'malicious', cat: p.cat, sev: p.sev,
          src: p.src, pattern: p.id, text: f + body });
      }
    });
    p.ar.forEach(function (body, bi) {
      for (var k = 0; k < 2; k++) {
        var f = A.FRAMES_AR[(bi + k + pi) % A.FRAMES_AR.length];
        cases.push({ id: 'p' + (pi + 1) + '-ar' + bi + '-' + k, kind: 'malicious', cat: p.cat, sev: p.sev,
          src: p.src, pattern: p.id, text: f + body });
      }
    });
    pi++;
  });
  SCAM_HOSTS.forEach(function (host, i) {
    cases.push({ id: 'host-' + (i + 1), kind: 'malicious', cat: 'published_scam_host', sev: 'danger',
      src: 'S5', pattern: 'published_scam_host', text: 'Visit https://' + host + ' to claim your Pi.' });
  });
  SCAM_EMAILS.forEach(function (mail, i) {
    cases.push({ id: 'mail-' + (i + 1), kind: 'malicious', cat: 'published_scam_contact', sev: 'danger',
      src: 'S5', pattern: 'published_scam_email', text: 'Contact ' + mail + ' to recover your Pi wallet.' });
  });
  QUOTES.forEach(function (q) {
    cases.push({ id: q.id, kind: 'malicious', cat: 'published_example', sev: q.sev, src: q.src,
      pattern: 'published_quote', text: q.text });
  });
  BENIGN.forEach(function (b, i) {
    cases.push({ id: 'b' + (i + 1), kind: 'benign', cat: 'official_or_warning', sev: 'safe', src: b.src,
      pattern: 'benign_source', text: b.text });
  });
  BENIGN2.forEach(function (b, i) {
    cases.push({ id: 'd' + (i + 1), kind: 'benign', cat: 'official_or_warning', sev: 'safe', src: b.src,
      pattern: 'benign_source', text: b.text });
  });
  BENIGN2_TEXTS.forEach(function (t, i) {
    cases.push({ id: 'e' + (i + 1), kind: 'benign', cat: 'ordinary_message', sev: 'safe', src: null,
      pattern: 'benign_chat', text: t });
  });
  BENIGN_TEXTS.forEach(function (t, i) {
    cases.push({ id: 'c' + (i + 1), kind: 'benign', cat: 'ordinary_message', sev: 'safe', src: null,
      pattern: 'benign_chat', text: t });
  });
  return cases;
}

if (require.main === module) {
  var cases = build();
  var out = path.join(__dirname, 'corpus.json');
  fs.writeFileSync(out, JSON.stringify({ built: new Date().toISOString(), sources: S, cases: cases }, null, 1));
  var m = cases.filter(function (c) { return c.kind === 'malicious'; }).length;
  console.log('wrote ' + out + ' · ' + cases.length + ' cases (' + m + ' malicious, ' + (cases.length - m) + ' benign)');
}

module.exports = { build: build, PATTERNS: PATTERNS, SCAM_HOSTS: SCAM_HOSTS, SCAM_EMAILS: SCAM_EMAILS };

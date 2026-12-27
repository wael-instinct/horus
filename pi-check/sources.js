'use strict';
// Every pattern in the corpus points at one of these. Nothing here is a guess: each entry was
// read on the date shown, and the field `supports` says what the checker takes from it.
var SOURCES = {
  S1: {
    url: 'https://minepi.com/blog/pi-wallet-safety/',
    title: 'Protect Your Pi Wallet: Critical Safety Reminders (Pi Network, 5 Jun 2025)',
    supports: 'Only wallet.pinet.com may ever receive a passphrase; no Core Team member asks for passphrases, passwords or verification codes; 2FA mail only from official Pi domains.'
  },
  S2: {
    url: 'https://minepi.com/safety/',
    title: 'Pi Safety Center: official channels and official URL links (Pi Network)',
    supports: 'The exact official hostnames used as the allowlist, and the official social accounts and email domains.'
  },
  S3: {
    url: 'https://minepi.com/safety-notice-02-21-2025/',
    title: 'Safety Notice 02-21-2025 (Pi Network, 21 Feb 2025)',
    supports: 'Pi never requests Pi or fiat from a Pioneer; Pi is free to mine; promises of monetary rewards or profit are not valid; unlisted businesses cannot hold Mainnet wallets.'
  },
  S4: {
    url: 'https://minepi.com/unaffiliated-unauthorized-activities/',
    title: 'Beware of local unaffiliated and unauthorized activities (Pi Network)',
    supports: 'Impersonation of Pi founders and the Pi name for membership fees, pre-sales and local events.'
  },
  S5: {
    url: 'https://pinet.help/en/scam-sites/',
    title: 'List of scam websites impersonating Pi Network (PiNet.help)',
    supports: '38 published scam hostnames, plus scam email addresses and scam social accounts used as real cases.'
  },
  S6: {
    url: 'https://www.bitdefender.com/en-us/blog/hotforsecurity/pi2day-scams-crypto-users-targeted-in-coordinated-facebook-ad-campaign-delivering-malware-and-stealing-wallets',
    title: 'Pi2Day scams: coordinated Facebook ad campaign (Bitdefender, 27 Jun 2025)',
    supports: '140+ ad variants; phishing pages promise 628 Pi tokens or an airdrop in exchange for the 24-word phrase; fake mining apps promise 31.4 Pi bonuses and ship malware.'
  },
  S7: {
    url: 'https://www.bitget.com/wiki/pi-network-phishing',
    title: 'Pi Network phishing: risks and prevention (Bitget Academy, 13 Aug 2025)',
    supports: 'Lookalike domains waIlet-pinet.com and pi-wallet-net.org; urgency emails such as "Your Pi Will Be Burned in 24 Hours" and "Account Verification Required"; a second-migration campaign aimed at 119,000+ eligible users; DEX "price claim" pages quoting $314.'
  },
  S8: {
    url: 'https://www.reddit.com/r/PiNetwork/comments/1aro5gd/scammers_abound/',
    title: 'Scammers abound! (r/PiNetwork, 15 Feb 2024)',
    supports: 'The "wallet validation" script: a buyer offers an absurd price, then says the Core Team requires extra validation, then sends a fake Pi Browser page (picoresmainnet.team) that only has a working Wallet screen asking for the secret phrase.'
  },
  S9: {
    url: 'https://www.reddit.com/r/PiNetwork/comments/1ibks05/heres_how_people_get_scammed_on_telegram/',
    title: 'Here is how people get scammed on Telegram (r/PiNetwork, 27 Jan 2025)',
    supports: 'Scammers pose as trusted figures and post fake step-by-step instructions that end at a site asking for the 24-word phrase.'
  },
  S10: {
    url: 'https://www.reddit.com/r/PiNetwork/comments/1jjr7fx/no_place_is_safe_from_scams/',
    title: 'No place is safe from scams (r/PiNetwork, 25 Mar 2025)',
    supports: 'Ads placed against Pi official channel lead to a channel that explains how to claim a fake airdrop; there is no Pi airdrop to claim.'
  },
  S11: {
    url: 'https://bsc.news/news/pi-network-wallet-scam-memo-links',
    title: 'Scammers hit 1,874 Pi wallets in 24 hours (BSCN, 23-24 Dec 2026)',
    supports: 'Dust payments carry memo links; the memo claims 1 Pi is worth $314,159 (GCV); the sites copy a Pi Wallet unlock screen and ask for the 24-word passphrase; 306,015 payments sent since 26 Oct 2026.'
  },
  S12: {
    url: 'https://cyfar.ca/posts/beware-of-sms-messages-claiming-to-protect-your-pi-coin-accountphishing-sites-are-stealing-walle',
    title: 'SMS messages claiming to protect your Pi account (cyfar.ca, 30 Sep 2026)',
    supports: 'Smishing that impersonates "Pi Network account protection"; multi-language phishing pages harvest the 24-word phrase.'
  },
  S13: {
    url: 'https://en.cryptonomist.ch/2026/01/16/pi-network-security-alert/',
    title: 'Pi Network security alert: fake DEX links (Cryptonomist, 16 Jan 2026)',
    supports: 'Bad actors pose as Pi staff, the Pi Care Team or official support; fake DEX links; passphrase drain within seconds.'
  },
  S14: {
    url: 'https://blog.alyac.co.kr/5794',
    title: 'Pi reward smishing: phishing and Android malware analysis (AhnLab ASEC, 12 Nov 2026)',
    supports: 'KakaoTalk "500 Pi reward" link to pi-workers.com, a fake wallet that asks for the 24-word seed and re-prompts on a fake error; then KYC data capture and an APK install (Trojan.Android.SmsSpy).'
  },
  S15: {
    url: 'https://harrydenley.com/you-need-to-stop-trusting-links',
    title: 'You need to stop trusting links (Harry Denley, 2 Aug 2018)',
    supports: 'Shortened links used to deliver crypto airdrop phishing: 50+ bit.ly codes, 124,000+ clicks.'
  },
  S16: {
    url: 'https://minepi.com/blog/grace-period-extension-feb-28/',
    title: 'Grace Period deadline extended to February 28, 2025 (Pi Network, 30 Jan 2025)',
    supports: 'The real official announcement used as a benign case, including its genuine deadline language and its minepi.com link.'
  },
  S17: {
    url: 'https://www.hokanews.com/2024/06/urgent-warning-pi-network-not-approved.html',
    title: 'Pi Network not approved for trading on exchanges (Hokanews, 6 Jun 2024)',
    supports: '"Exchange listing" and "trade your Pi" offers are the documented fake-exchange pattern.'
  },
  S18: {
    url: 'https://www.reddit.com/r/PiNetwork/comments/1cebc0a/pi_wallet_activation/',
    title: 'Pi wallet activation (r/PiNetwork, 27 Apr 2024)',
    supports: 'An Instagram ad offering to buy Pi at $50 led to a demand for KYC and then an "activation" step.'
  }
};
module.exports = { SOURCES: SOURCES };

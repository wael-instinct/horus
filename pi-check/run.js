'use strict';
// Scores the whole corpus and prints the numbers. No test framework: a count is what is wanted.
//   node pi-check/run.js            summary + failures
//   node pi-check/run.js --json     machine-readable summary
//   node pi-check/run.js --verbose  every case
var fs = require('fs');
var path = require('path');
var detector = require('./detector');

var corpus = JSON.parse(fs.readFileSync(path.join(__dirname, 'corpus.json'), 'utf8'));
var cases = corpus.cases;
var verbose = process.argv.indexOf('--verbose') >= 0;
var asJson = process.argv.indexOf('--json') >= 0;

var flagged = { danger: true, suspicious: true };
var byCat = {};
var failures = [];
var mal = 0, malPass = 0, malSeverity = 0;
var ben = 0, benPass = 0;

cases.forEach(function (c) {
  var r = detector.analyze(c.text);
  var isFlagged = flagged[r.verdict] === true;
  var pass, severityOk = null;
  if (c.kind === 'malicious') {
    mal++;
    pass = isFlagged;
    if (pass) malPass++;
    severityOk = r.verdict === c.sev;
    if (severityOk) malSeverity++;
  } else {
    ben++;
    pass = !isFlagged;
    if (pass) benPass++;
  }
  var cat = byCat[c.cat] || (byCat[c.cat] = { total: 0, pass: 0, kind: c.kind });
  cat.total++;
  if (pass) cat.pass++;
  if (!pass || verbose) {
    (pass ? [] : failures).push({ id: c.id, kind: c.kind, cat: c.cat, src: c.src, verdict: r.verdict,
      score: r.score, expected: c.kind === 'malicious' ? c.sev : 'safe', text: c.text.slice(0, 110) });
  }
});

var summary = {
  corpus: cases.length,
  malicious: mal, maliciousFlagged: malPass,
  maliciousRate: +(malPass / mal * 100).toFixed(1),
  maliciousExactSeverity: malSeverity,
  benign: ben, benignClean: benPass,
  falsePositiveRate: +((ben - benPass) / ben * 100).toFixed(1),
  failures: failures.length,
  byCategory: byCat
};

if (asJson) {
  console.log(JSON.stringify({ summary: summary, failures: failures }, null, 1));
} else {
  console.log('corpus        ' + summary.corpus + ' cases (' + mal + ' malicious, ' + ben + ' benign)');
  console.log('malicious     ' + malPass + '/' + mal + ' flagged  (' + summary.maliciousRate + '%)');
  console.log('severity      ' + malSeverity + '/' + mal + ' at the expected level');
  console.log('benign        ' + benPass + '/' + ben + ' clean  (false-positive rate ' + summary.falsePositiveRate + '%)');
  console.log('failures      ' + failures.length);
  console.log('');
  Object.keys(byCat).sort().forEach(function (k) {
    var c = byCat[k];
    console.log('  ' + (c.pass === c.total ? 'ok  ' : 'FAIL') + ' ' + k + ': ' + c.pass + '/' + c.total);
  });
  if (failures.length) {
    console.log('\nfailures:');
    failures.forEach(function (f) {
      console.log('  ' + f.id + ' [' + f.kind + '/' + f.cat + '] got ' + f.verdict + ' (' + f.score + '), expected ' + f.expected);
      console.log('      ' + f.text);
    });
  }
}
process.exitCode = failures.length ? 1 : 0;

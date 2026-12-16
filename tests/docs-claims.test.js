'use strict';
// The READMEs are the claim sheet. A claim that T6 or T7 made untrue is worse than no claim at all,
// because it is the sentence a reviewer trusts instead of reading the code. This test is the lock on
// that: the false phrases are listed, and any of them coming back fails the suite.
//
// It reads both READMEs, English and Arabic, because both are published and a false claim in one is
// a false claim.
const a = require('./assert');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const FILES = ['README.md', 'README.ar.md'];

function read(file) {
  return fs.readFileSync(path.join(ROOT, file), 'utf8');
}

// Each of these was true of an earlier version and is not true now. The comment says what is true
// instead, so the next person can fix the sentence rather than delete the test.
const FORBIDDEN = [
  {
    phrase: 'one in-process object',
    why: 'the gate is an object in one process, but the counters are rebuilt from the chain and a grant is spent under a lock that works across processes'
  },
  {
    phrase: 'The gate and the signing key live in one process.',
    why: 'the gate is per process, the grants file and the ledger are locked across processes, and the key is per process'
  },
  {
    phrase: 'idempotency store is in memory',
    why: 'the idempotency keys are rebuilt from the ledger at startup, not kept in memory'
  },
  {
    phrase: 'مخزن منع التكرار كلهم عملية واحدة في الذاكرة',
    why: 'same claim, Arabic: the counters are rebuilt from the chain, the grant spend is locked across processes'
  },
  {
    phrase: 'البوابة ومفتاح التوقيع في عملية واحدة',
    why: 'same claim, Arabic: the gate is per process and the files are locked across processes'
  },
  {
    // The seam made these false. Each is listed with what is true instead, so the next person fixes
    // the sentence rather than deleting the test.
    phrase: 'kernel-key.pem',
    why: 'the kernel key is generated inside the authority process and never written to disk; only the public half is persisted (docs/isolation-design.md 4b)'
  },
  {
    phrase: 'The gate is an object inside one process',
    why: 'the gate is the authority process: the agent holds no key, cannot sign, and there is one authority per workspace'
  },
  {
    phrase: 'still in memory, in each process that runs the kernel',
    why: 'only the authority process holds the key, in memory; the agent process holds none'
  },
  {
    phrase: 'an owner-only private file',
    why: 'there is no private key file at all now'
  },
  {
    phrase: 'the kernel key kept in the workspace',
    why: 'the key is not kept in the workspace; agent/keys-store.js is the old on-disk keystore and nothing in the node build uses it'
  },
  {
    phrase: 'البوابة كائن جوه عملية واحدة',
    why: 'same claim, Arabic: the gate is the authority process, and the agent process holds no key'
  },
  {
    phrase: 'مفتاح التوقيع نفسه لسه في الذاكرة، في كل عملية بتشغّل النواة',
    why: 'same claim, Arabic: only the authority process holds the key, in memory'
  },
  {
    phrase: 'والمفتاح بقى بيعيش في مساحة العمل',
    why: 'same claim, Arabic: the key is generated in the authority and never written to disk'
  },
  {
    phrase: 'وملف خاص لصاحبه',
    why: 'same claim, Arabic: there is no private key file at all now'
  },
  {
    phrase: 'البوابة والمفتاح كائن واحد جوه العملية',
    why: 'same claim, Arabic: the gate is the authority process and the key lives in it, not in every process'
  },
  {
    phrase: 'still take the authority object',
    why: 'every method that records a human decision takes a signed statement now; none takes the object'
  },
  {
    phrase: 'the other mutating methods (grants, revocation, agent state)',
    why: 'same claim, in the review packet: grants, revocation and agent state take a signed statement too'
  }
];

// The claim defect the review found: "human only" was presented as an enforced invariant. These
// phrases are what the code can actually say, in the places that used to overclaim.
const REQUIRED_SOURCES = [
  {
    file: 'src/kernel.js',
    phrases: [
      'forgery by claim',
      'code executing inside this program',
      'docs/isolation-design.md',
      'one statement shape serves all of them'
    ]
  },
  {
    file: 'README.md',
    phrases: [
      'A human decision is a signature, and the signature is only as good as the machine.',
      'docs/isolation-design.md',
      'a method does not take either form'
    ]
  },
  {
    file: 'docs/review-packet.md',
    phrases: [
      'A human decision is a signature now, and the signature is only as good as the machine.',
      'docs/isolation-design.md',
      'reachable by `require()` from any module in the same Node process',
      'no method takes either form'
    ]
  }
];

const REQUIRED = [
  {
    file: 'README.md',
    phrases: [
      'What tamper-evident means, exactly',
      'What it does not detect',
      'sits beside the chain',
      'What is not covered, in one place',
      'A tail deletion between the last checkpoint and now',
      'A full chain rebuild when no checkpoint or anchor is pinned outside the store',
      'Two tabs on the same browser storage',
      'single-context',
      'A revocation lost against a concurrent grant creation',
      'A hostile writer who can write the workspace'
    ]
  },
  {
    file: 'README.ar.md',
    phrases: [
      'معنى «مقاوم للعبث» بالضبط',
      'اللي ما بيكشفهوش',
      'جانب السلسلة',
      'اللي مش مغطى، في مكان واحد',
      'حذف من آخر السلسلة',
      'إعادة بناء السلسلة كلها',
      'تابتين على نفس تخزين المتصفح',
      'single-context',
      'إلغاء تفويض بيضيع',
      'كاتب عدائي'
    ]
  }
];

function checkRequiredSources() {
  for (const source of REQUIRED_SOURCES) {
    const text = fs.readFileSync(path.join(ROOT, source.file), 'utf8');
    for (const phrase of source.phrases) {
      a.ok(text.includes(phrase), source.file + ' still says what it can do: missing "' + phrase + '"');
    }
  }
}

module.exports = [
  {
    name: 'DOCS - no README still claims a store or a boundary that no longer exists',
    fn: async () => {
      const hits = [];
      for (const file of FILES) {
        const text = read(file);
        for (const entry of FORBIDDEN) {
          if (text.includes(entry.phrase)) hits.push(file + ': "' + entry.phrase + '" - ' + entry.why);
        }
      }
      a.equal(hits, [], 'a claim that is no longer true is back in a README: ' + JSON.stringify(hits, null, 2));
    }
  },
  {
    name: 'DOCS - both READMEs say what tamper-evident detects and what it does not',
    fn: async () => {
      for (const group of REQUIRED) {
        const text = read(group.file);
        for (const phrase of group.phrases) {
          a.ok(text.includes(phrase), group.file + ' is missing "' + phrase + '"');
        }
      }
    }
  },
  {
    name: 'DOCS - the uncovered list names the checkpoint beside the chain, not only its existence',
    fn: async () => {
      const english = read('README.md');
      const arabic = read('README.ar.md');
      // The sentence that matters most, because it is the one a reader would otherwise have to infer:
      // a checkpoint stored next to the chain can be rewritten by whoever rebuilds the chain.
      a.ok(/whoever can rebuild the chain can rewrite the checkpoint/i.test(english),
        'the English README does not say that a rebuilt chain can rewrite its own checkpoint');
      a.ok(/يقدر يعيد كتابة الـ checkpoint/i.test(arabic),
        'the Arabic README does not say that a rebuilt chain can rewrite its own checkpoint');
    }
  },
  {
    // Finding 5 of the outside review: "human only" was presented as an enforced invariant. The
    // check is on an object the caller builds, and every place that said otherwise now says this.
    name: 'DOCS - the authority claim says it is a check on an object, not on a person',
    fn: async () => {
      checkRequiredSources();
    }
  },
  {
    // A count in a README is a claim like any other, and it rots silently the moment a test is
    // added. This counts the tests the runner would actually run, from the runner's own file list,
    // and fails if either README quotes a different number.
    name: 'DOCS - the test count a README quotes is the number of tests that run',
    fn: async () => {
      const runner = fs.readFileSync(path.join(__dirname, 'run.js'), 'utf8');
      const listed = /const FILES = \[([\s\S]*?)\];/.exec(runner);
      a.ok(listed, 'the runner lists its files');
      const names = listed[1].match(/'[^']+\.test\.js'/g) || [];
      a.ok(names.length > 20, 'the runner lists the suite: ' + names.length);
      let count = 0;
      for (const quoted of names) {
        const file = quoted.replace(/'/g, '');
        const tests = require(path.join(__dirname, file));
        a.ok(Array.isArray(tests), file + ' exports its tests');
        count += tests.length;
      }
      const english = /node tests\/run\.js\s+#\s*(\d+) passed/.exec(read('README.md'));
      a.ok(english, 'the English README quotes the suite line');
      a.equal(Number(english[1]), count, 'the English README quotes the number of tests that run (' + count + ')');
      const arabic = /node tests\/run\.js\s+#\s*(\d+) ناجح/.exec(read('README.ar.md'));
      a.ok(arabic, 'the Arabic README quotes the suite line');
      a.equal(Number(arabic[1]), count, 'the Arabic README quotes the number of tests that run (' + count + ')');
    }
  }
];

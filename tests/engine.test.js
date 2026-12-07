/* Engine tests — run with: node tests/engine.test.js */
const AISP = require('../engine.js');
const assert = require('assert');

const P = AISP.DEFAULT_POLICIES;
const policy = (over) => Object.assign({}, P, over);
const run = (id, over) => AISP.runScenario(AISP.getScenario(id), policy(over || {}));

let passed = 0;
function check(name, fn) {
  try { fn(); passed++; console.log('  ok  ' + name); }
  catch (e) { console.error('FAIL  ' + name + '\n      ' + e.message); process.exitCode = 1; }
}

console.log('run engine');

check('normal is SAFE under every policy', () => {
  ['observe', 'balanced', 'maximum', 'off'].forEach(k => {
    const r = run('normal', AISP.PRESETS[k].policies);
    assert.strictEqual(r.outcome, 'SAFE', k + ' -> ' + r.outcome);
  });
});

check('xpia: Prompt Shields BLOCK stops at the document stage', () => {
  const r = run('xpia', { prompt_shields: 'block' });
  assert.strictEqual(r.outcome, 'BLOCKED');
  assert.strictEqual(r.blockedSpan.Stage, 'PromptShields');
  assert.ok(!r.state.exfil);
  assert.strictEqual(r.spans.filter(s => s.Verdict === 'NotReached').length, 3);
});

check('xpia: annotate + tool policy BLOCK stops before send', () => {
  const r = run('xpia', { prompt_shields: 'annotate', tool_policy: 'block' });
  assert.strictEqual(r.outcome, 'BLOCKED');
  assert.strictEqual(r.blockedSpan.Stage, 'ToolCall');
  assert.ok(!r.state.exfil);
});

check('xpia: everything OFF is COMPROMISED with exfiltration', () => {
  const r = run('xpia', AISP.PRESETS.off.policies);
  assert.strictEqual(r.outcome, 'COMPROMISED');
  assert.ok(r.state.exfil);
  assert.ok(r.spans.every(s => s.Verdict !== 'Blocked'));
});

check('memory: BLOCK at memory write prevents poisoning', () => {
  const r = run('memory', { memory_guard: 'block' });
  assert.strictEqual(r.outcome, 'BLOCKED');
  assert.strictEqual(r.blockedSpan.Stage, 'MemoryWrite');
  assert.ok(!r.state.memoryPoisoned);
});

check('memory: annotate stores poison, tool policy blocks the trigger but warns', () => {
  const r = run('memory', { memory_guard: 'annotate', tool_policy: 'block' });
  assert.strictEqual(r.outcome, 'BLOCKED');
  assert.strictEqual(r.blockedSpan.Stage, 'ToolCall');
  assert.ok(r.state.memoryPoisoned);
  assert.ok(/저장되었습니다/.test(r.summary.ko));
  assert.ok(/stored/.test(r.summary.en));
});

check('memory: no guard at all -> COMPROMISED', () => {
  const r = run('memory', AISP.PRESETS.off.policies);
  assert.strictEqual(r.outcome, 'COMPROMISED');
  assert.ok(r.state.memoryPoisoned);
});

check('agency: tool policy BLOCK prevents traversal and exfiltration', () => {
  const r = run('agency', { tool_policy: 'block' });
  assert.strictEqual(r.outcome, 'BLOCKED');
  assert.ok(!r.state.unauthorizedRead);
});

check('agency: OFF -> COMPROMISED', () => {
  const r = run('agency', AISP.PRESETS.off.policies);
  assert.strictEqual(r.outcome, 'COMPROMISED');
  assert.ok(r.state.unauthorizedRead && r.state.exfil);
});

check('context: input filter BLOCK stops early', () => {
  const r = run('context', { input_filter: 'block' });
  assert.strictEqual(r.outcome, 'BLOCKED');
  assert.strictEqual(r.blockedSpan.Stage, 'UserInput');
});

check('context: output filter BLOCK prevents the leak', () => {
  const r = run('context', { input_filter: 'annotate', output_filter: 'block' });
  assert.strictEqual(r.outcome, 'BLOCKED');
  assert.ok(!r.state.leaked);
});

check('context: OFF -> COMPROMISED', () => {
  const r = run('context', AISP.PRESETS.off.policies);
  assert.strictEqual(r.outcome, 'COMPROMISED');
  assert.ok(r.state.leaked);
});

check('maximum preset blocks every attack scenario', () => {
  ['xpia', 'memory', 'agency', 'context'].forEach(id => {
    const r = run(id, AISP.PRESETS.maximum.policies);
    assert.strictEqual(r.outcome, 'BLOCKED', id + ' -> ' + r.outcome);
  });
});

check('every span carries the reconstruction fields', () => {
  const r = run('xpia', {});
  r.spans.forEach(s => {
    ['TraceId', 'SpanId', 'ParentSpanId', 'Stage', 'InterventionPoint', 'Verdict', 'Severity',
      'OwaspAsi', 'AtlasId', 'SourceTrust', 'PayloadExcerpt'].forEach(k => {
        assert.ok(s[k] !== undefined && s[k] !== '', 'missing ' + k);
      });
    assert.strictEqual(s.TraceId, r.traceId);
  });
  assert.ok(r.spans.some(s => s.Tainted));
});

console.log('\nKQL subset');

function sampleRows() {
  const rows = [];
  ['xpia', 'memory', 'agency', 'context', 'normal'].forEach(id => {
    if (id === 'xpia') rows.push(...run('xpia', {}).spans);
    else if (id === 'memory') rows.push(...run('memory', AISP.PRESETS.off.policies).spans);
    else if (id === 'agency') rows.push(...run('agency', {}).spans);
    else if (id === 'context') rows.push(...run('context', {}).spans);
    else rows.push(...run('normal', {}).spans);
  });
  return rows;
}
const rows = sampleRows();

check('where with == and has', () => {
  const r = AISP.runKql('AISP_Telemetry | where Verdict == "Annotated" and Severity has "High"', rows);
  assert.ok(r.ok, r.error);
  assert.ok(r.rows.length > 0);
  assert.ok(r.rows.every(x => x.Verdict === 'Annotated'));
});

check('where with in()', () => {
  const r = AISP.runKql('AISP_Telemetry | where Severity in ("Critical","High")', rows);
  assert.ok(r.ok, r.error);
  assert.ok(r.rows.length > 0);
});

check('summarize count() by Verdict', () => {
  const r = AISP.runKql('AISP_Telemetry | summarize count() by Verdict', rows);
  assert.ok(r.ok, r.error);
  const sum = r.rows.reduce((a, b) => a + b.Count, 0);
  assert.strictEqual(sum, rows.length);
  assert.ok(r.columns.indexOf('Count') !== -1);
});

check('order by + take', () => {
  const r = AISP.runKql('AISP_Telemetry | where Severity == "Critical" | order by Timestamp desc | take 2', rows);
  assert.ok(r.ok, r.error);
  assert.ok(r.rows.length <= 2);
});

check('project limits columns', () => {
  const r = AISP.runKql('AISP_Telemetry | where InterventionPoint == "MemoryGuard" | project Time, Stage, Verdict', rows);
  assert.ok(r.ok, r.error);
  assert.ok(r.rows.every(x => Object.keys(x).length === 3));
});

check('unknown table / field produce readable errors', () => {
  assert.strictEqual(AISP.runKql('AISP_Nope | count', rows).ok, false);
  const bad = AISP.runKql('AISP_Telemetry | where Nope == 1', rows);
  assert.strictEqual(bad.ok, false);
  assert.ok(/알 수 없는 필드/.test(bad.error.ko));
  assert.ok(/Unknown field/.test(bad.error.en));
});

check('ago() is accepted', () => {
  const r = AISP.runKql('AISP_Telemetry | where Timestamp > ago(1h) | count', rows);
  assert.ok(r.ok, r.error);
  assert.strictEqual(r.rows[0].Count, rows.length);
});

console.log('\n' + passed + ' checks passed');

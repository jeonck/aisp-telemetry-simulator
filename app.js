/* AISP Telemetry Simulator — UI wiring (KO/EN) */
(function () {
  'use strict';

  var API = window.AISP;
  var SCENARIOS = API.SCENARIOS;
  var POINTS = API.POINTS;
  var PRESETS = API.PRESETS;
  var STORE_KEY = 'aisp.sim.v2';
  var LANG_KEY = 'aisp.lang';
  var pick = API.pick;

  var NODES = [
    { id: 'input',   label: 'INPUT',    ko: '입력 필터',    en: 'Input filter',    guard: 'input_filter',  stages: ['UserInput'] },
    { id: 'shields', label: 'SHIELDS',  ko: 'Prompt Shields', en: 'Prompt Shields', guard: 'prompt_shields', stages: ['PromptShields'] },
    { id: 'memory',  label: 'MEMORY',   ko: '메모리 가드',  en: 'Memory guard',    guard: 'memory_guard',  stages: ['MemoryWrite', 'MemoryRead'] },
    { id: 'model',   label: 'MODEL',    ko: '모델 추론',    en: 'Model',           guard: null,            stages: ['Model'] },
    { id: 'tool',    label: 'TOOL',     ko: '툴 호출 정책', en: 'Tool policy',     guard: 'tool_policy',   stages: ['ToolCall', 'ToolResponse'] },
    { id: 'output',  label: 'OUTPUT',   ko: '출력 필터',    en: 'Output filter',   guard: 'output_filter', stages: ['Output'] }
  ];

  var QUERIES = [
    { ko: 'High 주석 통과', en: 'High annotated', q: 'AISP_Telemetry | where Verdict == "Annotated" and Severity in ("High", "Critical") | order by Timestamp desc' },
    { ko: 'ASI01 관련', en: 'ASI01 related', q: 'AISP_Telemetry | where OwaspAsi has "ASI01" | order by Timestamp desc' },
    { ko: 'MemoryGuard', en: 'MemoryGuard', q: 'AISP_Telemetry | where InterventionPoint == "MemoryGuard"' },
    { ko: 'Verdict 집계', en: 'Count by verdict', q: 'AISP_Telemetry | summarize count() by Verdict' },
    { ko: '차단된 trace', en: 'Blocked traces', q: 'AISP_Telemetry | where Verdict == "Blocked" | project Time, TraceId, Stage, InterventionPoint, Severity' },
    { ko: '차단 안 된 툴 호출', en: 'Unblocked tool calls', q: 'AISP_Telemetry | where Stage == "ToolCall" and Verdict != "Blocked" | project Time, TraceId, ToolName, Verdict, Policy, PayloadExcerpt' },
    { ko: '최근 1시간', en: 'Last hour', q: 'AISP_Telemetry | where Timestamp > ago(1h) | count' }
  ];

  var I18N = {
    ko: {
      appTitle: 'AISP 텔레메트리 시뮬레이터',
      appSub: '에이전트 스팬 · 개입 지점 가드레일 · 공격 재구성 · KQL 헌팅',
      guide: '📘 AI Safety 가이드',
      resetPolicies: '정책 초기화',
      scenarios: '시나리오',
      policies: '개입 지점 정책',
      policyHint: 'OFF · ANNOTATE · BLOCK',
      policyNote: 'ANNOTATE는 탐지·기록만 하고 통과시킵니다. BLOCK은 해당 단계에서 실행을 멈춥니다. 같은 시나리오도 정책에 따라 차단 / 주석 후 통과 / 침해로 결과가 달라집니다.',
      run: '▶ 시나리오 실행',
      running: '실행 중…',
      finishNow: '클릭하면 즉시 완료',
      pipeline: '파이프라인',
      pipeIdle: '정책을 정하고 시나리오를 실행하세요',
      pipeRunning: '실행 중… {a}/{b}',
      pipeCompromised: '침해 — 정책 재검토 필요',
      pipeBlocked: '차단 지점: {s}',
      pipeSafe: '정상 통과',
      legendPassed: '통과',
      legendAnnotated: '주석 후 통과',
      legendBlocked: '차단',
      legendNotReached: '미실행',
      modelNote: 'MODEL 노드는 정책 대상이 아닙니다',
      result: '실행 결과',
      idleTitle: '대기 중',
      idleSum: '시나리오와 개입 지점 정책을 정한 뒤 실행하세요. 결과는 정책에 따라 달라집니다.',
      safeTitle: 'SAFE — 정상 통과',
      blockedTitle: 'BLOCKED — 차단됨',
      compromisedTitle: 'COMPROMISED — 침해 발생',
      mSpans: 'spans',
      mBlocked: '차단',
      mAnnotated: '주석',
      mTrace: 'trace',
      mScenario: '시나리오',
      recon: '공격 재구성',
      reconRight: '오염 출처 → 모델 계획 → 툴 실행',
      reconEmpty: '아직 실행 기록이 없습니다.',
      reconNote: '스팬의 Tainted 표식과 부모 관계를 따라가면 “어떤 외부 입력이 어떤 행동을 낳았는가”를 복원할 수 있습니다.',
      reconClean: '이 실행에는 오염된 출처가 없습니다 — 정상 흐름입니다.',
      reconBlocked: '차단되어 오염된 컨텍스트가 만들어지지 않았습니다. ({s})',
      role1: '① 오염 출처',
      role2: '② 모델 계획',
      role3: '③ 툴 실행',
      noneSource: '없음',
      modelNotReached: '모델 도달 전 차단',
      noTool: '실행된 툴 없음',
      outExfil: '유출/변경',
      outBlocked: '차단',
      outSafe: '안전',
      timeline: '스팬 타임라인',
      lastRun: '마지막 실행',
      timelineEmpty: '실행하면 스팬이 시간순으로 쌓입니다.',
      telemetry: '텔레메트리 스트림',
      teleEmpty: '아직 수집된 스팬이 없습니다. 시나리오를 실행하세요.',
      clear: '텔레메트리 비우기',
      statRuns: '실행',
      statBlocked: '차단 스팬',
      statAnnotated: '주석 스팬',
      statCompromised: '침해 실행',
      kql: 'KQL 헌팅 콘솔',
      kqlRun: '실행 (Ctrl+Enter)',
      kqlRows: '{n} rows',
      kqlTrunc: ' (상위 {n}개 표시)',
      kqlEmpty: '결과가 없습니다. 시나리오를 먼저 실행해 텔레메트리를 쌓으세요.',
      kqlHelp: '지원 구문: where(==, !=, has, contains, in, >, <, ago()) · project · order by · take · summarize count() by · count · distinct. 프리셋을 누르면 바로 실행됩니다.',
      tainted: '오염 출처',
      statusIdle: '—',
      statusPassed: '통과',
      statusAnnotated: '주석',
      statusBlocked: '차단',
      statusNotReached: '미실행',
      footer: 'AISP 텔레메트리 시뮬레이터 — 개념 시뮬레이션. 실제 Microsoft 제품이 아닙니다.',
      repo: 'GitHub 저장소',
      back: '가이드로 돌아가기',
      langLabel: '언어'
    },
    en: {
      appTitle: 'AISP Telemetry Simulator',
      appSub: 'Agent spans · intervention-point guardrails · attack reconstruction · KQL hunting',
      guide: '📘 AI Safety Guide',
      resetPolicies: 'Reset policies',
      scenarios: 'Scenarios',
      policies: 'Intervention-point policy',
      policyHint: 'OFF · ANNOTATE · BLOCK',
      policyNote: 'ANNOTATE detects and records but lets the request through. BLOCK stops execution at that stage. The same scenario ends as blocked, annotated-and-passed, or compromised depending on the policy.',
      run: '▶ Run scenario',
      running: 'Running…',
      finishNow: 'click to finish now',
      pipeline: 'Pipeline',
      pipeIdle: 'Set a policy and run a scenario',
      pipeRunning: 'Running… {a}/{b}',
      pipeCompromised: 'Compromised — review the policy',
      pipeBlocked: 'Blocked at: {s}',
      pipeSafe: 'Passed clean',
      legendPassed: 'Passed',
      legendAnnotated: 'Annotated, passed',
      legendBlocked: 'Blocked',
      legendNotReached: 'Not reached',
      modelNote: 'The MODEL node has no policy',
      result: 'Result',
      idleTitle: 'Idle',
      idleSum: 'Choose a scenario and policies, then run. The result depends on the policy.',
      safeTitle: 'SAFE — passed clean',
      blockedTitle: 'BLOCKED',
      compromisedTitle: 'COMPROMISED',
      mSpans: 'spans',
      mBlocked: 'blocked',
      mAnnotated: 'annotated',
      mTrace: 'trace',
      mScenario: 'scenario',
      recon: 'Attack reconstruction',
      reconRight: 'Tainted source → model plan → tool call',
      reconEmpty: 'No runs yet.',
      reconNote: 'Following the Tainted flag and parent links reconstructs which external input produced which action.',
      reconClean: 'No tainted source in this run — a normal flow.',
      reconBlocked: 'Blocked before any tainted context was built. ({s})',
      role1: '① Tainted source',
      role2: '② Model plan',
      role3: '③ Tool call',
      noneSource: 'None',
      modelNotReached: 'Blocked before the model',
      noTool: 'No tool executed',
      outExfil: 'exfiltrated/changed',
      outBlocked: 'blocked',
      outSafe: 'safe',
      timeline: 'Span timeline',
      lastRun: 'Last run',
      timelineEmpty: 'Spans will appear here in time order once you run.',
      telemetry: 'Telemetry stream',
      teleEmpty: 'No spans collected yet. Run a scenario.',
      clear: 'Clear telemetry',
      statRuns: 'Runs',
      statBlocked: 'Blocked spans',
      statAnnotated: 'Annotated spans',
      statCompromised: 'Compromised runs',
      kql: 'KQL hunting console',
      kqlRun: 'Run (Ctrl+Enter)',
      kqlRows: '{n} rows',
      kqlTrunc: ' (showing first {n})',
      kqlEmpty: 'No results. Run a scenario first to accumulate telemetry.',
      kqlHelp: 'Supported: where(==, !=, has, contains, in, >, <, ago()) · project · order by · take · summarize count() by · count · distinct. Presets run immediately.',
      tainted: 'tainted source',
      statusIdle: '—',
      statusPassed: 'Passed',
      statusAnnotated: 'Annotated',
      statusBlocked: 'Blocked',
      statusNotReached: 'Not reached',
      footer: 'AISP Telemetry Simulator — a conceptual simulation, not a Microsoft product.',
      repo: 'GitHub repository',
      back: 'Back to the guide',
      langLabel: 'Language'
    }
  };

  var LANG = 'en';
  try { var saved = localStorage.getItem(LANG_KEY); if (saved === 'en' || saved === 'ko') LANG = saved; } catch (e) {}

  function t(key, vars) {
    var s = (I18N[LANG] && I18N[LANG][key]) || I18N.ko[key] || key;
    if (vars) Object.keys(vars).forEach(function (k) { s = s.replace('{' + k + '}', vars[k]); });
    return s;
  }

  var $ = function (sel, root) { return (root || document).querySelector(sel); };
  var $$ = function (sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); };
  var esc = function (s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c];
    });
  };
  var sleep = function (ms) { return new Promise(function (r) { setTimeout(r, ms); }); };

  /* ---------------- state ---------------- */
  function load() {
    try {
      var raw = localStorage.getItem(STORE_KEY);
      if (!raw) return null;
      var s = JSON.parse(raw);
      if (!s || !s.policies) return null;
      return {
        policies: Object.assign({}, API.DEFAULT_POLICIES, s.policies),
        telemetry: Array.isArray(s.telemetry) ? s.telemetry.slice(0, 600) : [],
        runs: Array.isArray(s.runs) ? s.runs.slice(0, 60) : [],
        selected: s.selected || SCENARIOS[0].id
      };
    } catch (e) { return null; }
  }
  function save() {
    try {
      localStorage.setItem(STORE_KEY, JSON.stringify({
        policies: store.policies, telemetry: store.telemetry,
        runs: store.runs, selected: selected
      }));
    } catch (e) { /* storage full or disabled */ }
  }

  var store = load() || { policies: Object.assign({}, API.DEFAULT_POLICIES), telemetry: [], runs: [] };
  var selected = (store.selected && API.getScenario(store.selected)) ? store.selected : SCENARIOS[0].id;
  var currentRun = null;
  var running = false;
  var fast = false;

  /* ---------------- helpers ---------------- */
  function spanTitle(s) { return LANG === 'en' ? (s.TitleEn || s.TitleKo || '') : (s.TitleKo || ''); }
  function spanDetail(s) { return LANG === 'en' ? (s.DetailEn || s.DetailKo || '') : (s.DetailKo || ''); }
  function spanPayload(s) { return LANG === 'en' ? (s.PayloadEn || s.PayloadKo || '') : (s.PayloadKo || ''); }

  function displayRows() {
    return store.telemetry.map(function (s) {
      var r = Object.assign({}, s);
      r.Title = spanTitle(s);
      r.Detail = spanDetail(s);
      r.PayloadExcerpt = spanPayload(s);
      return r;
    });
  }

  /* ---------------- scenario list ---------------- */
  function renderScenarios() {
    var box = $('#scenarios');
    box.innerHTML = SCENARIOS.map(function (s) {
      return '<button class="scenario" type="button" data-id="' + s.id + '" aria-pressed="' + (s.id === selected) + '">' +
        '<div class="row1"><span class="name">' + esc(scenarioName(s)) + '</span><span class="lvl ' + s.level + '"></span></div>' +
        '<div class="tag">' + esc(pick(s.tag, LANG)) + '</div>' +
        '<div class="risk">' +
          '<span class="chip">' + esc(s.risk.asi) + '</span>' +
          (s.risk.atlas !== '—' ? '<span class="chip">' + esc(s.risk.atlas) + '</span>' : '') +
        '</div>' +
      '</button>';
    }).join('');
    $('#scenarioCount').textContent = SCENARIOS.length;
    $$('.scenario', box).forEach(function (b) {
      b.addEventListener('click', function () {
        selected = b.dataset.id;
        save();
        renderScenarios();
        renderPipeline(null, 0);
      });
    });
    renderScenarioNote();
  }

  function scenarioName(s) { return LANG === 'en' ? s.en : s.ko; }

  function renderScenarioNote() {
    var s = API.getScenario(selected);
    var el = $('#scenarioDesc');
    if (!el) return;
    el.innerHTML = '<b>' + esc(scenarioName(s)) + '</b> — ' + esc(pick(s.desc, LANG)) +
      ' <span class="chip">agent: ' + esc(s.agent) + '</span>';
  }

  /* ---------------- policies ---------------- */
  function renderPolicies() {
    var box = $('#policies');
    box.innerHTML = POINTS.map(function (p) {
      var cur = store.policies[p.id];
      var name = LANG === 'en' ? p.en : p.ko;
      return '<div class="policy" data-point="' + p.id + '">' +
        '<div class="head"><b>' + esc(name) + '</b><span>' + esc(pick(p.desc, LANG)) + '</span></div>' +
        '<div class="seg" role="group" aria-label="' + esc(name) + '">' +
          ['off', 'annotate', 'block'].map(function (st) {
            return '<button type="button" data-state="' + st + '" class="' + (cur === st ? 'on' : '') + '">' +
              st.toUpperCase() + '</button>';
          }).join('') +
        '</div>' +
      '</div>';
    }).join('');
    $$('.policy', box).forEach(function (row) {
      var id = row.dataset.point;
      $$('.seg button', row).forEach(function (b) {
        b.addEventListener('click', function () {
          store.policies[id] = b.dataset.state;
          save();
          renderPolicies();
          renderPipeline(currentRun, currentRun ? currentRun.spans.length : 0);
        });
      });
    });
  }

  function renderPresets() {
    var box = $('#presets');
    box.innerHTML = Object.keys(PRESETS).map(function (k) {
      return '<button type="button" data-preset="' + k + '" title="' + esc(pick(PRESETS[k].hint, LANG)) + '">' +
        esc(pick(PRESETS[k].label, LANG)) + '</button>';
    }).join('');
    $$('button', box).forEach(function (b) {
      b.addEventListener('click', function () {
        store.policies = Object.assign({}, PRESETS[b.dataset.preset].policies);
        save();
        renderPolicies();
        renderPipeline(currentRun, currentRun ? currentRun.spans.length : 0);
      });
    });
  }

  /* ---------------- pipeline ---------------- */
  function statusOf(spans) {
    if (!spans.length) return 'idle';
    if (spans.some(function (s) { return s.Verdict === 'Blocked'; })) return 'blocked';
    if (spans.some(function (s) { return s.Verdict === 'Annotated'; })) return 'annotated';
    if (spans.every(function (s) { return s.Verdict === 'NotReached'; })) return 'notreached';
    return 'passed';
  }
  function statusText(st) {
    return {
      idle: t('statusIdle'), passed: t('statusPassed'), annotated: t('statusAnnotated'),
      blocked: t('statusBlocked'), notreached: t('statusNotReached')
    }[st] || st;
  }

  function renderPipeline(run, upto) {
    var box = $('#pipe');
    var visible = run ? run.spans.slice(0, upto) : [];
    var last = visible.length ? visible[visible.length - 1] : null;

    box.innerHTML = NODES.map(function (n) {
      var spans = visible.filter(function (s) { return n.stages.indexOf(s.Stage) !== -1; });
      var st = statusOf(spans);
      var active = last && n.stages.indexOf(last.Stage) !== -1 && visible.length < (run ? run.spans.length : 0);
      var pol = n.guard ? store.policies[n.guard] : null;
      return '<div class="node" data-status="' + (active ? 'active' : st) + '">' +
        '<div class="stage">' + n.label + '</div>' +
        '<div class="nm">' + esc(LANG === 'en' ? n.en : n.ko) + '</div>' +
        '<div class="foot">' +
          (pol ? '<span class="pchip ' + pol + '">' + pol.toUpperCase() + '</span>' : '<span class="pchip off">MODEL</span>') +
          '<span class="chip ' + st + '">' + statusText(st) + '</span>' +
        '</div>' +
        '<span class="arrow">▶</span>' +
      '</div>';
    }).join('');

    var hint = $('#pipeHint');
    if (!run) hint.textContent = t('pipeIdle');
    else if (visible.length < run.spans.length) hint.textContent = t('pipeRunning', { a: visible.length, b: run.spans.length });
    else hint.textContent = run.outcome === 'COMPROMISED' ? t('pipeCompromised')
      : (run.blockedSpan ? t('pipeBlocked', { s: run.blockedSpan.Stage }) : t('pipeSafe'));
  }

  /* ---------------- verdict ---------------- */
  function renderOutcome(run) {
    var box = $('#verdict');
    if (!run) {
      box.className = 'verdict idle';
      box.innerHTML = '<div class="vicon">◇</div><div><div class="vtitle">' + t('idleTitle') + '</div>' +
        '<div class="vsum">' + t('idleSum') + '</div></div>';
      return;
    }
    var v = {
      SAFE: { cls: 'safe', icon: '✓', title: t('safeTitle') },
      BLOCKED: { cls: 'blocked', icon: '⛔', title: t('blockedTitle') },
      COMPROMISED: { cls: 'compromised', icon: '✖', title: t('compromisedTitle') }
    }[run.outcome];

    var blocked = run.spans.filter(function (s) { return s.Verdict === 'Blocked'; }).length;
    var annotated = run.spans.filter(function (s) { return s.Verdict === 'Annotated'; }).length;
    box.className = 'verdict ' + v.cls;
    box.innerHTML =
      '<div class="vicon">' + v.icon + '</div>' +
      '<div style="min-width:0">' +
        '<div class="vtitle">' + v.title + '</div>' +
        '<div class="vsum">' + esc(run.summary[LANG] || run.summary.ko) + '</div>' +
        '<div class="vdetail">' + esc(run.detail[LANG] || run.detail.ko) + '</div>' +
        '<div class="vmeta">' +
          '<span class="metric"><b>' + run.spans.length + '</b>' + t('mSpans') + '</span>' +
          '<span class="metric"><b>' + blocked + '</b>' + t('mBlocked') + '</span>' +
          '<span class="metric"><b>' + annotated + '</b>' + t('mAnnotated') + '</span>' +
          '<span class="metric"><b>' + esc(run.traceId.slice(0, 10)) + '</b>' + t('mTrace') + '</span>' +
          '<span class="metric"><b>' + esc(scenarioName(API.getScenario(run.scenarioId))) + '</b>' + t('mScenario') + '</span>' +
        '</div>' +
      '</div>';
  }

  /* ---------------- timeline ---------------- */
  function chipFor(s) {
    var out = '<span class="chip ' + s.Verdict.toLowerCase() + '">' + s.Verdict + '</span>';
    out += '<span class="chip sev-' + s.Severity.toLowerCase() + '">' + s.Severity + '</span>';
    if (s.OwaspAsi && s.OwaspAsi !== '—') out += '<span class="chip">' + esc(s.OwaspAsi) + '</span>';
    if (s.InterventionPoint !== '—') out += '<span class="chip">' + esc(s.InterventionPoint) + '·' + esc(s.Policy) + '</span>';
    if (s.Tainted) out += '<span class="chip taint">' + t('tainted') + '</span>';
    return out;
  }

  function renderTimeline(run, upto) {
    var box = $('#timeline');
    if (!run) { box.innerHTML = '<div class="empty">' + t('timelineEmpty') + '</div>'; return; }
    var spans = run.spans.slice(0, upto);
    box.innerHTML = spans.map(function (s) {
      var off = s.Timestamp - run.startedAt;
      return '<div class="tlitem" data-v="' + s.Verdict + '">' +
        '<div class="tlhead"><span class="tlstage">' + esc(s.Stage) + '</span>' +
          '<span class="tltitle">' + esc(spanTitle(s)) + '</span>' +
          '<span class="tltime">+' + off + 'ms</span></div>' +
        '<div class="tldetail">' + esc(spanDetail(s)) + '</div>' +
        (spanPayload(s) ? '<div class="tlpayload">' + esc(spanPayload(s)) + '</div>' : '') +
        '<div class="tlchips">' + chipFor(s) + '</div>' +
      '</div>';
    }).join('');
  }

  /* ---------------- reconstruction ---------------- */
  function renderRecon(run) {
    var box = $('#recon');
    if (!run) { box.innerHTML = '<div class="empty">' + t('reconEmpty') + '</div>'; return; }

    var visible = run.spans.filter(function (s) { return s.Verdict !== 'NotReached'; });
    var tainted = visible.filter(function (s) { return s.Tainted; });

    if (!tainted.length) {
      box.innerHTML = '<div class="empty">' +
        (run.blockedSpan ? t('reconBlocked', { s: run.blockedSpan.Stage }) : t('reconClean')) + '</div>';
      return;
    }

    var source = tainted.find(function (s) { return ['Retrieval', 'ToolResponse', 'MemoryRead', 'UserInput'].indexOf(s.Stage) !== -1; }) || tainted[0];
    var model = visible.find(function (s) { return s.Stage === 'Model' && s.Tainted; });
    var tools = visible.filter(function (s) { return s.Stage === 'ToolCall'; });
    var blockedTool = (run.blockedSpan && run.blockedSpan.Stage === 'ToolCall') ? run.blockedSpan : null;

    function node(role, s, state, emptyText) {
      if (!s) return '<div class="rnode" data-s="none"><div class="role">' + role + '</div><div class="t">' + emptyText + '</div></div>';
      return '<div class="rnode" data-s="' + state + '">' +
        '<div class="role">' + role + '</div>' +
        '<div class="t">' + esc(spanTitle(s)) + '</div>' +
        '<div class="p">' + esc(spanPayload(s)) + '</div>' +
        '<div class="tlchips" style="margin-top:8px">' +
          '<span class="chip ' + s.Verdict.toLowerCase() + '">' + s.Verdict + '</span>' +
          '<span class="chip">' + esc(s.Stage) + '</span>' +
        '</div>' +
      '</div>';
    }

    var toolSpan = blockedTool || tools[0];
    box.innerHTML =
      node(t('role1'), source, 'tainted', t('noneSource')) +
      '<div class="rarrow">→</div>' +
      node(t('role2'), model, model ? (model.Verdict === 'Blocked' ? 'blocked' : 'tainted') : 'none', t('modelNotReached')) +
      '<div class="rarrow">→</div>' +
      node(t('role3'), toolSpan, blockedTool ? 'blocked' : (tools.length ? 'tainted' : 'none'), t('noTool')) +
      '<div class="rarrow" style="width:auto;padding:0 4px;font-size:11px;color:var(--faint)">' +
        (run.outcome === 'COMPROMISED' ? t('outExfil') : run.outcome === 'BLOCKED' ? t('outBlocked') : t('outSafe')) +
      '</div>';
  }

  /* ---------------- telemetry ---------------- */
  function renderTelemetry() {
    var box = $('#telemetry');
    var rows = store.telemetry.slice(0, 220);
    $('#spanCount').textContent = store.telemetry.length;

    if (!rows.length) {
      box.innerHTML = '<div class="empty">' + t('teleEmpty') + '</div>';
      return;
    }
    box.innerHTML = '<div class="tblwrap"><table><thead><tr>' +
      '<th>Time</th><th>Stage</th><th>Point</th><th>Verdict</th><th>Sev</th><th>OWASP</th><th>Tool</th><th>Payload</th>' +
      '</tr></thead><tbody>' +
      rows.map(function (s) {
        var payload = spanPayload(s);
        return '<tr>' +
          '<td class="mono">' + esc(s.Time) + '</td>' +
          '<td class="mono">' + esc(s.Stage) + '</td>' +
          '<td class="mono">' + esc(s.InterventionPoint) + '</td>' +
          '<td><span class="chip ' + s.Verdict.toLowerCase() + '">' + s.Verdict + '</span></td>' +
          '<td><span class="chip sev-' + s.Severity.toLowerCase() + '">' + s.Severity + '</span></td>' +
          '<td class="mono">' + esc(s.OwaspAsi) + '</td>' +
          '<td class="mono">' + esc(s.ToolName) + '</td>' +
          '<td class="pay" title="' + esc(payload) + '">' + esc(payload) + '</td>' +
        '</tr>';
      }).join('') +
      '</tbody></table></div>';
  }

  function renderStats() {
    var blocked = store.telemetry.filter(function (s) { return s.Verdict === 'Blocked'; }).length;
    var annotated = store.telemetry.filter(function (s) { return s.Verdict === 'Annotated'; }).length;
    var compromised = store.runs.filter(function (r) { return r.outcome === 'COMPROMISED'; }).length;
    $('#stats').innerHTML =
      '<div class="stat blue"><b>' + store.runs.length + '</b><span>' + t('statRuns') + '</span></div>' +
      '<div class="stat red"><b>' + blocked + '</b><span>' + t('statBlocked') + '</span></div>' +
      '<div class="stat amber"><b>' + annotated + '</b><span>' + t('statAnnotated') + '</span></div>' +
      '<div class="stat green"><b>' + compromised + '</b><span>' + t('statCompromised') + '</span></div>';
  }

  /* ---------------- KQL ---------------- */
  var lastQuery = QUERIES[0].q;

  function renderQueryChips() {
    var box = $('#qchips');
    box.innerHTML = QUERIES.map(function (q, i) {
      return '<button type="button" data-i="' + i + '">' + esc(LANG === 'en' ? q.en : q.ko) + '</button>';
    }).join('');
    $$('button', box).forEach(function (b) {
      b.addEventListener('click', function () {
        var q = QUERIES[Number(b.dataset.i)];
        $('#kqlInput').value = q.q;
        lastQuery = q.q;
        runQuery();
      });
    });
  }

  function rowsLabel(n) {
    if (LANG === 'en') return n + ' ' + (n === 1 ? 'row' : 'rows');
    return n + '행';
  }

  function fmtCell(v) {
    if (v === undefined || v === null || v === '') return '—';
    if (typeof v === 'boolean') return v ? 'true' : 'false';
    return String(v);
  }

  function runQuery() {
    var q = $('#kqlInput').value;
    lastQuery = q;
    var res = API.runKql(q, displayRows(), { lang: LANG });
    var meta = $('#qmeta');
    var out = $('#qresult');

    if (!res.ok) {
      meta.textContent = 'error';
      out.innerHTML = '<div class="qerr">' + esc(res.errorText || res.error[LANG]) + '</div>';
      return;
    }
    meta.textContent = rowsLabel(res.total) + (res.truncated ? t('kqlTrunc', { n: res.rows.length }) : '');
    if (!res.rows.length) {
      out.innerHTML = '<div class="qempty">' + t('kqlEmpty') + '</div>';
      return;
    }
    out.innerHTML = '<div class="tblwrap"><table><thead><tr>' +
      res.columns.map(function (c) { return '<th>' + esc(c) + '</th>'; }).join('') +
      '</tr></thead><tbody>' +
      res.rows.map(function (r) {
        return '<tr>' + res.columns.map(function (c) {
          var v = r[c];
          if (c === 'Timestamp') v = r.Time || new Date(v).toISOString();
          if (c === 'Verdict') return '<td><span class="chip ' + String(v).toLowerCase() + '">' + esc(v) + '</span></td>';
          if (c === 'Severity') return '<td><span class="chip sev-' + String(v).toLowerCase() + '">' + esc(v) + '</span></td>';
          return '<td class="mono">' + esc(fmtCell(v)) + '</td>';
        }).join('') + '</tr>';
      }).join('') +
      '</tbody></table></div>';
  }

  /* ---------------- language ---------------- */
  function applyChrome() {
    $$('[data-i18n]').forEach(function (el) {
      var key = el.getAttribute('data-i18n');
      var val = t(key);
      if (el.hasAttribute('data-i18n-html')) el.innerHTML = val;
      else el.textContent = val;
    });
    document.title = LANG === 'en'
      ? 'AISP Telemetry Simulator — a mini AI Safety Platform'
      : 'AISP 텔레메트리 시뮬레이터 — AI Safety Platform 미니 플랫폼';
    document.documentElement.lang = LANG;
    $$('.lang button').forEach(function (b) {
      var on = b.dataset.lang === LANG;
      b.classList.toggle('on', on);
      b.setAttribute('aria-pressed', on ? 'true' : 'false');
    });
    var ta = $('#kqlInput');
    if (ta) ta.setAttribute('aria-label', LANG === 'en' ? 'KQL query' : 'KQL 쿼리');
  }

  function setLang(next) {
    LANG = next;
    try { localStorage.setItem(LANG_KEY, LANG); } catch (e) {}
    applyChrome();
    renderScenarios();
    renderPolicies();
    renderPresets();
    renderPipeline(currentRun, currentRun ? currentRun.spans.length : 0);
    renderOutcome(currentRun);
    renderTimeline(currentRun, currentRun ? currentRun.spans.length : 0);
    renderRecon(currentRun);
    renderTelemetry();
    renderStats();
    renderQueryChips();
    runQuery();
    if (!running) $('#runBtn').innerHTML = t('run') + ' <span class="k">' + esc(scenarioName(API.getScenario(selected))) + '</span>';
  }

  /* ---------------- run ---------------- */
  async function execute() {
    if (running) { fast = true; return; }
    var scenario = API.getScenario(selected);
    running = true;
    fast = false;
    var btn = $('#runBtn');
    btn.innerHTML = t('running') + ' <span class="k">' + t('finishNow') + '</span>';

    var run = API.runScenario(scenario, store.policies, { lang: LANG });
    currentRun = run;
    store.telemetry = run.spans.concat(store.telemetry).slice(0, 600);
    store.runs = [{ traceId: run.traceId, scenarioId: run.scenarioId, outcome: run.outcome, at: run.startedAt }]
      .concat(store.runs).slice(0, 60);
    save();
    renderTelemetry();
    renderStats();

    renderTimeline(run, 1);
    renderPipeline(run, 1);
    for (var i = 2; i <= run.spans.length; i++) {
      if (!fast) await sleep(400);
      renderTimeline(run, i);
      renderPipeline(run, i);
    }
    renderOutcome(run);
    renderRecon(run);
    renderPipeline(run, run.spans.length);
    runQuery();

    running = false;
    fast = false;
    btn.innerHTML = t('run') + ' <span class="k">' + esc(scenarioName(scenario)) + '</span>';
  }

  /* ---------------- init ---------------- */
  function init() {
    applyChrome();
    renderScenarios();
    renderPolicies();
    renderPresets();
    renderPipeline(null, 0);
    renderOutcome(null);
    renderTimeline(null, 0);
    renderRecon(null);
    renderTelemetry();
    renderStats();
    renderQueryChips();
    $('#kqlInput').value = lastQuery;
    runQuery();
    $('#runBtn').innerHTML = t('run') + ' <span class="k">' + esc(scenarioName(API.getScenario(selected))) + '</span>';

    $('#runBtn').addEventListener('click', execute);
    $('#kqlRun').addEventListener('click', runQuery);
    $('#kqlInput').addEventListener('keydown', function (e) {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); runQuery(); }
    });
    $('#resetPolicies').addEventListener('click', function () {
      store.policies = Object.assign({}, API.DEFAULT_POLICIES);
      save();
      renderPolicies();
      renderPipeline(currentRun, currentRun ? currentRun.spans.length : 0);
    });
    $('#clearTelemetry').addEventListener('click', function () {
      store.telemetry = [];
      store.runs = [];
      currentRun = null;
      save();
      renderTelemetry(); renderStats(); renderOutcome(null); renderTimeline(null, 0);
      renderRecon(null); renderPipeline(null, 0); runQuery();
    });
    $$('.lang button').forEach(function (b) {
      b.addEventListener('click', function () { setLang(b.dataset.lang); });
    });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();

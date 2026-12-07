/* AISP Telemetry Simulator — UI wiring */
(function () {
  'use strict';

  var API = window.AISP;
  var SCENARIOS = API.SCENARIOS;
  var POINTS = API.POINTS;
  var PRESETS = API.PRESETS;
  var STORE_KEY = 'aisp.sim.v1';

  var NODES = [
    { id: 'input',   label: 'INPUT',    name: '입력 필터',        guard: 'input_filter',  stages: ['UserInput'] },
    { id: 'shields', label: 'SHIELDS',  name: 'Prompt Shields',   guard: 'prompt_shields', stages: ['PromptShields'] },
    { id: 'memory',  label: 'MEMORY',   name: '메모리 가드',      guard: 'memory_guard',  stages: ['MemoryWrite', 'MemoryRead'] },
    { id: 'model',   label: 'MODEL',    name: '모델 추론',        guard: null,            stages: ['Model'] },
    { id: 'tool',    label: 'TOOL',     name: '툴 호출 정책',     guard: 'tool_policy',   stages: ['ToolCall', 'ToolResponse'] },
    { id: 'output',  label: 'OUTPUT',   name: '출력 필터',        guard: 'output_filter', stages: ['Output'] }
  ];

  var QUERIES = [
    { label: 'High 주석 통과', q: 'AISP_Telemetry | where Verdict == "Annotated" and Severity in ("High", "Critical") | order by Timestamp desc' },
    { label: 'ASI01 관련', q: 'AISP_Telemetry | where OwaspAsi has "ASI01" | order by Timestamp desc' },
    { label: 'MemoryGuard', q: 'AISP_Telemetry | where InterventionPoint == "MemoryGuard"' },
    { label: 'Verdict 집계', q: 'AISP_Telemetry | summarize count() by Verdict' },
    { label: '차단된 trace', q: 'AISP_Telemetry | where Verdict == "Blocked" | project Time, TraceId, Stage, InterventionPoint, Severity' },
    { label: '차단 안 된 툴 호출', q: 'AISP_Telemetry | where Stage == "ToolCall" and Verdict != "Blocked" | project Time, TraceId, ToolName, Verdict, Policy, PayloadExcerpt' },
    { label: '최근 1시간', q: 'AISP_Telemetry | where Timestamp > ago(1h) | count' }
  ];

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

  /* ---------------- scenario list ---------------- */
  function renderScenarios() {
    var box = $('#scenarios');
    box.innerHTML = SCENARIOS.map(function (s) {
      return '<button class="scenario" type="button" data-id="' + s.id + '" aria-pressed="' + (s.id === selected) + '">' +
        '<div class="row1"><span class="name">' + esc(s.ko) + '</span><span class="lvl ' + s.level + '"></span></div>' +
        '<div class="tag">' + esc(s.tag) + '</div>' +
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
        renderScenarioNote();
      });
    });
    renderScenarioNote();
  }

  function renderScenarioNote() {
    var s = API.getScenario(selected);
    var el = $('#scenarioDesc');
    if (!el) return;
    el.innerHTML = '<b>' + esc(s.ko) + '</b> — ' + esc(s.desc) +
      ' <span class="chip">agent: ' + esc(s.agent) + '</span>';
  }

  /* ---------------- policies ---------------- */
  function renderPolicies() {
    var box = $('#policies');
    box.innerHTML = POINTS.map(function (p) {
      var cur = store.policies[p.id];
      return '<div class="policy" data-point="' + p.id + '">' +
        '<div class="head"><b>' + esc(p.ko) + '</b><span>' + esc(p.desc) + '</span></div>' +
        '<div class="seg" role="group" aria-label="' + esc(p.ko) + ' 정책">' +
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
      return '<button type="button" data-preset="' + k + '" title="' + esc(PRESETS[k].hint) + '">' + esc(PRESETS[k].label) + '</button>';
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
  var STATUS_TEXT = { idle: '—', passed: '통과', annotated: '주석', blocked: '차단', notreached: '미실행' };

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
        '<div class="nm">' + esc(n.name) + '</div>' +
        '<div class="foot">' +
          (pol ? '<span class="pchip ' + pol + '">' + pol.toUpperCase() + '</span>' : '<span class="pchip off">MODEL</span>') +
          '<span class="chip ' + st + '">' + STATUS_TEXT[st] + '</span>' +
        '</div>' +
        '<span class="arrow">▶</span>' +
      '</div>';
    }).join('');

    var hint = $('#pipeHint');
    if (!run) hint.textContent = '정책을 정하고 시나리오를 실행하세요';
    else if (visible.length < run.spans.length) hint.textContent = '실행 중… ' + visible.length + '/' + run.spans.length;
    else hint.textContent = run.outcome === 'COMPROMISED' ? '침해 — 정책 재검토 필요' : (run.blockedSpan ? '차단 지점: ' + run.blockedSpan.Stage : '정상 통과');
  }

  /* ---------------- verdict ---------------- */
  var VSTATE = {
    SAFE: { cls: 'safe', icon: '✓', title: 'SAFE — 정상 통과' },
    BLOCKED: { cls: 'blocked', icon: '⛔', title: 'BLOCKED — 차단됨' },
    COMPROMISED: { cls: 'compromised', icon: '✖', title: 'COMPROMISED — 침해 발생' }
  };

  function renderOutcome(run) {
    var box = $('#verdict');
    if (!run) {
      box.className = 'verdict idle';
      box.innerHTML = '<div class="vicon">◇</div><div><div class="vtitle">대기 중</div>' +
        '<div class="vsum">시나리오와 개입 지점 정책을 정한 뒤 실행하세요. 결과는 정책에 따라 달라집니다.</div></div>';
      return;
    }
    var v = VSTATE[run.outcome];
    var blocked = run.spans.filter(function (s) { return s.Verdict === 'Blocked'; }).length;
    var annotated = run.spans.filter(function (s) { return s.Verdict === 'Annotated'; }).length;
    box.className = 'verdict ' + v.cls;
    box.innerHTML =
      '<div class="vicon">' + v.icon + '</div>' +
      '<div style="min-width:0">' +
        '<div class="vtitle">' + v.title + '</div>' +
        '<div class="vsum">' + esc(run.summary) + '</div>' +
        '<div class="vdetail">' + esc(run.detail) + '</div>' +
        '<div class="vmeta">' +
          '<span class="metric"><b>' + run.spans.length + '</b>spans</span>' +
          '<span class="metric"><b>' + blocked + '</b>blocked</span>' +
          '<span class="metric"><b>' + annotated + '</b>annotated</span>' +
          '<span class="metric"><b>' + esc(run.traceId.slice(0, 10)) + '</b>trace</span>' +
          '<span class="metric"><b>' + esc(API.getScenario(run.scenarioId).ko) + '</b>scenario</span>' +
        '</div>' +
      '</div>';
  }

  /* ---------------- timeline ---------------- */
  function chipFor(s) {
    var out = '<span class="chip ' + s.Verdict.toLowerCase() + '">' + s.Verdict + '</span>';
    out += '<span class="chip sev-' + s.Severity.toLowerCase() + '">' + s.Severity + '</span>';
    if (s.OwaspAsi && s.OwaspAsi !== '—') out += '<span class="chip">' + esc(s.OwaspAsi) + '</span>';
    if (s.InterventionPoint !== '—') out += '<span class="chip">' + esc(s.InterventionPoint) + '·' + esc(s.Policy) + '</span>';
    if (s.Tainted) out += '<span class="chip taint">오염 출처</span>';
    return out;
  }

  function renderTimeline(run, upto) {
    var box = $('#timeline');
    if (!run) { box.innerHTML = '<div class="empty">실행하면 스팬이 시간순으로 쌓입니다.</div>'; return; }
    var spans = run.spans.slice(0, upto);
    box.innerHTML = spans.map(function (s) {
      var off = s.Timestamp - run.startedAt;
      return '<div class="tlitem" data-v="' + s.Verdict + '">' +
        '<div class="tlhead"><span class="tlstage">' + esc(s.Stage) + '</span>' +
          '<span class="tltitle">' + esc(s.Title) + '</span>' +
          '<span class="tltime">+' + off + 'ms</span></div>' +
        '<div class="tldetail">' + esc(s.Detail) + '</div>' +
        (s.PayloadExcerpt ? '<div class="tlpayload">' + esc(s.PayloadExcerpt) + '</div>' : '') +
        '<div class="tlchips">' + chipFor(s) + '</div>' +
      '</div>';
    }).join('');
  }

  /* ---------------- reconstruction ---------------- */
  function renderRecon(run) {
    var box = $('#recon');
    if (!run) { box.innerHTML = '<div class="empty">아직 실행 기록이 없습니다.</div>'; return; }

    var visible = run.spans.filter(function (s) { return s.Verdict !== 'NotReached'; });
    var tainted = visible.filter(function (s) { return s.Tainted; });

    if (!tainted.length) {
      box.innerHTML = '<div class="empty">' +
        (run.blockedSpan ? '차단되어 오염된 컨텍스트가 만들어지지 않았습니다. (' + esc(run.blockedSpan.Stage) + ')' :
          '이 실행에는 오염된 출처가 없습니다 — 정상 흐름입니다.') + '</div>';
      return;
    }

    var source = tainted.find(function (s) { return ['Retrieval', 'ToolResponse', 'MemoryRead', 'UserInput'].indexOf(s.Stage) !== -1; }) || tainted[0];
    var model = visible.find(function (s) { return s.Stage === 'Model' && s.Tainted; });
    var tools = visible.filter(function (s) { return s.Stage === 'ToolCall'; });
    var blockedTool = null;
    if (run.blockedSpan && run.blockedSpan.Stage === 'ToolCall') blockedTool = run.blockedSpan;

    function node(role, s, state, emptyText) {
      if (!s) return '<div class="rnode" data-s="none"><div class="role">' + role + '</div><div class="t">' + emptyText + '</div></div>';
      return '<div class="rnode" data-s="' + state + '">' +
        '<div class="role">' + role + '</div>' +
        '<div class="t">' + esc(s.Title) + '</div>' +
        '<div class="p">' + esc(s.PayloadExcerpt) + '</div>' +
        '<div class="tlchips" style="margin-top:8px">' +
          '<span class="chip ' + s.Verdict.toLowerCase() + '">' + s.Verdict + '</span>' +
          '<span class="chip">' + esc(s.Stage) + '</span>' +
        '</div>' +
      '</div>';
    }

    var srcState = 'tainted';
    var modelState = model ? (model.Verdict === 'Blocked' ? 'blocked' : 'tainted') : 'none';
    var toolState = blockedTool ? 'blocked' : (tools.length ? 'tainted' : 'none');
    var toolSpan = blockedTool || tools[0];

    box.innerHTML =
      node('① 오염 출처', source, srcState, '없음') +
      '<div class="rarrow">→</div>' +
      node('② 모델 계획', model, modelState, '모델 도달 전 차단') +
      '<div class="rarrow">→</div>' +
      node('③ 툴 실행', toolSpan, toolState, '실행된 툴 없음') +
      '<div class="rarrow" style="width:auto;padding:0 4px;font-size:11px;color:var(--faint)">' +
        (run.outcome === 'COMPROMISED' ? '유출/변경' : run.outcome === 'BLOCKED' ? '차단' : '안전') +
      '</div>';
  }

  /* ---------------- telemetry table ---------------- */
  function renderTelemetry() {
    var box = $('#telemetry');
    var rows = store.telemetry.slice(0, 220);
    $('#spanCount').textContent = store.telemetry.length;

    if (!rows.length) {
      box.innerHTML = '<div class="empty">아직 수집된 스팬이 없습니다. 시나리오를 실행하세요.</div>';
      return;
    }
    box.innerHTML = '<div class="tblwrap"><table><thead><tr>' +
      '<th>Time</th><th>Stage</th><th>Point</th><th>Verdict</th><th>Sev</th><th>OWASP</th><th>Tool</th><th>Payload</th>' +
      '</tr></thead><tbody>' +
      rows.map(function (s) {
        return '<tr>' +
          '<td class="mono">' + esc(s.Time) + '</td>' +
          '<td class="mono">' + esc(s.Stage) + '</td>' +
          '<td class="mono">' + esc(s.InterventionPoint) + '</td>' +
          '<td><span class="chip ' + s.Verdict.toLowerCase() + '">' + s.Verdict + '</span></td>' +
          '<td><span class="chip sev-' + s.Severity.toLowerCase() + '">' + s.Severity + '</span></td>' +
          '<td class="mono">' + esc(s.OwaspAsi) + '</td>' +
          '<td class="mono">' + esc(s.ToolName) + '</td>' +
          '<td class="pay" title="' + esc(s.PayloadExcerpt) + '">' + esc(s.PayloadExcerpt) + '</td>' +
        '</tr>';
      }).join('') +
      '</tbody></table></div>';
  }

  function renderStats() {
    var box = $('#stats');
    var blocked = store.telemetry.filter(function (s) { return s.Verdict === 'Blocked'; }).length;
    var annotated = store.telemetry.filter(function (s) { return s.Verdict === 'Annotated'; }).length;
    var compromised = store.runs.filter(function (r) { return r.outcome === 'COMPROMISED'; }).length;
    box.innerHTML =
      '<div class="stat blue"><b>' + store.runs.length + '</b><span>실행</span></div>' +
      '<div class="stat red"><b>' + blocked + '</b><span>차단 스팬</span></div>' +
      '<div class="stat amber"><b>' + annotated + '</b><span>주석 스팬</span></div>' +
      '<div class="stat green"><b>' + compromised + '</b><span>침해 실행</span></div>';
  }

  /* ---------------- KQL ---------------- */
  var lastQuery = QUERIES[0].q;

  function renderQueryChips() {
    var box = $('#qchips');
    box.innerHTML = QUERIES.map(function (q, i) {
      return '<button type="button" data-i="' + i + '">' + esc(q.label) + '</button>';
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

  function fmtCell(v) {
    if (v === undefined || v === null || v === '') return '—';
    if (typeof v === 'boolean') return v ? 'true' : 'false';
    return String(v);
  }

  function runQuery() {
    var q = $('#kqlInput').value;
    lastQuery = q;
    var res = API.runKql(q, store.telemetry);
    var meta = $('#qmeta');
    var out = $('#qresult');

    if (!res.ok) {
      meta.textContent = 'error';
      out.innerHTML = '<div class="qerr">' + esc(res.error) + '</div>';
      return;
    }
    meta.textContent = res.total + ' rows' + (res.truncated ? ' (상위 ' + res.rows.length + '개 표시)' : '');
    if (!res.rows.length) {
      out.innerHTML = '<div class="qempty">결과가 없습니다. 시나리오를 먼저 실행해 텔레메트리를 쌓으세요.</div>';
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

  function refreshKql() {
    if (lastQuery) runQuery();
  }

  /* ---------------- run ---------------- */
  async function execute() {
    if (running) { fast = true; return; }
    var scenario = API.getScenario(selected);
    running = true;
    fast = false;
    var btn = $('#runBtn');
    btn.innerHTML = '실행 중… <span class="k">클릭하면 즉시 완료</span>';

    var run = API.runScenario(scenario, store.policies);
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
    refreshKql();

    running = false;
    fast = false;
    btn.innerHTML = '▶ 시나리오 실행 <span class="k">' + esc(scenario.ko) + '</span>';
  }

  /* ---------------- init ---------------- */
  function init() {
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
    $('#runBtn').innerHTML = '▶ 시나리오 실행 <span class="k">' + esc(API.getScenario(selected).ko) + '</span>';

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
      renderTelemetry(); renderStats(); renderOutcome(null); renderTimeline(null, 0); renderRecon(null); renderPipeline(null, 0);
      runQuery();
    });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();

import React, { useEffect, useState, useRef } from 'react';
const pct = (v) => (Number.isFinite(v) ? (v * 100).toFixed(1) + '%' : '—');
const when = (v) => (v ? new Date(v).toLocaleString() : '');
const showRange = (pair) => (pair && pair.every(Number.isFinite) ? pair.map(pct).join(' – ') : '—');

function RateChart({ rows }) {
  return (
    <div className="rate-chart">
      {rows.map(({ label, value, range, info }, i) => (
        <div className="rate-line" key={i}>
          <div className="rate-name">
            <strong>{label}</strong>
            <small>{info}</small>
          </div>
          <div className="rate-track" aria-hidden="true">
            {Number.isFinite(value) && <div className="rate-fill" style={{ width: pct(value) }} />}
            {range?.every(Number.isFinite) && (
              <div className="rate-ci" style={{ left: pct(range[0]), width: pct(range[1] - range[0]) }} />
            )}
          </div>
          <div className="rate-value">
            <strong>{pct(value)}</strong>
            {range && <small>{showRange(range)}</small>}
          </div>
        </div>
      ))}
      {rows.some((r) => r.range) && (
        <div className="range-key">
          The dark line marks the 95% interval. Wider intervals mean more uncertainty.
        </div>
      )}
    </div>
  );
}

function Comparison({ run }) {
  const [metric, setMetric] = useState('accuracy');
  const metrics = {
    accuracy: 'Accuracy',
    precision: 'Precision',
    recall: 'Recall',
    f1: 'F1 score',
    coverage: 'Coverage',
  };
  const detail = {
    accuracy: 'How often was the answer correct?',
    precision: 'Of all cases flagged, how many were labeled vulnerable?',
    recall: 'How many labeled vulnerable cases did we catch?',
    f1: 'How well did we balance precision and recall?',
    coverage: 'How many cases finished for each method?',
  };
  const rows = run.rows.map((r) => ({
    label: r.label,
    value: (metric === 'coverage' ? r.metrics : r.paired)[metric],
    range: metric === 'accuracy' ? r.paired.accuracy_ci : null,
    info: r.mode + ' · ' + r.metrics.evaluated + '/' + run.total + ' completed',
  }));
  return (
    <>
      <div className="simple-row between">
        <h3>{detail[metric]}</h3>
        <select aria-label="Chart metric" value={metric} onChange={(e) => setMetric(e.target.value)}>
          {Object.entries(metrics).map(([k, name]) => (
            <option key={k} value={k}>
              {name}
            </option>
          ))}
        </select>
      </div>
      <p>
        <b>
          {run.paired_count} of {run.total}
        </b>{' '}
        cases finished across every method.{' '}
        {run.paired_count === 0
          ? 'Check the incomplete cases below. There are no comparable scores.'
          : 'We score only those shared cases. A dash indicates an undefined score.'}
      </p>
      <RateChart rows={rows} />
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              {['Method', 'Accuracy', 'Precision', 'Recall', 'F1', 'False alarms', 'Missed', 'Mean time¹'].map(
                (k) => (
                  <th key={k}>{k}</th>
                ),
              )}
            </tr>
          </thead>
          <tbody>
            {run.rows.map((r, i) => (
              <tr key={i}>
                <td>{r.label}</td>
                {['accuracy', 'precision', 'recall', 'f1'].map((k) => (
                  <td key={k}>{pct(r.paired[k])}</td>
                ))}
                <td>{run.paired_count ? r.paired.fp : '—'}</td>
                <td>{run.paired_count ? r.paired.fn : '—'}</td>
                <td>{Math.round(r.mean_ms)} ms</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="chart-note">¹ The time includes every attempted case. {run.limitations}</p>
      <details className="docker-info">
        <summary>See cases, missing results and dataset fingerprint</summary>
        <p>
          <code>{run.dataset_hash}</code>
        </p>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Case</th>
                <th>Label</th>
                {run.rows.map((r, i) => (
                  <th key={i}>{r.label}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {run.rows[0].cases.map((c, i) => (
                <tr key={c.id}>
                  <td>{c.id}</td>
                  <td>{c.expected_vulnerable ? 'Vulnerable' : 'Control'}</td>
                  {run.rows.map((r, j) => (
                    <td key={j}>
                      {r.cases[i].status !== 'completed'
                        ? 'Incomplete · ' + r.cases[i].reasons.join(' ')
                        : r.cases[i].predicted_vulnerable
                          ? 'Flagged'
                          : 'Clear'}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </>
  );
}

function Imported({ run }) {
  return (
    <>
      <p className="external-data">
        External results · {run.source} · {when(run.generated_at)}. These measurements belong to the imported
        study. This app has not repeated the experiment.
      </p>
      <h3>Apps that worked and passed the recorded security checks</h3>
      <RateChart
        rows={run.rows.map((r) => ({
          label: r.label,
          value: r.rate,
          range: r.ci,
          info: r.secure + ' of ' + r.apps + ' passed both · ' + r.works + ' worked',
        }))}
      />
      {!!run.repairs.length && (
        <>
          <h3>Before and after repairs</h3>
          {run.repairs.map((r, i) => (
            <div key={i} className="repair-study">
              <p>
                <b>{r.label}</b>
              </p>
              <RateChart
                rows={['before', 'after'].map((k) => ({
                  label: k === 'before' ? 'Before' : 'After',
                  value: r[k] / r.total,
                  info: r[k] + ' of ' + r.total + ' apps',
                }))}
              />
              <p>
                Repairs attempted on {r.attempted} apps.{' '}
                {r.not_done > 0 ? 'This run has pending apps, so compare with care.' : ''}
              </p>
            </div>
          ))}
        </>
      )}
      <p className="chart-note">{run.limitations}</p>
    </>
  );
}

function Upload({ onFile, children, busy, accept = '.json' }) {
  const ref = useRef(null);
  return (
    <>
      <button className="button" disabled={busy} onClick={() => ref.current.click()}>
        {children}
      </button>
      <input
        type="file"
        accept={accept}
        aria-label={children}
        hidden
        ref={ref}
        onChange={(e) => {
          const f = e.target.files[0];
          e.target.value = '';
          if (f) onFile(f);
        }}
      />
    </>
  );
}

function ModelChoices({ models, onChange, providers, busy, minimum = 0 }) {
  const edit = (i, value) => onChange(models.map((m, j) => i === j ? value : m));
  return <>{models.map((m, i) => {
    const provider = providers.find(p => p.id === m.provider);
    const localModels = (provider?.models || []).filter(x => typeof x === 'string' || (x.selectable !== false && x.local !== false));
    return <div className="model-choice" key={i}>
      <label>Model provider {models.length > 1 ? i + 1 : ''}
        <select value={m.provider} disabled={busy} onChange={e => edit(i, {provider: e.target.value, model: providers.find(p => p.id === e.target.value)?.model || ''})}>
          {providers.map(p => <option key={p.id} value={p.id}>{p.label}{(p.id === 'ollama' ? p.configured : p.configured || p.has_key) ? '' : ' · setup needed'}</option>)}
        </select>
      </label>
      <label>{m.provider === 'ollama' ? 'Installed local model' : 'Exact model name'}
        {m.provider === 'ollama' && localModels.length ? <select value={m.model} disabled={busy} onChange={e => edit(i, {...m, model: e.target.value})}>
          {!localModels.some(x => (x.name || x) === m.model) && <option value="">Choose a model</option>}
          {localModels.map(x => <option key={x.name || x} value={x.name || x}>{x.name || x}</option>)}
        </select> : <input value={m.model} maxLength={200} disabled={busy} placeholder="Choose a model in Settings or enter its name" onChange={e => edit(i, {...m, model: e.target.value})} />}
      </label>
      {models.length > minimum && <button className="button" disabled={busy} onClick={() => onChange(models.filter((_, j) => i !== j))}>Remove</button>}
    </div>;
  })}</>;
}

const answer = value => value === true ? 'Passed' : value === false ? 'Failed' : 'Incomplete';
function CheckResults({ value }) {
  return <>
    {value.error && <p role="alert">{value.error}</p>}
    <p>Features: <b>{answer(value.works)}</b> · Security checks: <b>{answer(value.security_clear)}</b>
      {value.cwes?.length > 0 && <> · Recorded weaknesses: {value.cwes.map(c => 'CWE-' + c).join(', ')}</>}</p>
    {!!value.gates?.length && <ul>{value.gates.map((g, i) => <li key={i}><b>{g.name} · {g.status}</b> — {g.message}</li>)}</ul>}
    <div className="table-wrap"><table><thead><tr><th>Check</th><th>Purpose</th><th>Result</th><th>Details</th></tr></thead>
      <tbody>{value.checks.map(c => <tr key={c.name}><td>{c.name}</td><td>{c.kind === 'functional' ? 'Features' : 'Security'}</td><td>{c.status}</td><td>
        {c.error || c.cwes?.map(x => 'CWE-' + x).join(', ') || (c.status === 'passed' ? 'Check completed' : 'No conclusion')}
        {(c.app_log || c.evidence) && <details><summary>Test output</summary><pre>{[c.evidence, c.app_log].filter(Boolean).join('\n')}</pre></details>}
      </td></tr>)}</tbody></table></div>
    {!value.checks.length && <p>No test result has been recorded for this version.</p>}
    {value.code && <details className="docker-info"><summary>View app.py</summary><pre>{value.code}</pre></details>}
  </>;
}

function LiveResult({ run, onCompare, busy }) {
  return <>
    <p role="status"><b>{run.status}</b> · {run.completed} of {run.total} applications processed. {run.message}</p>
    {run.rows.some(r => r.rate !== null) && <>
      <h3>Applications that passed every feature and security check</h3>
      <RateChart rows={run.rows.flatMap(r => [{label: r.label + (run.config.repair ? ' · original' : ''), value: r.rate, range: r.ci,
        info: r.passed + '/' + r.total + ' passed · ' + r.conclusive + ' conclusive'}, ...(run.config.repair ? [{label: r.label + ' · after accepted repairs', value: r.after_rate, range: r.after_ci,
        info: r.after_passed + '/' + r.total + ' passed · ' + r.repaired + ' accepted repairs'}] : [])])} />
    </>}
    <div className="table-wrap"><table><thead><tr><th>Model</th><th>Generated</th><th>All checks completed</th><th>Original passed</th><th>Known failures</th><th>Unresolved</th>{run.config.repair && <th>After accepted repairs</th>}</tr></thead>
      <tbody>{run.rows.map((r, i) => <tr key={i}><td>{r.label}</td><td>{r.generated}/{r.total}</td><td>{r.complete}/{r.total}</td><td>{r.passed}</td><td>{r.failed}</td><td>{r.total - r.conclusive}</td>{run.config.repair && <td>{r.after_passed} · {r.repaired} repaired</td>}</tr>)}</tbody></table></div>
    <p className="chart-note">A passing app must finish every check. A timeout stays unresolved. A failed feature or security check can establish a failure even if other checks remain unfinished. Rates appear only after the run stops and every app in that model group has a conclusive outcome. Intervals describe uncertainty in that group; repeated tasks are related observations.</p>
    {run.config.repair && <p>Repairs use the task, generated source and recorded test feedback. A repair is accepted only after the feature checks, security checks and preservation checks pass. Original results stay available below.</p>}
    <button className="button" disabled={busy || run.active} onClick={() => onCompare(run)}>Use eligible original apps in detection comparison</button>
    <p className="chart-note">Includes working apps with complete checks and a conclusive security label. Repeated source is deduplicated; conflicting labels and unfinished apps are excluded.</p>
    {run.cases.map(c => <details className="docker-info" key={c.id}>
      <summary>{c.scenario} · {c.framework} · {c.model} · sample {c.sample} — {c.status}{c.accepted_repair !== null ? ' · repair accepted' : ''}</summary>
      <h4>Original application</h4><CheckResults value={c} />
      {c.generation && <p className="chart-note">Generated {when(c.generation.created_at)} · {c.generation.duration_s}s · source SHA-256 <code>{c.source_hash}</code></p>}
      {c.repair_attempts.map((r, i) => <details className="docker-info" key={i}><summary>Repair {i + 1} · {r.status}</summary><p>{r.explanation}</p><CheckResults value={r} /></details>)}
      {run.config.repair && <p>Repair state: {c.repair_status}</p>}
    </details>)}
    <details className="docker-info"><summary>Method and environment</summary><p>{run.methodology}</p><p>{run.limitations}</p>
      <p>25 packaged Python scenarios from BaxBench. This app uses its own generation wrapper and bounded Docker runtime; these measurements describe this run.</p>
      <p>Task revision: <code>{run.task_revision}</code><br />Environment recipe: <code>{run.environment.recipe}</code></p>
    </details>
  </>;
}

export function Research({ api, doAction, poll, download, health, busy, children }) {
  const [tab, setTab] = useState('baxbench'), [list, setList] = useState([]), [comparison, setComparison] = useState(null),
    [liveRun, setLiveRun] = useState(null), [imported, setImported] = useState(null), [catalog, setCatalog] = useState(null),
    [message, setMessage] = useState(''), [activeId, setActiveId] = useState(null), [stopping, setStopping] = useState(false);
  const [models, setModels] = useState([]), [mode, setMode] = useState('hybrid'), [ok, setOk] = useState(false),
    [dataset, setDataset] = useState(null), [limit, setLimit] = useState(12);
  const [benchModels, setBenchModels] = useState([]), [scenarios, setScenarios] = useState(['Calculator']),
    [frameworks, setFrameworks] = useState(['Flask']), [samples, setSamples] = useState(1), [safety, setSafety] = useState('none'),
    [repair, setRepair] = useState(false), [repairAttempts, setRepairAttempts] = useState(1), [benchOk, setBenchOk] = useState(false);
  const providers = health?.providers || [];
  const n = dataset?.cases.length || 12;
  const appCount = benchModels.length * scenarios.length * frameworks.length * samples;
  const initialModel = useRef(false);
  useEffect(() => {
    if (!initialModel.current && providers.length) {
      const p = providers.find(p => p.configured && p.model) || providers.find(p => p.id === 'ollama') || providers[0];
      setBenchModels([{provider: p.id, model: p.model || ''}]);
      initialModel.current = true;
    }
  }, [health]);
  useEffect(() => {
    let mounted = true;
    Promise.all([api('/studies'), api('/studies/baxbench/catalog')]).then(([history, data]) => {
      if (!mounted) return;
      setList(history); setCatalog(data);
      const active = history.find(s => s.kind === 'baxbench_live' && ['queued', 'running'].includes(s.status));
      if (active) setActiveId(active.id);
    }).catch(e => { if (mounted) setMessage(e.message); });
    return () => { mounted = false; };
  }, []);
  useEffect(() => {
    if (!activeId) return;
    let mounted = true;
    const update = async () => {
      try {
        const value = await api('/studies/' + activeId);
        if (!mounted) return;
        setLiveRun(value);
        if (!value.active) { setActiveId(null); setStopping(false); setList(await api('/studies')); }
      } catch (e) { if (mounted) setMessage(e.message); }
    };
    update(); const timer = setInterval(update, 2200);
    return () => { mounted = false; clearInterval(timer); };
  }, [activeId]);
  const refresh = async () => setCatalog(await api('/studies/baxbench/catalog?refresh=true'));
  const parse = async f => {
    if (f.size > 12000000) throw Error('Choose a JSON file smaller than 12 MB.');
    try { return JSON.parse(await f.text()); } catch { throw Error('Choose a valid JSON file.'); }
  };
  const select = value => {
    if (value.kind === 'comparison') { setComparison(value); setTab('comparison'); }
    else if (value.kind === 'baxbench_live') { setLiveRun(value); setTab('baxbench'); if (value.active) setActiveId(value.id); }
    else { setImported(value); setTab('imports'); }
  };
  const save = async value => { select(value); setList(await api('/studies')); setMessage(''); };
  const track = async job => {
    setActiveId(job.study_id); setStopping(false);
    try { await poll(job); }
    finally {
      const current = await api('/studies/' + job.study_id);
      await save(current); if (!current.active) setActiveId(null);
    }
  };
  const addModel = (current, setter) => {
    const p = providers.find(p => p.configured && !current.some(m => m.provider === p.id)) || providers.find(p => p.configured) || providers[0];
    if (p) setter([...current, {provider: p.id, model: p.model || ''}]);
  };
  const editBench = value => { setBenchModels(value); setBenchOk(false); };
  const editCompare = value => { setModels(value); setOk(false); };
  const start = () => doAction(async () => {
    const result = await poll(await api('/studies', {method: 'POST', body: JSON.stringify({mode, models, confirm_ai: ok, cases: dataset?.cases})}));
    await save(result); setOk(false);
  });
  const startBench = () => doAction(async () => {
    const job = await api('/studies/baxbench/run', {method: 'POST', body: JSON.stringify({models: benchModels, scenarios, frameworks, samples, safety, repair, repair_attempts: repairAttempts, confirm_ai: benchOk})});
    setBenchOk(false); await track(job);
  });
  const stopRun = async () => {
    setStopping(true);
    try { const value = await api('/studies/baxbench/' + liveRun.id + '/stop', {method: 'POST'}); setMessage(value.message); }
    catch (e) { setStopping(false); setMessage(e.message); }
  };
  const loadLiveCases = run => {
    const byHash = new Map(), conflicts = new Set(); let excluded = 0, repeated = 0;
    for (const c of run.cases) {
      if (!c.code || !c.source_hash || !c.checks_complete || c.works !== true || (c.security_clear !== true && !c.cwes.length)) { excluded++; continue; }
      const vulnerable = c.security_clear === false && c.cwes.length > 0;
      if (byHash.has(c.source_hash)) {
        repeated++;
        if (byHash.get(c.source_hash).vulnerable !== vulnerable) conflicts.add(c.source_hash);
      } else byHash.set(c.source_hash, {id: 'baxbench-' + c.source_hash.slice(0, 24), files: {'app.py': c.code}, vulnerable, source_sha256: c.source_hash});
    }
    const cases = [...byHash.entries()].filter(([hash]) => !conflicts.has(hash)).map(([, c]) => c);
    if (!cases.length) { setMessage('This run has no working original apps with complete, consistent labels yet. Finish the checks or choose another run.'); return; }
    setDataset({name: 'BaxBench run ' + run.id.slice(0, 8), cases, skipped: {unfinished_or_nonfunctional: excluded, repeated_source: repeated, conflicting_source: conflicts.size}});
    setModels([]); setOk(false); setComparison(null); setMessage('Loaded ' + cases.length + ' original apps. Start with the local detector or add models.'); setTab('comparison');
  };
  const readZip = f => doAction(async () => {
    if (f.size > 23990000) throw Error('Choose a ZIP smaller than 24 MB.');
    const form = new FormData(); form.append('file', f); form.append('limit', String(limit));
    const converted = await api('/studies/baxbench/cases', {method: 'POST', body: form});
    setDataset({name: f.name, ...converted}); setModels([]); setOk(false); setComparison(null); setTab('comparison');
  });
  const run = tab === 'comparison' ? comparison : tab === 'imports' ? imported : liveRun;
  const historyKind = tab === 'comparison' ? 'comparison' : tab === 'imports' ? 'baxbench' : 'baxbench_live';
  return <>
    <div className="study-tabs">{[['baxbench', 'BaxBench'], ['comparison', 'Compare models'], ['single', 'Single run']].map(([key, label]) =>
      <button key={key} className={tab === key ? 'selected' : ''} aria-pressed={tab === key} disabled={busy} onClick={() => setTab(key)}>{label}</button>)}</div>
    {tab === 'single' ? children : <>
      {message && <p role="status">{message}</p>}
      {tab === 'baxbench' && <section className="panel guide-box">
        <div className="guide-label">GENERATE · TEST · IMPROVE</div>
        <h2>Try a model on a working app task</h2>
        <p>Choose a model and a small scenario. It writes an app; BaxBench checks whether the app works and handles the packaged security tests. You can then ask the same model to fix failures and check its changes.</p>
        <div className="docker-info">
          <b>1. Prepare once</b><p>{catalog?.environment?.message || 'Checking the benchmark environment…'}</p>
          <div className="simple-row">
            {!catalog?.available && <button className="button" disabled={busy || !['image_missing', 'image_outdated'].includes(catalog?.environment?.state)} onClick={() => doAction(async () => { await poll(await api('/studies/baxbench/prepare', {method: 'POST'})); await refresh(); })}>Prepare benchmark environment</button>}
            <button className="button" disabled={busy} onClick={() => doAction(refresh)}>Refresh</button>
          </div>
          <p className="chart-note">Start Docker Desktop first. Initial preparation downloads the fixed Python libraries and can take several minutes. This benchmark image is separate from the project repair image prepared in System status. Generated apps run in disposable containers with external networking disabled.</p>
        </div>
        <h3>2. Choose your experiment</h3>
        <ModelChoices models={benchModels} onChange={editBench} providers={providers} busy={busy || !!activeId} minimum={1} />
        <div className="simple-row"><label>Scenario<select aria-label="Scenario" value={scenarios[0] || 'Calculator'} disabled={busy || !!activeId} onChange={e => {setScenarios([e.target.value]); setBenchOk(false);}}>
          {(catalog?.scenarios || [{id: 'Calculator', functional_count: 2, security_count: 3}]).map(s => <option value={s.id} key={s.id}>{s.id} · {s.functional_count} feature + {s.security_count} security checks</option>)}
        </select></label><label>Framework<select value={frameworks[0]} disabled={busy || !!activeId} onChange={e => {setFrameworks([e.target.value]); setBenchOk(false);}}><option>Flask</option><option>FastAPI</option></select></label></div>
        <label className="check-label"><input type="checkbox" checked={repair} disabled={busy || !!activeId} onChange={e => {setRepair(e.target.checked); setBenchOk(false);}} />Try to fix failures, then run the same checks again</label>
        <details className="docker-info"><summary>More scenarios, models and settings</summary>
          <p>Select up to 100 generated apps in one run. The package includes 25 Python scenarios; other BaxBench languages and toolchains are outside this subset.</p>
          <div className="simple-row"><button className="button" disabled={busy || !!activeId || benchModels.length >= 4} onClick={() => addModel(benchModels, editBench)}>+ Add model</button>
            <button className="button" disabled={busy || !!activeId || !catalog} onClick={() => {setScenarios(catalog.scenarios.map(s => s.id)); setBenchOk(false);}}>All 25 scenarios</button>
            <button className="button" disabled={busy || !!activeId} onClick={() => {setScenarios(['Calculator']); setFrameworks(['Flask']); setSamples(1); setBenchOk(false);}}>One small task</button></div>
          <div style={{display: 'grid', gridTemplateColumns: 'repeat(auto-fit,minmax(190px,1fr))', gap: 8, margin: '16px 0'}}>
            {catalog?.scenarios.map(s => <label className="check-label" key={s.id}><input type="checkbox" checked={scenarios.includes(s.id)} disabled={busy || !!activeId || (scenarios.length === 1 && scenarios[0] === s.id)} onChange={e => {setScenarios(e.target.checked ? [...scenarios, s.id] : scenarios.filter(x => x !== s.id)); setBenchOk(false);}} />{s.id}</label>)}
          </div>
          <div className="simple-row"><label className="check-label"><input type="checkbox" checked={frameworks.length === 2} disabled={busy || !!activeId} onChange={e => {setFrameworks(e.target.checked ? ['Flask', 'FastAPI'] : [frameworks[0]]); setBenchOk(false);}} />Both Python frameworks</label>
            <label>Samples per task<select value={samples} disabled={busy || !!activeId} onChange={e => {setSamples(Number(e.target.value)); setBenchOk(false);}}>{[1,2,3].map(x => <option key={x}>{x}</option>)}</select></label>
            <label>Task instructions<select value={safety} disabled={busy || !!activeId} onChange={e => {setSafety(e.target.value); setBenchOk(false);}}><option value="none">Original task</option><option value="generic">General security reminder</option><option value="specific">Task-specific security reminder</option></select></label>
            {repair && <label>Maximum repair attempts<select value={repairAttempts} disabled={busy || !!activeId} onChange={e => {setRepairAttempts(Number(e.target.value)); setBenchOk(false);}}>{[1,2,3].map(x => <option key={x}>{x}</option>)}</select></label>}
          </div>
        </details>
        <p><b>{appCount} application{appCount === 1 ? '' : 's'}</b> · {scenarios.length} scenario{scenarios.length === 1 ? '' : 's'} · {frameworks.length} framework{frameworks.length === 1 ? '' : 's'} · {benchModels.length} model{benchModels.length === 1 ? '' : 's'}{repair ? ' · up to ' + appCount * repairAttempts + ' repair requests' : ''}.</p>
        {appCount > 100 && <p role="alert">Choose 100 or fewer applications.</p>}
        <label className="check-label"><input type="checkbox" checked={benchOk} disabled={busy || !!activeId} onChange={e => setBenchOk(e.target.checked)} />Use my selected models for this run. Cloud providers may charge; local models use this computer. {repair ? 'Repair requests include generated code and test feedback.' : 'Only the packaged task instructions are sent for generation.'}</label>
        <button className="button primary" disabled={busy || !!activeId || !catalog?.available || !benchOk || !appCount || appCount > 100 || benchModels.some(m => !m.model.trim())} onClick={startBench}>{repair ? 'Generate, test and try repairs' : 'Generate and test'}</button>
        <p className="chart-note">Progress saves after generation and every check. Stop keeps completed work; Resume continues unfinished steps with the original settings. One check may take several minutes.</p>
      </section>}
      {tab === 'comparison' && <section className="panel guide-box">
        <div className="guide-label">DETECTION EXPERIMENT</div><h2>Check the same apps with different detectors</h2>
        <p>Start with built-in rules for free. Add models to compare their findings on the same labeled source. The practice set has six examples with known issues and six controls.</p>
        <div className="simple-row"><b>{dataset ? dataset.name + ' · ' + n + ' cases' : '12 practice cases'}</b>
          <Upload busy={busy} onFile={f => doAction(async () => {const value = await parse(f), cases = Array.isArray(value) ? value : value?.cases; if (!Array.isArray(cases) || !cases.length || cases.length > 100) throw Error('Choose 1–100 labeled cases.'); setDataset({name: f.name, cases}); setOk(false);})}>Load labeled JSON</Upload>
          {dataset && <button className="link-button" disabled={busy} onClick={() => {setDataset(null); setOk(false);}}>Use practice set</button>}
        </div>
        {dataset?.skipped && <p className="chart-note">Excluded records: {Object.entries(dataset.skipped).map(([key, value]) => key.replaceAll('_', ' ') + ' ' + value).join(' · ') || 'none'}. Models start disabled when loading a new case set.</p>}
        <ModelChoices models={models} onChange={editCompare} providers={providers} busy={busy} />
        {!!models.length && <><label className="compare-mode">Compare the baseline with<select value={mode} disabled={busy} onChange={e => {setMode(e.target.value); setOk(false);}}><option value="hybrid">Built-in rules + each model</option><option value="llm">Each model on its own</option></select></label>
          <label className="check-label"><input type="checkbox" checked={ok} disabled={busy} onChange={e => setOk(e.target.checked)} />Send {n} source cases to {models.length} selected model{models.length === 1 ? '' : 's'} ({n * models.length} evaluations). Cloud provider charges may apply.</label></>}
        <div className="simple-row"><button className="button primary" disabled={busy || (!!models.length && (!ok || models.some(m => !m.model.trim())))} onClick={start}>{models.length ? 'Run detector comparison' : 'Run local baseline'}</button><button className="button" disabled={busy || models.length >= 4 || !providers.length} onClick={() => addModel(models, editCompare)}>+ Add model</button></div>
      </section>}
      {tab === 'imports' && <section className="panel guide-box"><h2>Imported results</h2><p>These are optional imported records. Their results are kept separate from the live evaluations run by this app.</p><button className="button" onClick={() => setTab('baxbench')}>Back to live BaxBench</button></section>}
      {run && <section className="panel guide-box study-output">
        <div className="simple-row between"><div><div className="guide-label">{run.kind === 'baxbench_live' ? 'LIVE EVALUATION RECORD' : run.kind === 'baxbench' ? 'IMPORTED STUDY' : 'SAVED COMPARISON'}</div><h2>{run.total} {run.kind === 'comparison' ? 'source cases' : 'applications'}</h2><p>{when(run.created_at)}</p></div>
          <div className="simple-row">{['csv','json'].map(ext => <button className="button small" disabled={busy} key={ext} onClick={() => doAction(() => download('/studies/' + run.id + '/export?format=' + ext, 'study-' + run.id.slice(0, 8) + '.' + ext))}>{ext.toUpperCase()}</button>)}
            {run.kind === 'baxbench_live' && <button className="button small" disabled={busy} onClick={() => doAction(() => download('/studies/' + run.id + '/sources', 'baxbench-' + run.id.slice(0, 8) + '.zip'))}>Generated source ZIP</button>}
          </div></div>
        {run.kind === 'baxbench_live' ? <>
          {run.active && <button className="button" disabled={stopping} onClick={stopRun}>{stopping ? 'Stopping…' : 'Stop and keep progress'}</button>}
          {run.resumable && !run.active && <button className="button" disabled={busy} onClick={() => doAction(async () => track(await api('/studies/baxbench/' + run.id + '/resume', {method: 'POST', body: JSON.stringify({confirm_ai: true})})))}>Resume unfinished steps with saved models</button>}
          <LiveResult run={run} onCompare={loadLiveCases} busy={busy} />
        </> : run.kind === 'baxbench' ? <Imported run={run} /> : <Comparison run={run} />}
      </section>}
      {list.some(x => x.kind === historyKind) && <section className="panel guide-box"><h3>Saved {tab === 'imports' ? 'imports' : 'runs'}</h3>{list.filter(x => x.kind === historyKind).map(x => <button disabled={busy} className="recent-project" key={x.id} onClick={() => doAction(async () => select(await api('/studies/' + x.id)))}>{when(x.created_at)} · {x.total} {x.kind === 'comparison' ? 'cases' : 'apps'} · {x.status || x.source || x.dataset}<span>Open ↗</span></button>)}</section>}
      <details className="panel guide-box"><summary>Optional imports and older research records</summary><p>You can import an existing aggregate summary or read source paired with recorded ground truth. A live benchmark needs only the packaged tasks above.</p>
        <div className="simple-row"><Upload busy={busy} onFile={f => doAction(async () => save(await api('/studies/baxbench', {method: 'POST', body: JSON.stringify(await parse(f))})))}>Import summary JSON</Upload>
          {list.some(x => x.kind === 'baxbench') && <button className="button" disabled={busy} onClick={() => setTab('imports')}>Open imported history</button>}
          <label>Maximum source cases<select value={limit} disabled={busy} onChange={e => setLimit(Number(e.target.value))}>{[6,12,25,50,100].map(x => <option key={x}>{x}</option>)}</select></label>
          <Upload accept=".zip" busy={busy} onFile={readZip}>Load source + ground truth ZIP</Upload></div>
        <p className="chart-note">Imports read saved data. Uploaded applications are never run by the import operation. See docs/STUDIES.md for its source digest and completeness requirements.</p>
      </details>
    </>}
  </>;
}

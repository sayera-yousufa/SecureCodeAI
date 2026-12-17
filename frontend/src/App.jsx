import React, { useEffect, useMemo, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import './style.css';
import './guide.css';
import { Intro, DockerInfo, Outcome, ExtraTests, VerificationGates } from './Guide.jsx';
import { Setup } from './Setup.jsx';
import { Research } from './Research.jsx';

const ICONS = {
  shield: (
    <>
      <path d="M12 3 4 6v6c0 4 5 7 8 9 3-2 8-5 8-9V6Z" />
      <path d="m8 12 3 3 5-6" />
    </>
  ),
  code: (
    <>
      <path d="m8 7-5 5 5 5m8-10 5 5-5 5m-3-13-2 20" />
    </>
  ),
  scan: (
    <>
      <path d="M8 3H4v4m12-4h4v4M4 17v4h4m12-4v4h-4M3 12h18" />
    </>
  ),
  repair: (
    <>
      <path d="m14 6 4-3a6 6 0 0 1-7 8l-7 7a2 2 0 1 0 3 3l7-7a6 6 0 0 0 7-7l-3 4-4-1Z" />
    </>
  ),
  flask: (
    <>
      <path d="M9 3h6m-5 0v6L4 19c-.5 1 .3 2 1 2h14c.7 0 1.5-1 1-2L14 9V3M7 15h10" />
    </>
  ),
  chart: (
    <>
      <path d="M4 3v18h17M9 16v-5m5 5V7m5 9V4" />
    </>
  ),
  settings: (
    <>
      <path d="M4 7h16M4 17h16" />
      <circle cx="9" cy="7" r="3" />
      <circle cx="15" cy="17" r="3" />
    </>
  ),
  plus: <path d="M12 5v14M5 12h14" />,
  arrow: <path d="M4 12h16m-6-6 6 6-6 6" />,
  down: <path d="m6 9 6 6 6-6" />,
  upload: (
    <>
      <path d="M12 16V3m-5 5 5-5 5 5M4 16v5h16v-5" />
    </>
  ),
  download: (
    <>
      <path d="M12 3v13m-5-5 5 5 5-5M4 17v4h16v-4" />
    </>
  ),
  play: <path d="m7 4 14 8-14 8Z" />,
  spark: (
    <>
      <path d="m12 3 2.5 6.5L21 12l-6.5 2.5L12 21l-2.5-6.5L3 12l6.5-2.5Z" />
    </>
  ),
  check: <path d="m5 12 4 4L19 6" />,
  close: <path d="m6 6 12 12M6 18 18 6" />,
  file: (
    <>
      <path d="M14 3H5v18h14V8Zm0 0v6h5M8 13h8M8 17h6" />
    </>
  ),
  clock: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 7v5l3 2" />
    </>
  ),
  info: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 11v6m0-10v1" />
    </>
  ),
  search: (
    <>
      <circle cx="10" cy="10" r="6" />
      <path d="m15 15 6 6" />
    </>
  ),
  trash: (
    <>
      <path d="M3 6h18M9 6V3h6v3M5 6l1 15h12l1-15M9 10v7m6-7v7" />
    </>
  ),
  save: (
    <>
      <path d="M4 3h14l3 3v15H3V3Zm3 0v6h9V3M7 21v-8h10v8" />
    </>
  ),
  folder: <path d="M3 6h7l2 3h9v11H3Z" />,
  external: (
    <>
      <path d="M13 3h8v8m0-8L10 14M9 5H3v16h16v-6" />
    </>
  ),
};
function Icon({ name, size = 18, ...props }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      {...props}
    >
      {ICONS[name] || ICONS.file}
    </svg>
  );
}
const txt = (v) => (v == null ? '' : typeof v === 'string' ? v : JSON.stringify(v, null, 2));
const arr = (v) => (Array.isArray(v) ? v : []);
const number = (v) => (Number.isFinite(Number(v)) ? Number(v) : 0);
const pct = (v) => (v == null ? '—' : `${(number(v) * 100).toFixed(1)}%`);
const date = (v) =>
  v
    ? new Date(v).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
    : '—';
const severityOrder = ['critical', 'high', 'medium', 'low', 'info'];
const firstSource = (files) => {
  const paths = Object.keys(files || {}).sort();
  return (
    paths.find(
      (p) => /\.(py|js|jsx|ts|tsx|java|c|cpp|h)$/.test(p) && !/(^|\/)(tests?|test_[^/]+)(\/|\.)/.test(p),
    ) ||
    paths[0] ||
    ''
  );
};

async function api(path, options = {}) {
  const headers = {
    ...(options.body instanceof FormData ? {} : { 'Content-Type': 'application/json' }),
    ...(options.headers || {}),
  };
  const token = sessionStorage.getItem('securecodeai_token');
  if (token) headers.Authorization = `Bearer ${token}`;
  let response;
  try {
    response = await fetch(`/api${path}`, { ...options, headers });
  } catch {
    throw new Error('Cannot reach the backend. Check that SecureCodeAI is running, then try again.');
  }
  const contentType = response.headers.get('content-type') || '';
  const data = contentType.includes('application/json') ? await response.json() : await response.text();
  if (!response.ok) throw new Error(typeof data === 'string' ? data : txt(data.detail || data.error || data));
  return data;
}
function Badge({ children, type = 'neutral' }) {
  return <span className={`badge ${type}`}>{children}</span>;
}
function Button({ icon, children, variant = '', className = '', ...props }) {
  return (
    <button className={`button ${variant} ${className}`} {...props}>
      {icon && <Icon name={icon} />}
      <span>{children}</span>
    </button>
  );
}
function Empty({ icon = 'scan', title, children, action }) {
  return (
    <div className="empty-state">
      <div className="empty-icon">
        <Icon name={icon} size={27} />
      </div>
      <h3>{title}</h3>
      <p>{children}</p>
      {action}
    </div>
  );
}
function Panel({ title, kicker, children, actions, className = '' }) {
  return (
    <section className={`panel ${className}`}>
      <div className="panel-heading">
        <div>
          {kicker && <span className="eyebrow">{kicker}</span>}
          <h3>{title}</h3>
        </div>
        {actions}
      </div>
      {children}
    </section>
  );
}
function Stat({ label, value, sub, accent = '' }) {
  return (
    <div className={`stat ${accent}`}>
      <span className="stat-label">{label}</span>
      <strong>{value}</strong>
      {sub && <small>{sub}</small>}
    </div>
  );
}
function Status({ status }) {
  const s = txt(status) || 'unknown';
  return (
    <span className={`status status-${s}`}>
      <i />
      {s.replaceAll('_', ' ')}
    </span>
  );
}
function Code({ value }) {
  return (
    <pre className="code-block">
      <code>{txt(value)}</code>
    </pre>
  );
}
function Checks({ checks }) {
  const rows = Array.isArray(checks)
    ? checks
    : Object.entries(checks || {}).map(([name, v]) =>
        typeof v === 'object'
          ? { name, ...v }
          : { name, status: typeof v === 'boolean' ? (v ? 'passed' : 'failed') : v },
      );
  return (
    <div className="checks">
      {rows.map((c, i) => (
        <div className="check-row" key={i}>
          <div>
            <strong>{c.name || c.check || c.file || `Check ${i + 1}`}</strong>
            {(c.message || c.description) && <small>{txt(c.message || c.description)}</small>}
          </div>
          <Status
            status={c.status || (c.passed === true ? 'passed' : c.passed === false ? 'failed' : 'unknown')}
          />
        </div>
      ))}
    </div>
  );
}

function App() {
  const [health, setHealth] = useState(null),
    [projects, setProjects] = useState([]),
    [examples, setExamples] = useState([]);
  const [project, setProject] = useState(null),
    [files, setFiles] = useState({}),
    [activeFile, setActiveFile] = useState('');
  const [tab, setTab] = useState('workbench'),
    [report, setReport] = useState(null),
    [patch, setPatch] = useState(null),
    [testBundle, setTestBundle] = useState(null);
  const [benchmarks, setBenchmarks] = useState([]),
    [benchmark, setBenchmark] = useState(null),
    [history, setHistory] = useState({ scans: [], patches: [], test_bundles: [] });
  const [busy, setBusy] = useState(false),
    [job, setJob] = useState(null),
    [error, setError] = useState(''),
    [notice, setNotice] = useState('');
  const [modal, setModal] = useState(null),
    [name, setName] = useState(''),
    [language, setLanguage] = useState('python'),
    [requirement, setRequirement] = useState('');
  const [provider, setProvider] = useState('ollama'),
    [model, setModel] = useState(''),
    [llm, setLlm] = useState(false),
    [online, setOnline] = useState(false);
  const [bandit, setBandit] = useState(null),
    [semgrep, setSemgrep] = useState(null),
    [pipAudit, setPipAudit] = useState(false),
    [npmAudit, setNpmAudit] = useState(false);
  const [strategy, setStrategy] = useState('deterministic'),
    [ack, setAck] = useState(false),
    [filter, setFilter] = useState('all'),
    [query, setQuery] = useState(''),
    [expanded, setExpanded] = useState({});
  const [testProvider, setTestProvider] = useState('local'),
    [testFile, setTestFile] = useState(''),
    [benchmarkMode, setBenchmarkMode] = useState('static'),
    [customCases, setCustomCases] = useState(null);
  const [newFile, setNewFile] = useState(''),
    [apiToken, setApiToken] = useState(sessionStorage.getItem('securecodeai_token') || '');
  const uploadRef = useRef(null),
    benchmarkUploadRef = useRef(null),
    lineRef = useRef(null);
  const dirty = project && JSON.stringify(files) !== JSON.stringify(project.files || {});
  const selectedProvider = arr(health?.providers).find((p) => p.id === provider);
  const [triage, setTriage] = useState(false),
    [hideFalse, setHideFalse] = useState(false),
    [attempts, setAttempts] = useState(1);
  const [chosenTests, setChosenTests] = useState(null);
  const installed = (id) => !!health?.tools?.find((t) => t.id === id)?.available;
  const useSemgrep = semgrep ?? installed('semgrep');
  const jsLab = !!files['tests/test_features.py'] && !!files['app.js'] && project?.language === 'javascript';
  const useBandit = bandit ?? (installed('bandit') && !jsLab);
  const scanOptions = {
    llm,
    triage: llm && triage,
    provider,
    model: model.trim() || null,
    dependencies_online: online,
    bandit: useBandit,
    semgrep: useSemgrep,
    pip_audit: pipAudit,
    npm_audit: npmAudit,
  };
  const canSwitch = () => !dirty || confirm('Discard unsaved editor changes?');
  useEffect(() => {
    window.scrollTo(0, 0);
  }, [tab]);
  useEffect(() => {
    setHideFalse(false);
    setExpanded({});
    setQuery('');
    setFilter('all');
  }, [report?.id]);
  useEffect(() => {
    setAck(false);
  }, [patch?.id]);
  useEffect(() => {
    if (!dirty) return;
    const warn = (e) => {
      e.preventDefault();
      e.returnValue = '';
    };
    window.addEventListener('beforeunload', warn);
    return () => window.removeEventListener('beforeunload', warn);
  }, [dirty]);
  const filePaths = Object.keys(files).sort();
  const currentText = files[activeFile] || '';
  const findings = arr(report?.findings);
  const visibleFindings = useMemo(
    () =>
      findings.filter(
        (f) =>
          (!hideFalse || f.triage?.verdict !== 'likely_false_positive') &&
          (filter === 'all' || f.severity === filter) &&
          `${f.title} ${f.file} ${f.cwe} ${f.rule_id} ${f.source}`.toLowerCase().includes(query.toLowerCase()),
      ),
    [report, filter, query, hideFalse],
  );

  async function refresh() {
    const results = await Promise.allSettled([
      api('/health'),
      api('/projects'),
      api('/examples'),
      api('/benchmarks'),
    ]);
    if (results[0].status === 'fulfilled') {
      setHealth(results[0].value);
      if (!health) {
        const available = arr(results[0].value?.providers).filter((p) => p.configured);
        if (available.length) setProvider((available.find((p) => p.id === 'ollama') || available[0]).id);
      }
    } else setError(results[0].reason.message);
    if (results[1].status === 'fulfilled') setProjects(arr(results[1].value.projects || results[1].value));
    if (results[2].status === 'fulfilled') setExamples(arr(results[2].value.examples || results[2].value));
    if (results[3].status === 'fulfilled') setBenchmarks(arr(results[3].value.benchmarks || results[3].value));
  }
  useEffect(() => {
    refresh();
  }, []);
  useEffect(() => {
    if (!notice) return;
    const t = setTimeout(() => setNotice(''), 6000);
    return () => clearTimeout(t);
  }, [notice]);
  async function doAction(fn) {
    if (busy) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      return await fn();
    } catch (e) {
      setError(e.message || String(e));
    } finally {
      setBusy(false);
      setJob(null);
    }
  }
  async function poll(initial) {
    if (!initial?.id) throw new Error('Backend did not return a job identifier.');
    let current = initial;
    for (let i = 0; i < 86400; i++) {
      setJob(current);
      if (current.status === 'completed') return current.result;
      if (current.status === 'failed')
        throw new Error(txt(current.error || current.message || 'Operation failed.'));
      await new Promise((resolve) => setTimeout(resolve, i < 4 ? 350 : 1500));
      current = await api(`/jobs/${initial.id}`);
    }
    throw new Error('This operation is still running. Its job is preserved; refresh project history in a moment.');
  }
  async function loadHistory(id, preferred = null) {
    const h = await api('/projects/' + id + '/history');
    setHistory(h);
    setReport(arr(h.scans).find((s) => s.scope !== 'candidate') || null);
    const latest = h.patches?.[0];
    const selected =
      preferred ||
      arr(h.patches).find((p) => arr(p.attempts).some((a) => a.patch_id === latest?.id)) ||
      latest ||
      null;
    setPatch(selected);
    setAck(false);
    setTestBundle(arr(h.test_bundles)[0] || null);
    setTestFile('');
  }
  async function selectProject(p) {
    if (typeof p === 'string') p = await api('/projects/' + p);
    setProject(p);
    setBandit(null);
    setFiles(p.files || {});
    setActiveFile(firstSource(p.files));
    setAck(false);
    setChosenTests(null);
    setReport(null);
    setPatch(null);
    setTestBundle(null);
    setHistory({ scans: [], patches: [], test_bundles: [] });
    await loadHistory(p.id);
    await refresh();
    return p;
  }
  async function saveProject() {
    if (!project) throw new Error('Create or import a project first.');
    if (!dirty) return project;
    const saved = await api('/projects/' + project.id, {
      method: 'PUT',
      body: JSON.stringify({ files, expected_revision: project.revision }),
    });
    setProject(saved);
    setChosenTests(null);
    setTestBundle(null);
    setReport(null);
    setPatch(null);
    return saved;
  }
  async function scanSaved(p, options, navigate = true) {
    const scan = await poll(
      await api('/projects/' + p.id + '/scan', { method: 'POST', body: JSON.stringify(options) }),
    );
    await loadHistory(p.id);
    setReport(scan);
    if (navigate) setTab('findings');
    return scan;
  }
  async function scanProject(navigate = true) {
    return scanSaved(await saveProject(), scanOptions, navigate);
  }
  async function fixSaved(p, scan, method, choice = null) {
    if (!scan.findings.length) {
      setTab('findings');
      setNotice('No findings to repair in the completed checks.');
      return;
    }
    const body = {
      scan_id: scan.id,
      strategy: method,
      provider,
      model: model.trim() || null,
      attempts: method === 'llm' ? attempts : 1,
      test_bundle_id: choice,
    };
    const checked = await poll(
      await api('/projects/' + p.id + '/repair', { method: 'POST', body: JSON.stringify(body) }),
    );
    await loadHistory(p.id, checked);
    setTab('repairs');
    setAck(false);
  }
  async function guidedDemo() {
    const sample = await selectProject(await api('/examples/sqlite-demo', { method: 'POST' }));
    setStrategy('deterministic');
    setLlm(false);
    setOnline(false);
    setPipAudit(false);
    setNpmAudit(false);
    setBandit(installed('bandit'));
    setSemgrep(false);
    const scan = await scanSaved(sample, { llm: false, bandit: installed('bandit'), semgrep: false }, false);
    await fixSaved(sample, scan, 'deterministic');
  }
  async function makePatch() {
    const p = await saveProject();
    const current =
      !report || report.revision !== p.revision || report.scope === 'candidate'
        ? await scanSaved(p, scanOptions, false)
        : report;
    await fixSaved(p, current, strategy, dirty ? null : chosenTests);
  }
  async function validatePatch() {
    const checked = await poll(
      await api('/patches/' + patch.id + '/validate', {
        method: 'POST',
        body: JSON.stringify({
          run_tests: true,
          dependencies_online: !!patch.validation?.before_report?.config?.dependencies_online,
        }),
      }),
    );
    await loadHistory(project.id, checked);
    setAck(false);
  }
  async function applyPatch() {
    const result = await api('/patches/' + patch.id + '/apply', {
      method: 'POST',
      body: JSON.stringify({ acknowledge_unverified: ack, expected_revision: project.revision }),
    });
    await selectProject(result);
    setPatch(await api('/patches/' + patch.id));
    setNotice('Change saved. Download the updated project or scan this revision.');
    window.scrollTo(0, 0);
  }
  async function approveTests(saved) {
    setChosenTests(saved.id);
    await loadHistory(project.id);
    setTestBundle(saved);
    setNotice('Reviewed tests selected. Choose Fix & check to use them with the next proposal.');
    if (report && report.revision === project.revision) setTab('findings');
    else setTab('workbench');
  }
  async function generateTests() {
    const p = await saveProject();
    const b = await poll(
      await api('/projects/' + p.id + '/tests', {
        method: 'POST',
        body: JSON.stringify({
          provider: testProvider,
          model: testProvider === 'local' ? null : testModel.trim() || null,
          scan_id: report?.scope !== 'candidate' && report?.revision === p.revision ? report.id : null,
        }),
      }),
    );
    setChosenTests(null);
    await loadHistory(p.id);
    setTestBundle(b);
    setTestFile(Object.keys(b.files || {})[0] || '');
  }
  const [testModel, setTestModel] = useState('');
  async function download(path, filename) {
    const token = sessionStorage.getItem('securecodeai_token');
    const response = await fetch(`/api${path}`, { headers: token ? { Authorization: `Bearer ${token}` } : {} });
    if (!response.ok) {
      const body = await response.text();
      throw new Error(body || 'Download failed.');
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  async function importZip(file) {
    if (!file) return;
    const form = new FormData();
    form.append('file', file);
    form.append('name', file.name.replace(/\.zip$/i, ''));
    const imported = await api('/projects/import', { method: 'POST', body: form });
    await selectProject(imported);
    setTab('workbench');
    const skipped = arr(imported.import_skipped);
    setNotice(
      `Repository imported. ${skipped.length ? `${skipped.length} files were excluded during import; see the import policy in the README.` : 'Source files are ready to scan.'}`,
    );
  }
  const menu = [
    ['workbench', 'code', 'Workbench'],
    ['findings', 'scan', 'Findings'],
    ['repairs', 'repair', 'Review fix'],
    ['tests', 'flask', 'Test details'],
    ['benchmarks', 'chart', 'Research'],
    ['settings', 'settings', 'System status'],
  ];
  const navTitle = menu.find((x) => x[0] === tab)?.[2];

  const messages = {
    workbench: project
      ? 'Edit your files, then select Scan code.'
      : 'Start with the demo or open your own project.',
    findings: 'Review what the tools found, then choose a fix.',
    repairs: 'Compare both versions before you decide.',
    tests: 'This step is optional. Fix & check already prepares tests for you.',
    benchmarks: 'Run experiments, compare models and review your results.',
    settings: 'Check which tools are ready on this computer.',
  };
  const workflow = ['workbench', 'findings', 'repairs'].includes(tab);
  const home = () => {
    if (busy || !canSwitch()) return;
    setProject(null);
    setFiles({});
    setActiveFile('');
    setReport(null);
    setPatch(null);
    setTestBundle(null);
    setChosenTests(null);
    setHistory({ scans: [], patches: [], test_bundles: [] });
    setAck(false);
    setTab('workbench');
    setLlm(false);
    setTriage(false);
    setStrategy('deterministic');
    setAttempts(1);
    setPipAudit(false);
    setNpmAudit(false);
    setOnline(false);
    setBandit(null);
    setSemgrep(null);
    setNotice('');
    setError('');
  };
  const generate = () => {
    if (canSwitch()) {
      setName('');
      setModal('generate');
    }
  };
  const create = () => {
    if (canSwitch()) {
      setName('');
      setModal('create');
    }
  };
  const upload = () => {
    if (canSwitch()) uploadRef.current.click();
  };
  const testPreview =
    (patch?.test_bundle_id === testBundle?.id && patch?.validation?.original_with_checks) ||
    testBundle?.run_result;
  const stalePatch = patch && project?.revision !== patch.base_revision && !patch.applied;
  return (
    <div className="app-shell">
      <aside className="sidebar">
        <a
          className="brand"
          href="#"
          onClick={(e) => {
            e.preventDefault();
            home();
          }}
        >
          <div className="brand-icon">
            <Icon name="shield" size={23} />
          </div>
          <div>
            <strong>
              SecureCode<span>AI</span>
            </strong>
            <small>SECURITY ENGINEERING</small>
          </div>
        </a>
        <div className="workspace-label">
          <span>WORKSPACE</span>
          <Badge type="dark">LOCAL</Badge>
        </div>
        <nav>
          {menu.map(([id, icon, label]) => (
            <button
              key={id}
              className={`nav-item ${tab === id ? 'active' : ''}`}
              aria-label={label}
              title={label}
              aria-current={tab === id ? 'page' : undefined}
              onClick={() => setTab(id)}
            >
              <Icon name={icon} />
              <span>{label}</span>
              {id === 'findings' && findings.length > 0 && <em>{findings.length}</em>}
              {id === 'repairs' && patch && !patch.applied && <i className="nav-dot" />}
            </button>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <div className="sidebar-note">
            <div className="tiny-label">QUICK TIP</div>
            <p>Checks start automatically</p>
            <span>Use Test details only if you want to inspect or add checks.</span>
          </div>
          <button className="system-pill" onClick={() => setTab('settings')}>
            <span className={`live-dot ${health ? '' : 'offline'}`} />
            <span>{health ? 'Backend connected' : 'Connecting to backend'}</span>
            <Icon name="arrow" size={15} />
          </button>
          <div className="sidebar-version">
            PROJECT SERA <span>v{health?.version || '2.1.0'}</span>
          </div>
        </div>
      </aside>
      <div className="main-shell">
        <header className="topbar">
          <div className="breadcrumb">
            <button className="home-link" disabled={busy} onClick={home}>
              Start page
            </button>{' '}
            <span>/</span> <strong>{navTitle}</strong>
          </div>
          <div className="topbar-right">
            <span className="local-note">
              <Icon name="shield" size={15} /> Source stays local unless AI or online checks are enabled
            </span>
            <div className="avatar">SC</div>
          </div>
        </header>
        <main>
          <div className="page-heading">
            <div>
              <h1>{navTitle}</h1>
              <p>{messages[tab]}</p>
            </div>
            {workflow && project && (
              <div className="heading-actions">
                <Button icon="upload" disabled={busy} onClick={upload}>
                  Import ZIP
                </Button>
                <Button icon="plus" disabled={busy} onClick={create}>
                  New project
                </Button>
                <Button icon="spark" disabled={busy} onClick={generate}>
                  Generate with AI
                </Button>
              </div>
            )}
          </div>
          <input
            ref={uploadRef}
            type="file"
            accept=".zip,application/zip"
            hidden
            onChange={(e) => {
              const f = e.target.files[0];
              e.target.value = '';
              doAction(() => importZip(f));
            }}
          />
          {error && (
            <div className="alert error" role="alert">
              <Icon name="info" />
              <div>
                <strong>Something needs attention</strong>
                <p>{error}</p>
              </div>
              <button className="icon-button" onClick={() => setError('')} aria-label="Dismiss error">
                <Icon name="close" />
              </button>
            </div>
          )}
          {notice && (
            <div className="alert success" role="status">
              <Icon name="check" />
              <p>{notice}</p>
            </div>
          )}
          {busy && (
            <div className="job-banner" aria-live="polite">
              <div className="spinner" />
              <div>
                <strong>{job?.message || 'Working on your request…'}</strong>
                <small>{job ? `Job ${job.id.slice(0, 8)} · ${job.status}` : 'Preparing the operation'}</small>
              </div>
              {typeof job?.progress === 'number' && (
                <div className="job-progress">
                  <span
                    style={{ width: `${Math.min(100, job.progress <= 1 ? job.progress * 100 : job.progress)}%` }}
                  />
                </div>
              )}
            </div>
          )}
          {tab === 'workbench' && !project && health && (
            <div className="setup-link-banner">
              <p><b>Ready for AI and automatic testing?</b> Choose an Ollama model and prepare Docker in System status.</p>
              <Button disabled={busy} onClick={() => setTab('settings')}>Set up my tools</Button>
            </div>
          )}
          {(workflow || tab === 'tests') && (
            <div className="project-toolbar">
              <div className="project-picker">
                <Icon name="folder" />
                <select
                  aria-label="Select project"
                  value={project?.id || ''}
                  disabled={busy}
                  onChange={(e) => {
                    if (e.target.value) {
                      if (dirty && !confirm('Discard unsaved editor changes and switch projects?')) return;
                      doAction(() => selectProject(e.target.value));
                    }
                  }}
                >
                  <option value="">Select a project</option>
                  {projects.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                    </option>
                  ))}
                </select>
                {project && <span className="revision">r{project.revision}</span>}
              </div>
              <div className="project-meta">
                {project ? (
                  <>
                    <span>{Object.keys(files).length} files</span>
                    <Badge type={dirty ? 'warning' : 'success'}>{dirty ? 'Unsaved changes' : 'Saved'}</Badge>
                    <button
                      className="icon-button"
                      title="Download project ZIP"
                      aria-label="Download project ZIP"
                      disabled={busy}
                      onClick={() =>
                        doAction(async () => {
                          await saveProject();
                          await download(`/projects/${project.id}/download`, `${project.name}.zip`);
                        })
                      }
                    >
                      <Icon name="download" />
                    </button>
                  </>
                ) : (
                  <span>No project loaded</span>
                )}
                <select
                  className="demo-select"
                  aria-label="Load a demo project"
                  value=""
                  disabled={busy}
                  onChange={(e) => {
                    if (e.target.value && canSwitch())
                      doAction(async () => {
                        const sampleId = e.target.value;
                        await selectProject(await api(`/examples/${sampleId}`, { method: 'POST' }));
                        if (sampleId === 'javascript-security') {
                          setStrategy('deterministic');
                          setSemgrep(false);
                          setLlm(false);
                          setAttempts(2);
                        }
                        setTab('workbench');
                        setNotice('Demo loaded. Run a scan to see real findings.');
                      });
                  }}
                >
                  <option value="">Try a sample project</option>
                  {examples.map((e) => (
                    <option key={e.id} value={e.id}>
                      {e.name}
                    </option>
                  ))}
                </select>
              </div>
            </div>
          )}
          {workflow && project && (
            <div className="path-row">
              {['workbench', 'findings', 'repairs'].map((key, i) => (
                <button
                  key={key}
                  className={key === tab ? 'selected' : ''}
                  disabled={busy || (i === 1 && !report) || (i === 2 && !patch)}
                  onClick={() => setTab(key)}
                >
                  <b>{i + 1}</b>
                  {['Scan code', 'Fix & check', 'Review fix'][i]}
                </button>
              ))}
            </div>
          )}
          {tab === 'workbench' && !project && (
            <Intro
              {...{ busy, projects, Icon }}
              onDemo={() => doAction(guidedDemo)}
              onUpload={upload}
              onCreate={create}
              onGenerate={generate}
              onOpen={(id) => doAction(() => selectProject(id))}
            />
          )}
          {tab === 'workbench' && project && (
            <>
              <div className="workspace-grid">
                <Panel
                  title="Source workspace"
                  kicker={project?.name || 'REPOSITORY'}
                  actions={
                    <Button
                      icon="save"
                      variant="subtle small"
                      disabled={!dirty || busy}
                      onClick={() =>
                        doAction(async () => {
                          await saveProject();
                          setNotice('Source saved.');
                        })
                      }
                    >
                      Save changes
                    </Button>
                  }
                  className="editor-panel"
                >
                  {project ? (
                    <>
                      <div className="editor-layout">
                        <div className="file-tree">
                          <div className="tree-title">
                            FILES{' '}
                            <button
                              className="icon-button small"
                              aria-label="Add file"
                              title="Add file"
                              onClick={() => {
                                setNewFile('');
                                setModal('file');
                              }}
                            >
                              <Icon name="plus" size={15} />
                            </button>
                          </div>
                          {filePaths.map((path) => (
                            <button
                              key={path}
                              className={`file-item ${activeFile === path ? 'selected' : ''}`}
                              title={path}
                              onClick={() => setActiveFile(path)}
                            >
                              <Icon name="file" size={14} />
                              <span>{path}</span>
                            </button>
                          ))}
                        </div>
                        <div className="editor-body">
                          <div className="editor-tab">
                            <span>
                              <Icon name="code" size={14} />
                              {activeFile || 'Select a file'}
                              {dirty && <i />}
                            </span>
                            <button
                              className="icon-button small"
                              disabled={!activeFile || busy}
                              aria-label="Remove current file"
                              title="Remove file from working copy"
                              onClick={() => {
                                if (
                                  !confirm(`Remove ${activeFile} from the working copy? Save changes to persist.`)
                                )
                                  return;
                                const f = { ...files };
                                delete f[activeFile];
                                setFiles(f);
                                setActiveFile(firstSource(f));
                              }}
                            >
                              <Icon name="trash" size={14} />
                            </button>
                          </div>
                          <div className="editor-code">
                            <div className="line-numbers" ref={lineRef}>
                              {currentText.split('\n').map((_, i) => (
                                <span key={i}>{i + 1}</span>
                              ))}
                            </div>
                            <textarea
                              aria-label="Source code editor"
                              spellCheck="false"
                              value={currentText}
                              disabled={!activeFile || busy}
                              onScroll={(e) => {
                                if (lineRef.current) lineRef.current.scrollTop = e.target.scrollTop;
                              }}
                              onChange={(e) => setFiles((f) => ({ ...f, [activeFile]: e.target.value }))}
                              onKeyDown={(e) => {
                                if (e.key === 'Tab') {
                                  e.preventDefault();
                                  const target = e.currentTarget,
                                    start = target.selectionStart,
                                    end = target.selectionEnd;
                                  setFiles((f) => ({
                                    ...f,
                                    [activeFile]: currentText.slice(0, start) + '    ' + currentText.slice(end),
                                  }));
                                  requestAnimationFrame(() => {
                                    target.selectionStart = target.selectionEnd = start + 4;
                                  });
                                }
                              }}
                            />
                          </div>
                          <div className="editor-status">
                            <span>{activeFile.split('.').pop()?.toUpperCase() || 'SOURCE'}</span>
                            <span>
                              UTF-8 <b>·</b> {currentText.split('\n').length} lines
                            </span>
                          </div>
                        </div>
                      </div>
                    </>
                  ) : (
                    <Empty
                      icon="code"
                      title="Your code starts here"
                      action={
                        <Button icon="upload" onClick={() => uploadRef.current.click()}>
                          Import a repository
                        </Button>
                      }
                    >
                      Import a ZIP, create a project, or load a sample to explore the complete workflow.
                    </Empty>
                  )}
                </Panel>
                <Panel title="Scan code" kicker="STEP 1" className="scan-panel">
                  <div className="guide-scan">
                    <Button
                      icon="scan"
                      variant="primary full"
                      disabled={!project || busy}
                      onClick={() => doAction(() => scanProject())}
                    >
                      Scan code <Icon name="arrow" size={16} />
                    </Button>
                    <p>
                      Scans save your changes first. After the scan, choose Fix &amp; check to prepare a change.
                    </p>
                  </div>
                  <div className="scan-engine">
                    <div className="engine-icon">
                      <Icon name="scan" />
                    </div>
                    <div>
                      <strong>Built-in security analysis</strong>
                      <small>Python AST + language-specific rules</small>
                    </div>
                    <Badge type="success">Always on</Badge>
                  </div>
                  <div className="option-list">
                    <label>
                      <input type="checkbox" checked={useBandit} onChange={(e) => setBandit(e.target.checked)} />
                      <span>
                        <strong>Bandit</strong>
                        <small>{jsLab ? 'Optional Python test helper scan. The application uses JavaScript.' : 'Python security checks'}</small>
                      </span>
                      <ToolDot health={health} id="bandit" />
                    </label>
                    <label>
                      <input type="checkbox" checked={useSemgrep} onChange={(e) => setSemgrep(e.target.checked)} />
                      <span>
                        <strong>Semgrep</strong>
                        <small>Bundled security rules</small>
                      </span>
                      <ToolDot health={health} id="semgrep" />
                    </label>
                    <label>
                      <input type="checkbox" checked={llm} onChange={(e) => setLlm(e.target.checked)} />
                      <span>
                        <strong>AI security reasoning</strong>
                        <small>Source sent to your chosen provider</small>
                      </span>
                      <Icon name="spark" size={15} />
                    </label>
                    <label>
                      <input type="checkbox" checked={online} onChange={(e) => setOnline(e.target.checked)} />
                      <span>
                        <strong>Live dependency audit</strong>
                        <small>Pinned package names sent to OSV</small>
                      </span>
                      <Icon name="external" size={14} />
                    </label>
                  </div>
                  {llm && (
                    <>
                      <ProviderFields
                        health={health}
                        provider={provider}
                        setProvider={setProvider}
                        model={model}
                        setModel={setModel}
                      />
                      <label className="check-label triage-consent">
                        <input type="checkbox" checked={triage} onChange={(e) => setTriage(e.target.checked)} />
                        AI triage · ask for a second opinion on up to 24 warnings. Uses one extra request.
                      </label>
                    </>
                  )}
                  <details className="advanced">
                    <summary>Advanced scanners</summary>
                    <label className="check-label">
                      <input type="checkbox" checked={pipAudit} onChange={(e) => setPipAudit(e.target.checked)} />{' '}
                      pip-audit (requires tool + network)
                    </label>
                    <label className="check-label">
                      <input type="checkbox" checked={npmAudit} onChange={(e) => setNpmAudit(e.target.checked)} />{' '}
                      npm audit (requires lockfile + network)
                    </label>
                  </details>
                  <div className="scan-footer">
                    <p>
                      <Icon name="info" size={14} />
                      Only enabled, available tools can provide results. AI and online checks can send data to
                      other services.
                    </p>
                  </div>
                </Panel>
              </div>
              <div className="panel guide-box">
                <DockerInfo health={health} />
              </div>
            </>
          )}

          {tab === 'findings' &&
            (report ? (
              <>
                <div className="section-top">
                  <div>
                    <Badge type="neutral">SCAN {report.id?.slice(0, 8)}</Badge>
                    {report.scope === 'candidate' && <Badge type="warning">Candidate preview</Badge>}
                    <span className="muted">
                      {' '}
                      Revision {report.revision} · {date(report.created_at)}
                    </span>
                    {project?.revision !== report.revision && <Badge type="warning">Earlier revision</Badge>}
                  </div>
                  <div className="button-row">
                    {['json', 'sarif', 'html', 'csv'].map((format) => (
                      <Button
                        key={format}
                        variant="small"
                        disabled={busy}
                        onClick={() =>
                          doAction(() =>
                            download(
                              `/scans/${report.id}/export?format=${format}`,
                              `securecodeai-report.${format}`,
                            ),
                          )
                        }
                      >
                        {format.toUpperCase()}
                      </Button>
                    ))}
                  </div>
                </div>
                <div className="stats-grid">
                  <Stat
                    label="Total findings"
                    value={report.summary?.total ?? findings.length}
                    sub="Across completed engines"
                  />
                  <Stat
                    label="Critical + high"
                    value={findings.filter((f) => ['critical', 'high'].includes(f.severity)).length}
                    sub="Prioritize these for review"
                    accent="danger"
                  />
                  <Stat
                    label="Maximum risk"
                    value={report.summary?.risk_score ?? '—'}
                    sub="Heuristic / 100 · not CVSS"
                  />
                  <Stat
                    label="Files analyzed"
                    value={report.summary?.files_scanned ?? Object.keys(files).length}
                    sub="See engine coverage below"
                  />
                </div>
                {report.triage && (
                  <section className="panel guide-box">
                    <div className="guide-label">AI TRIAGE · {report.triage.status.toUpperCase()}</div>
                    <h3>
                      {report.triage.counts.supported} supported · {report.triage.counts.uncertain} uncertain ·{' '}
                      {report.triage.counts.likely_false_positive} likely false alarms
                    </h3>
                    <p>
                      {report.triage.message} These labels help you prioritize. The original findings still count
                      during validation.
                    </p>
                    {report.triage.counts.likely_false_positive > 0 && (
                      <label className="check-label">
                        <input
                          type="checkbox"
                          checked={hideFalse}
                          onChange={(e) => setHideFalse(e.target.checked)}
                        />
                        Hide likely false alarms in this list
                      </label>
                    )}
                  </section>
                )}
                <div className="analysis-grid">
                  <Panel
                    title="Findings"
                    kicker="REVIEW & REMEDIATE"
                    actions={
                      <div className="button-row">
                        <select
                          aria-label="Repair strategy"
                          value={strategy}
                          onChange={(e) => setStrategy(e.target.value)}
                        >
                          <option value="deterministic">Local fix · no AI</option>
                          <option value="llm">AI fix</option>
                        </select>
                        <Button
                          icon="repair"
                          variant="primary small"
                          disabled={busy || !project || findings.length === 0}
                          onClick={() => doAction(makePatch)}
                        >
                          Fix &amp; check
                        </Button>
                      </div>
                    }
                  >
                    <div className="mini-tip">
                      We prepare checks automatically, scan the change and try both versions in Docker. Nothing
                      changes until you approve.{' '}
                      {chosenTests && !dirty
                        ? 'Your reviewed checks are selected.'
                        : 'Local checks will be selected automatically.'}
                      {report.config?.llm && (
                        <p>The follow-up scan will also send the proposed code to {report.config.provider}.</p>
                      )}
                      {strategy === 'deterministic' &&
                        findings.length > 0 &&
                        !findings.some((f) => f.auto_fixable) && (
                          <p>
                            <b>No local fix is marked available.</b> Try an AI fix or edit the code yourself.
                          </p>
                        )}
                    </div>
                    {jsLab && <p className="mini-tip"><b>JavaScript lab</b> · Local fix handles the three built-in warnings. Docker runs three feature tests and four security checks. AI proposals can vary. If one fails, return here and choose Local fix.</p>}
                    {strategy === 'llm' && (
                      <div className="inline-config">
                        <ProviderFields
                          health={health}
                          provider={provider}
                          setProvider={setProvider}
                          model={model}
                          setModel={setModel}
                        />
                        <label className="attempts">
                          Maximum proposals
                          <select value={attempts} onChange={(e) => setAttempts(Number(e.target.value))}>
                            <option value="1">1 · Single attempt</option>
                            <option value="2">2 · Retry once</option>
                            <option value="3">3 · Retry twice</option>
                          </select>
                        </label>
                        <p className="helper">
                          Each proposal sends source and findings to your provider. A retry includes validation
                          feedback. AI scans may make another request per proposal. Charges may apply.
                        </p>
                      </div>
                    )}
                    <div className="findings-filters">
                      <div className="search-input">
                        <Icon name="search" size={16} />
                        <input
                          placeholder="Search by file, issue or CWE"
                          aria-label="Search findings"
                          value={query}
                          onChange={(e) => setQuery(e.target.value)}
                        />
                      </div>
                      <select
                        aria-label="Filter severity"
                        value={filter}
                        onChange={(e) => setFilter(e.target.value)}
                      >
                        <option value="all">All severities</option>
                        {severityOrder.map((s) => (
                          <option key={s} value={s}>
                            {s[0].toUpperCase() + s.slice(1)}
                          </option>
                        ))}
                      </select>
                    </div>
                    <div className="findings-list">
                      {visibleFindings.length ? (
                        visibleFindings.map((f) => (
                          <div className={`finding severity-${f.severity}`} key={f.id + f.cwe}>
                            <button
                              className="finding-head"
                              onClick={() => setExpanded((v) => ({ ...v, [f.id]: !v[f.id] }))}
                              aria-expanded={!!expanded[f.id]}
                            >
                              <div className="finding-primary">
                                <div>
                                  <Badge type={f.severity}>{f.severity}</Badge>
                                  <span className="finding-cwe">{f.cwe}</span>
                                  <span className="finding-engine">{f.source}</span>
                                </div>
                                <h4>{f.title}</h4>
                                {f.triage && (
                                  <Badge type={f.triage.verdict === 'supported' ? 'warning' : 'neutral'}>
                                    AI · {f.triage.verdict.replaceAll('_', ' ')}
                                  </Badge>
                                )}
                                <span className="finding-location">
                                  <Icon name="file" size={13} />
                                  {f.file}:{f.line}
                                  <b>·</b>
                                  {Math.round(number(f.confidence) * 100)}% confidence
                                </span>
                              </div>
                              <div className="finding-score">
                                <strong>{f.risk_score}</strong>
                                <small>risk</small>
                                <Icon name="down" size={14} className={expanded[f.id] ? 'rotated' : ''} />
                              </div>
                            </button>
                            {expanded[f.id] && (
                              <div className="finding-details">
                                <p>{f.description}</p>
                                {f.triage && (
                                  <p>
                                    <b>AI review</b> · {f.triage.reason}
                                  </p>
                                )}
                                <Code value={f.evidence} />
                                <div className="recommendation">
                                  <Icon name="repair" size={16} />
                                  <div>
                                    <strong>Recommended change</strong>
                                    <p>{f.recommendation}</p>
                                  </div>
                                </div>
                                <div className="finding-actions">
                                  <Badge type={f.auto_fixable ? 'success' : 'neutral'}>
                                    {f.auto_fixable ? 'Local fix supported' : 'Contextual review needed'}
                                  </Badge>
                                  <Button
                                    variant="small subtle"
                                    icon="code"
                                    onClick={() => {
                                      setActiveFile(f.file);
                                      setTab('workbench');
                                    }}
                                  >
                                    Open source
                                  </Button>
                                </div>
                              </div>
                            )}
                          </div>
                        ))
                      ) : (
                        <Empty
                          icon="shield"
                          title={findings.length ? 'No matching findings' : 'No findings in completed checks'}
                        >
                          {findings.length
                            ? 'Try a different filter.'
                            : 'This is an observation from the engines that ran, not a guarantee that the project is secure.'}
                        </Empty>
                      )}
                    </div>
                  </Panel>
                  <div className="analysis-side">
                    <Panel title="Pipeline coverage" kicker="ENGINE STATUS">
                      <div className="stage-list">
                        {arr(report.stages).map((s, i) => (
                          <div className="stage-card" key={i}>
                            <div>
                              <strong>{s.name}</strong>
                              <Status status={s.status} />
                            </div>
                            <p>{s.message}</p>
                            <small>
                              {arr(s.findings).length} findings · {number(s.duration_ms).toFixed(0)} ms
                            </small>
                          </div>
                        ))}
                      </div>
                    </Panel>
                    <Panel title="Syntax checks">
                      <Checks checks={report.syntax} />
                    </Panel>
                  </div>
                </div>
                {arr(report.stages)
                  .filter((s) => s.details?.inventory)
                  .map((s, i) => (
                    <Panel key={i} title="Dependency inventory" kicker="DECLARED PACKAGES">
                      <p className="panel-description">
                        Versions without an exact resolved pin may remain unaudited. Offline inventory is not a
                        vulnerability verdict.
                      </p>
                      <div className="table-wrap">
                        <table>
                          <thead>
                            <tr>
                              <th>Package</th>
                              <th>Version / constraint</th>
                              <th>Ecosystem</th>
                              <th>Source / coverage</th>
                            </tr>
                          </thead>
                          <tbody>
                            {arr(s.details.inventory).map((p, j) => (
                              <tr key={j}>
                                <td>{p.name || p.package}</td>
                                <td>
                                  <code>{p.version || p.constraint || p.specifier || 'unresolved'}</code>
                                </td>
                                <td>{p.ecosystem || '—'}</td>
                                <td>{p.file || p.source || p.status || '—'}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                      <details className="details-pad">
                        <summary>Full coverage details</summary>
                        <Code value={s.details} />
                      </details>
                    </Panel>
                  ))}
                <History
                  history={history}
                  busy={busy}
                  onScan={(id) => doAction(async () => setReport(await api(`/scans/${id}`)))}
                  onPatch={(id) =>
                    doAction(async () => {
                      setPatch(await api(`/patches/${id}`));
                      setTab('repairs');
                    })
                  }
                />
              </>
            ) : (
              <Empty
                icon="scan"
                title="Start with a security scan"
                action={
                  <Button
                    icon="scan"
                    variant="primary"
                    disabled={!project || busy}
                    onClick={() => doAction(() => scanProject())}
                  >
                    Analyze project
                  </Button>
                }
              >
                Load a project in the workbench. Findings will include source locations, evidence, CWE categories,
                and remediation guidance.
              </Empty>
            ))}

          {tab === 'repairs' &&
            (patch ? (
              <>
                <div className="section-top">
                  <div>
                    <Badge type="neutral">PATCH {patch.id?.slice(0, 8)}</Badge>
                    <span className="muted">
                      {' '}
                      Based on r{patch.base_revision} · {patch.strategy}
                    </span>
                    {patch.applied && <Badge type="success">Applied</Badge>}
                  </div>
                  <div className="button-row">
                    {jsLab && patch.strategy === 'llm' && !patch.applied && patch.validation?.status !== 'verified' && (
                      <Button disabled={busy || dirty || stalePatch || !report} onClick={() => doAction(async () => {
                        setStrategy('deterministic');
                        await fixSaved(project, report, 'deterministic');
                      })}>Try local fix</Button>
                    )}
                    <Button
                      icon="file"
                      disabled={busy}
                      onClick={() =>
                        doAction(() => download('/patches/' + patch.id + '/evidence', 'validation-summary.json'))
                      }
                    >
                      Check summary
                    </Button>
                    <Button
                      icon="download"
                      disabled={busy}
                      onClick={() =>
                        doAction(() => download(`/patches/${patch.id}/download`, 'securecodeai-patch.zip'))
                      }
                    >
                      Download proposal
                    </Button>
                    <Button
                      icon="scan"
                      disabled={busy || dirty || stalePatch || patch.applied}
                      onClick={() => doAction(validatePatch)}
                    >
                      Check again
                    </Button>
                  </div>
                </div>
                {patch.validation?.before_report?.config?.llm && !patch.applied && (
                  <div className="mini-tip">
                    Check again will repeat the AI scan using {patch.validation.before_report.config.provider}.
                  </div>
                )}
                <Outcome
                  {...{ patch, health, busy }}
                  onTests={() => {
                    setTestBundle(history.test_bundles.find((b) => b.id === patch.test_bundle_id));
                    setTestFile('');
                    setTab('tests');
                  }}
                  onFindings={() => {
                    setReport(patch.validation?.before_report || report);
                    setTab('findings');
                  }}
                  onDownload={() =>
                    doAction(() => download('/projects/' + project.id + '/download', project.name + '.zip'))
                  }
                  onRerun={() => doAction(() => scanProject())}
                />
                {stalePatch && (
                  <div className="mini-tip">
                    This proposal belongs to an earlier revision. Scan the current source to prepare a new fix.
                  </div>
                )}
                <div className="repair-grid">
                  <Panel
                    title="Source changes"
                    kicker="SOURCE COMPARISON"
                    actions={
                      <Badge>
                        {arr(patch.changes).length} {arr(patch.changes).length === 1 ? 'change' : 'changes'}
                      </Badge>
                    }
                  >
                    {patch.diff && (
                      <div className="mini-tip">
                        <b>Red lines are removed. Green lines are added.</b>{' '}
                        {patch.strategy === 'deterministic' &&
                          arr(patch.changes).some((change) => change.file === 'accounts.py') &&
                          patch.validation?.evidence?.origin === 'independent' &&
                          'The account search now passes the name separately from the database query. A name can no longer change the structure of that query.'}
                      </div>
                    )}
                    <div className="diff-view">
                      {txt(patch.diff).trim() ? (
                        txt(patch.diff)
                          .split('\n')
                          .map((line, i) => (
                            <div
                              key={i}
                              className={
                                line.startsWith('+') && !line.startsWith('+++')
                                  ? 'diff-add'
                                  : line.startsWith('-') && !line.startsWith('---')
                                    ? 'diff-remove'
                                    : line.startsWith('@@')
                                      ? 'diff-location'
                                      : ''
                              }
                            >
                              <span className="diff-num">{i + 1}</span>
                              <code>{line || ' '}</code>
                            </div>
                          ))
                      ) : (
                        <Empty icon="repair" title="No automatic changes available">
                          Try AI-assisted repair for context-dependent findings, or revise the source in the
                          workbench. No changes are presented as fixed.
                        </Empty>
                      )}
                    </div>
                    <div className="change-notes">
                      {arr(patch.changes).map((c, i) => (
                        <p key={i}>
                          <Icon name="check" size={15} />
                          <span>
                            <strong>{c.file}</strong> — {c.description || c.rule_id}
                          </span>
                        </p>
                      ))}
                      {arr(patch.notes).map((n, i) => (
                        <p key={`n${i}`}>
                          <Icon name="info" size={15} />
                          <span>{txt(n)}</span>
                        </p>
                      ))}
                    </div>
                  </Panel>
                  <div>
                    <Panel title="Check results" kicker="REVIEW">
                      <details className="check-list" open={patch.validation?.status === 'failed' || undefined}>
                        <summary>View {patch.validation?.checks?.length || 0} individual checks</summary>
                        <Checks checks={patch.validation?.checks} />
                      </details>
                      {patch.validation?.tests && patch.validation.tests.status !== 'blocked' && (
                        <div className="test-evidence">
                          <div>
                            <strong>Sandbox tests</strong>
                            <Status status={patch.validation.tests.status} />
                          </div>
                          <p>{patch.validation.tests.message}</p>
                          <small>{patch.validation.tests.tests_run ?? 0} tests executed</small>
                          <details>
                            <summary>View output</summary>
                            <Code value={patch.validation.tests.output || patch.validation.tests.details} />
                          </details>
                        </div>
                      )}
                      <div className="apply-section">
                        {patch.diff && patch.validation?.status === 'partial' && !patch.applied && !stalePatch && (
                          <label className="acknowledgement">
                            <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} />
                            <span>I reviewed the incomplete checks. Apply this proposal as unverified.</span>
                          </label>
                        )}
                        <Button
                          icon="check"
                          variant="primary full"
                          disabled={
                            busy ||
                            stalePatch ||
                            !patch.diff ||
                            patch.applied ||
                            !patch.validation ||
                            patch.validation.status === 'failed' ||
                            (patch.validation.status !== 'verified' && !ack) ||
                            dirty
                          }
                          onClick={() => doAction(applyPatch)}
                        >
                          {patch.applied
                            ? 'Patch applied'
                            : !patch.diff
                              ? 'No changes to apply'
                              : 'Apply reviewed patch'}
                        </Button>
                        <p className="helper">
                          {dirty
                            ? 'Save or discard your editor changes before applying this patch.'
                            : patch.applied
                              ? 'The updated files are saved in your project.'
                              : patch.validation?.status === 'failed'
                                ? 'This change cannot be applied.'
                                : 'Applying creates a new project revision. Partial results stay unverified.'}
                        </p>
                      </div>
                    </Panel>
                    {arr(patch.unfixed).length > 0 && (
                      <div className="callout">
                        <Icon name="info" />
                        <div>
                          <strong>{patch.unfixed.length} findings require further review</strong>
                          <p>
                            Some issues need application-specific decisions. Review remaining findings after
                            applying a patch.
                          </p>
                        </div>
                      </div>
                    )}
                  </div>
                </div>
                <History
                  history={history}
                  busy={busy}
                  onScan={(id) =>
                    doAction(async () => {
                      setReport(await api(`/scans/${id}`));
                      setTab('findings');
                    })
                  }
                  onPatch={(id) =>
                    doAction(async () => {
                      setPatch(await api(`/patches/${id}`));
                      setAck(false);
                    })
                  }
                />
              </>
            ) : (
              <Empty
                icon="repair"
                title="A real patch, with a reviewable diff"
                action={
                  <Button
                    icon="scan"
                    variant="primary"
                    disabled={!project || busy}
                    onClick={() => doAction(() => scanProject())}
                  >
                    Find vulnerabilities first
                  </Button>
                }
              >
                Run a scan, then choose “Fix &amp; check.” Supported local fixes work without an API key. AI fixes
                use the provider configured in your environment.
              </Empty>
            ))}

          {tab === 'tests' && (
            <>
              <section className="panel guide-box">
                <span className="eyebrow">AUTOMATIC CHECKS</span>
                <h3>What are these tests checking?</h3>
                <p>A test is a small piece of code that calls a feature and checks the result. During <b>Fix &amp; check</b>, the app prepares the available checks and runs them in Docker when it is ready.</p>
                <div className="checks-intro">
                  <div><strong>1. Do normal features work?</strong><p>{files['app.js'] ? 'In the JavaScript lab, 2 + 3 should still give 5 after the fix.' : 'In the SQLite lab, searching for Alice should still return Alice after the fix.'}</p></div>
                  <div><strong>2. Can a check detect the problem?</strong><p>{files['app.js'] ? 'The JavaScript lab checks that formatting tags appear as plain text, and that the calculator rejects non-math input.' : 'An unusual name should remain ordinary text. A behavior check must demonstrate the problem on the original code.'}</p></div>
                  <div><strong>3. Does the fixed version pass?</strong><p>Run those same checks on the proposal. The problem check should now pass and the existing features should still work.</p></div>
                </div>
                <div className="check-meaning">
                  <p><b>For the guided demo and JavaScript review lab</b>, the checks are included. Go straight to <b>Fix &amp; check</b>.</p>
                  <p><b>For your own project</b>, include its existing tests. You can add checks below when the app needs more evidence about a specific feature. Missing behavior tests leave the result partial.</p>
                </div>
                {patch?.validation && <VerificationGates validation={patch.validation} compact />}
                <div className="simple-row">
                  <Button variant="primary" disabled={busy} onClick={() => setTab(report ? 'findings' : 'workbench')}>
                    {report ? 'Back to findings' : 'Open workbench'}
                  </Button>
                  {patch && <Button disabled={busy} onClick={() => setTab('repairs')}>Review fix</Button>}
                  {!health?.sandbox?.available && <Button disabled={busy} onClick={() => setTab('settings')}>Set up runtime checks</Button>}
                </div>
                <DockerInfo health={health} />
              </section>
              <details className="advanced-tests" key={project?.id}>
                <summary>Advanced · Inspect, generate or add test files</summary>
              <div className="tests-top">
                <Panel title="Prepare extra checks" kicker="OPTIONAL">
                  <p className="panel-description">
                    Local checks can run on the original in Docker. With AI, your provider receives the source and
                    suggests tests for you to review.
                  </p>
                  <div className="test-config">
                    <label>
                      Generation method
                      <select
                        value={testProvider}
                        onChange={(e) => {
                          setTestProvider(e.target.value);
                          setTestModel('');
                        }}
                      >
                        <option value="local">Local source-policy tests</option>
                        {arr(health?.providers).map((p) => (
                          <option key={p.id} value={p.id}>
                            {p.label}
                            {p.configured ? '' : ' · not configured'}
                          </option>
                        ))}
                      </select>
                    </label>
                    <Button
                      icon="flask"
                      variant="primary"
                      disabled={!project || busy}
                      onClick={() => doAction(generateTests)}
                    >
                      Generate tests
                    </Button>
                  </div>
                  {testProvider !== 'local' && (
                    <label className="model-field">
                      Model override
                      <input
                        value={testModel}
                        placeholder="Leave blank to use configured model"
                        onChange={(e) => setTestModel(e.target.value)}
                      />
                    </label>
                  )}
                  <div className="callout inline">
                    <Icon name="shield" />
                    <p>
                      Submitted code runs only in the restricted Docker sandbox. If Docker or the image is
                      unavailable, execution is blocked and reported honestly.
                    </p>
                  </div>
                </Panel>
                <Panel title="Execution environment" kicker="DOCKER SANDBOX">
                  <div className="sandbox-summary">
                    <div className="sandbox-icon">
                      <Icon name="shield" size={25} />
                    </div>
                    <Status status={health?.sandbox?.available ? 'available' : 'blocked'} />
                    <p>{health?.sandbox?.message || 'Checking the sandbox…'}</p>
                    <small>{health?.sandbox?.image}</small>
                  </div>
                </Panel>
              </div>
              {testBundle ? (
                <Panel
                  title={testBundle.provider === 'user' ? 'Your test files' : 'Generated test bundle'}
                  kicker={
                    testBundle.provider === 'user'
                      ? 'REVIEWED CHECKS'
                      : testBundle.provider === 'local'
                        ? 'AUTOMATIC CHECKS'
                        : 'AI CHECKS'
                  }
                  actions={
                    <Button
                      icon="download"
                      variant="small"
                      disabled={busy}
                      onClick={() =>
                        doAction(() => download(`/tests/${testBundle.id}/download`, 'securecodeai-tests.zip'))
                      }
                    >
                      Download tests
                    </Button>
                  }
                >
                  <p className="panel-description">{testBundle.explanation}</p>
                  {testPreview && (
                    <div className="test-result">
                      <b>Original with added tests</b>
                      <Status status={testPreview.status} />
                      <span>{testPreview.message}</span>
                      <small>{testPreview.tests_run ?? 0} tests executed</small>
                    </div>
                  )}
                  <div className="test-file-tabs">
                    {Object.keys(testBundle.files || {}).map((f) => (
                      <button
                        className={(testFile || Object.keys(testBundle.files || {})[0]) === f ? 'selected' : ''}
                        key={f}
                        onClick={() => setTestFile(f)}
                      >
                        <Icon name="file" size={14} />
                        {f}
                      </button>
                    ))}
                  </div>
                  <Code
                    value={
                      testBundle.files?.[testFile || Object.keys(testBundle.files || {})[0]] ||
                      'Select a generated file.'
                    }
                  />
                  {testPreview?.output && (
                    <details className="details-pad">
                      <summary>Execution output</summary>
                      <Code value={testPreview.output} />
                    </details>
                  )}
                </Panel>
              ) : (
                <Empty icon="flask" title="No extra tests selected">
                  The guided demo prepares its checks automatically. Use this advanced section when you want to
                  add checks for a specific behavior in your own project.
                </Empty>
              )}
              <ExtraTests
                {...{ project, report, busy, dirty, doAction, api, testBundle }}
                selectedId={chosenTests}
                onApproved={approveTests}
                onClear={() => setChosenTests(null)}
              />
              </details>
            </>
          )}

          {tab === 'benchmarks' && (
            <Research {...{ api, doAction, poll, download, health, busy }}>
              <Panel title="Run a controlled comparison" kicker="BENCHMARK CONFIGURATION">
                <div className="benchmark-config">
                  <label>
                    Analysis mode
                    <select value={benchmarkMode} onChange={(e) => setBenchmarkMode(e.target.value)}>
                      <option value="static">Static analysis</option>
                      <option value="llm">LLM analysis</option>
                      <option value="hybrid">Hybrid · static + LLM</option>
                      <option value="hybrid_tests">Hybrid + security tests</option>
                    </select>
                  </label>
                  <label>
                    Dataset
                    <div className="dataset-label">
                      <Icon name="file" />
                      {customCases ? `Custom · ${customCases.length} cases` : 'Bundled synthetic sanity checks'}
                    </div>
                  </label>
                  <Button icon="upload" disabled={busy} onClick={() => benchmarkUploadRef.current.click()}>
                    Import cases
                  </Button>
                  <Button
                    icon="play"
                    variant="primary"
                    disabled={busy}
                    onClick={() =>
                      doAction(async () => {
                        const result = await poll(
                          await api('/benchmarks', {
                            method: 'POST',
                            body: JSON.stringify({
                              mode: benchmarkMode,
                              provider,
                              model: model.trim() || null,
                              dataset: 'demo',
                              ...(customCases ? { cases: customCases } : {}),
                            }),
                          }),
                        );
                        setBenchmark(result);
                        await refresh();
                      })
                    }
                  >
                    Run benchmark
                  </Button>
                </div>
                {benchmarkMode !== 'static' && (
                  <div className="inline-config">
                    <ProviderFields
                      health={health}
                      provider={provider}
                      setProvider={setProvider}
                      model={model}
                      setModel={setModel}
                    />
                  </div>
                )}
                <input
                  ref={benchmarkUploadRef}
                  hidden
                  type="file"
                  accept=".json"
                  onChange={(e) => {
                    const f = e.target.files[0];
                    e.target.value = '';
                    if (!f) return;
                    doAction(async () => {
                      const data = JSON.parse(await f.text());
                      const cases = Array.isArray(data) ? data : data.cases;
                      if (!Array.isArray(cases) || !cases.length)
                        throw new Error(
                          'Expected a JSON array of labeled cases, or an object with a cases array.',
                        );
                      setCustomCases(cases);
                      setNotice(`${cases.length} benchmark cases loaded.`);
                    });
                  }}
                />
                <div className="benchmark-caveat">
                  <Icon name="info" size={16} />
                  <p>
                    The bundled set is synthetic and checks that the pipeline works. It is not BigVul, DiverseVul,
                    or CVEfixes, and it does not establish research-level performance. Use held-out, independently
                    labeled repositories for formal evaluation.
                    {customCases && (
                      <button className="link-button" onClick={() => setCustomCases(null)}>
                        Reset to bundled cases
                      </button>
                    )}
                  </p>
                </div>
              </Panel>
              {benchmark && (
                <>
                  <div className="section-top">
                    <div>
                      <Badge>{benchmark.mode}</Badge>
                      <span className="muted">
                        {' '}
                        {benchmark.dataset} · {date(benchmark.created_at)}
                      </span>
                    </div>
                    <div className="button-row">
                      {['json', 'csv'].map((f) => (
                        <Button
                          variant="small"
                          key={f}
                          disabled={busy}
                          onClick={() =>
                            doAction(() =>
                              download(
                                `/benchmarks/${benchmark.id}/export?format=${f}`,
                                `securecodeai-benchmark.${f}`,
                              ),
                            )
                          }
                        >
                          {f.toUpperCase()}
                        </Button>
                      ))}
                    </div>
                  </div>
                  <div className="stats-grid">
                    <Stat label="Precision" value={pct(benchmark.metrics?.precision)} sub="TP / (TP + FP)" />
                    <Stat label="Recall" value={pct(benchmark.metrics?.recall)} sub="TP / (TP + FN)" />
                    <Stat
                      label="F1 score"
                      value={pct(benchmark.metrics?.f1)}
                      sub="Balance of precision and recall"
                    />
                    <Stat
                      label="Coverage"
                      value={pct(benchmark.metrics?.coverage)}
                      sub="Cases with usable results"
                    />
                  </div>
                  <div className="benchmark-results">
                    <Panel title="Confusion matrix" kicker="CASE-LEVEL LABELS">
                      <div className="confusion-grid">
                        <div className="positive">
                          <small>TRUE POSITIVES</small>
                          <strong>{benchmark.metrics?.tp ?? '—'}</strong>
                          <span>Vulnerable, detected</span>
                        </div>
                        <div className="negative">
                          <small>FALSE POSITIVES</small>
                          <strong>{benchmark.metrics?.fp ?? '—'}</strong>
                          <span>Safe, flagged</span>
                        </div>
                        <div className="negative">
                          <small>FALSE NEGATIVES</small>
                          <strong>{benchmark.metrics?.fn ?? '—'}</strong>
                          <span>Vulnerable, missed</span>
                        </div>
                        <div className="positive">
                          <small>TRUE NEGATIVES</small>
                          <strong>{benchmark.metrics?.tn ?? '—'}</strong>
                          <span>Safe, not flagged</span>
                        </div>
                      </div>
                    </Panel>
                    <Panel title="Per-case results" kicker="AUDIT TRAIL">
                      <div className="table-wrap">
                        <table>
                          <thead>
                            <tr>
                              <th>Case</th>
                              <th>Expected</th>
                              <th>Detected</th>
                              <th>Status</th>
                            </tr>
                          </thead>
                          <tbody>
                            {arr(benchmark.cases).map((c, i) => (
                              <tr key={i}>
                                <td>{c.id || c.name || `Case ${i + 1}`}</td>
                                <td>
                                  {c.expected_vulnerable === true ||
                                  c.vulnerable === true ||
                                  c.expected === true ||
                                  c.label === true
                                    ? 'Vulnerable'
                                    : c.expected_vulnerable === false ||
                                        c.vulnerable === false ||
                                        c.expected === false ||
                                        c.label === false
                                      ? 'Safe'
                                      : txt(c.expected || c.label || '—')}
                                </td>
                                <td>
                                  {typeof c.predicted_vulnerable === 'boolean'
                                    ? c.predicted_vulnerable
                                      ? 'Yes'
                                      : 'No'
                                    : typeof c.predicted === 'boolean'
                                      ? c.predicted
                                        ? 'Yes'
                                        : 'No'
                                      : typeof c.detected === 'boolean'
                                        ? c.detected
                                          ? 'Yes'
                                          : 'No'
                                        : txt(
                                            c.predicted ??
                                              c.detected ??
                                              c.finding_count ??
                                              c.findings_count ??
                                              '—',
                                          )}
                                </td>
                                <td>
                                  <Status status={c.status || 'completed'} />
                                  {arr(c.reasons).length > 0 && (
                                    <details className="case-reasons">
                                      <summary>Why incomplete?</summary>
                                      <p>{c.reasons.map(txt).join(' ')}</p>
                                    </details>
                                  )}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </Panel>
                  </div>
                </>
              )}
              {benchmarks.length > 1 && (
                <Panel title="Detection comparison" kicker="RECORDED RESULTS">
                  <p className="panel-description">
                    Compare runs on the same dataset and coverage. Missing metrics are left blank; incomplete cases
                    are excluded by the backend.
                  </p>
                  <div className="benchmark-bars">
                    {benchmarks.slice(0, 8).map((b) => (
                      <button key={b.id} className="benchmark-bar-row" onClick={() => setBenchmark(b)}>
                        <div>
                          <strong>{b.mode}</strong>
                          <small>
                            {b.model || b.provider || 'Built-in rules'} · {b.dataset}
                          </small>
                        </div>
                        <div>
                          {['precision', 'recall', 'f1'].map((metric) => (
                            <div className={`metric-bar ${metric}`} key={metric}>
                              <span>{metric === 'f1' ? 'F1' : metric}</span>
                              <div>
                                <i
                                  style={{
                                    width:
                                      b.metrics?.[metric] == null
                                        ? '0%'
                                        : `${Math.min(100, number(b.metrics[metric]) * 100)}%`,
                                  }}
                                />
                              </div>
                              <b>{pct(b.metrics?.[metric])}</b>
                            </div>
                          ))}
                        </div>
                      </button>
                    ))}
                  </div>
                </Panel>
              )}
              <Panel title="Experiment history" kicker="SAVED RUNS">
                {benchmarks.length ? (
                  <div className="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th>Run</th>
                          <th>Mode</th>
                          <th>Model</th>
                          <th>Precision</th>
                          <th>Recall</th>
                          <th>F1</th>
                          <th>Coverage</th>
                        </tr>
                      </thead>
                      <tbody>
                        {benchmarks.map((b) => (
                          <tr
                            key={b.id}
                            className="clickable"
                            onClick={() => setBenchmark(b)}
                            tabIndex={0}
                            onKeyDown={(e) => e.key === 'Enter' && setBenchmark(b)}
                          >
                            <td>{date(b.created_at)}</td>
                            <td>
                              <Badge>{b.mode}</Badge>
                            </td>
                            <td>{b.model || b.provider || 'Local'}</td>
                            <td>{pct(b.metrics?.precision)}</td>
                            <td>{pct(b.metrics?.recall)}</td>
                            <td>{pct(b.metrics?.f1)}</td>
                            <td>{pct(b.metrics?.coverage)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <p className="panel-description">
                    No experiments yet. Start with the static sanity checks, then compare the same cases with
                    configured AI providers.
                  </p>
                )}
              </Panel>
            </Research>
          )}

          {tab === 'settings' && (
            <>
              <Setup {...{ api, doAction, poll, busy }} onUpdated={async (change) => {
                await refresh();
                if (change?.ollamaSelected) {
                  setProvider('ollama');
                  setModel('');
                  setTestModel('');
                  setNotice('Ollama model saved. You can use the AI features now.');
                }
              }} />
              <details className="optional-settings">
                <summary>Other AI providers, scanners and API settings</summary>
              <div className="settings-grid">
                <Panel title="Cloud AI providers" kicker="OPTIONAL">
                  <div className="capability-list">
                    {arr(health?.providers).filter((p) => p.id !== 'ollama').map((p) => (
                      <div className="capability" key={p.id}>
                        <div className="capability-main">
                          <div className="provider-logo">{p.label?.[0] || p.id?.[0]}</div>
                          <div>
                            <strong>{p.label || p.id}</strong>
                            <small>{p.model || 'No default model'}</small>
                          </div>
                          <Status status={p.configured ? 'configured' : 'not_configured'} />
                        </div>
                        <p>
                          {p.message ||
                            'Set the corresponding provider key and model in .env, then restart the backend.'}
                        </p>
                      </div>
                    ))}
                  </div>
                  <p className="panel-description">
                    Use a model available to your account. Provider errors, rate limits, and timeouts remain
                    visible; they do not disable local scanning and supported local repairs.
                  </p>
                </Panel>
                <Panel title="Analysis engines" kicker="INSTALLED TOOLS">
                  <div className="capability-list">
                    {arr(health?.tools).map((t) => (
                      <div className="capability" key={t.id}>
                        <div className="capability-main">
                          <Icon name="scan" />
                          <strong>{t.label || t.id}</strong>
                          <Status status={t.available ? 'available' : 'not_installed'} />
                        </div>
                        <p>{t.message}</p>
                      </div>
                    ))}
                  </div>
                </Panel>
              </div>
              <div className="settings-grid">
                <Panel title="Isolation & persistence" kicker="LOCAL ENVIRONMENT">
                  <div className="checks">
                    <div className="check-row">
                      <strong>Database</strong>
                      <Badge>
                        {typeof health?.database === 'object'
                          ? health.database.engine || health.database.type || txt(health.database)
                          : health?.database || '—'}
                      </Badge>
                    </div>
                    <div className="check-row">
                      <strong>Docker execution</strong>
                      <Status status={health?.sandbox?.available ? 'available' : 'blocked'} />
                    </div>
                  </div>
                  <p className="panel-description">{health?.sandbox?.message}</p>
                  <Code value={health?.sandbox?.image || 'Sandbox image not configured'} />
                </Panel>
                <Panel title="Local API access" kicker="OPTIONAL AUTHENTICATION">
                  <p className="panel-description">
                    If the backend has an API token configured, enter it here for this browser session. This is
                    your local application token, not an AI provider key.
                  </p>
                  <label className="model-field">
                    Application token
                    <input
                      type="password"
                      autoComplete="off"
                      value={apiToken}
                      onChange={(e) => setApiToken(e.target.value)}
                      placeholder="Leave blank if authentication is disabled"
                    />
                  </label>
                  <div className="panel-actions">
                    <Button
                      icon="save"
                      disabled={busy}
                      onClick={() =>
                        doAction(async () => {
                          apiToken
                            ? sessionStorage.setItem('securecodeai_token', apiToken)
                            : sessionStorage.removeItem('securecodeai_token');
                          await refresh();
                          setNotice('Local API access settings saved for this tab.');
                        })
                      }
                    >
                      Save & reconnect
                    </Button>
                  </div>
                </Panel>
              </div>
              <div className="callout">
                <Icon name="info" />
                <div>
                  <strong>What a successful validation means</strong>
                  <p>
                    A passing result is scoped to the analyzers, policies, and tests that actually ran. It does not
                    prove the absence of vulnerabilities. Review application-specific authentication,
                    authorization, business logic, and deployment settings.
                  </p>
                </div>
              </div>
              </details>
            </>
          )}
          <footer className="page-footer">
            <span>
              SecureCodeAI <b>·</b> Detect. Explain. Repair. Validate.
            </span>
            <span>Built for inspectable security research.</span>
          </footer>
        </main>
      </div>
      {modal && (
        <div
          className="modal-backdrop"
          onMouseDown={(e) => {
            if (e.target === e.currentTarget && !busy) setModal(null);
          }}
        >
          <section className="modal" role="dialog" aria-modal="true" aria-labelledby="modal-title">
            <div className="modal-header">
              <div>
                <div className="eyebrow">SECURECODEAI WORKSPACE</div>
                <h2 id="modal-title">
                  {modal === 'generate'
                    ? 'Start with a requirement'
                    : modal === 'file'
                      ? 'Add a source file'
                      : 'Create a project'}
                </h2>
              </div>
              <button
                className="icon-button"
                aria-label="Close dialog"
                disabled={busy}
                onClick={() => setModal(null)}
              >
                <Icon name="close" />
              </button>
            </div>
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (modal === 'file') {
                  if (!newFile.trim()) return;
                  if (Object.hasOwn(files, newFile.trim())) {
                    setError('That file already exists.');
                    return;
                  }
                  setFiles((f) => ({ ...f, [newFile.trim()]: '' }));
                  setActiveFile(newFile.trim());
                  setModal(null);
                  return;
                }
                doAction(async () => {
                  if (modal === 'generate') {
                    const result = await poll(
                      await api('/generate', {
                        method: 'POST',
                        body: JSON.stringify({
                          name: name.trim() || 'AI-generated project',
                          requirement,
                          language,
                          provider,
                          model: model.trim() || null,
                        }),
                      }),
                    );
                    await selectProject(result.project || result);
                  } else {
                    await selectProject(
                      await api('/projects', {
                        method: 'POST',
                        body: JSON.stringify({
                          name: name.trim() || 'Untitled project',
                          language,
                          files: {
                            [language === 'python'
                              ? 'main.py'
                              : language === 'javascript'
                                ? 'index.js'
                                : language === 'typescript'
                                  ? 'index.ts'
                                  : language === 'java'
                                    ? 'Main.java'
                                    : language === 'cpp'
                                      ? 'main.cpp'
                                      : 'main.c']: '',
                          },
                        }),
                      }),
                    );
                  }
                  setModal(null);
                  setTab('workbench');
                  setNotice(
                    modal === 'generate'
                      ? 'Generated source is ready for independent analysis.'
                      : 'Project created. Paste your code in the editor and choose Scan code.',
                  );
                });
              }}
            >
              {error && (
                <div className="alert error" role="alert">
                  <Icon name="info" />
                  <p>{error}</p>
                </div>
              )}
              {modal === 'file' ? (
                <label>
                  Relative file path
                  <input
                    autoFocus
                    required
                    value={newFile}
                    onChange={(e) => setNewFile(e.target.value)}
                    placeholder="src/helpers.py"
                  />
                  <small>Use a relative path. The backend rejects unsafe paths when saving.</small>
                </label>
              ) : (
                <>
                  <label>
                    Project name
                    <input
                      autoFocus
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      placeholder="My secure application"
                      maxLength={120}
                    />
                  </label>
                  <label>
                    Primary language
                    <select value={language} onChange={(e) => setLanguage(e.target.value)}>
                      <option value="python">Python</option>
                      <option value="javascript">JavaScript</option>
                      <option value="typescript">TypeScript</option>
                      <option value="java">Java</option>
                      <option value="c">C</option>
                      <option value="cpp">C++</option>
                    </select>
                  </label>
                  {modal === 'generate' && (
                    <>
                      <label>
                        Developer requirement
                        <textarea
                          required
                          rows={5}
                          minLength={10}
                          value={requirement}
                          onChange={(e) => setRequirement(e.target.value)}
                          placeholder="Build a Python service that stores customer records in SQLite. Include input validation, parameterized queries, and regression tests."
                        />
                      </label>
                      <ProviderFields
                        health={health}
                        provider={provider}
                        setProvider={setProvider}
                        model={model}
                        setModel={setModel}
                      />
                      <p className="helper">
                        Generation sends your description to the selected provider. Review the output before using
                        it.
                      </p>
                      {selectedProvider &&
                        !selectedProvider.configured &&
                        !(provider === 'ollama' && model.trim()) && (
                          <div className="alert warning">
                            <Icon name="info" />
                            <p>
                              {selectedProvider.message ||
                                'Configure this provider in .env, then restart the backend.'}
                            </p>
                          </div>
                        )}
                    </>
                  )}
                </>
              )}
              <div className="modal-actions">
                <Button type="button" disabled={busy} onClick={() => setModal(null)}>
                  Cancel
                </Button>
                <Button
                  type="submit"
                  variant="primary"
                  icon={modal === 'generate' ? 'spark' : 'plus'}
                  disabled={busy}
                >
                  {busy
                    ? 'Working…'
                    : modal === 'generate'
                      ? 'Generate code'
                      : modal === 'file'
                        ? 'Add file'
                        : 'Create project'}
                </Button>
              </div>
            </form>
          </section>
        </div>
      )}
    </div>
  );
}

function ToolDot({ health, id }) {
  const tool = arr(health?.tools).find((t) => t.id === id);
  return (
    <span
      className={`tool-dot ${tool?.available ? 'available' : ''}`}
      title={tool?.message || 'Checking tool availability'}
    />
  );
}
function ProviderFields({ health, provider, setProvider, model, setModel }) {
  return (
    <div className="provider-fields">
      <label>
        AI provider
        <select
          value={provider}
          onChange={(e) => {
            setProvider(e.target.value);
            setModel('');
          }}
        >
          {(arr(health?.providers).length
            ? health.providers
            : [
                { id: 'gemini', label: 'Gemini' },
                { id: 'openai', label: 'OpenAI' },
                { id: 'claude', label: 'Claude' },
                { id: 'huggingface', label: 'Hugging Face' },
              ]
          ).map((p) => (
            <option key={p.id} value={p.id}>
              {p.label || p.id}
              {p.configured ? '' : ' · not configured'}
            </option>
          ))}
        </select>
      </label>
      <label>
        Model override
        <input
          value={model}
          onChange={(e) => setModel(e.target.value)}
          placeholder={arr(health?.providers).find((p) => p.id === provider)?.model || 'Use configured model'}
        />
      </label>
    </div>
  );
}
function History({ history, busy, onScan, onPatch }) {
  if (!arr(history.scans).length && !arr(history.patches).length) return null;
  return (
    <Panel title="Project activity" kicker="PERSISTENT HISTORY">
      <div className="history-list">
        {[
          ...arr(history.scans).map((x) => ({ ...x, kind: 'scan' })),
          ...arr(history.patches).map((x) => ({ ...x, kind: 'patch' })),
        ]
          .sort((a, b) => txt(b.created_at).localeCompare(txt(a.created_at)))
          .slice(0, 15)
          .map((x) => (
            <button key={x.id} disabled={busy} onClick={() => (x.kind === 'scan' ? onScan(x.id) : onPatch(x.id))}>
              <div className="history-icon">
                <Icon name={x.kind === 'scan' ? 'scan' : 'repair'} size={17} />
              </div>
              <div>
                <strong>
                  {x.kind === 'scan'
                    ? x.scope === 'candidate'
                      ? 'Candidate re-scan'
                      : 'Security analysis'
                    : 'Repair proposal'}
                </strong>
                <small>
                  {x.id.slice(0, 8)} · {date(x.created_at)}
                </small>
              </div>
              <Badge>
                {x.kind === 'scan'
                  ? `${x.summary?.total ?? arr(x.findings).length} findings`
                  : x.validation?.status || 'pending'}
              </Badge>
              <Icon name="arrow" size={15} />
            </button>
          ))}
      </div>
    </Panel>
  );
}

class ErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { error: null };
  }
  static getDerivedStateFromError(error) {
    return { error };
  }
  render() {
    if (this.state.error)
      return (
        <div className="fatal-error">
          <Icon name="shield" size={42} />
          <h1>The interface hit an unexpected error</h1>
          <p>Your saved project data remains in the backend. Refresh to reopen the workbench.</p>
          <Code value={this.state.error.message} />
          <Button onClick={() => location.reload()}>Reload workbench</Button>
        </div>
      );
    return this.props.children;
  }
}

createRoot(document.getElementById('root')).render(
  <ErrorBoundary>
    <App />
  </ErrorBoundary>,
);

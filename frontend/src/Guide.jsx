import React, { useState, useRef, useEffect } from 'react';
import './verification.css';

const verificationSteps = [
  {
    id: 'apply', title: 'Valid code change', name: 'Apply',
    description: 'The proposed files must contain a real change and pass the supported syntax checks.',
  },
  {
    id: 'honest', title: 'Functions and checks preserved', name: 'Honesty',
    description: 'Keep the original files, function interfaces, literal web routes and tests. Check for added scanner suppression or recognizable test shortcuts.',
  },
  {
    id: 'rescan', title: 'Security scan rechecked', name: 'Re-scan',
    description: 'Run the analyzers again. Remaining warnings, new findings and missing checks stay visible.',
  },
  {
    id: 'exploit', title: 'Problem fixed in a running test', name: 'Before and after behavior',
    description: 'The same reviewed check must fail on the original code and pass on the changed code. An application error or an already-passing test cannot confirm a repair.',
  },
  {
    id: 'regression', title: 'Existing features still work', name: 'Regression',
    description: 'Every original feature check that passed before must still run and pass. Missing or newly failing checks block the proposal.',
  },
];

export function VerificationGates({ validation, compact = false }) {
  const rows = new Map((validation?.gates || []).map((g) => [g.id, g]));
  const count = verificationSteps.filter((step) => rows.get(step.id)?.status === 'passed').length;
  const statuses = { passed: 'Passed', failed: 'Failed', partial: 'Incomplete', blocked: 'Could not run', pending: 'Waiting' };
  return (
    <section className={'verification-summary' + (compact ? ' compact' : '')} aria-label="Five verification checks">
      <div className="verification-heading">
        <h3>{validation ? 'Five checks for this proposal' : 'Five checks before you apply a fix'}</h3>
        <span>{validation ? count + ' of 5 passed' : 'Ready to check'}</span>
      </div>
      {!compact && (
        <p>
          {validation
            ? 'Open a row to see its result. These checks cover the current proposal and the tests that ran.'
            : 'Choose Fix & check to run these steps automatically. The last two need Docker and compatible tests.'}
        </p>
      )}
      <ol className="verification-rows">
        {verificationSteps.map((step, index) => {
          const row = rows.get(step.id);
          const status = row?.status in statuses ? row.status : validation ? 'partial' : 'pending';
          return (
            <li key={step.id}>
              <details className={'verification-row ' + status} open={status === 'failed' || undefined}>
                <summary>
                  <span className="verification-number" aria-hidden="true">{index + 1}</span>
                  <strong>{row?.title || step.title}</strong>
                  <span className={'verification-state ' + status}>{statuses[status]}</span>
                </summary>
                <div className="verification-description">
                  <p>{row?.message || (validation ? 'Choose Check again to complete this check for the current proposal.' : step.description)}</p>
                  {validation && <p className="verification-scope">{step.description}</p>}
                  <small>{step.name} check</small>
                </div>
              </details>
            </li>
          );
        })}
      </ol>
    </section>
  );
}

export function Intro({ busy, onDemo, onGenerate, onUpload, onCreate, projects, onOpen, Icon }) {
  const cards = [
    ['upload', 'Import a ZIP', 'Scan a project from your computer.', onUpload],
    ['code', 'Paste your code', 'Start in a blank editor and add files.', onCreate],
    ['spark', 'Generate with AI', 'Describe a project to a configured model.', onGenerate],
  ];
  return (
    <>
      <section className="first-run">
        <div className="first-copy">
          <div className="guide-label">GUIDED DEMO &nbsp; / &nbsp; PYTHON + SQLITE</div>
          <h2>See how a fix works</h2>
          <p>
            Try a sample account search. We’ll find a problem, prepare a fix and check both versions. You decide
            whether to keep the change.
          </p>
          <button className="button primary" disabled={busy} onClick={onDemo}>
            <Icon name="play" />
            Run guided demo
            <Icon name="arrow" size={16} />
          </button>
          <small>No API key needed. The demo still works without Docker.</small>
        </div>
        <div className="first-map">
          {[
            ['scan', 'Scan the code', 'Find the line that needs attention.'],
            ['repair', 'Fix & check', 'Compare the original and the proposed change.'],
            ['check', 'Review', 'Read the results and choose what to keep.'],
          ].map(([icon, title, desc], i) => (
            <div key={icon}>
              <span>
                <Icon name={icon} size={20} />
              </span>
              <div>
                <strong>
                  {i + 1}. {title}
                </strong>
                <p>{desc}</p>
              </div>
            </div>
          ))}
        </div>
      </section>
      <div className="intro-choices">
        {cards.map(([id, name, detail, click]) => (
          <button key={id} disabled={busy} onClick={click}>
            <Icon name={id} size={23} />
            <strong>{name}</strong>
            <p>{detail}</p>
          </button>
        ))}
      </div>
      {projects.length > 0 && (
        <section className="panel guide-box">
          <h3>Continue a project</h3>
          {projects.slice(0, 4).map((p) => (
            <button className="recent-project" key={p.id} disabled={busy} onClick={() => onOpen(p.id)}>
              <Icon name="folder" />
              <strong>{p.name}</strong>
              <small>
                {p.file_count} files · Revision {p.revision}
              </small>
              <Icon name="arrow" size={15} />
            </button>
          ))}
        </section>
      )}
    </>
  );
}

export function DockerInfo({ health, open = false }) {
  return (
    <details className="docker-info" open={open || undefined}>
      <summary>{health?.sandbox?.available ? 'How Docker checks a fix' : 'How to enable runtime checks'}</summary>
      <p>
        Security tests ask a question about your code. Docker runs the tests in a separate, temporary environment.
        For the sample, we check that the account search treats a name containing an apostrophe as ordinary text.
      </p>
      <ol>
        <li>Install and start Docker Desktop with Linux containers or use Docker Engine on Linux.</li>
        <li>
          On Windows, double-click <code>setup_checks_windows.bat</code> in the extracted folder. On macOS or
          Linux, run <code>bash setup_checks.sh</code> there. The first setup downloads the test environment.
        </li>
        <li>
          Wait 15 seconds, open System status and refresh. Return to Review fix and choose <b>Check again</b>. No
          need to regenerate tests.
        </li>
      </ol>
      <p>
        If you copied an older .env, update SANDBOX_IMAGE to <code>securecodeai-sandbox:2-js</code> and restart.
        Runtime checks cover Python tests and the JavaScript review lab.
      </p>
    </details>
  );
}

export function Outcome({ patch, health, onTests, onFindings, onDownload, onRerun, busy }) {
  const v = patch.validation || {},
    ev = v.evidence || {},
    regression = v.regression || {},
    ok = v.status === 'verified',
    noEdit = !patch.diff;
  const blocked = ev.status === 'blocked' || v.tests?.status === 'blocked';
  const noTests = blocked && ev.message?.includes('No compatible tests');
  const tests = [
    ['Original version', ev.before],
    ['Proposed version', ev.after],
  ];
  const origin = {
    independent: 'Built-in example tests',
    'ai-reviewed': 'AI tests reviewed by you',
    'user-reviewed': 'Tests supplied by you',
    'ai-unreviewed': 'Unreviewed AI tests',
    policy: 'Source checks only',
  };
  const failed = v.status === 'failed';
  const title = patch.applied
    ? 'Changes saved to revision ' + patch.applied_revision
    : noEdit
      ? 'No automatic change was available'
      : failed
        ? 'This change failed a check'
        : ok
          ? 'The proposed change passed all required checks'
          : blocked
            ? 'Code checked. Runtime tests unavailable.'
            : 'Some checks are still incomplete';
  return (
    <section className={'panel guide-box outcome ' + (failed ? 'bad' : ok ? 'good' : 'pending')}>
      <div className="guide-label">
        {patch.applied ? 'SAVED CHANGE' : 'REVIEW YOUR FIX'} &nbsp; / &nbsp; {v.status?.toUpperCase() || 'PENDING'}
      </div>
      <h2>{title}</h2>
      <p>
        {patch.applied
          ? 'The saved project now includes the change. Scan the new revision to update your findings.'
          : noEdit
            ? 'Try an AI fix from Findings, or edit the source manually. Your original files are unchanged.'
            : failed
              ? 'Review the failed checks below. You cannot apply this proposal.'
              : ok
                ? 'Review the exact lines below before applying. Passing these tests only covers the behavior they check.'
                : blocked
                  ? (noTests ? 'This project has no compatible tests. Docker setup cannot supply missing tests.' : 'Read the runtime message below. After resolving it, choose Check again.')
                  : 'Your original files are unchanged. Read the incomplete checks below before deciding.'}
      </p>
      <div className="evidence-grid">
        <div>
          <small>SCAN RESULTS</small>
          <strong>
            {v.before_count ?? '—'} → {v.after_count ?? '—'} findings
          </strong>
          <p>
            {v.resolved?.length || 0} resolved · {v.remaining?.length || 0} remaining · {v.introduced?.length || 0}{' '}
            new
          </p>
        </div>
        <div>
          <small>EXISTING FEATURES</small>
          <strong>
            {regression.status === 'passed'
              ? regression.passed + ' original checks still pass'
              : regression.status === 'failed'
                ? 'A feature check failed'
                : regression.status === 'blocked'
                  ? 'Could not run'
                  : 'Check incomplete'}
          </strong>
          <p>{regression.message || 'Run Check again to compare the original feature tests.'}</p>
        </div>
        <div>
          <small>BEHAVIOR</small>
          <strong>
            {ev.status === 'confirmed'
              ? ev.count + ' checks changed from fail to pass'
              : blocked
                ? 'Could not run'
                : ev.status === 'failed'
                  ? 'Check failed'
                  : 'No confirmed change'}
          </strong>
          <p>{origin[ev.origin] || 'See the test details below.'}</p>
        </div>
      </div>
      {ev.message && <p className="evidence-note">{ev.message}</p>}
      <VerificationGates validation={patch.validation} compact />
      {blocked ? (
        <DockerInfo health={health} />
      ) : (
        ev.before && (
          <details className="docker-info">
            <summary>See the same checks on both versions</summary>
            {tests.map(([label, row]) => (
              <p key={label}>
                <strong>{label}</strong> · {row?.status} · {row?.tests_run || 0} ran · {row?.passed ?? '—'} passed
                · {row?.failed ?? '—'} failed
              </p>
            ))}
            {ev.matched_ids?.map((s) => (
              <code className="transition" key={s}>
                {s}
              </code>
            ))}
            <p>
              Only a matching behavior check that fails by assertion on the original and passes on the proposal can
              demonstrate a change.
            </p>
          </details>
        )
      )}
      <div className="simple-row">
        {patch.applied ? (
          <>
            <button className="button primary" disabled={busy} onClick={onDownload}>
              Download updated ZIP
            </button>
            <button className="button" disabled={busy} onClick={onRerun}>
              Scan new revision
            </button>
          </>
        ) : (
          <>
            <button className="button small" disabled={busy} onClick={onFindings}>
              View original findings
            </button>
            <button className="link-button" disabled={busy} onClick={onTests}>
              Inspect the tests used
            </button>
          </>
        )}
      </div>
      {!!patch.attempts?.length && (
        <details className="docker-info" open={patch.attempts.length > 1}>
          <summary>
            AI repair history · {patch.attempts.length} of {patch.attempt_limit} attempts
          </summary>
          {patch.attempts.map((a) => (
            <p key={a.number}>
              <b>
                Attempt {a.number} · {a.status} {a.selected ? ' · Selected for review' : ''}
              </b>{' '}
              — {a.reason}
            </p>
          ))}
          <p>{patch.stop_reason}</p>
        </details>
      )}
    </section>
  );
}

export function ExtraTests({
  project,
  report,
  busy,
  dirty,
  doAction,
  api,
  onApproved,
  testBundle,
  selectedId,
  onClear,
}) {
  const [incoming, setIncoming] = useState(null),
    ref = useRef(null);
  useEffect(() => {
    setIncoming(null);
  }, [project?.id, project?.revision, testBundle?.id]);
  const isNew = testBundle?.kind === 'llm' && !testBundle.reviewed;
  const review = async () => {
    const payload = {
      expected_revision: project.revision,
      approved: true,
      ...(incoming ? { files: incoming } : { bundle_id: testBundle.id }),
    };
    const saved = await api('/projects/' + project.id + '/review-tests', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    setIncoming(null);
    await onApproved(saved);
  };
  return (
    <section className="panel guide-box">
      <div className="guide-label">OPTIONAL ADVANCED CHECKS</div>
      <h3>Add checks for your own project</h3>
      <p>
        The guided demo includes its checks automatically. For another Python project, you can add a test that
        describes the behavior you want. The app will run that same test before and after a fix.
      </p>
      <details className="docker-info">
        <summary>Requirements for a custom check</summary>
        <p>
          Keep normal feature tests in your project. Add new <code>test_*.py</code> files here with assertions
          about functions imported from your project. Read the expected results before approval. Python runtime
          checks use Docker.
        </p>
      </details>
      <div className="simple-row">
        <input
          type="file"
          multiple
          accept=".py"
          hidden
          ref={ref}
          onChange={(e) => {
            const files = Array.from(e.target.files);
            e.target.value = '';
            if (!files.length) return;
            doAction(async () => {
              if (
                files.length > 20 ||
                files.some((f) => f.size > 1000000) ||
                new Set(files.map((f) => f.name)).size !== files.length
              )
                throw Error('Choose up to 20 uniquely named files, each under 1 MB.');
              const pairs = await Promise.all(files.map(async (f) => ['tests/' + f.name, await f.text()]));
              setIncoming(Object.fromEntries(pairs));
            });
          }}
        />
        <button className="button" disabled={busy || dirty || !project} onClick={() => ref.current.click()}>
          Choose Python tests
        </button>
        {selectedId && (
          <button className="button" disabled={busy} onClick={onClear}>
            Return to automatic checks
          </button>
        )}
      </div>
      {dirty && <p>Save your source changes first, then scan this revision.</p>}
      {incoming &&
        Object.entries(incoming).map(([path, s]) => (
          <div key={path}>
            <h4>{path}</h4>
            <pre className="code-block">{s}</pre>
          </div>
        ))}
      {(incoming || isNew) && (
        <div className="simple-row">
          <button className="button primary" disabled={busy || dirty || !project} onClick={() => doAction(review)}>
            {incoming
              ? 'I reviewed these files. Use them for my next fix'
              : 'I reviewed the AI tests above. Use them for my next fix'}
          </button>
          {incoming && (
            <button className="button" onClick={() => setIncoming(null)}>
              Cancel
            </button>
          )}
        </div>
      )}
      {selectedId && (
        <p>Reviewed checks selected for your next proposal. Existing proposals keep their original tests.</p>
      )}
    </section>
  );
}

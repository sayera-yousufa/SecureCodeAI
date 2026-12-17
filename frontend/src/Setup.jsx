import React, { useEffect, useState } from 'react';
import './setup.css';

const names = {
  ready: 'Ready',
  choose_model: 'Choose a model',
  model_missing: 'Choose an installed model',
  no_local_models: 'Download a local model',
  cloud_model: 'Choose a local model',
  checking: 'Checking…',
  service_error: 'Check the Ollama service',
  permission_denied: 'Docker access needs attention',
  unsupported_platform: 'Switch to Linux containers',
  manual_endpoint: 'Custom Ollama address',
  no_models: 'Download a model first',
  unreachable: 'Ollama is not reachable',
  not_installed: 'Docker command unavailable',
  daemon_stopped: 'Docker is not ready',
  image_missing: 'One-time setup needed',
  stale_image: 'Update the test environment',
  invalid_config: 'Check the configuration',
  diagnostic_error: 'Could not finish the check',
};

export function Setup({ api, doAction, poll, busy, onUpdated }) {
  const [state, setState] = useState(null);
  const [selected, setSelected] = useState('');
  const [issue, setIssue] = useState('');
  async function load(force = false) {
    const value = await api('/setup' + (force ? '?refresh=true' : ''));
    setState(value);
    setSelected(value.ollama?.model || (value.ollama?.models || []).find((model) => model.selectable !== false)?.name || '');
    setIssue('');
    return value;
  }
  useEffect(() => {
    let active = true;
    api('/setup').then((value) => {
      if (!active) return;
      setState(value);
      setSelected(value.ollama?.model || (value.ollama?.models || []).find((model) => model.selectable !== false)?.name || '');
    }).catch((err) => { if (active) setIssue(err.message); });
    return () => { active = false; };
  }, []);
  const ai = state?.ollama;
  const docker = state?.docker;
  const models = (ai?.models || []).filter((model) => model.selectable !== false);
  return (
    <section className="setup-section" aria-label="Local AI and runtime setup">
      <div className="setup-heading">
        <div>
          <span className="eyebrow">START HERE</span>
          <h2>Connect your local tools</h2>
          <p>Ollama suggests code. Docker runs the checks. Set them up here once.</p>
        </div>
        <button className="button" disabled={busy} onClick={() => doAction(async () => {
          await load(true);
          await onUpdated();
        })}>Check connections</button>
      </div>
      {issue && <p className="alert error" role="alert">{issue}</p>}
      <div className="setup-cards">
        <section className="panel setup-card">
          <div className="simple-row between">
            <span className="setup-number">1</span>
            <span className={'setup-state ' + (ai?.ready ? 'is-ready' : '')}>
              {ai ? (names[ai.state] || ai.state?.replaceAll('_', ' ') || 'Needs attention') : 'Checking…'}
            </span>
          </div>
          <h3>Choose your Ollama model</h3>
          <p>{ai?.message || 'Looking for Ollama and installed models on this computer.'}</p>
          {models.length > 0 ? <>
            <label className="model-field">
              Installed Ollama model
              <select value={selected} disabled={busy} onChange={(event) => setSelected(event.target.value)}>
                {!models.some((model) => model.name === selected) && <option value="">Choose an installed model</option>}
                {models.map((model) => <option key={model.name} value={model.name}>{model.name}</option>)}
              </select>
            </label>
            <button className="button primary" disabled={busy || !models.some((model) => model.name === selected)} onClick={() => doAction(async () => {
              await api('/setup/ollama', { method: 'POST', body: JSON.stringify({ model: selected }) });
              await load();
              await onUpdated({ ollamaSelected: true });
            })}>Use this model</button>
            {ai?.ready && <p className="helper">The selected model is available to the AI features. No app restart is needed.</p>}
          </> : <div className="setup-help">
            <p>Open Ollama, then check the models you have installed.</p>
            <code>ollama list</code>
            <p>If the list is empty, download a coding model in Ollama. Then choose <b>Check connections</b>.</p>
          </div>}
          <details className="setup-help">
            <summary>Why was this showing as unconfigured?</summary>
            <p>Opening Ollama starts its service. SecureCodeAI also needs an installed model to answer requests. This screen checks both and saves your choice.</p>
          </details>
        </section>
        <section className="panel setup-card">
          <div className="simple-row between">
            <span className="setup-number">2</span>
            <span className={'setup-state ' + (docker?.available ? 'is-ready' : '')}>
              {docker ? (names[docker.state] || docker.state?.replaceAll('_', ' ') || 'Needs attention') : 'Checking…'}
            </span>
          </div>
          <h3>Prepare the test environment</h3>
          <p>{docker?.message || 'Checking Docker and the project test environment.'}</p>
          {docker?.available ? <div className="setup-help">
            <strong>Runtime checks are ready.</strong>
            <p>Keep Docker running. Choose <b>Fix &amp; check</b> for a new proposal, or <b>Check again</b> for one you already prepared.</p>
          </div> : <>
            <p>The one-time setup downloads Python, Node.js and test dependencies. Start Docker Desktop with Linux containers, then use the button below.</p>
            <button className="button primary" disabled={busy || !docker?.daemon_running || docker?.state === 'unsupported_platform'} onClick={() => doAction(async () => {
              await poll(await api('/setup/docker', { method: 'POST' }));
              await load(true);
              await onUpdated();
            })}>Set up runtime checks</button>
          </>}
          <details className="setup-help">
            <summary>What is Docker doing?</summary>
            <p>The checks need to run your code to observe its behavior. Docker provides a temporary, isolated environment for each run. The app compares the results from the original code and the proposed fix.</p>
            <p>You can also double-click <code>setup_checks_windows.bat</code> in the project folder, then check connections here.</p>
            {docker?.image && <p className="helper">Test image <code>{docker.image}</code></p>}
          </details>
        </section>
      </div>
    </section>
  );
}

import {useCallback, useEffect, useRef, useState, type FormEvent} from 'react';
import {requestJson, type PageData} from '../api';
import {AdminTabs, Heading} from './admin_shared';
import {Loading, Modal, StatusBadge} from '../components/ui';
import './storage.css';

const names: Record<string, string> = {
  public: 'Public scans', failed: 'Failed and cancelled scans', temporary: 'Abandoned staging files',
  downloads: 'Generated downloads', service: 'Unlinked service scans', patch: 'Patch workspaces',
  remediation: 'Remediation workspaces', discovery: 'Discovery render cache',
  history: 'Standalone scan history', archives: 'Stored archives',
};
const limits = {warn: 'Warn', accelerate: 'Clean more often', pause: 'Pause large jobs', emergency: 'Emergency'};
type Rule = {days: number; action: string};
type Policy = {rules: Record<string, Rule>; interval: number; backend: string; prefix: string} & Record<keyof typeof limits, number>;
type Summary = {removed?: number; archived?: number; freed?: number; eligible?: number; errors?: string[]; restored?: number};
type Run = {id: string; action: string; status: string; actor: string; created_at: string; summary: Summary};
type State = {
  enabled: boolean; heartbeat: string | null; last_run: string | null; next_run: string | null;
  revision: number; policy: Policy; destinations: Record<string, {configured: boolean; detail: string}>;
  disks: {volumes: string[]; percent: number; total: number; free: number}[];
  inventory: {
    checked_at?: string; action?: string; revision?: number; reclaimable?: number; eligible?: number;
    categories?: Record<string, {count: number; size: number; protected: number; eligible: number; reclaimable: number}>;
    largest?: {name: string; category: string; size: number; eligible: boolean}[];
  };
  more: boolean; archives: {id: string; category: string; name: string; size: number; backend: string; created_at: string;
    removed: boolean; restored_at: string | null}[];
  runs: Run[];
};

function bytes(n = 0) {
  const unit = Math.min(4, Math.floor(Math.log(Math.max(1, n)) / Math.log(1024)));
  return (n / 1024 ** unit).toLocaleString(undefined, {maximumFractionDigits: 1}) + ' ' + ['B', 'KiB', 'MiB', 'GiB', 'TiB'][unit];
}
const when = (stamp?: string | null) => stamp ? new Date(stamp).toLocaleString() : 'Pending';
const tabs = ['Overview', 'Retention rules', 'Archives', 'Run history'] as const;

function result(run: Run) {
  if (['queued', 'running'].includes(run.status)) return 'In progress…';
  if (run.status === 'failed') return 'Check the error below.';
  if (run.action === 'restore') return 'Restored to the original location.';
  if (run.action === 'preview') return (run.summary.eligible ?? 0) + ' eligible · no changes';
  return [bytes(run.summary.freed) + ' cleared', (run.summary.removed || 0) + ' removed',
    (run.summary.archived || 0) + ' archived'].join(' · ');
}

export function Storage({data, setup = false}: {data: PageData; setup?: boolean}) {
  const [state, setState] = useState<State>();
  const [offset, setOffset] = useState(0);
  const [draft, setDraft] = useState<{policy: Policy; revision: number}>();
  const [tab, setTab] = useState<typeof tabs[number]>(setup ? 'Retention rules' : 'Overview');
  const [error, setError] = useState('');
  const [loadError, setLoadError] = useState('');
  const [notice, setNotice] = useState('');
  const [saving, setSaving] = useState(false);
  const pending = useRef<AbortController | null>(null);
  const cancelRefresh = useCallback(() => pending.current?.abort(), []);
  const refresh = useCallback(async () => {
    cancelRefresh();
    const controller = new AbortController();
    pending.current = controller;
    try {
      const snapshot = await requestJson<State>('/api/admin/storage?offset=' + offset, {signal: controller.signal});
      if (!controller.signal.aborted) {setState(snapshot); setLoadError('');}
    } catch (e) {if (!controller.signal.aborted) setLoadError(e instanceof Error ? e.message : 'Storage is unavailable.');}
  }, [offset, cancelRefresh]);
  const latest = state?.runs[0];
  const running = ['queued', 'running'].includes(latest?.status || '');
  useEffect(() => {
    void refresh();
    const timer = setInterval(() => {if (!document.hidden) void refresh();}, running ? 2000 : 15000);
    return () => {clearInterval(timer); cancelRefresh();};
  }, [refresh, running, cancelRefresh]);
  if (!state) return loadError ? <div role="alert">{loadError} <button onClick={refresh}>Retry</button></div> : <Loading label="Loading storage…"/>;
  const snapshot = state;
  const policy = draft?.policy || state.policy;
  const update = (changes: Partial<Policy>) => {
    setDraft({policy: {...policy, ...changes}, revision: draft?.revision || snapshot.revision});
    setNotice(''); setError('');
  };
  const updateRule = (key: string, changes: Partial<Rule>) =>
    update({rules: {...policy.rules, [key]: {...policy.rules[key], ...changes}}});
  const ready = state.enabled && state.heartbeat && (Date.now() - Date.parse(state.heartbeat) < 90000 || running);
  const busy = saving || running || !ready || !!draft;
  const target = state.destinations[policy.backend];
  const usesArchive = Object.values(policy.rules).some(rule => rule.action === 'archive');
  async function send(action: string, archiveId = '') {
    setSaving(true); setNotice(''); setError('');
    const form = new FormData();
    form.set('action', action); form.set('csrf_token', data.csrf_token || '');
    form.set('revision', String(draft?.revision || snapshot.revision));
    if (action === 'save') form.set('policy', JSON.stringify(policy));
    if (archiveId) form.set('archive_id', archiveId);
    try {
      await requestJson('/api/admin/storage', {method: 'POST', body: form});
      setDraft(undefined);
      if (action === 'save') setNotice('Retention rules saved. The next cleanup will use these settings.');
      else setTab(action === 'restore' ? 'Run history' : 'Overview');
      await refresh();
    } catch (e) {setError(e instanceof Error ? e.message : 'Could not complete the request.');}
    finally {setSaving(false);}
  }
  const inv = state.inventory;
  const groups = Object.entries(inv.categories || {});
  const thresholdsOk = policy.warn < policy.accelerate && policy.accelerate < policy.pause && policy.pause < policy.emergency;
  const save = (event: FormEvent) => {event.preventDefault(); if (thresholdsOk) void send('save');};
  const peak = Math.max(0, ...state.disks.map(d => d.percent));
  const pressure = peak >= state.policy.emergency ? 'Emergency. Cleanup runs every minute. Large jobs are paused.'
    : peak >= state.policy.pause ? 'Large jobs are paused until space becomes available.'
    : peak >= state.policy.accelerate ? 'Cleanup is running more often.' : 'Storage is approaching capacity.';
  const lastIsCurrent = inv.revision === state.revision && inv.checked_at && inv.action === 'preview' && latest?.action !== 'restore';
  return <div className="storage-view">
    {!setup && <nav className="storage-switch" aria-label="Storage sections">{tabs.map(item =>
      <button type="button" key={item} aria-pressed={tab === item} onClick={() => {setTab(item); setNotice('');}}>{item}</button>)}</nav>}
    {!ready && <div className="callout" role="status">{state.enabled ? 'Waiting for the cleanup worker to check in.' : 'The cleanup worker is disabled on this deployment. Enable it to apply these rules.'}</div>}
    {peak >= state.policy.warn && <div className="callout callout-danger" role="alert">{pressure} Active jobs and retained evidence stay protected.</div>}
    {loadError && <div role="alert">{loadError} <button onClick={refresh}>Retry</button></div>}
    {error && tab !== 'Retention rules' && <div className="callout callout-danger" role="alert">{error}</div>}
    {draft && tab !== 'Retention rules' && <div role="status">Save or discard your retention changes before running a storage operation.</div>}
    {tab === 'Overview' && <>
      <section className="panel padded">
        <div className="storage-bar"><h2>Job storage</h2>
          <button className="secondary-button" disabled={busy} onClick={() => void send('preview')}>Preview cleanup</button>
          {busy ? <button disabled>Run cleanup</button> :
            <Modal title="Run cleanup now?" trigger="Run cleanup" triggerClassName="primary-button"
              description="CATS will recheck the saved rules. Deleted files cannot be recovered without an archive.">
              {close => <><p>{lastIsCurrent ? inv.eligible + ' eligible items at the last preview. ' : 'Preview first to review eligible items. '}
                Active jobs and linked evidence stay protected.</p>
                <div className="storage-bar"><button className="secondary-button" onClick={close}>Cancel</button>
                <button onClick={() => {close(); void send('cleanup');}}>Confirm cleanup</button></div></>}
            </Modal>}
        </div>
        <div className="storage-stats">
          <div><span>Managed files at last check</span><strong>{bytes(groups.reduce((sum, [,row]) => sum + row.size, 0))}</strong></div>
          <div><span>Eligible at last check</span><strong>{bytes(inv.reclaimable)}</strong></div>
          <div><span>Next scheduled cleanup</span><strong>{when(state.next_run)}</strong></div>
        </div>
        {state.disks.map(d => <div key={d.volumes.join()} className="storage-disk">
          <div className="storage-bar"><b>{d.percent}% used</b><span>{bytes(d.free)} free of {bytes(d.total)}</span></div>
          <progress value={d.percent} max={100} aria-label={'Disk usage for ' + d.volumes.join(', ')}/>
          <small>Shared disk · {d.volumes.join(' · ')}</small></div>)}
        <p>Last scheduled run or cleanup · {when(state.last_run)}</p>
        {latest && <div role="status" className="storage-feedback"><b>{latest.action}</b> <StatusBadge value={latest.status}/> {result(latest)}
          {latest.summary.errors?.map((message, i) => <div key={i}>{message}</div>)}</div>}
      </section>
      <section className="panel padded"><h2>Space by category</h2>
        <p>{inv.checked_at ? 'Before the ' + inv.action + ' on ' + when(inv.checked_at) + '. Preview again for current totals.' : 'Run a preview to measure job files.'}</p>
        {!!groups.length && <div className="storage-scroll"><table><thead><tr><th>Category</th><th>Items</th><th>Protected</th><th>Eligible</th><th>Local size</th><th>Reclaimable</th></tr></thead>
          <tbody>{groups.map(([key, row]) => <tr key={key}><td>{names[key]}</td><td data-label="Items">{row.count}</td><td data-label="Protected">{row.protected}</td>
            <td data-label="Eligible">{row.eligible}</td><td data-label="Local size">{bytes(row.size)}</td><td data-label="Reclaimable">{bytes(row.reclaimable)}</td></tr>)}</tbody></table></div>}
        {!!inv.largest?.length && <details><summary>Largest job files</summary>{inv.largest.map((item, i) =>
          <p key={i}><code>{item.name}</code> · {names[item.category]} · {bytes(item.size)} · {item.eligible ? 'Eligible' : 'Kept'}</p>)}</details>}
      </section>
    </>}
    {tab === 'Retention rules' && <form className="panel padded" onSubmit={save}>
      <h2>Retention rules</h2><p>Choose what happens after each retention period. Active work, audit records and linked service evidence stay protected.</p>
      <fieldset disabled={saving} className="storage-settings">
        <div className="storage-rule storage-labels"><b>Category</b><b>Days</b><b>After expiry</b></div>
        {Object.entries(names).map(([key, label]) => {
          const rule = policy.rules[key];
          return <div key={key} className="storage-rule"><span>{label}</span>
            <input aria-label={label + ' days'} required type="number" min={1} max={3650} disabled={rule.action === 'retain'}
              value={rule.days || ''} onChange={e => updateRule(key, {days: Number(e.target.value)})}/>
            <select aria-label={label + ' action'} value={rule.action} onChange={e => updateRule(key, {action: e.target.value, days: rule.days || 1})}>
              <option value="delete">Delete</option>{key !== 'archives' && <option value="archive">Archive first</option>}<option value="retain">Keep</option>
            </select></div>;
        })}
        <h3>Archive destination</h3>
        <div className="storage-fields"><label>Storage type<select value={policy.backend} onChange={e => update({backend: e.target.value})}>
          <option value="mounted">Mounted storage / NFS</option><option value="s3">S3 / MinIO</option></select></label>
          <label>Folder prefix<input required value={policy.prefix} maxLength={160} onChange={e => update({prefix: e.target.value})}/></label></div>
        <p>{target?.detail || 'Waiting for the worker to check archive settings.'} Credentials and paths are set on the worker.</p>
        {usesArchive && <p>Local files are removed only after the archive is verified. History archives contain a status summary without job inputs or tokens.</p>}
        <h3>Schedule and disk limits</h3>
        <div className="storage-fields"><label>Run every (minutes)<input type="number" required min={5} max={1440} value={policy.interval || ''}
          onChange={e => update({interval: Number(e.target.value)})}/></label>
          {(Object.keys(limits) as (keyof typeof limits)[]).map(key => <label key={key}>{limits[key]} (%)
            <input type="number" required min={1} max={100} value={policy[key] || ''} onChange={e => update({[key]: Number(e.target.value)})}/></label>)}</div>
        <p>Use increasing percentages. At the second limit CATS checks every five minutes. At emergency levels it checks every minute. Retention periods still apply.</p>
        {!thresholdsOk && <p role="alert">Each disk limit must be higher than the one before it.</p>}
        {error && <div className="callout callout-danger" role="alert">{error}</div>}
        {notice && <div className="callout callout-success" role="status">{notice}</div>}
        <div className="storage-bar"><button type="submit" disabled={!draft || !thresholdsOk || (usesArchive && !target?.configured)}>Save retention rules</button>
          {draft && <button type="button" className="secondary-button" onClick={() => {setDraft(undefined); setError('');}}>Discard changes</button>}</div>
      </fieldset>
    </form>}
    {tab === 'Archives' && <section className="panel padded"><h2>Archives</h2><p>Restore to the original job location. Existing files are never overwritten.</p>
      {!state.archives.length && <p>No archived items on this page.</p>}
      {state.archives.map(a => <div key={a.id} className="storage-record">
        <div><strong>{names[a.category]} · {bytes(a.size)}</strong><p><code>{a.name}</code></p><small>{when(a.created_at)} · {a.backend}</small></div>
        {!a.removed && !a.restored_at && <span>Cleanup interrupted. Restore only if the original is missing.</span>}
        {a.restored_at ? <span>Restored</span> : busy ? <button disabled>Restore</button> :
          <Modal trigger="Restore" title="Restore archived item?" description={a.name}>{close => <div className="storage-bar">
            <button className="secondary-button" onClick={close}>Cancel</button>
            <button onClick={() => {close(); void send('restore', a.id);}}>Confirm restore</button></div>}</Modal>}
      </div>)}
      {(offset > 0 || state.more) && <div className="storage-bar"><button disabled={!offset} onClick={() => setOffset(offset - 25)}>Previous</button>
        <button disabled={!state.more} onClick={() => setOffset(offset + 25)}>Next</button></div>}
    </section>}
    {tab === 'Run history' && <section className="panel padded"><h2>Recent activity</h2>
      {!state.runs.length && <p>No storage operations yet.</p>}
      {state.runs.map(run => <div className="storage-record" key={run.id}><div><strong>{run.action}</strong> · {run.actor} · {when(run.created_at)}
        <p>{result(run)}</p>{run.summary.errors?.map((message, i) => <div key={i}>{message}</div>)}</div><StatusBadge value={run.status}/></div>)}
    </section>}
  </div>;
}

export function Page({data}: {data: PageData}) {
  return <div className="admin-workspace"><Heading title="Storage" description="Monitor job files, manage retention and restore archives."/>
    <AdminTabs data={data} selected="storage"/>
    <div className="settings-workspace-main"><Storage data={data}/></div></div>;
}

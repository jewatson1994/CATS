import {useEffect, useRef, useState, type FormEvent} from 'react';
import {requestJson, type PageData} from '../api';
import {humanize, StatusBadge} from '../components/ui';
import './continuous_approval.css';

interface Rule {
  action: 'off' | 'warn' | 'deny' | 'review';
  threshold: number;
  grace_hours: number;
  recovery: 'automatic' | 'manual';
  poam: boolean;
  exception: boolean;
  vex: boolean;
}

export interface Policy {
  scope: 'release' | 'service';
  rescan_days: number | null;
  rules: Record<string, Rule>;
}

interface Condition {
  key: string;
  passed: boolean;
  actual: string | number;
  detail: string;
  action: Rule['action'];
  recovery: Rule['recovery'];
  state: 'pass' | 'warn' | 'grace' | 'deny' | 'manual' | 'review';
  grace_until?: string;
  since?: string;
}

interface HistoryEntry {
  at: string;
  actor: string;
  event: string;
  reason: string;
  version: number;
  policy?: Policy;
  conditions?: Condition[];
}

interface Continuous {
  scope: Policy['scope'];
  policy: Policy;
  status: 'active' | 'warning' | 'grace' | 'suspended' | 'review_required' | 'revoked';
  blocked: boolean;
  checked_at: string;
  version: number;
  hold: boolean;
  conditions: Condition[];
  history?: HistoryEntry[];
  rules?: Record<string, string>;
  next_scan?: string;
  parent_id?: number;
  can_manage: boolean;
  can_rescan: boolean;
  last_error?: string;
  lease_expires_at?: string;
}

interface Catalog {
  templates: Record<string, Policy>;
  rules: Record<string, string>;
}

const templatesUrl = '/api/continuous-approvals/templates';
const actionUrl = (id: number, action: string) => `/api/cyber-approvals/${id}/continuous/${action}`;
const message = (error: unknown) => error instanceof Error ? error.message : 'The request could not be completed.';
const date = (value: string) => new Date(value).toLocaleString();

function post<T>(data: PageData, url: string, body: object) {
  return requestJson<T>(url, {method: 'POST', body: JSON.stringify(body),
    headers: {'Content-Type': 'application/json', 'X-CSRF-Token': data.csrf_token || ''}});
}

const exposure = ['critical', 'high', 'medium', 'low', 'kev', 'epss', 'configuration', 'compliance'];
const freshness = ['scan_age', 'db_age', 'intel_age', 'vex_age'];
const checks = ['sbom', 'coverage', 'deployment', 'signature'];
const changes = ['new_repositories', 'new_images', 'new_containers', 'new_dependencies', 'new_privileges', 'new_registries'];
const groups = [
  {name: 'Evidence integrity', keys: ['integrity'], note: 'Integrity is always enforced immediately.'},
  {name: 'Exposure and compliance', keys: exposure},
  {name: 'Evidence freshness', keys: freshness},
  {name: 'Release checks', keys: checks},
  {name: 'Changes in future candidates', keys: changes, note: 'Each candidate is compared with the original release once, before approval. If a change exceeds a Deny or Cyber review limit, the candidate stays pending for Cyber. Warn allows approval and records the warning in the audit history.'},
];
const coverageNote = 'Counts use unique vulnerability IDs at their highest severity in retained scan findings. Scans may include only fixable findings. Coverage checks that the scan includes all approved images.';

function limitFor(key: string) {
  if (key === 'integrity' || key === 'compliance' || checks.includes(key)) return null;
  if (key === 'epss') return {label: 'Maximum score', min: 0, max: 1, step: 'any'};
  if (freshness.includes(key)) return {label: 'Maximum days', min: 1, max: 3650, step: 1};
  return {label: 'Maximum count', min: 0, max: 1000000, step: 1};
}

const relief = {poam: 'Approved POA&M', exception: 'Approved exception', vex: 'VEX'};
const reliefKeys = Object.keys(relief) as (keyof typeof relief)[];

function turnOff(key: string, rule: Rule): Rule {
  const limit = limitFor(key);
  const valid = !limit || (rule.threshold >= limit.min && rule.threshold <= limit.max
    && (limit.step === 'any' || Number.isInteger(rule.threshold)));
  return {...rule, action: 'off', recovery: 'automatic', grace_hours: 0,
    threshold: valid ? rule.threshold : freshness.includes(key) ? 30 : 0};
}

function RuleEditor({id, name, rule, change}: {id: string; name: string; rule: Rule; change: (updated: Rule) => void}) {
  const limit = limitFor(id);
  const enabled = rule.action !== 'off';
  const admission = changes.includes(id);
  const update = (fields: Partial<Rule>) => change({...rule, ...fields});
  function setAction(action: Rule['action']) {
    if (action === 'off') return change(turnOff(id, rule));
    const ongoingDeny = action === 'deny' && !admission;
    update({action, grace_hours: ongoingDeny ? rule.grace_hours : 0,
      recovery: ongoingDeny ? rule.recovery : 'automatic'});
  }
  return <div className="policy-rule" role="group" aria-label={name}>
    <div className="policy-fields">
      <strong>{name}</strong>
      <label>Enforcement<select value={rule.action} disabled={id === 'integrity'} onChange={event => setAction(event.target.value as Rule['action'])}>
        <option value="off">Disabled</option><option value="warn">Warn</option><option value="deny">Deny</option>
        {admission && <option value="review">Cyber review</option>}
      </select></label>
      {enabled && limit && <label>{limit.label}<input type="number" min={limit.min} max={limit.max} step={limit.step} required
        value={Number.isFinite(rule.threshold) ? rule.threshold : ''} onChange={event => update({threshold: event.target.valueAsNumber})}/></label>}
      {rule.action === 'deny' && id !== 'integrity' && !admission && <>
        <label>Grace hours<input type="number" required min="0" max="8760" value={Number.isFinite(rule.grace_hours) ? rule.grace_hours : ''}
          onChange={event => update({grace_hours: event.target.valueAsNumber})}/></label>
        <label>Recovery<select value={rule.recovery} onChange={event => update({recovery: event.target.value as Rule['recovery']})}>
          <option value="automatic">Automatic</option><option value="manual">Manual</option>
        </select></label>
      </>}
    </div>
    {enabled && exposure.includes(id) && <div className="policy-relief">
      <span>Accept</span>{reliefKeys.filter(key => key !== 'vex' || !['configuration', 'compliance'].includes(id)).map(key =>
        <label className="approval-checkbox" key={key}><input type="checkbox" checked={rule[key]}
          onChange={event => update({[key]: event.target.checked})}/>{relief[key]}</label>)}
    </div>}
    {enabled && id === 'compliance' && <p>Approved POA&amp;Ms count only when the service’s compliance settings allow them.</p>}
  </div>;
}

type Snapshot = Record<string, any>;
const canCoverService = (row: Snapshot) => row.can_cover_service !== false && row.variant === 'current_service'
  && !row.runtime_candidate_id && !row.snapshot?.runtime_evidence && !row.snapshot?.distribution
  && !row.snapshot?.release_revision && !row.snapshot?.amendment_proposal_id && !row.continuous?.parent_id;
export function canScheduleRescan(row: Snapshot) {
  if (row.continuous) return row.continuous.can_rescan;
  if (row.status === 'pending' && row.can_rescan != null) return row.can_rescan;
  const artifacts = row.snapshot?.artifacts || [];
  return !row.revoked && artifacts.length > 0 && artifacts.every((item: Snapshot) =>
    item.kind === 'image' && !item.archive_path && item.format !== 'docker-archive' && /@sha256:[0-9a-f]{64}$/.test(item.reference || ''));
}

function limitScope(policy: Policy, scope: Policy['scope']) {
  const rules = {...policy.rules};
  for (const key of changes) {
    const rule = rules[key];
    if (rule) rules[key] = scope === 'release' ? turnOff(key, rule) : {...rule, grace_hours: 0, recovery: 'automatic'};
  }
  return {...policy, scope, rules};
}

function forSnapshot(policy: Policy, row: Snapshot) {
  return limitScope({...policy, rescan_days: canScheduleRescan(row) ? policy.rescan_days : row.continuous?.policy.rescan_days ?? null},
    canCoverService(row) ? policy.scope : 'release');
}

function PolicyFields({catalog, row, policy, change}: {catalog: Catalog; row: Snapshot; policy: Policy; change: (value: Policy) => void}) {
  const scheduled = policy.rescan_days != null;
  return <>
    <div className="policy-fields">
      <label>Approval scope<select value={policy.scope} onChange={event => change(limitScope(policy, event.target.value as Policy['scope']))}>
        <option value="release">This release only</option>
        {canCoverService(row) && <option value="service">Service and future candidates</option>}
      </select></label>
      {canScheduleRescan(row) && <>
        <label className="approval-checkbox"><input type="checkbox" checked={scheduled}
          onChange={event => change({...policy, rescan_days: event.target.checked ? 7 : null})}/>Schedule rescans</label>
        {scheduled && <label>Rescan every (days)<input type="number" required min={1} max={365}
          value={Number.isFinite(policy.rescan_days) ? policy.rescan_days! : ''}
          onChange={event => change({...policy, rescan_days: event.target.valueAsNumber})}/></label>}
      </>}
    </div>
    {policy.scope === 'service'
      ? <p className="policy-callout">Future eligible candidates for {row.service_name || row.service_key} can be approved automatically. Set limits on new components and privileges below.</p>
      : <p>Only this immutable release is covered. {canCoverService(row)
        ? 'Future releases need a separate decision.'
        : 'This snapshot cannot authorize future candidates.'}</p>}
    {!canScheduleRescan(row) && <p>{scheduled && <>The existing rescan interval of {policy.rescan_days} days will stay in effect. </>}
      Scheduling requires permission to rescan and a snapshot containing only registry images pinned by digest.</p>}
    <div>
      <h3>Conditions</h3>
      <p>For ongoing checks, warnings allow pulls. Deny blocks pulls after the grace period. Set grace to zero for immediate enforcement. Manual recovery requires Cyber to reinstate a cleared condition.</p>
      <p className="approval-muted">{coverageNote}</p>
      {groups.map(({keys, name, note}) => {
        if (keys === changes && policy.scope !== 'service') return null;
        const present = keys.filter(id => policy.rules[id]);
        if (!present.length) return null;
        const active = present.filter(id => policy.rules[id].action !== 'off');
        return <details key={name} className="approval-support-section" open={keys === exposure}>
          <summary>{name}<span className="approval-count">{active.length} of {present.length} enabled</span></summary>
          {note && <p>{note}</p>}
          {present.map(id => <RuleEditor key={id} id={id} name={catalog.rules[id] || humanize(id)} rule={policy.rules[id]}
            change={rule => change({...policy, rules: {...policy.rules, [id]: rule}})}/>)}
        </details>;
      })}
    </div>
  </>;
}

interface EditorProps {
  data: PageData;
  row: Snapshot;
  policy: Policy | null;
  setPolicy: (value: Policy) => void;
  setReady: (ready: boolean) => void;
}

export function PolicyEditor({data, row, policy, setPolicy, setReady}: EditorProps) {
  const [initial] = useState(policy);
  const fields = useRef<HTMLFieldSetElement>(null);
  const [catalog, setCatalog] = useState<Catalog>();
  const [name, setName] = useState('');
  const [template, setTemplate] = useState('');
  const [busy, setBusy] = useState(false);
  const [preview, setPreview] = useState<Continuous>();
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [retry, setRetry] = useState(0);
  useEffect(() => {
    setReady(!!catalog && !busy);
    return () => setReady(false);
  }, [catalog, busy, setReady]);
  useEffect(() => {
    const controller = new AbortController();
    requestJson<Catalog>(`${templatesUrl}?service_id=${row.service_id}`, {signal: controller.signal}).then(catalog => {
      if (controller.signal.aborted) return;
      setCatalog(catalog);
      if (!initial) {
        setPolicy(forSnapshot(catalog.templates.standard, row));
        setTemplate('standard');
      }
    }).catch(error => {if (!controller.signal.aborted) setError(message(error));});
    return () => controller.abort();
  }, [row, retry, setPolicy, initial]);
  if (!catalog || !policy) return error ? <div role="alert">{error} <button type="button" className="secondary-button"
    onClick={() => {setError(''); setRetry(retry + 1);}}>Retry loading templates</button></div> : <p role="status">Loading continuous approval conditions…</p>;

  function change(next: Policy, templateName = '') {
    setTemplate(templateName);
    setPolicy(next);
    setNotice('');
    setError('');
    setPreview(undefined);
  }

  async function run(action: 'save' | 'preview') {
    if (busy || !catalog || !policy) return;
    const invalid = fields.current?.querySelector<HTMLInputElement>('input:invalid');
    if (invalid) {invalid.reportValidity(); return;}
    setError('');
    setNotice('');
    setBusy(true);
    try {
      if (action === 'preview') {
        setPreview(undefined);
        setPreview(await post<Continuous>(data, actionUrl(row.approval_id || row.id, 'preview'), {policy}));
      } else {
        const key = name.trim();
        await post(data, templatesUrl, {name: key, policy, service_id: row.service_id});
        setCatalog({...catalog, templates: {...catalog.templates, [key]: policy}});
        setTemplate(key);
        setName('');
        setNotice(`Template “${key}” saved for this service.`);
      }
    } catch (error) {setError(message(error));} finally {setBusy(false);}
  }
  return <fieldset ref={fields} className="policy-editor" disabled={busy} onInvalidCapture={event => {
    const section = (event.target as HTMLElement).closest('details');
    if (section) section.open = true;
  }}>
    <legend className="sr-only">Continuous approval policy</legend>
    <div className="policy-fields">
      <label>Policy template<select value={template} onChange={event => {
        const key = event.target.value;
        change(forSnapshot(catalog.templates[key], row), key);
      }}>
        <option disabled value="">Custom conditions</option>
        {Object.keys(catalog.templates).map(key => <option value={key} key={key}>{['standard', 'strict', 'monitor'].includes(key) ? humanize(key) : key}</option>)}
      </select></label>
      <label>New template name<input value={name} maxLength={60} placeholder="Save for this service" onChange={event => setName(event.target.value)}
        onKeyDown={event => {
          if (event.key !== 'Enter' || event.nativeEvent.isComposing) return;
          event.preventDefault();
          if (name.trim()) run('save');
        }}/></label>
      <button type="button" className="secondary-button" disabled={!name.trim()} onClick={() => run('save')}>Save template</button>
    </div>
    {notice && <p role="status">{notice}</p>}
    <PolicyFields catalog={catalog} row={row} policy={policy} change={change}/>
    <div className="release-actions">
      <button type="button" className="secondary-button" onClick={() => run('preview')}>Test policy</button>
      <small className="approval-muted">Evaluate the snapshot without changing approval or publication.</small>
    </div>
    {busy && <p role="status">Processing policy…</p>}
    {error && <p className="error" role="alert">{error}</p>}
    {preview && <section className="policy-preview" aria-label="Policy preview" aria-live="polite">
      <div className="release-section-heading"><h3>Policy preview</h3><ContinuousBadge value={preview}/></div>
      <p>{preview.blocked ? 'These conditions would block deployment.' : 'These conditions would allow deployment.'}</p>
      <ConditionResults conditions={preview.conditions} policy={policy} labels={catalog.rules}/>
    </section>}
  </fieldset>;
}

export function ContinuousBadge({value}: {value: Continuous}) {
  const tone = value.blocked || value.status === 'revoked' ? 'danger' : value.status === 'active' ? 'success' : 'warning';
  return <StatusBadge value={value.status} tone={tone} size="sm"/>;
}

function ruleSummary(key: string, rule: Rule) {
  const limit = limitFor(key);
  return [
    humanize(rule.action),
    limit && `${limit.label} ${rule.threshold}`,
    changes.includes(key) && 'Checked once before approval',
    !changes.includes(key) && rule.grace_hours > 0 && `${rule.grace_hours}h grace`,
    !changes.includes(key) && rule.action === 'deny' && `${humanize(rule.recovery)} recovery`,
    ...reliefKeys.filter(id => rule[id]).map(id => relief[id]),
  ].filter(Boolean).join(' · ');
}

function ConditionResults({conditions, policy, labels, reinstate}: {
  conditions: Condition[];
  policy?: Policy;
  labels?: Record<string, string>;
  reinstate?: (key: string) => void;
}) {
  return <ul className="policy-results">{conditions.map(condition => {
    const rule = policy?.rules[condition.key];
    const tone = condition.state === 'pass' ? 'success' : ['warn', 'grace'].includes(condition.state) ? 'warning' : 'danger';
    const name = labels?.[condition.key] || humanize(condition.key);
    return <li key={condition.key}>
      <StatusBadge value={condition.state} tone={tone} size="sm"/>
      <div>
        <strong>{name}</strong>{condition.actual != null && <> · Observed {String(condition.actual)}</>}
        <p>{condition.detail}</p>
        {rule && <small>{ruleSummary(condition.key, rule)}</small>}
        {condition.since && <small>Since {date(condition.since)}</small>}
        {condition.grace_until && <strong>Grace ends {date(condition.grace_until)}</strong>}
      </div>
      {reinstate && condition.state === 'manual' && condition.passed && <button type="button" className="secondary-button"
        onClick={() => reinstate(condition.key)}>Reinstate {name}</button>}
    </li>;
  })}</ul>;
}

function History({entries, labels}: {entries: HistoryEntry[]; labels?: Record<string, string>}) {
  const [open, setOpen] = useState(false);
  return <details className="approval-support-section" open={open} onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>Approval history<span className="approval-count">{entries.length}</span></summary>
    {open && <ol className="policy-history">{entries.map((entry, index) => <li key={index}>
      <strong>{humanize(entry.event)}</strong> · {date(entry.at)} · {entry.actor} · Version {entry.version}
      {entry.reason && <p>{entry.reason}</p>}
      {entry.policy && <details><summary>Policy at this event</summary>
        <p>{humanize(entry.policy.scope)} scope · {entry.policy.rescan_days ? `Rescan every ${entry.policy.rescan_days} days` : 'No scheduled rescan'}</p>
        <ul>{Object.entries(entry.policy.rules).map(([key, rule]) => rule.action !== 'off' && <li key={key}>{labels?.[key] || humanize(key)} · {ruleSummary(key, rule)}</li>)}</ul>
      </details>}
      {!!entry.conditions?.length && <details><summary>Condition results</summary>
        <ConditionResults conditions={entry.conditions} policy={entry.policy} labels={labels}/>
      </details>}
    </li>)}</ol>}
  </details>;
}

type Change = 'suspend' | 'reinstate' | 'update';
type Action = Change | 'evaluate' | 'rescan';
const actionNames = {
  suspend: 'Suspend approval', reinstate: 'Reinstate approval', update: 'Modify policy',
  evaluate: 'Check conditions', rescan: 'Rescan now',
};

export function ContinuousPanel({data, row, disabled, setBusy, saved}: {
  data: PageData;
  row: Snapshot;
  disabled: boolean;
  setBusy: (busy: boolean) => void;
  saved: (notice: string) => void;
}) {
  const current: Continuous = row.continuous;
  const [action, setAction] = useState<Change>();
  const [reason, setReason] = useState('');
  const [condition, setCondition] = useState('');
  const [error, setError] = useState('');
  const [policy, setPolicy] = useState(current.policy);
  const [editorReady, setEditorReady] = useState(false);
  const canConfirm = reason.trim().length >= 3 && (action !== 'update' || editorReady);
  const manage = current.can_manage && !row.revoked;
  const canReinstate = current.hold || current.conditions.some(item => item.state === 'manual' && item.passed);
  function choose(action?: Change, key = '') {
    setAction(action);
    setCondition(key);
    setPolicy(forSnapshot(current.policy, row));
    setReason('');
    setError('');
  }

  async function run(operation: Action) {
    if (disabled) return;
    setBusy(true);
    setError('');
    try {
      const result = await post<Continuous>(data, actionUrl(row.approval_id || row.id, operation), {
        version: current.version,
        ...(operation === 'update' && {policy}),
        ...(reason.trim() && {reason: reason.trim()}),
        ...(condition && {keys: [condition]}),
      });
      choose();
      saved(operation === 'rescan' ? 'Rescan requested.' : `Continuous approval updated. Current status is ${humanize(result.status).toLowerCase()}.`);
    } catch (error) {setError(message(error));} finally {setBusy(false);}
  }
  function confirm(event: FormEvent) {
    event.preventDefault();
    if (action && canConfirm) run(action);
  }
  return <section className="panel padded continuous-panel" aria-label="Continuous approval">
    <div className="release-section-heading">
      <h2>Continuous approval</h2>
      <ContinuousBadge value={current}/>
    </div>
    <p>{current.scope === 'service' ? 'Covers this service and eligible future candidates.' : 'Covers this release only.'}
      {current.parent_id && <> Approved under <a href={`/approved-releases?id=${current.parent_id}`}>service approval #{current.parent_id}</a>.</>}
      {' '}{current.version && <>Policy version {current.version} · </>}Last checked {current.checked_at ? date(current.checked_at) : 'Pending'}
      {current.next_scan && <> · Next rescan {date(current.next_scan)}</>}
      {current.lease_expires_at && current.lease_expires_at !== row.expires_at && <> · Signed authorization expires {date(current.lease_expires_at)}</>}
    </p>
    {current.last_error && <p className="error" role="alert">{current.last_error}</p>}
    {current.hold && !row.revoked && <p className="policy-callout">Cyber has suspended this approval. Reinstatement requires a Cyber decision.</p>}
    {current.conditions.some(item => exposure.includes(item.key)) && <p className="approval-muted">{coverageNote}</p>}
    <ConditionResults conditions={current.conditions} policy={current.policy} labels={current.rules}
      reinstate={manage && !action && !disabled ? key => choose('reinstate', key) : undefined}/>
    {!!current.history?.length && <History entries={current.history} labels={current.rules}/>}
    {!action && !row.revoked && <div className="release-actions">
      {manage && <button type="button" className="secondary-button" disabled={disabled} onClick={() => run('evaluate')}>{actionNames.evaluate}</button>}
      {manage && current.can_rescan && <button type="button" className="secondary-button" disabled={disabled} onClick={() => run('rescan')}>{actionNames.rescan}</button>}
      {manage && <>
        <button type="button" className="secondary-button" disabled={disabled} onClick={() => choose('update')}>{actionNames.update}</button>
        {canReinstate && <button type="button" disabled={disabled} onClick={() => choose('reinstate')}>{actionNames.reinstate}</button>}
        {!current.hold && <button type="button" className="release-danger-button" disabled={disabled} onClick={() => choose('suspend')}>{actionNames.suspend}</button>}
      </>}
    </div>}
    {action && manage && <form className="approval-form" onSubmit={confirm}>
      <fieldset className="policy-editor" disabled={disabled}>
        <legend>{actionNames[action]}{condition && ` · ${current.rules?.[condition] || humanize(condition)}`}</legend>
        {action === 'suspend' && <p>Block future pulls under this approval until Cyber reinstates it.</p>}
        {action === 'reinstate' && <p>{condition ? 'Reinstate this cleared condition.' : 'Lift the Cyber suspension and reinstate cleared conditions.'} Any remaining failures still apply.</p>}
        {action === 'update' && <PolicyEditor data={data} row={row} policy={policy} setPolicy={setPolicy} setReady={setEditorReady}/>}
        <label>Reason for change<textarea value={reason} required minLength={3} maxLength={2000} onChange={event => setReason(event.target.value)}/></label>
        <div className="release-actions">
          <button type="submit" disabled={!canConfirm}>{action === 'update' ? 'Save policy' : action === 'reinstate' ? 'Confirm reinstatement' : 'Confirm suspension'}</button>
          <button type="button" className="secondary-button" onClick={() => choose()}>Cancel</button>
        </div>
      </fieldset>
    </form>}
    {error && <p role="alert" className="error">{error}</p>}
  </section>;
}

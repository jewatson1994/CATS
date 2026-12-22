import {useEffect, useState, type FormEvent} from 'react';
import {can, requestJson, type PageData} from '../api';
import {StatusBadge} from '../components/ui';
import {useReplica} from '../operatingMode';
import {AdminTabs, Heading} from './admin_shared';
import {OCIDistribution} from './oci_distribution';
import {ReleaseDestinationForm} from './registry_release';
import './oci_registry.css';

type Row = Record<string, any>;
type Purpose = 'private' | 'public' | 'patch' | 'release';
const purposes: [Purpose, string, string][] = [
  ['private', 'Private registry', 'Scan images with a username and token.'],
  ['public', 'Public registry', 'Scan images without signing in.'],
  ['patch', 'Patching', 'Stage remediated images for verification.'],
  ['release', 'Release destination', 'Publish approved releases and set up pulls through CATS.'],
];
const registryUrl = '/admin/configuration/registries';
const destinationUrl = '/api/approved-release-destinations';
const message = (error: unknown) => error instanceof Error ? error.message : 'Registry settings could not be loaded.';

function useSettings(url: string, allowed: boolean) {
  const [result, setResult] = useState<{items: Row[]; groups?: Row[]} | null>(null);
  const [error, setError] = useState(''), [revision, setRevision] = useState(0);
  useEffect(() => {
    if (!allowed) return;
    const controller = new AbortController();
    setError('');
    requestJson<{items: Row[]; groups?: Row[]}>(url, {signal: controller.signal})
      .then(value => {if (!controller.signal.aborted) setResult(value);})
      .catch(error => {if (!controller.signal.aborted) setError(message(error));});
    return () => controller.abort();
  }, [allowed, url, revision]);
  return {items: result?.items || [], groups: result?.groups || [], setResult,
    refresh: () => setRevision(value => value + 1),
    state: error ? <p role="alert">{error} <button type="button" onClick={() => setRevision(value => value + 1)}>Retry</button></p>
      : !result ? <p role="status">Loading registries…</p> : null};
}

function RegistryForm({row, purpose, staging, busy, submit, cancel}: {
  row: Row; purpose: Purpose; staging?: Row; busy: boolean;
  submit: (body: FormData) => void; cancel: () => void;
}) {
  const [credentials, setCredentials] = useState(row.id ? row.auth_mode === 'credentials' : purpose !== 'public');
  const [patch, setPatch] = useState(purpose === 'patch');
  const [endpoint, setEndpoint] = useState<string>(row.endpoint || '');
  const retain = row.secret_configured && row.endpoint === endpoint.trim().replace(/\/+$/, '');
  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    submit(new FormData(event.currentTarget));
  }
  return <form className="registry-form" onSubmit={save}>
    <h2>{row.id ? 'Edit registry' : purposes.find(([key]) => key === purpose)?.[1]}</h2>
    <input type="hidden" name="action" value={row.id ? 'update' : 'create'}/>
    <div className="registry-fields">
      <label>Registry name<input name="display_name" defaultValue={row.display_name} required maxLength={120} placeholder="Team registry"/></label>
      <label>Registry endpoint<input name="endpoint" required value={endpoint} onChange={event => setEndpoint(event.target.value)} placeholder="https://registry.example.com"/></label>
      <label>Repository or project prefix<input name="namespace" defaultValue={row.namespace} maxLength={240} placeholder={patch ? 'patched' : 'team/images'}/></label>
      <label>Registry access<select name="auth_mode" value={credentials ? 'credentials' : 'none'} onChange={event => setCredentials(event.target.value === 'credentials')}>
        <option value="credentials">Private · username and password or token</option><option value="none">Public · anonymous</option>
      </select></label>
      {credentials && <>
        <label>Username<input name="username" required autoComplete="off" maxLength={240} defaultValue={row.username}/></label>
        <label>Password or token<input name="password" type="password" required={!retain} autoComplete="new-password" placeholder={retain ? 'Leave blank to keep saved secret' : ''}/></label>
      </>}
    </div>
    {!credentials && row.secret_configured && <p role="alert">Saving public access removes the saved credentials for this connection.</p>}
    <p className="muted">Enter the host separately from the optional repository prefix. Scan and patch jobs can use this connection. Scanners that use mounted Docker credentials still need those credentials.</p>
    <label className="registry-check"><input type="checkbox" name="use_for_remediation" value="true" checked={patch} onChange={event => setPatch(event.target.checked)}/>Use for patching and remediation staging</label>
    {patch && <p>The staging account needs push and pull access.
      {staging && staging.id !== row.id && <> Saving replaces <strong>{staging.display_name}</strong> as the staging registry.</>}</p>}
    <details><summary>Advanced registry ID</summary>
      <label>Registry ID<input name="registry_id" defaultValue={row.id} readOnly={!!row.id} maxLength={120} placeholder="Generate automatically"/></label>
      <p>{row.id ? 'Saved jobs use this ID to identify the connection.' : 'Leave blank to generate an ID. Enter a unique ID if an integration needs one.'}</p>
    </details>
    <div className="button-row"><button disabled={busy}>{busy ? 'Saving…' : 'Save registry'}</button>
      <button type="button" className="button-secondary" disabled={busy} onClick={cancel}>Cancel</button></div>
  </form>;
}

export function Destinations({data}: {data: PageData}) {
  const replica = useReplica() || data.cats_mode === 'replica';
  const global = !replica && can(data, 'config.manage'), distribution = can(data, 'release.destination.manage');
  const release = distribution && !replica;
  const registries = useSettings(registryUrl, global), destinations = useSettings(destinationUrl, release);
  const [upstreams, setUpstreams] = useState<Row[]>([]), [revision, setRevision] = useState(0);
  const [editing, setEditing] = useState<{purpose: Purpose; row: Row} | null>(null);
  const [busy, setBusy] = useState(false), [error, setError] = useState(''), [notice, setNotice] = useState('');
  function open(purpose: Purpose, row: Row = {}) {
    setNotice(''); setError(''); setEditing({purpose, row});
  }
  function cancel() {setError(''); setEditing(null);}
  async function changeRegistry(form: FormData, test = false) {
    form.set('csrf_token', data.csrf_token || '');
    form.set('from_registry', 'true');
    setBusy(true); setError(''); setNotice('');
    try {
      const result = await requestJson<{items: Row[]; message?: string}>(test ? '/admin/configuration/registry-test' : registryUrl, {method: 'POST', body: form});
      registries.setResult(result); setEditing(null);
      setNotice(result.message || (form.get('action') === 'delete' ? 'Registry removed.' : 'Registry saved.'));
    } catch (reason) {setError(message(reason));} finally {setBusy(false);}
  }
  function action(row: Row, test: boolean) {
    if (!test && !window.confirm('Remove ' + row.display_name + ' from scanning and patching?')) return;
    const form = new FormData();
    form.set('registry_id', row.id);
    if (!test) form.set('action', 'delete');
    void changeRegistry(form, test);
  }
  function saved(result: Row) {
    setEditing(null);
    setNotice(result.distribution ? 'Destination saved. Pull route ' + result.distribution.pull_repository + ' is configured. Review machine grants for private pulls.' : 'Destination saved.');
    destinations.refresh();
    if (result.distribution) setRevision(value => value + 1);
  }
  return <div className="admin-workspace registry-workspace">
    <Heading title="OCI Registry" description={replica ? 'Manage local registry connections and pull access for imported releases.' : 'Choose how CATS will use a registry. You can manage existing connections below.'}/>
    <AdminTabs data={data} selected="release-destinations"/>
    {!replica && <section className="panel padded">
      {editing ? editing.purpose === 'release'
        ? <ReleaseDestinationForm data={data} url={destinationUrl} row={editing.row} groups={destinations.groups} upstreams={upstreams} saved={saved} cancel={cancel}/>
        : <RegistryForm row={editing.row} staging={registries.items.find(row => row.use_for_remediation)} purpose={editing.purpose}
            submit={changeRegistry} busy={busy} cancel={cancel}/>
        : <><h2>Add a registry</h2>
          <div className="registry-purposes">{purposes.filter(([key]) => key === 'release' ? release : global).map(([key, title, hint]) =>
            <button type="button" className="button-secondary" key={key} aria-label={title} onClick={() => open(key)} disabled={busy || !!(key === 'release' ? destinations.state : registries.state)}>
              <strong>{title}</strong><span>{hint}</span>
            </button>)}</div></>}
      {error && <p role="alert">{error}</p>}
      {notice && <p role="status">{notice}</p>}
    </section>}
    {!editing && global && <section className="panel padded"><h2>Scanning and patching</h2>
      {registries.state || (registries.items.length ? <div className="table-wrap"><table className="registry-table">
        <thead><tr><th>Registry</th><th>Registry path</th><th>Access</th><th>Connection</th><th>Actions</th></tr></thead>
        <tbody>{registries.items.map(row => <tr key={row.id}><td>{row.display_name}{row.use_for_remediation && <small className="cell-note">Patch staging</small>}</td>
          <td data-label="Registry path"><code>{row.resolved_path || row.endpoint}</code><small className="cell-note">{row.endpoint}</small></td>
          <td data-label="Access">{row.auth_mode === 'credentials' ? 'Private' : 'Public'}{row.secret_configured && <small className="cell-note">Secret configured</small>}</td>
          <td data-label="Connection"><StatusBadge size="sm" value={row.status}/>{row.status_detail && <small className="cell-note">{row.status_detail}</small>}</td>
          <td><div className="button-row">
            <button disabled={busy} type="button" onClick={() => open(row.use_for_remediation ? 'patch' : row.auth_mode === 'credentials' ? 'private' : 'public', row)}>Edit {row.display_name}</button>
            <button disabled={busy} type="button" className="button-secondary" onClick={() => action(row, true)}>Test</button>
            <button disabled={busy} type="button" className="button-secondary" onClick={() => action(row, false)}>Delete</button>
          </div></td></tr>)}</tbody>
      </table></div> : <p className="muted">No scan or patch connections yet.</p>)}
      <a href="/admin/configuration#integrations">Manage trusted CA certificates</a>
    </section>}
    {!editing && release && <section className="panel padded"><h2>Release destinations</h2>
      {destinations.state || (destinations.items.length ? <div className="table-wrap"><table className="registry-table">
        <thead><tr><th>Destination</th><th>Publication path</th><th>Permitted groups</th><th>Credentials</th><th>Actions</th></tr></thead>
        <tbody>{destinations.items.map(row => <tr key={row.id}><td>{row.name}<small className="cell-note">{row.enabled === false ? 'Disabled' : row.is_default ? 'Default' : 'Enabled'}</small></td>
          <td data-label="Publication path"><code>{row.endpoint}/{row.namespace || 'cyber-approved'}</code></td>
          <td data-label="Permitted groups">{row.group_ids?.map((id: number) => destinations.groups.find(group => group.id === id)?.name || ('Group ' + id)).join(', ') || 'All groups'}</td>
          <td data-label="Credentials">{row.credentials_configured ? 'Configured' : 'Anonymous'}</td>
          <td><button type="button" className="button-secondary" onClick={() => open('release', row)}>Edit {row.name}</button></td></tr>)}</tbody>
      </table></div> : <p className="muted">No approved release destinations yet.</p>)}
      <p>Approved releases use {global ? <a href="/admin/configuration#signing">global signing settings</a> : 'global signing settings'}. Service managers configure additional copies under each service’s remediations.</p>
    </section>}
    {!editing && (can(data, 'replica.admin') || can(data, 'replica.sync')) && <section className="panel padded">
      <h2>OCI monitoring</h2>
      <p>Import signed releases from another registry or check when they last synchronized.</p>
      <a href="/admin/replica">Manage sources and synchronization</a>
    </section>}
    {distribution && <details className="panel padded registry-advanced" open={replica} hidden={!!editing}>
      <summary>Advanced distribution · Upstream registries, repository mappings and machine accounts</summary>
      <OCIDistribution data={data} onUpstreams={setUpstreams} revision={revision}/>
    </details>}
  </div>;
}

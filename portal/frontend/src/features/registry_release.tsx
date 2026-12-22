import {useState, type FormEvent} from 'react';
import {requestJson, type PageData} from '../api';

type Row = Record<string, any>;
const origin = (value: string) => value.trim().replace(/\/+$/, '').toLowerCase();
const oneProject = /^[a-z0-9]+(?:[._-][a-z0-9]+)*$/;
const lines = (value: FormDataEntryValue | null) => String(value || '').split(/\r?\n/).map(line => line.trim()).filter(Boolean);

export function ReleaseDestinationForm({data, url, row, groups, upstreams, cancel, saved}: {
  data: PageData; url: string; row: Row; groups: Row[]; upstreams: Row[]; cancel: () => void; saved: (result: Row) => void;
}) {
  const [busy, setBusy] = useState(false), [error, setError] = useState('');
  const [endpoint, setEndpoint] = useState<string>(row.endpoint || '');
  const [namespace, setNamespace] = useState<string>(row.namespace || 'cyber-approved');
  const [pulls, setPulls] = useState(!row.id), [alias, setAlias] = useState('');
  const [upstreamId, setUpstreamId] = useState(''), [pullAuth, setPullAuth] = useState('anonymous');
  const matches = upstreams.filter(item => item.enabled && origin(item.endpoint) === origin(endpoint));
  const availableGroups = [...groups, ...(row.group_ids || []).filter((id: number) => !groups.some(group => group.id === id))
    .map((id: number) => ({id, name: 'Group ' + id}))];
  const project = alias.trim() || namespace;
  const validProject = oneProject.test(project) && oneProject.test(namespace) && project.length <= 253 && namespace.length <= 253;
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const body: Row = {id: row.id, name: form.get('name'), endpoint, namespace,
      group_ids: form.getAll('group_ids').map(Number), is_default: form.has('is_default'), enabled: form.has('enabled'),
      pull_instructions: form.get('pull_instructions')};
    for (const key of ['username', 'password', 'ca_pem']) if (form.get(key)) body[key] = form.get(key);
    if (pulls) {
      if (!validProject) {setError('Enter a single project for each side of the pull route.'); return;}
      if (upstreamId) body.distribution = {upstream_id: Number(upstreamId), project};
      else {
        const upstream: Row = {name: form.get('upstream_name') || body.name,
          token_realms: lines(form.get('token_realms')), redirect_origins: lines(form.get('redirect_origins'))};
        if (pullAuth === 'publisher') {
          if (!body.username || !body.password) {setError('Enter both publishing credentials above to use them for pulls.'); return;}
          upstream.username = body.username; upstream.password = body.password;
        } else if (pullAuth === 'separate') {
          upstream.username = form.get('pull_username'); upstream.password = form.get('pull_password');
        }
        body.distribution = {upstream, project};
      }
    }
    setBusy(true); setError('');
    try {
      saved(await requestJson<Row>(url, {method: 'POST', headers: {'Content-Type': 'application/json', 'X-CSRF-Token': data.csrf_token || ''}, body: JSON.stringify(body)}));
    } catch (reason) {setError(reason instanceof Error ? reason.message : 'Could not save destination.');}
    finally {setBusy(false);}
  }
  return <form className="registry-form" onSubmit={submit}>
    <h2>{row.id ? 'Edit release destination' : 'Release destination'}</h2>
    <fieldset><legend>1. Publish approved releases</legend>
      <div className="registry-fields">
        <label>Registry name<input name="name" required defaultValue={row.name} maxLength={160} placeholder="Production"/></label>
        <label>Registry endpoint<input name="endpoint" required type="url" value={endpoint} placeholder="https://registry.example.com" onChange={event => {setEndpoint(event.target.value); setUpstreamId('');}}/></label>
        <label>Namespace<input name="namespace" required maxLength={300} value={namespace} onChange={event => setNamespace(event.target.value)}/></label>
      </div>
      <p>Use the HTTPS host and a separate project name. Enter credentials for an account that can push releases and evidence.</p>
      <div className="registry-fields">
        <label>Registry username<input name="username" autoComplete="off"/></label>
        <label>Registry password / token<input type="password" name="password" autoComplete="new-password"/></label>
      </div>
      {row.id && <p>Leave credentials and the custom CA blank to keep their saved values. Changing the endpoint requires a new token.</p>}
      <label className="registry-check"><input type="checkbox" name="enabled" defaultChecked={row.enabled !== false}/>Available for new requests</label>
      <label className="registry-check"><input type="checkbox" name="is_default" defaultChecked={row.is_default || false}/>Default Cyber destination</label>
      <details><summary>Permitted groups, custom CA and deployment instructions</summary>
        <p>{availableGroups.length ? 'Select the groups that may publish here. Leave all unchecked for every group.' : 'Available to all groups.'}</p>
        {availableGroups.map(group => <label key={group.id} className="registry-check"><input type="checkbox" name="group_ids" value={group.id} defaultChecked={row.group_ids?.includes(group.id)}/>{group.name} (ID {group.id})</label>)}
        <label>Custom CA certificate (PEM)<textarea name="ca_pem" placeholder={row.ca_configured ? 'Certificate configured' : ''}/></label>
        <label>Pull and deployment instructions<textarea name="pull_instructions" defaultValue={row.pull_instructions} maxLength={10000}/></label>
      </details>
    </fieldset>
    <fieldset><legend>2. Pull through CATS</legend>
      <label className="registry-check"><input type="checkbox" checked={pulls} onChange={event => setPulls(event.target.checked)}/>Set up the upstream and project mapping in this save</label>
      {!pulls ? <p>Only the publication destination will be saved. Existing pull connections and mappings stay unchanged.</p> : <>
        <p>The gateway will read this project from the same registry. Group policy and service access still apply. This does not grant public access or create machine credentials.</p>
        {matches.length > 0 && <label>Pull connection<select value={upstreamId} onChange={event => setUpstreamId(event.target.value)}>
          <option value="">Create a new upstream</option>
          {matches.map(item => <option key={item.id} value={item.id}>Use {item.name}</option>)}
        </select></label>}
        {upstreamId ? <p>Keep the selected upstream’s credentials and trust settings. An identical active mapping will be reused.</p>
          : <>
            <label>Pull authentication<select value={pullAuth} onChange={event => setPullAuth(event.target.value)}>
              <option value="anonymous">Anonymous reads</option><option value="separate">Separate read-only account</option>
              <option value="publisher">Use the publishing credentials entered above</option>
            </select></label>
            {pullAuth === 'anonymous' && <p>For private projects, choose a read-only account or enter publishing credentials for both connections.</p>}
            {pullAuth === 'publisher' && <p>The gateway will store its own copy of the publishing credentials. A separate read-only account limits its access.</p>}
            {pullAuth === 'separate' && <div className="registry-fields">
              <label>Pull username<input name="pull_username" required autoComplete="off"/></label>
              <label>Pull password or token<input name="pull_password" required type="password" autoComplete="new-password"/></label>
            </div>}
            <details><summary>Upstream name, token realms and redirects</summary>
              <label>Upstream name<input name="upstream_name" maxLength={160} placeholder="Same as registry name"/></label>
              <label>Allowed HTTPS token realms (one per line)<textarea name="token_realms"/></label>
              <label>Allowed HTTPS redirect origins (one per line)<textarea name="redirect_origins"/></label>
              <p>The new upstream will also use the destination’s custom CA, if configured.</p>
            </details>
          </>}
        <label>Pull project name (optional)<input value={alias} maxLength={253} onChange={event => setAlias(event.target.value)} placeholder={namespace}/></label>
        {validProject ? <div className="registry-preview">
          <strong>Repository mapping</strong>
          <code>{project}/* → {namespace}/*</code>
          <span>Pull through CATS using <code>{project}/&lt;service-id&gt;/&lt;image-path&gt;</code>.</span>
        </div> : <p role="alert">Use one lowercase project name on each side. For nested namespaces, turn off pull setup and add a service mapping in Advanced distribution.</p>}
      </>}
    </fieldset>
    {error && <p className="error" role="alert">{error}</p>}
    <div className="button-row"><button disabled={busy || (pulls && !validProject)}>{busy ? 'Saving…' : pulls ? 'Save destination and pull route' : 'Save destination'}</button>
      <button type="button" className="button-secondary" disabled={busy} onClick={cancel}>Cancel</button></div>
  </form>;
}

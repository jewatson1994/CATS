import {Fragment, useRef, useState, type FormEvent} from 'react';
import {PAGE_MEDIA_TYPE, requestJson, type PageData, type PageEnvelope} from '../api';
import {PageHeader} from '../components/ui';
import {Storage} from './storage';
import '../styles/initial-setup.css';

const setupPath = '/admin/initial-setup';
const configPath = '/admin/configuration';
const steps = [
  ['certificates', 'Certificates', 'Trust internal certificate authorities'],
  ['registries', 'OCI registries', 'Connect your image registries'],
  ['intelligence', 'Intelligence', 'Choose intelligence sources'],
  ['groups', 'Groups', 'Create groups for your teams'],
  ['review', 'Review', 'Review your configuration'],
] as const;

const feeds = [
  ['kev', 'CISA KEV', 'Known exploited vulnerabilities, JSON'],
  ['epss', 'EPSS', 'Exploit prediction scores, CSV or CSV.gz'],
  ['grype', 'Grype database', 'Grype v6 latest.json or .tar.zst archive'],
  ['trivy', 'Trivy database', 'OCI repository with optional tag, without https://'],
] as const;

interface Registry {
  id: string; display_name: string; endpoint: string; namespace: string; status: string;
  auth_mode: string; use_for_remediation: boolean;
}
interface Setup {
  step: typeof steps[number][0];
  pending: boolean;
  csrf_token: string;
  certificates: {subject: string; fingerprint: string}[];
  registries: Registry[];
  groups: {id: number; name: string}[];
  automatic: boolean;
  security_data_sources: Record<typeof feeds[number][0], {source: string; default_source: string}>;
}

function RegistryFields() {
  const [credentials, setCredentials] = useState(false);
  return <>
    <label>Registry name<input name="display_name" maxLength={120} placeholder="Internal registry"/></label>
    <label>Endpoint<input name="endpoint" required placeholder="https://registry.example.org" autoComplete="off"/></label>
    <label>Namespace (optional)<input name="namespace" maxLength={240} placeholder="project/images"/></label>
    <label>Authentication<select name="auth_mode" onChange={event => setCredentials(event.target.value === 'credentials')}>
      <option value="none">Anonymous</option><option value="credentials">Username and password</option>
    </select></label>
    {credentials && <>
      <label>Username<input name="username" maxLength={240} autoComplete="off" required/></label>
      <label>Password or token<input name="password" type="password" autoComplete="new-password" required/></label>
    </>}
    <label className="setup-check"><input type="checkbox" name="use_for_remediation" value="true"/>
      Use for remediation staging. This replaces any previous staging registry.
    </label>
  </>;
}

function Intelligence({data}: {data: Setup}) {
  const [automatic, setAutomatic] = useState(data.automatic);
  return <>
    <input type="hidden" name="save_sources" value="true"/>
    <input type="hidden" name="step" value="groups"/>
    <p>Use HTTPS for feeds and an OCI repository for Trivy. Leave a field blank to use its publisher address. Keep credentials out of these addresses.</p>
    <label className="setup-check"><input type="checkbox" name="automatic" value="true" checked={automatic}
      onChange={event => setAutomatic(event.target.checked)}/>Refresh intelligence daily</label>
    <p className="setup-note">{automatic
      ? 'The scheduled worker will contact these sources. For an isolated network, supply all four mirrors or turn daily refresh off.'
      : 'Daily downloads are off. You can upload files or start a refresh from Settings → Data.'}</p>
    <div className="setup-fields">{feeds.map(([key, title, help]) => {
      const feed = data.security_data_sources[key];
      return <label key={key}>{title}
        <input name={key} type={key === 'trivy' ? 'text' : 'url'} defaultValue={feed.source} maxLength={2000}
          autoComplete="off" spellCheck={false} placeholder={feed.default_source} aria-describedby={'hint-' + key}/>
        <small id={'hint-' + key}>{help}</small>
      </label>;
    })}</div>
  </>;
}

function Review({data}: {data: Setup}) {
  return <>
    <p>Changes are already saved. You can return to any step or open this guide again from Settings.</p>
    <dl className="setup-review">
      <dt>Trusted certificates</dt><dd>{data.certificates.length ? data.certificates.map(item =>
        <div key={item.fingerprint}>{item.subject}</div>) : 'System trust only'}</dd>
      <dt>OCI registries</dt><dd>{data.registries.length ? data.registries.map(item =>
        <div key={item.id}>{item.display_name}{item.use_for_remediation && ' (staging)'} · {item.status}</div>) : 'None added'}</dd>
      <dt>Refresh schedule</dt><dd>{data.automatic ? 'Daily' : 'Manual only'}</dd>
      {feeds.map(([key, title]) => {
        const feed = data.security_data_sources[key];
        return <Fragment key={key}><dt>{title}</dt><dd>{feed.source || feed.default_source}</dd></Fragment>;
      })}
      <dt>Groups</dt><dd>{data.groups.map(group => group.name).join(', ') || 'None added'}</dd>
    </dl>
    <p className="setup-note">Finishing closes the guide. Use <a href="/admin/configuration#data">Settings → Data</a> to check imports
      or upload files, and <a href="/admin/configuration#signing">Signing</a> to configure image signing.</p>
  </>;
}

export function Page({data: initial}: {data: PageData}) {
  const [data, setData] = useState(initial as Setup);
  const [busy, setBusy] = useState(false);
  const [adding, setAdding] = useState(false);
  const [dirty, setDirty] = useState(false);
  const [revision, setRevision] = useState(0);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const heading = useRef<HTMLHeadingElement>(null);
  const index = steps.findIndex(([key]) => key === data.step);
  const [step, , title] = steps[index];
  const blocked = adding || dirty;
  const csrf = <input type="hidden" name="csrf_token" value={data.csrf_token}/>;
  const fromSetup = <input type="hidden" name="from_setup" value="true"/>;

  async function save(path: string, body: FormData, message = '') {
    if (busy) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const result = await requestJson<PageEnvelope>(path, {method: 'POST', headers: {Accept: PAGE_MEDIA_TYPE}, body});
      if (result.page !== 'initial_setup') throw new Error('Reopen initial setup to check your saved changes.');
      const next = result.data as Setup;
      const tested = next.registries.find(item => item.id === body.get('registry_id'));
      setData(next);
      setAdding(false);
      setDirty(false);
      setNotice(tested ? tested.display_name + ' · ' + tested.status : message);
      if (next.step !== step) requestAnimationFrame(() => heading.current?.focus());
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Unable to save. Please try again.');
    } finally {
      setBusy(false);
    }
  }

  function submit(event: FormEvent<HTMLFormElement>, message = '') {
    event.preventDefault();
    const form = event.currentTarget;
    void save(form.action, new FormData(form), message);
  }

  function go(target: Setup['step']) {
    const body = new FormData();
    body.set('csrf_token', data.csrf_token);
    body.set('step', target);
    void save(setupPath, body);
  }

  const add = step === 'certificates' ? ['Add certificate', configPath + '/trusted-certificates', 'Certificate trust updated.']
    : step === 'registries' ? ['Add registry', configPath + '/registries', 'Registry saved.']
    : step === 'groups' ? ['Add group', '/admin/groups', 'Group added.'] : null;

  return <div className="initial-setup">
    <PageHeader title="Initial setup" eyebrow="Administration"
      description="Configure this CATS installation. You can skip optional steps and make changes later in Settings."
      actions={!busy && !blocked && <a className="secondary-button" href="/">{data.pending ? 'Finish later' : 'Close guide'}</a>}/>
    <div className="setup-layout">
      <nav aria-label="Setup steps"><ol>{steps.map(([key, label], i) =>
        <li key={key}><button type="button" aria-current={key === step ? 'step' : undefined}
          disabled={busy || blocked || key === step} onClick={() => go(key)}><span>{i + 1}</span><span className="setup-label">{label}</span></button></li>
      )}</ol></nav>
      <section className="panel padded setup-panel" aria-labelledby="setup-heading" aria-busy={busy}>
        <p className="eyebrow">Step {index + 1} of {steps.length}</p>
        <h2 id="setup-heading" ref={heading} tabIndex={-1}>{title}</h2>
        {step === 'certificates' && <>
          <p>If internal services use a private CA, add its public root and intermediate certificates in PEM format.
            Keep the portal’s TLS certificate and private key on the web server. Never upload private keys here.</p>
          {data.certificates.length ? <ul className="setup-saved">{data.certificates.map(item =>
            <li key={item.fingerprint}><strong>{item.subject}</strong><code>{item.fingerprint}</code></li>)}</ul>
            : <p className="setup-note">CATS uses system trust. Continue if your services already use trusted certificates.</p>}
        </>}
        {step === 'registries' && <>
          <p>Add the OCI registries CATS will use. Use HTTPS and enter credentials separately. Test a registry only when it is reachable from CATS.</p>
          {!!data.registries.length && <ul className="setup-saved">{data.registries.map(item =>
            <li key={item.id}><strong>{item.display_name}{item.use_for_remediation && ' · Staging'}</strong>
              <span>{item.endpoint}{item.namespace && '/' + item.namespace}</span>
              <form method="post" action={configPath + '/registry-test'} onSubmit={event => submit(event)}>
                {csrf}{fromSetup}<input type="hidden" name="registry_id" value={item.id}/>
                <span>{item.auth_mode === 'credentials' ? 'Credentials' : 'Anonymous'} · {item.status}</span>
                <button className="secondary-button" disabled={busy || adding || !item.endpoint}>Test connection</button>
              </form></li>)}</ul>}
        </>}
        {step === 'intelligence' && <form id="setup-feeds" action={setupPath} method="post" onChange={() => setDirty(true)}
          onSubmit={event => submit(event, 'Intelligence settings saved.')}>
          {csrf}<fieldset disabled={busy}><Intelligence key={revision} data={data}/></fieldset>
        </form>}
        {step === 'groups' && <>
          <p>Use groups to organize services and delegate access. Creating a group grants no permissions. Assign users and roles in Administration after setup.</p>
          {!!data.groups.length && <ul className="setup-saved">{data.groups.map(group => <li key={group.id}>{group.name}</li>)}</ul>}
        </>}
        {step === 'review' && <><Review data={data}/>
          {initial.may_manage_storage === true && <details><summary>Job retention and optional archiving</summary>
            <Storage data={initial} setup/></details>}</>}
        {add && (adding ?
          <form method="post" action={add[1]} encType="multipart/form-data" onSubmit={event => submit(event, add[2])}>
            {csrf}{fromSetup}
            <fieldset disabled={busy} className="setup-fields">
              {step === 'certificates' && <label>PEM certificate or bundle<input type="file" name="certificate" accept=".pem,.crt,.cer" required/></label>}
              {step === 'registries' && <RegistryFields/>}
              {step === 'groups' && <>
                <label>Group name<input name="name" maxLength={120} required/></label>
                <label>Description (optional)<input name="description"/></label>
              </>}
              <div className="setup-buttons"><button type="submit">Save {step === 'groups' ? 'group' : step === 'registries' ? 'registry' : 'certificate'}</button>
                <button type="button" className="secondary-button" onClick={() => {setAdding(false); setError('');}}>Cancel</button></div>
            </fieldset>
          </form> :
          <button type="button" disabled={busy} className="secondary-button" onClick={() => {setAdding(true); setNotice('');}}>{add[0]}</button>)}
        {!adding && ((step === 'registries' && data.registries.length > 0) || (step === 'certificates' && data.certificates.length > 0)) &&
          <a className="setup-manage" href="/admin/configuration#integrations">Manage in Settings</a>}
        {error && <p role="alert">{error}</p>}
        <div role="status">{busy ? 'Working…' : notice}</div>
        <div className="setup-actions">
          {index > 0 && <button className="secondary-button" type="button" disabled={busy || blocked} onClick={() => go(steps[index - 1][0])}>Back</button>}
          {step === 'review' ? <form method="post" action={setupPath}>
            {csrf}<input type="hidden" name="step" value="complete"/><button disabled={busy}>Finish setup</button>
          </form> : step === 'intelligence' ? <>
            {dirty && <button type="button" className="secondary-button" disabled={busy} onClick={() => {
              setRevision(value => value + 1);
              setDirty(false);
              setError('');
            }}>Discard changes</button>}
            <button type="submit" form="setup-feeds" disabled={busy}>Save and continue</button>
          </> : <button type="button" disabled={busy || blocked} onClick={() => go(steps[index + 1][0])}>Continue</button>}
        </div>
      </section>
    </div>
  </div>;
}

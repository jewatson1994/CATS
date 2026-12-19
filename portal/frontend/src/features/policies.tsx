import {StatusBadge} from '../components/ui';
import {Pager} from '../components/Pager';
import {usePoll, type PollStatus} from '../hooks/usePoll';
import {OciGroupPullPolicy} from '../components/OciGroupPullPolicy';
import {useState} from 'react';
import type {PageData} from '../api';
import {AdminNav, Heading} from './admin_shared';
type Kind='general'|'evidence'|'workflow'|'compliance'|'hardening'|'watchlist';
interface Rule {severity:string;days?:number;threshold?:number|string;noncompliant?:boolean;editing?:boolean}
interface PolicyData extends PageData {global_poam_policy?:string;group_poam_policy?:string;may_manage_global_policy?:boolean;entry_query?:string;entry_page?:number;entry_pages?:number;entry_page_size?:number;entry_total?:number;refresh_job?:RefreshJob|null;configuration:Record<string,string>;groups:{id:number;name:string}[];selected_group_id?:number;selected_group?:{id:number;parent_id?:number};may_manage:boolean;may_audit:boolean;may_manage_users:boolean;saved?:boolean;export_templates:{kind:string;name:string;mode:string;source:string;enabled_count:number}[];events:{created_at:string;actor:string;action:string;target_type:string;target_id?:string;detail:unknown}[];shown_count:number;retained_count:number;raw_due_rules:Rule[];epss_rules:Rule[];entries:{id:number;purl:string;ecosystem:string;name:string;version_constraint:string;enabled:boolean}[]}
const paths:Record<Kind,string>={general:'general-policy',evidence:'evidence-policy',workflow:'workflow-policy',compliance:'compliance',hardening:'compliance-frameworks',watchlist:'dependency-watchlist'};
const titles:Record<Kind,string>={general:'General Policy',evidence:'Evidence Policy',workflow:'Workflow Policy',compliance:'Vulnerability Policy',hardening:'Hardening Policy',watchlist:'Dependency Watchlist'};
function Csrf({data}:{data:PageData}) {return <input type="hidden" name="csrf_token" value={data.csrf_token||''}/>;}
function Fields({data,kind}:{data:PolicyData;kind:'audit'|'evidence'|'workflow'|'hardening'|'risk'}) {
 const c=data.configuration;const number=(label:string,name:string,min:number)=> <label key={name}>{label}<input type="number" name={name} min={min} max={3650} defaultValue={c[name]}/></label>;
 const select=(label:string,name:string,options:[string,string][])=> <label key={name}>{label}<select name={name} defaultValue={c[name]}>{options.map(([value,text])=><option key={value} value={value}>{text}</option>)}</select></label>;
 const treatment:[string,string][]=[['true','Non-Compliant'],['false','Warning only']];
 return <div className="config-grid">{kind==='audit'?<>{number('Audit retention (days)','audit_retention_days',0)}{select('Application logging','log_level',['DEBUG','INFO','WARNING','ERROR'].map(v=>[v,v]))}<input type="hidden" name="audit_tool_integration" value="planned"/></>:kind==='evidence'?<>{select('Skipped images','skipped_images_incomplete',[['true','Keep assessment incomplete'],['false','Allow assessment completion']])}{select('Incomplete evidence treatment','incomplete_noncompliant',treatment)}<p>Unavailable images remain visible in Active Non-Compliance. Incomplete scans never resolve prior findings.</p></>:kind==='workflow'?<>{number('Warning window (days)','warning_days',1)}{number('Maximum exception duration (days)','exception_max_days',0)}<p>0 permits an exception without a configured maximum duration. Approved exception requests must remain within this limit.</p></>:kind==='hardening'?<>{number('Hardening aging threshold (days)','hardening_overdue_days',1)}{select('Overdue hardening treatment','hardening_noncompliant',treatment)}<p>A finding becomes overdue only after this many days without remediation. Warning-only findings remain active but do not turn the service red.</p></>:<>{number('Fixable CVE aging threshold (days)','overdue_days',1)}{select('Minimum severity','minimum_severity',[['None','Disabled'],['Low','Low and above'],['Medium','Medium and above'],['High','High and above'],['Critical','Critical only']])}{select('KEV policy','kev_enabled',[['true','Evaluate KEV'],['false','Ignore KEV']])}{select('KEV treatment','kev_noncompliant',treatment)}{select('EPSS policy','epss_enabled',[['true','Evaluate EPSS'],['false','Ignore EPSS']])}</>}</div>;
}
function Rules({rows,setRows,raw}:{rows:Rule[];setRows:(rules:Rule[])=>void;raw:boolean}) {
 const prefix=raw?'raw_due':'epss';const change=(i:number,patch:Partial<Rule>)=>setRows(rows.map((row,j)=>i===j?{...row,...patch}:row));
 return <fieldset><legend>{raw?'Raw-mode due dates':'EPSS rules'}</legend><p>{raw?'Raw mode remains age-based. A finding becomes Non-Compliant only after its severity-specific due date.':'Each rule matches a severity and an EPSS score at or above its threshold.'}</p><table><thead><tr><th>Severity</th><th>{raw?'Due after (days)':'EPSS threshold'}</th>{!raw&&<th>Treatment</th>}<th>Actions</th></tr></thead><tbody>{rows.map((rule,i)=><tr key={i}><td><select aria-label={`${raw?'Raw':'EPSS'} severity ${i+1}`} disabled={!rule.editing} value={rule.severity} onChange={e=>change(i,{severity:e.target.value})}>{(raw?['Critical','High','Medium','Low']:['Any','Critical','High','Medium','Low']).map(v=><option key={v}>{v}</option>)}</select><input type="hidden" name={`${prefix}_severity`} value={rule.severity}/></td><td><input aria-label={`${raw?'Due days':'EPSS threshold'} ${i+1}`} type="number" min={raw?1:0} max={raw?3650:1} step={raw?1:0.01} disabled={!rule.editing} value={raw?rule.days:rule.threshold} onChange={e=>change(i,raw?{days:Number(e.target.value)}:{threshold:Number(e.target.value)})}/><input type="hidden" name={raw?'raw_due_days':'epss_rule_threshold'} value={raw?rule.days:rule.threshold}/></td>{!raw&&<td><select aria-label={`EPSS treatment ${i+1}`} disabled={!rule.editing} value={String(rule.noncompliant)} onChange={e=>change(i,{noncompliant:e.target.value==='true'})}><option value="true">Non-Compliant</option><option value="false">Warning only</option></select><input type="hidden" name="epss_rule_noncompliant" value={String(rule.noncompliant)}/></td>}<td><button type="button" onClick={()=>change(i,{editing:!rule.editing})}>{rule.editing?'Done':'Edit'}</button><button type="button" onClick={()=>setRows(rows.filter((_,j)=>j!==i))}>Remove</button></td></tr>)}</tbody></table><button type="button" onClick={()=>setRows([...rows,raw?{severity:'Critical',days:90,editing:true}:{severity:'Any',threshold:0.90,noncompliant:true,editing:true}])}>{raw?'Add severity rule':'Add EPSS rule'}</button></fieldset>;
}
function Vulnerability({data}:{data:PolicyData}) {
 const [mode,setMode]=useState(data.configuration.compliance_mode==='raw'?'raw':'risk_based');const [raw,setRaw]=useState(data.raw_due_rules);const [epss,setEpss]=useState(data.epss_rules);
 return <form className="vulnerability-editor" method="post" action={`/admin/compliance?group_id=${data.selected_group_id||''}`}><Csrf data={data}/><input type="hidden" name="group_id" value={data.selected_group_id||''}/><fieldset className="policy-mode"><legend>Compliance mode</legend>{[['raw','Raw'],['risk_based','Risk Based']].map(([value,label])=><label key={value}><input type="radio" name="compliance_mode" value={value} checked={mode===value} onChange={()=>setMode(value)}/>{label}</label>)}</fieldset><div hidden={mode!=='raw'}><Rules rows={raw} setRows={setRaw} raw/></div><div hidden={mode==='raw'}><h2>Risk-based controls</h2><Fields data={data} kind="risk"/><Rules rows={epss} setRows={setEpss} raw={false}/></div><button>Save vulnerability policy</button><p>Configure <a href={`/admin/general-policy?group_id=${data.selected_group_id||''}`}>OCI pull requirements</a> in this group's General Policy.</p><p className="muted">Changes are recorded in the audit history.</p></form>;
}
type WatchlistEntry = PolicyData['entries'][number];
type RefreshJob = {id: string; status: string; stage?: string; progress?: number; error?: string};
const watchlistPath = '/admin/dependency-watchlist';
const refreshPending = (job?: RefreshJob | null) => job?.status === 'queued' || job?.status === 'running';

function WatchlistRefresh({data}: {data: PolicyData}) {
  const initial = data.refresh_job;
  const {status, error} = usePoll<PollStatus & {job: RefreshJob | null}>({
    url: refreshPending(initial) ? '/api/v1/settings/watchlist-refresh' : null,
    intervalMs: 5000,
    isTerminal: response => !refreshPending(response.job),
  });
  const job = status ? status.job : initial;
  if (!job) return null;
  return <div role="status" className="panel-note">
    <strong>SBOM match refresh</strong> <StatusBadge value={job.status} size="sm"/>
    {refreshPending(job) && <p>Existing scan results are being updated in the background. You can leave this page.</p>}
    {job.stage && <span>{job.stage}</span>}
    {job.status === 'running' && job.progress != null && <progress aria-label="Match refresh progress" max={100} value={job.progress}/>}
    {job.error && <p>{job.error}</p>}
    <p><a href={'/jobs?job=' + encodeURIComponent(job.id)}>View refresh job</a></p>
    {error && <p>Could not refresh job status. Retrying automatically.</p>}
    {['failed', 'cancelled'].includes(job.status) && <form method="post" action="/admin/dependency-watchlist/refresh">
      <Csrf data={data}/><button className="secondary-button">Retry refresh</button>
    </form>}
  </div>;
}

function WatchlistForm({data, entry}: {data: PolicyData; entry?: WatchlistEntry}) {
  const fields = [
    ['purl', 'PURL', 'pkg:pypi/example'], ['ecosystem', 'Ecosystem', 'python'],
    ['name', 'Name', 'example'], ['version_constraint', 'Version constraint', '>=1.2.0'],
  ] as const;
  return <form method="post" action={watchlistPath}>
    <Csrf data={data}/>{entry && <input type="hidden" name="entry_id" value={entry.id}/>}
    <div className="config-grid">{fields.map(([field, label, placeholder]) =>
      <label key={field}>{label}<input name={field} defaultValue={entry?.[field] || ''} placeholder={entry ? '' : placeholder}/></label>)}
      <label className="policy-check"><input type="checkbox" name="enabled" value="true" defaultChecked={entry?.enabled ?? true}/> Enabled</label>
    </div>
    <button name="action" value="save">{entry ? 'Save' : 'Add'}</button>{entry && <button name="action" value="delete">Delete</button>}
  </form>;
}

function WatchlistRow({data, entry}: {data: PolicyData; entry: WatchlistEntry}) {
  const [opened, setOpened] = useState(false);
  return <tr><td><code>{entry.purl || '-'}</code></td><td>{entry.ecosystem || '-'}</td><td>{entry.name || '-'}</td>
    <td>{entry.version_constraint || 'Any'}</td><td><StatusBadge size="sm" value={entry.enabled ? 'enabled' : 'disabled'} label={entry.enabled ? 'Enabled' : 'Disabled'}/></td>
    <td><details onToggle={event => {if (event.currentTarget.open) setOpened(true);}}><summary>Edit</summary>
      {opened && <WatchlistForm data={data} entry={entry}/>}</details></td></tr>;
}

function Watchlist({data}: {data: PolicyData}) {
  const query = data.entry_query || '';
  const pageHref = (page: number) => {
    const params = new URLSearchParams({page: String(page)});
    if (query) params.set('q', query);
    return watchlistPath + '?' + params.toString();
  };
  return <><p>Watch for selected SBOM components. Matches are warnings and do not affect compliance or publishing.</p>
    <WatchlistRefresh data={data}/>
    <section className="panel padded"><h2>Entries</h2>
      <form action={watchlistPath} method="get" role="search" className="filter-bar">
        <label>Search entries<input type="search" name="q" defaultValue={query}/></label>
        <button className="secondary-button">Search</button>{query && <a href={watchlistPath}>Clear search</a>}
      </form>
      <table><thead><tr>{['PURL', 'Ecosystem', 'Name', 'Version', 'Status', 'Actions'].map(label => <th key={label}>{label}</th>)}</tr></thead>
        <tbody>{data.entries.length ? data.entries.map(entry => <WatchlistRow key={entry.id} entry={entry} data={data}/>) :
          <tr><td colSpan={6}>{query ? 'No entries match your search.' : 'No watched dependencies configured.'}</td></tr>}</tbody></table>
      {!!data.entry_total && data.entry_page && data.entry_pages && data.entry_page_size && <Pager page={data.entry_page} pageCount={data.entry_pages} total={data.entry_total} pageSize={data.entry_page_size}
        hrefFor={pageHref} label="Watchlist pages" unit="entries"/>}
    </section>
    <div className="watchlist-tools"><section className="panel padded"><h2>Add entry</h2><WatchlistForm data={data}/></section>
      <section className="panel padded"><h2>Import</h2><p>TXT accepts one name or PURL per line. Blank lines and lines starting with # are ignored.
        CSV accepts <code>purl,ecosystem,name,version_constraint</code>. YAML accepts an <code>entries</code> list with the same fields.</p>
        <form method="post" action="/admin/dependency-watchlist/import" encType="multipart/form-data"><Csrf data={data}/>
          <label>Watchlist file<input type="file" name="file" accept=".txt,.csv,.yaml,.yml" required/></label><button>Import entries</button>
        </form></section></div></>;
}
function WarningPolicy({data}:{data:PolicyData}) {
 let policy:Record<string,boolean> = data.cyber_warning_policy || {};
 try { if (!data.cyber_warning_policy) policy = JSON.parse(data.configuration.cyber_warning_policy || '{}'); } catch { /* Use the default enabled conditions. */ }
 return <section className="warning-policy"><h3>Cybersecurity warning policy</h3><p>Global policy: selected conditions turn compliant services yellow on the Cybersecurity page. Compliance policy determines red.</p><form method="post" action="/admin/configuration/cyber-warning-policy"><Csrf data={data}/>{[['critical_high','Critical / High findings'],['kev','KEV'],['watchlist','Dependency Watchlist'],['poam','Open POA&M'],['kind','Failed Kind validation'],['missing_evidence','Missing Evidence']].map(([key,label])=><label className="policy-check" key={key}><input type="checkbox" name="conditions" value={key} defaultChecked={policy[key] !== false}/>{label}</label>)}<button>Save warning policy</button></form></section>;
}
function PoamPolicy({data}:{data:PolicyData}) {
 const form = (groupId?:number) => {
  const label = groupId ? 'Group POA&M policy' : 'Global POA&M policy';
  const selected = groupId ? data.group_poam_policy ?? 'inherit' : data.global_poam_policy ?? 'false';
  return <form method="post" action={groupId ? `/admin/poam-policy?group_id=${groupId}` : '/admin/poam-policy'}>
   <Csrf data={data}/>{groupId && <input type="hidden" name="group_id" value={groupId}/>}
   <label>{label}<select name="approved_poams_compliant" defaultValue={selected}>
    {groupId && <option value="inherit">Use global policy ({data.global_poam_policy==='true'?'enabled':'disabled'})</option>}
    <option value="false">Apply normal compliance rules</option>
    <option value="true">Count covered findings as compliant</option>
   </select></label>
   <button>Save {label}</button>
  </form>;
 };
 return <section className="panel padded"><h2>Cyber-approved POA&amp;Ms</h2>
  <p>When enabled, linked vulnerability and configuration findings remain active and count as compliant until the approved due date. This also applies to local OCI compliance pulls. Undated, expired and revoked plans never qualify.</p>
  <div className="policy-card-grid">{data.may_manage_global_policy && form()}{data.selected_group_id && form(data.selected_group_id)}</div>
 </section>;
}
function SigningValidity({data}:{data:PolicyData}) {
 return <section className="panel padded"><h2>Signing validity</h2><p>Set how long Cyber approvals and their signed releases remain authorized for services owned by this group. All groups inherit the centrally managed CATS signing keys.</p>{data.selected_group_id ? <form method="post" action={`/admin/signing-policy?group_id=${data.selected_group_id}`}><Csrf data={data}/><input type="hidden" name="group_id" value={data.selected_group_id}/><label>Approval validity (days)<input type="number" name="approval_validity_days" min="1" max="3650" step="1" required defaultValue={data.configuration.cyber_approval_validity_days ?? '90'}/></label><p className="muted">Applies to new approvals. Existing expiry dates stay unchanged. External verification must check the signed expiry.</p><button>Save signing validity</button></form> : <p>Select an owning group to configure its validity policy.</p>}</section>;
}
function Editor({data,kind}:{data:PolicyData;kind:Kind}) {
 const group=data.selected_group_id||'';const path=`/admin/${paths[kind]}`;const query=`?group_id=${group}`;
 const policyForm=(section:'audit'|'evidence'|'workflow'|'hardening')=><form method="post" action={`/admin/${section==='hardening'?'compliance-frameworks':section+'-policy'}${section==='audit'&&!group?'':query}`}><Csrf data={data}/><input type="hidden" name="group_id" value={group}/><Fields data={data} kind={section}/><button>Save {section} policy</button></form>;
 return <div className="admin-workspace policy-workspace"><Heading title={titles[kind]}/><AdminNav selected={kind==='hardening'?'compliance':kind==='compliance'?'vulnerability':kind} items={[
  {key:'accounts',href:'/admin',label:'Accounts & roles',allowed:Boolean(data.may_manage_users)},
  {key:'configuration',href:'/admin/configuration',label:'Settings',allowed:Boolean(data.may_manage)},
  {key:'diagnostics',href:'/admin/diagnostics',label:'Diagnostics Center',allowed:data.may_view_diagnostics === true},
  {key:'general',href:`/admin/general-policy${group?query:''}`,label:'General Policy',allowed:Boolean(data.may_audit||data.may_manage)},
  {key:'compliance',href:`/admin/${paths.hardening}`,label:titles.hardening,allowed:Boolean(data.may_manage)},
  {key:'vulnerability',href:`/admin/${paths.compliance}${group?query:''}`,label:titles.compliance,allowed:Boolean(data.may_manage)},
  {key:'risk',href:`/admin/risk-policy${group?query:''}`,label:'Risk Policy',allowed:Boolean(data.may_manage_risk_policy||data.may_manage)},
  {key:'watchlist',href:`/admin/${paths.watchlist}`,label:titles.watchlist,allowed:Boolean(data.may_manage)},
]}/>{data.saved&&<div className="save-confirmation callout callout-success" role="status"><div className="callout-body">{kind==='general'?'Policy':kind==='watchlist'?'Watchlist':titles[kind]} saved successfully.</div></div>}{!!data.groups.length&&<div className="group-scope-bar"><form method="get" action={path}><label>Group Scope<select name="group_id" value={group} onChange={e=>window.location.assign(`${path}?group_id=${encodeURIComponent(e.target.value)}`)}>{data.groups.map(g=><option key={g.id} value={g.id}>{g.name}</option>)}</select></label><noscript><button>Choose group</button></noscript></form><span>Editing: <strong>{data.groups.find(g=>g.id===group)?.name}</strong></span></div>}{kind==='watchlist'?<Watchlist data={data}/>:kind==='compliance'?<Vulnerability data={data}/>:kind==='general'?<>{data.may_manage&&<><section className="panel padded"><h2>Export Templates</h2><p>Service downloads use the effective template for their owning group.</p>{data.selected_group&&<form method="post" action={`/admin/general-policy/group-parent?group_id=${data.selected_group.id}`}><Csrf data={data}/><label>Parent group for inherited templates<select name="parent_id" defaultValue={data.selected_group.parent_id||''}><option value="">No parent · CATS Default</option>{data.groups.filter(g=>g.id!==data.selected_group!.id).map(g=><option key={g.id} value={g.id}>{g.name}</option>)}</select></label><button>Save parent</button></form>}<div className="settings-data-grid">{data.export_templates.map(item=><article key={item.kind}><h3>{item.name}</h3><p>Policy: {item.mode}<br/>Effective template: {item.source}<br/>{item.enabled_count} fields included</p><a href={`/admin/general-policy/export-templates/${encodeURIComponent(item.kind)}${query}`}>{item.mode==='custom'?'Configure':'View / configure'}</a></article>)}</div></section><SigningValidity data={data}/><PoamPolicy data={data}/><OciGroupPullPolicy data={data} groupId={data.selected_group_id}/><div className="policy-card-grid">{(['audit','evidence','workflow'] as const).map(section=><section className="panel padded" key={section}><h2>{section[0].toUpperCase()+section.slice(1)}</h2>{policyForm(section)}{section==='workflow'&&<WarningPolicy data={data}/>}</section>)}</div></>}{data.may_audit&&<section className="panel padded audit-activity"><h2>Recent audit activity</h2><p>Showing {data.shown_count} of {data.retained_count} retained events.</p><table><thead><tr>{['Time','Actor','Action','Target','Details'].map(v=><th key={v}>{v}</th>)}</tr></thead><tbody>{data.events.length?data.events.map((event,i)=><tr key={i}><td>{event.created_at}</td><td>{event.actor}</td><td>{event.action}</td><td>{event.target_type} {event.target_id}</td><td><code>{JSON.stringify(event.detail)}</code></td></tr>):<tr><td colSpan={5}>No audit events.</td></tr>}</tbody></table></section>}</>:<section className="panel padded">{kind==='hardening'&&<h2>Security Configuration Assessments <span className="badge">IN DEVELOPMENT</span></h2>}{policyForm(kind)}{kind==='workflow'&&<><SigningValidity data={data}/><WarningPolicy data={data}/></>}</section>}</div>;
}
export function PolicyPage({data:raw,kind}:{data:PageData;kind:Kind}) {const data=raw as PolicyData;return <Editor key={JSON.stringify([kind,data.selected_group_id,data.configuration,data.entries,data.raw_due_rules,data.epss_rules])} data={data} kind={kind}/>;}

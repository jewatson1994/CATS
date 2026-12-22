import { useEffect, useRef, useState, type ReactNode } from 'react';
import { can, type PageData } from '../api';
import { Icon, StatusBadge } from './ui';
import {useServiceReadOnly} from '../operatingMode';
import {OverrideIndicator} from './OverrideIndicator';
import {ReplicaReleaseIndicator} from './ReplicaReleaseIndicator';

/** Tabs whose page data is a bounded summary; prefetched on deliberate hover/focus.
 * Architecture (graph) and Deployment Validation (evidence) load only on visit. */
const PREFETCH_TABS = new Set(['overview', 'artifacts', 'dependencies', 'findings', 'remediations', 'activity']);
export function ServiceTabs({ serviceKey, active = 'findings', imported = false }: { serviceKey: string; active?: string; imported?: boolean }) {
  const replica = useServiceReadOnly(imported);
  const root = `/services/${encodeURIComponent(serviceKey)}`;
  const tabs = [['overview', 'Overview'], ['architecture', 'Architecture'], ['artifacts', 'Artifacts'], ['artifact-recommendations', 'Recommendations'], ['dependencies', 'Dependencies'], ['validation', 'Deployment Validation'], ['findings', 'Findings'], ['remediations', replica ? 'POA&Ms and mitigations' : 'Remediations'], ['activity', 'Activity'], ['releases', 'Releases']];
  if (replica) tabs.push(['overrides', 'Cyber Overrides']);
  return <nav className="service-tabs" aria-label="Service views">{tabs.filter(([key]) => !replica || key !== 'artifact-recommendations').map(([key, label]) => <a key={key} className={active === key ? 'active' : ''} aria-current={active === key ? 'page' : undefined} data-prefetch={PREFETCH_TABS.has(key) && active !== key ? 'true' : undefined} href={key === 'overrides' ? `${root}/cyber-overrides` : key === 'artifact-recommendations' ? `${root}/artifact-recommendations` : key === 'releases' ? `${replica ? '/imported-releases' : '/approved-releases'}?service=${encodeURIComponent(serviceKey)}` : `${root}?${key}=true${key === 'findings' ? '&findings_view=simplified' : key === 'remediations' ? replica ? '&tab=poams' : '&tab=pipeline' : ''}`}>{label}</a>)}</nav>;
}

function useDismissibleMenu() {
  const menu = useRef<HTMLDetailsElement>(null);
  useEffect(() => {
    const dismissOutside = (event: MouseEvent) => {
      if (menu.current?.open && event.target instanceof Node && !menu.current.contains(event.target)) {
        menu.current.open = false;
      }
    };
    const dismissOnEscape = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && menu.current?.open) {
        const focusInside = menu.current.contains(document.activeElement);
        menu.current.open = false;
        if (focusInside) menu.current.querySelector('summary')?.focus();
      }
    };
    document.addEventListener('click', dismissOutside, true);
    document.addEventListener('keydown', dismissOnEscape);
    return () => {
      document.removeEventListener('click', dismissOutside, true);
      document.removeEventListener('keydown', dismissOnEscape);
    };
  }, []);
  return menu;
}

function ServiceExportMenu({root, includeBundle}: {root: string; includeBundle: boolean}) {
  const menu = useDismissibleMenu();
  const exports = [
    ['diagrams.zip', 'Diagrams', 'ZIP'], ['ppsm.xlsx', 'PPSM', 'XLSX'],
    ['poam.xlsx', 'POA&M', 'XLSX'], ['mitigations.xlsx', 'Mitigations', 'XLSX'],
    ['asset_list.xlsx', 'Asset List', 'XLSX'], ['findings.xlsx', 'Findings', 'XLSX'],
    ['sbom.json', 'SBOM components', 'JSON'],
    ['raw-scanner-outputs.zip', 'Raw Scans', 'ZIP'], ['sboms.zip', 'SBOMs', 'ZIP'],
  ];
  return <details ref={menu} className="actions-menu service-export-menu">
    <summary className="secondary-button">Export<Icon name="chevron"/></summary>
    <div className="actions-menu-popover">
      <p className="service-export-label">Exports run in the background. Track progress and download in <a href="/jobs">Jobs</a>.</p>
      <a className="service-export-all" href={`${root}/exports/all.zip`}>
        <span><strong>All</strong><small>Individual exports in one download</small></span>
        <span className="export-file-type" aria-hidden="true">ZIP</span>
      </a>
      <div className="service-export-label">Individual downloads</div>
      {exports.map(([path, label, type]) => <a href={`${root}/exports/${path}`} key={path}>
        <span>{label}</span><span className="export-file-type" aria-hidden="true">{type}</span>
      </a>)}
      {includeBundle && <a className="service-export-bundle" href={`${root}/bundle.zip`}>
        <span>Portable Service Bundle</span><span className="export-file-type" aria-hidden="true">ZIP</span>
      </a>}
    </div>
  </details>;
}

export function serviceDeletionPhrase(name: string) {
  return `delete ${name}`;
}

export function ServiceHeader({data, metadataControls}: {data: PageData; metadataControls?: ReactNode}) {
  const view = data.view;
  const service = view.service;
  const root = `/services/${encodeURIComponent(service.service_key)}`;
  const actions = useDismissibleMenu();
  const edit = useRef<HTMLDialogElement>(null);
  const archive = useRef<HTMLDialogElement>(null);
  const deletion = useRef<HTMLDialogElement>(null);
  const [confirmation, setConfirmation] = useState('');
  const replica = useServiceReadOnly(Boolean(data.imported_service || data.read_only));
  const deleteAllowed = !replica && can(data, 'service.delete', service.id);
  const deletePhrase = serviceDeletionPhrase(service.name);
  const editAllowed = !replica && can(data, 'service.edit', service.id);
  const archiveAllowed = !replica && !view.archive && can(data, 'archive.request', service.id);
  const csrf = <input type="hidden" name="csrf_token" value={data.csrf_token || ''} />;
  const historicalVersions = (data.history_versions || []).filter((version: string) => version !== 'Unknown');
  return <><a className="back" href="/"><Icon name="arrowLeft"/>All services</a>
    <section className={metadataControls ? "heading service-overview-heading" : "heading"}>
      <div>
        <p className="eyebrow eyebrow-key">{service.service_key}</p>
        <div className="service-title-row"><h1>{service.name}</h1><span className="service-poc">POC: {service.poc || 'No POC recorded'}</span></div>
        <div className={metadataControls ? "service-meta service-header-meta" : "service-meta"}>
          <span className="service-version">Version: {(historicalVersions.length > 0 || (view.version && view.version !== 'Unknown')) ? <details className="actions-menu version-menu"><summary aria-label={`View historical versions for ${service.name}`}>{view.version || 'Unknown'}</summary><div className="actions-menu-popover">{(historicalVersions.length ? historicalVersions : [view.version]).map((version: string) => <a key={version} href={`${root}/history?version=${encodeURIComponent(version)}&tab=overview`}>{version}</a>)}</div></details> : <span className="version-unknown">Unknown</span>}</span>
          <span>Owner: {service.owner || 'No owner recorded'}</span>
          <span>Owning group: {service.groups?.length === 1 ? service.groups[0].name : 'Ownership needs review'}</span>
          {metadataControls}
        </div>
        {service.description && <p className="service-description">{service.description}</p>}
      </div>
      <div className="service-page-actions"><StatusBadge size="lg" value={replica ? 'imported' : service.assessment_status !== 'assessed' ? 'assessment_pending' : view.compliant ? 'compliant' : 'non_compliant'} label={replica ? 'Captured assessment' : service.assessment_status !== 'assessed' ? 'Assessment Pending' : view.compliant ? 'Compliant' : 'Non-Compliant'}/><span className="latest-evidence">Latest Evidence: <strong>{view.last_execution || 'None received'}</strong></span>{!replica && can(data, 'approval.request', service.id) && <a className="secondary-button" href={`/cyber-approvals?service=${encodeURIComponent(service.service_key)}`}>Request Cyber Approval</a>}{replica && <a className="secondary-button" href={`/imported-releases?service=${encodeURIComponent(service.service_key)}`}>Captured release evidence</a>}{!replica && can(data, 'service.export', service.id) && <ServiceExportMenu root={root} includeBundle={can(data, 'bundle.export', service.id)}/>}{(editAllowed || archiveAllowed || deleteAllowed) && <>{data.archive_pending && <StatusBadge value="archival_pending" label="Archival pending"/>}<details ref={actions} className="actions-menu"><summary className="secondary-button">Actions<Icon name="chevron"/></summary><div className="actions-menu-popover">{editAllowed && <button type="button" onClick={() => edit.current?.showModal()}>Edit</button>}{archiveAllowed && <button type="button" onClick={() => archive.current?.showModal()}>Archive</button>}{deleteAllowed && <button type="button" className="danger-button" onClick={() => {setConfirmation(''); deletion.current?.showModal();}}>Delete service</button>}</div></details></>}</div></section>
    {replica && <><ReplicaReleaseIndicator serviceKey={service.service_key}/><OverrideIndicator serviceKey={service.service_key}/></>}
    {deleteAllowed && <dialog ref={deletion} className="review-dialog" aria-labelledby="delete-service-title"><form method="post" action={`${root}/delete`}>{csrf}<h3 id="delete-service-title">Permanently delete {service.name}</h3><p>This removes the service, its versions, findings, evidence, inventory, artifacts, validation and remediation records, and retained local job output. This cannot be undone. A deletion audit is retained.</p><label>Reason<textarea name="reason" minLength={3} required/></label><label>Type <strong>{deletePhrase}</strong> to confirm<input name="confirmation" autoComplete="off" value={confirmation} onChange={event => setConfirmation(event.target.value)} required/></label><div className="dialog-actions"><button type="button" className="secondary-button" onClick={() => deletion.current?.close()}>Cancel</button><button className="danger-button" disabled={confirmation !== deletePhrase}>Permanently delete service</button></div></form></dialog>}
    {archiveAllowed && <dialog ref={archive} className="review-dialog" aria-labelledby="archive-title"><form method="post" action={`${root}/archive`}>{csrf}<h3 id="archive-title">Request service archival</h3><p>Archiving removes this service from active governance while preserving its historical evidence and records. Cybersecurity approval is required.</p>{data.archive_pending ? <><p className="muted">An archival request is already pending.</p><button type="button" className="secondary-button" onClick={() => archive.current?.close()}>Close</button></> : <><label>Reason *<textarea name="reason" minLength={3} required /></label><label>Ticket<input name="ticket" /></label><div className="dialog-actions"><button type="button" className="secondary-button" onClick={() => archive.current?.close()}>Cancel</button><button>Request Archival</button></div></>}</form></dialog>}
    {editAllowed && <><dialog ref={edit} className="review-dialog" aria-labelledby="edit-title"><form method="post" action={`/admin/services/${encodeURIComponent(service.service_key)}`}>{csrf}<input type="hidden" name="return_to" value={data.next_path || root} /><h3 id="edit-title">Edit service information</h3><label>Service name<input name="name" defaultValue={service.name} required /></label><label>Description<textarea name="description" maxLength={2000} defaultValue={service.description || ''} /></label><label>Owner<input name="owner" defaultValue={service.owner || ''} /></label><label>POC<input name="poc" defaultValue={service.poc || ''} /></label><label>Version override<input name="manual_version" defaultValue={service.manual_version || ''} placeholder="Pipeline version" /></label><label>Owning group<select name="group_ids" required defaultValue={service.groups?.length === 1 ? String(service.groups[0].id) : ''}><option value="" disabled>Select one owning group</option>{(data.groups || []).map((group: any) => <option value={group.id} key={group.id}>{group.name}</option>)}</select></label><div className="dialog-actions"><button type="button" className="secondary-button" onClick={() => edit.current?.close()}>Cancel</button><button>Save service</button></div></form></dialog><span className="sr-only">Edit service information</span></>}
  </>;
}

/**
 * Quick links from a service to the existing workflows that concern it. Navigation only:
 * every destination is an existing route, and each page applies its own authorization.
 */
export function RelatedWorkflows({ serviceKey }: { serviceKey: string }) {
  const replica = useServiceReadOnly();
  const key = encodeURIComponent(serviceKey);
  // Shortcuts to workflows outside the service tabs.
  const links: [string, string][] = [
    [`/scan?service=${key}`, 'Scan this service'], [`/patch-campaigns?service_id=${key}`, 'Patch service images'],
    [`/poam/services/${key}`, 'POA&M entries'], ['/jobs', 'Jobs and exports'],
  ];
  return <nav className="related-workflows" aria-label="Related workflows"><span className="related-workflows-label" aria-hidden="true">Related</span>
    {links.filter(([href]) => !replica || (!href.startsWith('/scan') && !href.startsWith('/patch'))).map(([href, label]) => <a key={label} href={href}>{label}</a>)}</nav>;
}

import {useReplica} from '../operatingMode';
import {useRef} from 'react';
import {LifecycleTabs, lifecycleLabels, ServiceSecurityMatrix} from '../components/ServiceSecurityMatrix';
import {useDashboard} from '../hooks/useDashboard';
import {RuntimeApplications} from './RuntimeApplications';
import {ErrorState, MetricCard, MetricGrid, PageHeader} from '../components/ui';

export function Page({data: pageData}: {data: any}) {
  const {data, error, retry} = useDashboard(pageData, {pollPending: true});
  if (!data) return <><PageHeader title="Services"/>
    {error ? <section className="panel"><ErrorState title="Dashboard data could not be loaded" onRetry={retry} retryLabel="Retry dashboard">{error}</ErrorState></section>
      : <section aria-busy="true"><p className="sr-only" role="status">Loading dashboard data…</p>
        <div className="metric-grid skeleton-metrics" aria-hidden="true">{[0, 1, 2, 3].map(index => <div key={index} className="metric"><span className="skeleton-bar skeleton-short"/><span className="skeleton-bar skeleton-value"/></div>)}</div>
        <div className="panel skeleton-panel" aria-hidden="true">{Array.from({length: 8}, (_, index) => <span key={index} className="skeleton-bar"/>)}</div></section>}</>;
  return <Dashboard data={data} error={error} retry={retry}/>;
}

function Dashboard({data, error, retry}: {data: any; error?: string; retry: () => void}) {
  const replica = useReplica();
  const dialog = useRef<HTMLDialogElement>(null);
  const lifecycle = data.lifecycle || 'active';
  const labels = lifecycleLabels[lifecycle] || lifecycleLabels.active;
  const groups = data.stage_groups || [];
  const canStage = !replica && lifecycle === 'active' && groups.length > 0;
  const preparing = Number(data.posture_preparing || 0);
  const legacyPending = preparing > 0 && data.posture_assessed == null && !data.rows?.length && !data.total_count;
  const noAssessed = preparing > 0 && (data.posture_assessed === 0 || legacyPending);
  return <>
    <PageHeader eyebrow="Production service cyber hygiene" title={labels.title} description={labels.description}
      actions={<><span className="stamp">As of {data.now_display}</span><LifecycleTabs data={data}/>
        {!replica && lifecycle === 'active' && <a className="secondary-button" href="/approved-releases?approval=alerts">Approval alerts</a>}
        {!replica && lifecycle === 'active' && data.may_view_unclaimed && <a className="secondary-button" href="/unclaimed-services">Unclaimed Services</a>}
        {canStage && <button type="button" className="secondary-button" onClick={() => dialog.current?.showModal()}>Stage Service</button>}</>}/>
    {data.setup_pending && !replica && <div className="page-refresh-notice">
      <p>Initial setup is in progress. <a href="/admin/initial-setup">Resume initial setup</a></p>
    </div>}
    {error && <div className="page-refresh-notice" role="alert"><p>Unable to refresh the dashboard. {error}</p>
      <button type="button" className="secondary-button" onClick={retry}>Retry dashboard</button></div>}
    {preparing > 0 ? <p className="page-refresh-notice" role="status">Posture is being prepared for {preparing} {preparing === 1 ? 'service' : 'services'}. Compliance and POA&amp;M totals include services with available posture.{data.dashboard_url && !error && ' This page refreshes automatically.'}</p>
      : data.posture_refreshing && <p className="page-refresh-notice" role="status">Service posture is refreshing. Some rows may still show earlier results.</p>}
    {replica && <p role="note">These assessment results were captured by the publishing system. Release expiration, revocation and local Cyber overrides are evaluated separately. <a href="/approved-releases">Review current OCI enforcement and release history</a>.</p>}
    <MetricGrid label="Service summary" className="metric-grid-compact">
      <MetricCard label="Services" value={data.lifecycle_counts?.[lifecycle] ?? (legacyPending ? 'Pending' : data.total_count ?? 0)}/>
      <MetricCard label={replica ? 'Captured compliant' : 'Compliant'} value={noAssessed ? 'Pending' : data.compliant_count} tone={data.compliant_count ? 'success' : undefined}/>
      <MetricCard label={replica ? 'Captured non-compliant' : 'Non-compliant'} value={noAssessed ? 'Pending' : data.noncompliant_count} tone={data.noncompliant_count ? 'danger' : undefined}/>
      <MetricCard label="Active POA&Ms" value={noAssessed ? 'Pending' : data.poam_active_count} hint={noAssessed ? undefined : `${data.poam_pending_count ?? 0} pending · ${data.poam_overdue_count ?? 0} overdue`} tone={data.poam_overdue_count ? 'warning' : undefined}/>
    </MetricGrid>
    {lifecycle === 'active' && <RuntimeApplications csrf={data.csrf_token || ''} replica={replica}/>}
    <section className="panel cyber-matrix" aria-label="Service Security Matrix">
      <ServiceSecurityMatrix data={data}/>
    </section>
    {canStage && <dialog ref={dialog} id="stage-service-dialog" className="review-dialog" aria-labelledby="stage-service-title"><form method="post" action="/admin/services/stage"><input type="hidden" name="csrf_token" value={data.csrf_token || ''}/><input type="hidden" name="next_path" value={data.next_path || '/'}/><h3 id="stage-service-title">Stage Service</h3><p>Stage the service before its first pipeline submission.</p><label>Service ID<input name="service_id" required maxLength={120} placeholder="service-id"/></label>{groups.length === 1 ? <><input type="hidden" name="group_id" value={groups[0].id}/><p className="muted">Group: <strong>{groups[0].name}</strong></p></> : <label>Group<select name="group_id" required defaultValue=""><option value="">Select a group</option>{groups.map((group: any) => <option value={group.id} key={group.id}>{group.name}</option>)}</select></label>}<div className="dialog-actions"><button type="button" className="secondary-button" onClick={() => dialog.current?.close()}>Cancel</button><button>Stage Service</button></div></form></dialog>}
  </>;
}

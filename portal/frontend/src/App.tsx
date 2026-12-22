import {lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState, type ComponentType} from 'react';
import {PageControlContext, type PageControl} from './pageControl';
import {ApiError, onMutation, onSessionEnded, type PageEnvelope, type PageData} from './api';
import {digestText, pageStore, type PageStore} from './pageStore';
import {afterPaint, installPerformanceTools, recordTiming} from './perf';
import {Shell} from './components/Shell';
import {ErrorBoundary} from './components/ErrorBoundary';
import {ErrorDetails} from './components/ErrorDetails';
import {diagnosticNotices, type Diagnostic} from './diagnostics';
import {Page as Home} from './features/home';
import {Page as Login} from './features/login';
import {Page as Dashboard} from './features/dashboard';
import {Page as Password} from './features/password';
import {Page as Cybersecurity} from './features/cybersecurity';
import {Page as Service} from './features/service';
import {Page as Finding, Watchlist} from './features/finding';
import {Page as ServiceOverview} from './features/service_overview';
import {Page as ServiceActivity} from './features/service_activity';
import {Page as ServiceDependencies} from './features/service-dependencies';
import {Page as ServiceArtifacts} from './features/service-artifacts';

/** Infrequent or administrative pages load as separate local chunks. */
const loaders: Record<string, () => Promise<any>> = {
  './features/appearance': () => import('./features/appearance'),
  './features/replica': () => import('./features/replica'),
  './features/patch_campaigns': () => import('./features/patch_campaigns'),
  './features/artifact_catalog': () => import('./features/artifact_catalog'),
  './features/risk_intelligence': () => import('./features/risk_intelligence'),
  './features/cyber_approvals': () => import('./features/cyber_approvals'),
  './features/admin': () => import('./features/admin'),
  './features/audit': () => import('./features/audit'),
  './features/diagnostics': () => import('./features/diagnostics'),
  './features/jobs': () => import('./features/jobs'),
  './features/compliance': () => import('./features/compliance'),
  './features/compliance_frameworks': () => import('./features/compliance_frameworks'),
  './features/initial_setup': () => import('./features/initial_setup'),
  './features/configuration': () => import('./features/configuration'),
  './features/dependency_watchlist': () => import('./features/dependency_watchlist'),
  './features/evidence_policy': () => import('./features/evidence_policy'),
  './features/exchange': () => import('./features/exchange'),
  './features/general_policy': () => import('./features/general_policy'),
  './features/discovery': () => import('./features/discovery'),
  './features/runtime': () => import('./features/runtime'),
  './features/storage': () => import('./features/storage'),
  './features/topic_polling': () => import('./features/topic_polling'),
  './features/unclaimed_services': () => import('./features/unclaimed_services'),
  './features/patch': () => import('./features/patch'),
  './features/patch_results': () => import('./features/patch_results'),
  './features/poam': () => import('./features/poam'),
  './features/public_results': () => import('./features/public_results'),
  './features/purpose_export_template': () => import('./features/purpose_export_template'),
  './features/remediations': () => import('./features/remediations'),
  './features/self_service': () => import('./features/self_service'),
  './features/service-architecture': () => import('./features/service-architecture'),
  './features/service-validation': () => import('./features/service-validation'),
  './features/service_definitions': () => import('./features/service_definitions'),
  './features/service_history': () => import('./features/service_history'),
  './features/staging': () => import('./features/staging'),
  './features/validators': () => import('./features/validators'),
  './features/workflow_policy': () => import('./features/workflow_policy'),
};
// Modules whose chunk has finished loading. React.lazy suspends on its first
// render even when the import already resolved, and React then throttles the
// reveal (~300 ms); a page whose chunk is loaded renders synchronously instead.
const loadedModules: Record<string, Record<string, unknown>> = {};
const load = (module: string, loader = loaders[module]) =>
  loader().then(loaded => {loadedModules[module] = loaded; return loaded;});
export function lazyComponent<P extends object>(module: string, name: string,
    loader: () => Promise<Record<string, unknown>> = loaders[module]): ComponentType<P> {
  const Lazy = lazy(() => load(module, loader).then(loaded => ({default: loaded[name] as ComponentType<P>})));
  function Page(props: P) {
    // Chosen once per mount: switching types later would remount the page
    // and discard its state.
    const [Loaded] = useState(() => loadedModules[module]?.[name] as ComponentType<P> | undefined);
    return Loaded ? <Loaded {...props}/> : <Lazy {...props}/>;
  }
  lazyModules.set(Page as ComponentType<any>, () => load(module, loader));
  return Page;
}
const lazyModules = new Map<ComponentType<any>, () => Promise<unknown>>();
const lazyPage = (module: string, name: string) => lazyComponent<{data: PageData}>(module, name);
const Appearance = lazyPage('./features/appearance', 'Page');
const ReplicaAdmin = lazyPage('./features/replica', 'Page');
const ReplicaReleases = lazyPage('./features/replica', 'Releases');
const CyberOverrides = lazyPage('./features/replica', 'Overrides');
const PatchCampaigns = lazyPage('./features/patch_campaigns', 'Page');
const ArtifactCatalog = lazyPage('./features/artifact_catalog', 'Page');
const ArtifactRecommendations = lazyPage('./features/artifact_catalog', 'Recommendations');
const RiskIntelligence = lazyPage('./features/risk_intelligence', 'Page');
const Discovery = lazyPage('./features/discovery', 'Page');
const Runtime = lazyPage('./features/runtime', 'Page');
const Patch = lazyPage('./features/patch', 'Page');
const CyberApprovals = lazyPage('./features/cyber_approvals', 'Page');
const ApprovedReleases = lazyPage('./features/cyber_approvals', 'Releases');
const ApprovedReleaseDestinations = lazyPage('./features/cyber_approvals', 'Destinations');
const Jobs = lazyPage('./features/jobs', 'Page');
const SelfService = lazyPage('./features/self_service', 'Page');
const PublicResults = lazyPage('./features/public_results', 'Page');
const PatchResults = lazyPage('./features/patch_results', 'Page');
const Poam = lazyPage('./features/poam', 'Page');
const ServicePoam = lazyPage('./features/poam', 'Service');
const PoamEntry = lazyPage('./features/poam', 'Entry');
const ServiceHistory = lazyPage('./features/service_history', 'Page');
const ServiceValidation = lazyPage('./features/service-validation', 'Page');
const ServiceDefinitions = lazyPage('./features/service_definitions', 'Page');
const Exchange = lazyPage('./features/exchange', 'Page');
const PurposeExportTemplate = lazyPage('./features/purpose_export_template', 'Page');
const Remediations = lazyPage('./features/remediations', 'Page');
const ServiceRemediations = lazyPage('./features/remediations', 'Service');
const RemediationReport = lazyPage('./features/remediations', 'Report');
const Requests = lazyPage('./features/remediations', 'Requests');
const ServiceArchitecture = lazyPage('./features/service-architecture', 'Page');
const Admin = lazyPage('./features/admin', 'Page');
const Staging = lazyPage('./features/staging', 'Page');
const InitialSetup = lazyPage('./features/initial_setup', 'Page');
const Configuration = lazyPage('./features/configuration', 'Page');
const Validators = lazyPage('./features/validators', 'Page');
const Audit = lazyPage('./features/audit', 'Page');
const Diagnostics = lazyPage('./features/diagnostics', 'Page');
const GeneralPolicy = lazyPage('./features/general_policy', 'Page');
const EvidencePolicy = lazyPage('./features/evidence_policy', 'Page');
const WorkflowPolicy = lazyPage('./features/workflow_policy', 'Page');
const Compliance = lazyPage('./features/compliance', 'Page');
const ComplianceFrameworks = lazyPage('./features/compliance_frameworks', 'Page');
const DependencyWatchlist = lazyPage('./features/dependency_watchlist', 'Page');
const StoragePage = lazyPage('./features/storage', 'Page');
const TopicPolling = lazyPage('./features/topic_polling', 'Page');
const UnclaimedServices = lazyPage('./features/unclaimed_services', 'Page');
/** Fetch every lazy chunk once the browser is idle, so later navigation never waits on one. */
/** Load the chunk of the page a document was served with (before first render). */
export function preparePage(envelope: PageEnvelope | null | undefined): Promise<unknown> {
  const component = envelope ? pages[envelope.page] : undefined;
  const loadModule = component ? lazyModules.get(component) : undefined;
  return loadModule ? loadModule().catch(() => undefined) : Promise.resolve();
}
export function preloadPages() {
  return Promise.all(Object.keys(loaders).map(module => load(module).catch(() => undefined)));
}

const routes = new Set(['/patch-campaigns', '/artifact-catalog', '/admin/risk-policy', '/risk-intelligence', '/', '/home', '/login', '/account/password', '/account/appearance', '/scan', '/discovery', '/runtime', '/sbom', '/patch', '/cybersecurity',
  '/cyber-approvals', '/approved-releases', '/imported-releases', '/admin/approved-release-destinations',
  '/jobs', '/poam', '/remediations', '/requests', '/admin', '/admin/staging', '/admin/audit', '/admin/initial-setup', '/admin/configuration', '/admin/diagnostics',
  '/admin/validators', '/admin/general-policy', '/admin/evidence-policy', '/admin/workflow-policy', '/admin/compliance',
  '/admin/compliance-frameworks', '/admin/dependency-watchlist', '/admin/topic-polling', '/admin/storage', '/unclaimed-services']);
/** Only page routes are intercepted. Export, auth and artifact links remain native. */
export const isPageRoute = (path: string) => routes.has(path) || [
  /^\/admin\/replica$/, /^\/services\/[^/]+\/cyber-overrides$/,
  /^\/services\/[^/]+\/(history|definitions|exchange|artifact-recommendations)$/,
  /^\/services\/[^/]+$/, /^\/services\/[^/]+\/(findings|watchlist)\/\d+$/,
  /^\/services\/[^/]+\/remediations\/[^/]+$/, /^\/poam\/services\/[^/]+$/, /^\/poam\/entries\/\d+$/,
  /^\/api\/public\/jobs\/[^/]+\/results\/view$/, /^\/api\/public\/patch-jobs\/[^/]+\/results$/,
  /^\/admin\/(configuration|general-policy)\/export-templates\/(poam|ppsm|assets)$/,
].some(pattern => pattern.test(path));
const pages: Record<string, ComponentType<{data: PageData}>> = {
  replica: ReplicaAdmin, cyber_overrides: CyberOverrides, imported_releases: ReplicaReleases,
  cyber_approvals: CyberApprovals, approved_releases: ({data}) => data.cats_mode === 'replica' ? <ReplicaReleases data={data}/> : <ApprovedReleases data={data}/>, approved_release_destinations: ApprovedReleaseDestinations,
  home: Home, login: Login, dashboard: Dashboard, password: Password, appearance: Appearance,
  patch_campaigns: PatchCampaigns, artifact_catalog: ArtifactCatalog, artifact_recommendations: ArtifactRecommendations,
  self_service: SelfService, discovery: Discovery, runtime: Runtime, patch: Patch, cybersecurity: Cybersecurity,
  service: Service, service_simplified: Service,
  public_results: PublicResults, patch_results: PatchResults, finding: Finding, watchlist_match: Watchlist,
  poam: Poam, poam_service: ServicePoam, poam_entry: PoamEntry,
  service_overview: ServiceOverview, service_activity: ServiceActivity, service_history: ServiceHistory,
  service_dependencies: ServiceDependencies, service_artifacts: ServiceArtifacts, service_validation: ServiceValidation,
  service_definitions: ServiceDefinitions, exchange: Exchange, purpose_export_template: PurposeExportTemplate,
  jobs: Jobs, remediations: Remediations, service_remediations: ServiceRemediations, remediation_report: RemediationReport, requests: Requests,
  service_architecture: ServiceArchitecture,
  risk_intelligence: RiskIntelligence,
  admin: Admin, staging: Staging, initial_setup: InitialSetup, configuration: Configuration, validators: Validators, audit: Audit, diagnostics: Diagnostics,
  general_policy: GeneralPolicy, evidence_policy: EvidencePolicy, workflow_policy: WorkflowPolicy,
  compliance: Compliance, compliance_frameworks: ComplianceFrameworks, dependency_watchlist: DependencyWatchlist,
  storage: StoragePage, topic_polling: TopicPolling, unclaimed_services: UnclaimedServices,
  request_error: ({data}) => <section className="panel padded" role="alert"><h1>{data.title || 'Request could not be completed'}</h1>
    <ErrorDetails diagnostic={data.diagnostic} message={typeof data.detail === 'string' ? data.detail : undefined} admin={data.may_view_diagnostics === true}/><a href={data.home_url || '/'}>Return to CATS</a></section>,
  boozled: ({data}) => <section className="panel padded" role="alert"><h1>Something went wrong</h1>
    <ErrorDetails diagnostic={data.diagnostic} message="Please try again." admin={data.may_view_diagnostics === true}/><a href={data.home_url || '/'}>Return to CATS</a></section>,
};

/** Readable browser tab titles: page name, then the service it concerns, then CATS. */
const pageNames: Record<string, string> = {
  storage: 'Storage', topic_polling: 'GitLab topic polling', unclaimed_services: 'Unclaimed Services',
  replica: 'OCI monitoring', cyber_overrides: 'Cyber overrides', imported_releases: 'Imported approved releases',
  dashboard: 'Services', home: 'Overview', login: 'Sign in', password: 'Change password', appearance: 'Appearance',
  cybersecurity: 'Cybersecurity dashboard', cyber_approvals: 'Approvals', approved_releases: 'Approved Releases',
  approved_release_destinations: 'OCI Registry', patch_campaigns: 'Patch campaigns', artifact_catalog: 'Artifact catalog',
  artifact_recommendations: 'Recommendations', discovery: 'Discovery', runtime: 'Clusters & agents', patch: 'Patch', patch_results: 'Patch results',
  public_results: 'Scan results', service: 'Findings', service_simplified: 'Findings', finding: 'Finding', watchlist_match: 'Watchlist match',
  poam: 'POA&M', poam_service: 'POA&M', poam_entry: 'POA&M entry', service_overview: 'Overview', service_activity: 'Activity',
  service_history: 'Version history', service_dependencies: 'Dependencies', service_artifacts: 'Artifacts', service_validation: 'Deployment Validation',
  service_definitions: 'Service definitions', exchange: 'Data exchange', purpose_export_template: 'Export template', jobs: 'Jobs',
  remediations: 'Remediations', service_remediations: 'Remediations', remediation_report: 'Remediation results', requests: 'Requests',
  service_architecture: 'Architecture', risk_intelligence: 'Risk Policy', admin: 'Accounts and roles', staging: 'Service staging',
  initial_setup: 'Initial setup', configuration: 'Settings', validators: 'Validators', audit: 'Audit Policy', diagnostics: 'Diagnostics Center', general_policy: 'General Policy', evidence_policy: 'Evidence Policy',
  workflow_policy: 'Workflow Policy', compliance: 'Vulnerability Policy', compliance_frameworks: 'Hardening Policy',
  dependency_watchlist: 'Dependency Watchlist', request_error: 'Request could not be completed', boozled: 'Something went wrong',
};
export function documentTitle(page: string, data: PageData = {}): string {
  const name = page === 'self_service' ? (data.mode === 'sbom' ? 'SBOM' : 'Scan') : pageNames[page] || page.replaceAll('_', ' ');
  const service = data.view?.service?.name || data.service?.name;
  return [name, service, 'CATS'].filter(Boolean).join(' · ');
}

export function readBootstrap(): PageEnvelope | null {
  const node = document.getElementById('cats-bootstrap');
  if (!node?.textContent) return null;
  try {
    const value: PageEnvelope = JSON.parse(node.textContent);
    return value.schemaVersion === 1 && value.page in pages ? value : null;
  } catch {return null;}
}

/** Cached pages younger than this render without a background refresh. */
export const FRESH_MS = 2000;
export const SESSION_CHANNEL = 'cats-session';
/** Dispatched on window just before a sign-out form submits. */
export const SESSION_ENDING_EVENT = 'cats:session-ending';
/** Hover/focus intent before a deliberate prefetch (never on page load). */
const PREFETCH_DELAY_MS = 120;
const PREFETCH_FRESH_MS = 30000;
const MAX_PREFETCHES = 2;
const ACCESS_ERRORS = new Set([401, 403, 404]);


interface View {location: string; envelope: PageEnvelope; generation: number}
const now = () => (typeof performance !== 'undefined' ? performance.now() : Date.now());
const currentLocation = () => window.location.pathname + window.location.search;

export function App({initial, store = pageStore}: {initial: PageEnvelope | null; store?: PageStore}) {
  const [location, setLocation] = useState(currentLocation);
  const generation = useRef(0);
  const [view, setView] = useState<View | null>(initial ? {location, envelope: initial, generation: 0} : null);
  const [error, setError] = useState<{location: string; message: string; signIn?: boolean; diagnostic?: Diagnostic} | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  const locationRef = useRef(location);
  const scrolls = useRef(new Map<string, number>());
  const popped = useRef(false);
  const handledAttempt = useRef(0);

  useEffect(() => {
    installPerformanceTools();
    const idle = (window as any).requestIdleCallback as ((callback: () => void, options?: {timeout: number}) => number) | undefined;
    const preload = () => preloadPages();
    const handle = idle ? idle(preload, {timeout: 4000}) : window.setTimeout(preload, 1500);
    if ('scrollRestoration' in window.history) window.history.scrollRestoration = 'manual';
    if (initial) {
      const text = JSON.stringify(initial);
      store.put(location, {envelope: initial, bytes: text.length, digest: digestText(text), fetchedAt: Date.now()});
    }
    const stop = onMutation(() => store.invalidate());
    // Session boundaries across tabs of this browser. Each tab announces its
    // session identity and scope when it starts, and again when its scope
    // changes. A receiving tab with the same session but another scope (an
    // authorization change) only drops its saved pages: the page it shows,
    // and any unsaved input in it, stays. A different session (sign-in as
    // someone else) or a sign-in page (sent only after sign-out completed)
    // makes it forget everything, hide what it shows and reload from the
    // server, which redirects to sign-in if this tab's session has ended.
    const channel = typeof BroadcastChannel === 'function' ? new BroadcastChannel(SESSION_CHANNEL) : null;
    const post = (message: Record<string, unknown>) => {try {channel?.postMessage(message);} catch { /* closed */ }};
    const forget = () => {
      diagnosticNotices.clear();
      store.clear();
      generation.current += 1;
      setView(null);
      setAttempt(value => value + 1);
    };
    if (channel) channel.onmessage = (event: MessageEvent) => {
      const message = event.data || {};
      if (message.type !== 'session') return;
      const mine = store.currentSession;
      if (message.signedOut) {if (mine) forget(); return;}
      if (!message.session) return;  // an anonymous page that is not sign-in says nothing about sessions
      if (message.session !== mine) {forget(); return;}
      if (message.scope && message.scope !== store.currentScope) store.invalidate();
    };
    if (initial) post({type: 'session', session: initial.sessionIdentity || '', scope: initial.cacheScope || '',
                       signedOut: initial.page === 'login' && !initial.sessionIdentity});
    const stopScope = store.onScopeChange(scope => {diagnosticNotices.clear(); post({type: 'session', session: store.currentSession, scope});});
    // This tab learned the session ended (any request answered 401 or
    // redirected to sign-in): forget and hide everything. Not re-announced:
    // other tabs learn it from their own next request, and announcing here
    // would make tabs that reload on an announcement echo it back and forth.
    const stopSession = onSessionEnded(() => {
      store.clear();
      generation.current += 1;
      setView(null);
      setError({location: locationRef.current, message: 'Your session has ended. Please sign in again.', signIn: true});
    });
    // Sign-out from this tab: forget locally now. Other tabs are told by the
    // sign-in page once the sign-out has actually been processed (announcing
    // here would race the logout request).
    const ending = () => {diagnosticNotices.clear(); store.clear();};
    window.addEventListener(SESSION_ENDING_EVENT, ending);
    return () => {
      stop(); stopScope(); stopSession(); window.removeEventListener(SESSION_ENDING_EVENT, ending); channel?.close();
      if (idle) (window as any).cancelIdleCallback?.(handle); else window.clearTimeout(handle);
    };
    // Bootstrap is read once per document.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    const go = (pop: boolean) => {
      scrolls.current.set(locationRef.current, window.scrollY);
      popped.current = pop;
      setLocation(currentLocation());
    };
    const popstate = () => go(true);
    const click = (event: MouseEvent) => {
      if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      const link = (event.target as HTMLElement).closest('a');
      if (!link || link.hasAttribute('download') || link.target || link.getAttribute('aria-disabled') === 'true') return;
      const url = new URL(link.href, window.location.href);
      if (url.origin !== window.location.origin || !isPageRoute(url.pathname) || url.hash) return;
      event.preventDefault(); window.history.pushState(null, '', url.pathname + url.search); go(false);
    };
    let timer: ReturnType<typeof setTimeout> | undefined;
    let active = 0;
    const intent = (event: Event) => {
      const link = (event.target as HTMLElement | null)?.closest?.('a[data-prefetch]') as HTMLAnchorElement | null;
      if (!link) return;
      clearTimeout(timer);
      timer = setTimeout(() => {
        const url = new URL(link.href, window.location.href);
        const target = url.pathname + url.search;
        if (url.origin !== window.location.origin || !isPageRoute(url.pathname) || target === locationRef.current) return;
        const cached = store.peek(target);
        if ((cached && Date.now() - cached.fetchedAt < PREFETCH_FRESH_MS) || store.isLoading(target) || active >= MAX_PREFETCHES) return;
        active += 1;
        const started = now();
        store.load(target).then(page => recordTiming({location: target, source: 'prefetch', started, usefulMs: null,
          fetchMs: now() - started, bytes: page.bytes})).catch(() => {}).finally(() => {active -= 1;});
      }, PREFETCH_DELAY_MS);
    };
    const cancel = () => clearTimeout(timer);
    window.addEventListener('popstate', popstate); document.addEventListener('click', click);
    document.addEventListener('pointerover', intent); document.addEventListener('focusin', intent);
    document.addEventListener('pointerout', cancel);
    return () => {
      clearTimeout(timer);
      window.removeEventListener('popstate', popstate); document.removeEventListener('click', click);
      document.removeEventListener('pointerover', intent); document.removeEventListener('focusin', intent);
      document.removeEventListener('pointerout', cancel);
    };
  }, [store]);

  const show = useCallback((target: string, envelope: PageEnvelope) => {
    generation.current += 1;
    setView({location: target, envelope, generation: generation.current});
  }, []);

  useEffect(() => {
    locationRef.current = location;
    const forced = attempt !== handledAttempt.current;
    handledAttempt.current = attempt;
    if (!forced && view?.location === location) return;
    const controller = new AbortController();
    const started = now();
    const pop = popped.current;
    popped.current = false;
    const placeScroll = () => {
      // A second navigation can supersede this one before its paint callback.
      if (controller.signal.aborted) return;
      const top = pop ? scrolls.current.get(location) || 0 : 0;
      if (window.scrollY !== top || window.scrollX !== 0) window.scrollTo(0, top);
    };
    setError(null); setNotice(null);
    const valid = (envelope: PageEnvelope) => envelope.schemaVersion === 1 && envelope.page in pages;
    const cached = forced ? undefined : store.get(location);
    if (cached && valid(cached.envelope)) {
      show(location, cached.envelope);
      afterPaint(() => {placeScroll(); recordTiming({location, source: 'cache', started, usefulMs: now() - started, fetchMs: null, bytes: cached.bytes});});
      if (Date.now() - cached.fetchedAt < FRESH_MS) return () => controller.abort();
      const refreshStarted = now();
      store.load(location, controller.signal).then(page => {
        if (controller.signal.aborted) return;
        const changed = page.digest !== cached.digest;
        if (changed && valid(page.envelope)) show(location, page.envelope);
        recordTiming({location, source: 'revalidate', started: refreshStarted, usefulMs: null, fetchMs: now() - refreshStarted, bytes: page.bytes, changed});
      }).catch(cause => {
        if (controller.signal.aborted) return;
        if (cause instanceof ApiError && cause.status === 401) {
          // The session ended: the store has already forgotten every page.
          setView(null);
          setError({location, message: cause.message, signIn: true, diagnostic: cause.diagnostic});
        } else if (cause instanceof ApiError && ACCESS_ERRORS.has(cause.status)) {
          // Access to this page changed: never keep showing the saved copy.
          store.delete(location);
          setView(null);
          setError({location, message: cause.message});
        } else {
          setNotice('Showing the most recently loaded copy; it could not be refreshed.');
        }
      });
      return () => controller.abort();
    }
    store.load(location, controller.signal).then(page => {
      if (controller.signal.aborted) return;
      if (!valid(page.envelope)) throw new Error('This page is not available in the frontend.');
      show(location, page.envelope);
      afterPaint(() => {placeScroll(); recordTiming({location, source: 'network', started, usefulMs: now() - started, fetchMs: null, bytes: page.bytes});});
    }).catch(cause => {
      if (controller.signal.aborted) return;
      // A failed uncached navigation must not leave the previous page on screen
      // when the session ended.
      const ended = cause instanceof ApiError && cause.status === 401;
      if (ended) setView(null);
      setError({location, message: cause instanceof Error ? cause.message : 'Unable to load the page.', signIn: ended, diagnostic: cause instanceof ApiError ? cause.diagnostic : undefined});
    });
    return () => controller.abort();
    // The page result must not restart its own request.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [location, attempt]);

  const control = useMemo<PageControl>(() => ({
    refresh: async () => {
      const target = locationRef.current;
      const before = store.peek(target);
      const page = await store.load(target);
      if (locationRef.current === target && page.envelope.schemaVersion === 1 && page.envelope.page in pages
          && page.digest !== before?.digest) show(target, page.envelope);
    },
  }), [store, show]);

  const current = view?.location === location ? view.envelope : null;
  const failed = error?.location === location ? error.message : null;
  const signIn = error?.location === location && error.signIn;
  // An uncached navigation keeps the previous page on screen (inert, dimmed)
  // until the new one arrives, instead of blanking the workspace.
  const previous = !current && !failed && view ? view : null;
  const pageTitle = current ? documentTitle(current.page, current.data) : 'CATS';
  useEffect(() => {document.title = pageTitle;}, [pageTitle]);
  const shown = current ? view : previous;
  const Page = shown ? pages[shown.envelope.page] : null;
  return <Shell data={(current || previous?.envelope)?.data || {}}>
    <PageControlContext.Provider value={control}>
      {notice && current && <p className="page-refresh-notice" role="status">{notice}</p>}
      {shown && Page && !failed ? <div className={previous ? 'page-navigating' : undefined} aria-busy={previous ? true : undefined}
        inert={previous ? true : undefined}>
        {previous && <p className="sr-only" role="status">Loading page…</p>}
        <ErrorBoundary key={`${shown.location}#${shown.generation}`}><Suspense fallback={<section className="panel padded" aria-busy="true"><p role="status">Loading page…</p></section>}><Page data={shown.envelope.data}/></Suspense></ErrorBoundary>
      </div> : <section className="panel padded" aria-busy={!failed}>
        {failed ? <div role="alert"><h1>Unable to load page</h1><ErrorDetails diagnostic={error?.diagnostic} message={failed} admin={current?.data.may_view_diagnostics === true}/>{signIn
          ? <a className="button" href={`/login?next=${encodeURIComponent(location)}`}>Sign in</a>
          : <button onClick={() => setAttempt(value => value + 1)}>Retry</button>}</div>
          : <p role="status">Loading page…</p>}
      </section>}
    </PageControlContext.Provider>
  </Shell>;
}

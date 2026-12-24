import {cleanup, fireEvent, render, screen, waitFor, within} from '@testing-library/react';
import {afterEach, expect, it, vi} from 'vitest';
import {ApiError, requestJson} from '../api';
import {ApprovalDetail, ReleaseDetail, Releases} from './cyber_approvals';
import type {Policy} from './continuous_approval';

vi.mock('../api', async original => ({...await original<any>(), requestJson: vi.fn()}));
afterEach(() => {cleanup(); vi.resetAllMocks(); window.history.replaceState({}, '', '/');});

const data = {csrf_token: 'csrf'};
const rule = {action: 'deny', threshold: 0, grace_hours: 0, recovery: 'automatic', poam: false, exception: false, vex: false} as const;
const policy: Policy = {scope: 'release', rescan_days: 7, rules: {
  integrity: rule, critical: rule, high: {...rule, action: 'warn'}, new_images: {...rule, action: 'off'},
}};
const serviceTemplate: Policy = {...policy, scope: 'service',
  rules: {...policy.rules, new_images: {...rule, grace_hours: 8, recovery: 'manual'}}};
const catalog = {templates: {standard: policy, strict: {...policy, rescan_days: 1}, 'Service limits': serviceTemplate},
  rules: {integrity: 'Artifact integrity', critical: 'Critical vulnerabilities', high: 'High vulnerabilities', new_images: 'New images'}};
const request = {id: 4, service_id: 7, service_name: 'Ledger', service_key: 'ledger', status: 'pending', variant: 'current_service',
  can_rescan: true, can_decide: true, snapshot: {}};
const grace = {key: 'critical', actual: 2, passed: false, state: 'grace', grace_until: '2027-01-04T12:00:00Z', detail: 'Two open critical findings'};
const approval = {scope: 'release', policy, status: 'grace', conditions: [grace], version: 8, can_manage: true, can_rescan: true, blocked: false,
  history: [{event: 'update', actor: 'Jess', at: '2027-01-02T12:00:00Z', reason: 'Set strict limits', version: 8, policy}]};
const release = {...request, status: 'approved', validity_status: 'valid', publish_status: 'published', continuous: approval, can_revoke: true};
const post = (url: string) => vi.mocked(requestJson).mock.calls.find(([target, options]) => target === url && options?.method === 'POST')?.[1];
const change = (target: HTMLElement, value: string) => fireEvent.change(target, {target: {value}});
const click = (name: string) => fireEvent.click(screen.getByRole('button', {name}));
const waitForEnabled = (name: string) => waitFor(() => expect(screen.getByRole('button', {name})).toBeEnabled());
const decisionUrl = '/api/cyber-approvals/4/decision';
const actionUrl = '/api/cyber-approvals/4/continuous/';
const templatesUrl = '/api/continuous-approvals/templates';

function mockApi(row: Record<string, unknown>) {
  vi.mocked(requestJson).mockImplementation(async (url, options) => {
    if (url === templatesUrl + '?service_id=7') return catalog;
    if (url.endsWith('/revision')) throw new ApiError('No governed revision', 404);
    if (options?.method === 'POST') return approval;
    return row;
  });
}

async function openDecision(row: Record<string, unknown> = request) {
  mockApi(row);
  render(<ApprovalDetail data={data} id="4"/>);
  expect(await screen.findByRole('radio', {name: /Time-based/})).toBeChecked();
  change(screen.getByLabelText('Decision rationale'), 'Policy and service evidence checked');
}

it('keeps a time-based decision unchanged and loads no policy metadata by default', async () => {
  await openDecision();
  click('Approve snapshot');
  await waitFor(() => expect(post(decisionUrl)).toBeDefined());
  expect(JSON.parse(String(post(decisionUrl)?.body))).toEqual({decision: 'approved', rationale: 'Policy and service evidence checked'});
  expect(vi.mocked(requestJson).mock.calls.some(([url]) => url.startsWith(templatesUrl))).toBe(false);
});

it('tests and saves a service policy with deadlines, scoped relief and a human gate for new images', async () => {
  await openDecision();
  fireEvent.click(screen.getByRole('radio', {name: /Continuous/}));
  expect(await screen.findByLabelText('Approval scope')).toHaveValue('release');
  expect(screen.getByText(/only fixable findings/)).toBeVisible();
  change(screen.getByLabelText('Policy template'), 'strict');
  expect(screen.getByLabelText('Rescan every (days)')).toHaveValue(1);
  change(screen.getByLabelText('Approval scope'), 'service');
  const critical = within(screen.getByRole('group', {name: 'Critical vulnerabilities'}));
  change(critical.getByLabelText('Maximum count'), '3');
  change(critical.getByLabelText('Grace hours'), '24');
  change(critical.getByLabelText('Recovery'), 'manual');
  for (const key of ['Approved POA&M', 'Approved exception', 'VEX']) fireEvent.click(critical.getByLabelText(key));
  fireEvent.click(screen.getByText('Changes in future candidates'));
  expect(screen.getByText(/candidate stays pending for Cyber/)).toHaveTextContent('records the warning in the audit history');
  const images = within(screen.getByRole('group', {name: 'New images'}));
  change(images.getByLabelText('Enforcement'), 'review');
  expect(images.queryByLabelText('Grace hours')).toBeNull();
  expect(images.queryByLabelText('Recovery')).toBeNull();
  click('Test policy');
  const result = within(await screen.findByRole('region', {name: 'Policy preview'}));
  expect(result.getByText(/Grace ends/)).toBeVisible();
  expect(result.getByText(grace.detail)).toBeVisible();
  expect(post(decisionUrl)).toBeUndefined();
  const preview = JSON.parse(String(post(actionUrl + 'preview')?.body)).policy;
  expect(preview).toMatchObject({scope: 'service', rescan_days: 1, rules: {
    critical: {threshold: 3, grace_hours: 24, recovery: 'manual', poam: true, exception: true, vex: true},
    new_images: {action: 'review', grace_hours: 0}, high: {action: 'warn', poam: false},
  }});
  change(screen.getByLabelText('New template name'), 'Ledger review');
  click('Save template');
  expect(await screen.findByText(/saved for this service/)).toBeVisible();
  expect(JSON.parse(String(post(templatesUrl)?.body))).toEqual({name: 'Ledger review', service_id: 7, policy: preview});
  await waitForEnabled('Approve snapshot');
  click('Approve snapshot');
  await waitFor(() => expect(post(decisionUrl)).toBeDefined());
  expect(post(decisionUrl)?.headers).toMatchObject({'X-CSRF-Token': 'csrf'});
  expect(JSON.parse(String(post(decisionUrl)?.body)).continuous).toEqual(preview);
});

it('applies service changes once before approval while keeping grace and recovery for ongoing checks', async () => {
  await openDecision({...request, can_cover_service: true});
  fireEvent.click(screen.getByRole('radio', {name: /Continuous/}));
  change(await screen.findByLabelText('Policy template'), 'Service limits');
  fireEvent.click(screen.getByText('Changes in future candidates'));
  const images = within(screen.getByRole('group', {name: 'New images'}));
  expect(images.getByLabelText('Enforcement')).toHaveValue('deny');
  expect(images.getAllByRole('option').map(option => option.textContent)).toEqual(['Disabled', 'Warn', 'Deny', 'Cyber review']);
  expect(images.queryByLabelText('Grace hours')).toBeNull();
  expect(images.queryByLabelText('Recovery')).toBeNull();
  change(images.getByLabelText('Maximum count'), '2');
  const critical = within(screen.getByRole('group', {name: 'Critical vulnerabilities'}));
  change(critical.getByLabelText('Grace hours'), '12');
  change(critical.getByLabelText('Recovery'), 'manual');
  click('Approve snapshot');
  await waitFor(() => expect(post(decisionUrl)).toBeDefined());
  expect(JSON.parse(String(post(decisionUrl)?.body)).continuous).toMatchObject({scope: 'service', rules: {
    new_images: {action: 'deny', threshold: 2, grace_hours: 0, recovery: 'automatic'},
    critical: {action: 'deny', grace_hours: 12, recovery: 'manual'},
  }});
});

it.each(['pending', 'approved'])('respects service eligibility for a %s snapshot even when applying a service template', async status => {
  if (status === 'pending') {
    await openDecision({...request, can_cover_service: false});
    fireEvent.click(screen.getByRole('radio', {name: /Continuous/}));
  } else {
    mockApi({...release, can_cover_service: false});
    render(<ReleaseDetail data={data} id="4"/>);
    fireEvent.click(await screen.findByRole('button', {name: 'Modify policy'}));
  }
  change(await screen.findByLabelText('Policy template'), 'Service limits');
  expect(screen.getByLabelText('Approval scope')).toHaveValue('release');
  expect(screen.queryByRole('option', {name: /future candidates/})).toBeNull();
  expect(screen.queryByText('Changes in future candidates')).toBeNull();
  click('Test policy');
  await screen.findByRole('region', {name: 'Policy preview'});
  expect(JSON.parse(String(post(actionUrl + 'preview')?.body)).policy).toMatchObject({
    scope: 'release', rules: {new_images: {action: 'off', grace_hours: 0}},
  });
});

it('saves only the named template when Enter is pressed and waits before allowing an approval', async () => {
  await openDecision();
  fireEvent.click(screen.getByRole('radio', {name: /Continuous/}));
  const input = await screen.findByLabelText('New template name');
  change(input, 'High risk');
  expect(fireEvent.keyDown(input, {key: 'Enter'})).toBe(false);
  expect(screen.getByRole('button', {name: 'Approve snapshot'})).toBeDisabled();
  expect(await screen.findByText(/saved for this service/)).toBeVisible();
  expect(post(templatesUrl)).toBeDefined();
  expect(post(decisionUrl)).toBeUndefined();
  await waitForEnabled('Approve snapshot');
});

it('limits a distribution to its release, drops unsupported rescans and removes a stale preview after edits', async () => {
  await openDecision({...request, can_rescan: false, snapshot: {distribution: {
    name: 'East', charts: [], images: [], enabled_chart_ids: [], disabled_chart_ids: [],
  }}});
  fireEvent.click(screen.getByRole('radio', {name: /Continuous/}));
  await screen.findByLabelText('Approval scope');
  expect(screen.queryByRole('option', {name: /future candidates/})).toBeNull();
  expect(screen.queryByLabelText('Schedule rescans')).toBeNull();
  click('Test policy');
  await screen.findByRole('region', {name: 'Policy preview'});
  expect(JSON.parse(String(post(actionUrl + 'preview')?.body)).policy.rescan_days).toBeNull();
  const high = within(screen.getByRole('group', {name: 'High vulnerabilities'}));
  change(high.getByLabelText('Maximum count'), '');
  change(high.getByLabelText('Enforcement'), 'off');
  expect(screen.queryByRole('region', {name: 'Policy preview'})).toBeNull();
  change(high.getByLabelText('Enforcement'), 'warn');
  expect(high.getByLabelText('Maximum count')).toHaveValue(0);
  fireEvent.click(screen.getByRole('radio', {name: /Time-based/}));
  click('Approve snapshot');
  await waitFor(() => expect(post(decisionUrl)).toBeDefined());
  expect(JSON.parse(String(post(decisionUrl)?.body))).not.toHaveProperty('continuous');
});

it('shows a busy table before the empty alert view is ready', async () => {
  window.history.replaceState({}, '', '/approved-releases?approval=alerts');
  vi.mocked(requestJson).mockResolvedValue({items: []});
  render(<Releases data={data}/>);
  expect(screen.getByRole('table')).toHaveAttribute('aria-busy', 'true');
  expect(screen.queryByText(/No approved releases/)).toBeNull();
  expect(await screen.findByText(/No approved releases/)).toBeVisible();
  expect(screen.getByRole('button', {name: /^Approval alerts ?0$/})).toBeVisible();
  expect(screen.getByRole('table')).not.toHaveAttribute('aria-busy');
});

it('shows active warnings and expiring releases in the central alert view and filters by approval type', async () => {
  window.history.replaceState({}, '', '/approved-releases?approval=alerts');
  vi.mocked(requestJson).mockResolvedValue({items: [release,
    {...release, id: 5, service_name: 'Payments', continuous: undefined, validity_status: 'expiring_soon'},
    {...release, id: 6, service_name: 'Journal', continuous: undefined},
  ]});
  render(<Releases data={data}/>);
  expect(await screen.findByRole('link', {name: 'Ledger'})).toHaveAttribute('href', '/approved-releases?id=4');
  expect(screen.getByText(/Two open critical findings/)).toHaveTextContent('Grace ends');
  expect(screen.getByRole('link', {name: 'Payments'})).toBeInTheDocument();
  expect(screen.queryByRole('link', {name: 'Journal'})).toBeNull();
  change(screen.getByLabelText('Approval filter'), 'time');
  expect(screen.queryByRole('link', {name: 'Ledger'})).toBeNull();
  expect(screen.getByRole('link', {name: 'Journal'})).toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', {name: /^Continuous ?1$/}));
  expect(screen.getByRole('link', {name: 'Ledger'})).toBeVisible();
  expect(screen.queryByRole('link', {name: 'Payments'})).toBeNull();
});

it('presents the audit trail but suppresses pulls and actions on blocked, read-only releases', async () => {
  mockApi({...release, can_revoke: false, expires_at: '2027-01-15T11:00:00Z', pull_instructions: 'Pull this image',
    additional_destination: {name: 'Copy'}, additional_deliveries: [{kind: 'release', status: 'failed', can_retry: true}],
    snapshot: {artifacts: [{kind: 'image', reference: 'registry/image@sha256:abc'}]},
    continuous: {...approval, rules: catalog.rules, status: 'suspended', hold: true, blocked: true, can_manage: false, last_error: 'Renewal failed'}});
  render(<ReleaseDetail data={data} id="4"/>);
  await screen.findByRole('region', {name: 'Continuous approval'});
  expect(screen.getByText('Renewal failed')).toBeVisible();
  expect(screen.getByText('Signed authorization expires')).toBeVisible();
  expect(screen.getByText('Critical vulnerabilities')).toBeVisible();
  fireEvent.click(screen.getByText('Approval history'));
  expect(await screen.findByText('Set strict limits')).toBeVisible();
  expect(screen.getByText(/Continuous approval blocks deployment/)).toBeVisible();
  expect(screen.queryByText('Pull this image')).toBeNull();
  expect(screen.queryByRole('button', {name: /Pull |Retry additional|Reinstate|Rescan now|Modify policy|Check conditions|Revoke/})).toBeNull();
});

it('retains the existing rescan interval when a new template is applied without rescan permission', async () => {
  mockApi({...release, continuous: {...approval, can_rescan: false}});
  render(<ReleaseDetail data={data} id="4"/>);
  fireEvent.click(await screen.findByRole('button', {name: 'Modify policy'}));
  change(await screen.findByLabelText('Policy template'), 'strict');
  expect(screen.queryByLabelText('Schedule rescans')).toBeNull();
  expect(screen.getByText(/existing rescan interval of 7 days/)).toBeVisible();
  change(screen.getByLabelText('Reason for change'), 'Preserve schedule');
  click('Save policy');
  await waitFor(() => expect(post(actionUrl + 'update')).toBeDefined());
  expect(JSON.parse(String(post(actionUrl + 'update')?.body)).policy.rescan_days).toBe(7);
});

it.each([
  ['Check conditions', 'evaluate'], ['Rescan now', 'rescan'],
])('sends the latest policy version with %s', async (button, operation) => {
  mockApi(release);
  render(<ReleaseDetail data={data} id="4"/>);
  fireEvent.click(await screen.findByRole('button', {name: button}));
  await waitFor(() => expect(post(actionUrl + operation)).toBeDefined());
  expect(post(actionUrl + operation)?.headers).toMatchObject({'X-CSRF-Token': 'csrf'});
  expect(JSON.parse(String(post(actionUrl + operation)?.body))).toEqual({version: 8});
});

it.each([
  ['Suspend approval', 'Confirm suspension', 'suspend'],
  ['Reinstate approval', 'Confirm reinstatement', 'reinstate'],
  ['Reinstate Critical', 'Confirm reinstatement', 'reinstate'],
  ['Modify policy', 'Save policy', 'update'],
])('requires a reason and retains the selected scope for %s', async (button, confirmation, operation) => {
  mockApi({...release, continuous: {...approval, blocked: true, status: 'review_required',
    conditions: [{key: 'critical', state: 'manual', actual: 0, passed: true, detail: 'Critical findings resolved'}]}});
  render(<ReleaseDetail data={data} id="4"/>);
  fireEvent.click(await screen.findByRole('button', {name: button}));
  if (operation === 'update') change(await screen.findByLabelText('Rescan every (days)'), '5');
  expect(screen.getByRole('button', {name: confirmation})).toBeDisabled();
  change(screen.getByLabelText('Reason for change'), '  Reviewed evidence  ');
  click(confirmation);
  await waitFor(() => expect(post(actionUrl + operation)).toBeDefined());
  expect(JSON.parse(String(post(actionUrl + operation)?.body))).toEqual({
    reason: 'Reviewed evidence', version: 8,
    ...(operation === 'update' && {policy: {...policy, rescan_days: 5}}),
    ...(button === 'Reinstate Critical' && {keys: ['critical']}),
  });
});

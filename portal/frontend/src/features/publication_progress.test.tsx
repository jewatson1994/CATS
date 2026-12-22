import {act, cleanup, fireEvent, render, screen, within} from '@testing-library/react';
import {afterEach, beforeEach, expect, it, vi} from 'vitest';
import {ApiError, requestJson} from '../api';
import {ApprovalDetail, ReleaseDetail, Releases} from './cyber_approvals';

vi.mock('../api', async original => ({...await original<any>(), requestJson: vi.fn()}));
beforeEach(() => {vi.useFakeTimers();});
afterEach(() => {cleanup(); vi.useRealTimers(); vi.resetAllMocks();});
const data = {csrf_token: 'csrf'};
const approvalUrl = '/api/cyber-approvals/7';
const releaseUrl = '/api/approved-releases/7';
const statusUrl = '/api/approved-releases/publication-status?ids=7';
const release = {id: 7, service_name: 'Gateway', status: 'approved', validity_status: 'valid', snapshot: {}};
const statuses = () => within(screen.getByRole('list', {name: 'Publication progress'}))
  .getAllByRole('listitem').map(item => item.dataset.status);
const tick = (ms = 2200) => act(async () => {await vi.advanceTimersByTimeAsync(ms);});

it('follows a new approval through publication and waits for the additional registry before reporting done', async () => {
  let publish_status = 'queued', delivery = '';
  const summary = () => ({id: 7, publish_status, additional_deliveries: delivery ? [{kind: 'release', status: delivery}] : []});
  const details = () => ({...release, ...summary(), additional_destination: {name: 'Service registry'}});
  vi.mocked(requestJson).mockImplementation(async url => {
    if (url === statusUrl) return {items: [summary()]};
    if (url === approvalUrl + '/decision') return details();
    if (url === approvalUrl) return publish_status === 'queued' ? {...release, status: 'pending', can_decide: true} : details();
    if (url.endsWith('/reassessment')) return {events: []};
    throw new Error('Unexpected request ' + url);
  });
  await act(async () => {render(<ApprovalDetail id="7" data={data}/>);});
  expect(requestJson).not.toHaveBeenCalledWith(statusUrl, expect.anything());
  fireEvent.change(screen.getByLabelText('Decision rationale'), {target: {value: 'Evidence reviewed'}});
  await act(async () => {fireEvent.click(screen.getByRole('button', {name: 'Approve snapshot'}));});
  expect(screen.getByRole('heading', {name: 'Approved release publication'})).toHaveFocus();
  expect(screen.getByText(/queued for publication/)).toHaveTextContent('This page updates automatically.');
  expect(statuses()).toEqual(['complete', 'current', 'pending', 'pending']);
  expect(vi.mocked(requestJson).mock.calls.filter(([url]) => url === approvalUrl)).toHaveLength(1);
  publish_status = 'publishing';
  await tick();
  expect(screen.getByText(/Publishing and verifying the release/)).toBeVisible();
  publish_status = 'published';
  delivery = 'queued';
  await tick();
  expect(screen.getByText(/Additional delivery is queued/)).toBeVisible();
  expect(statuses()).toEqual(['complete', 'complete', 'complete', 'current']);
  delivery = 'published';
  await tick();
  expect(statuses()).toEqual(['complete', 'complete', 'complete', 'complete']);
  expect(screen.getByText(/Done. The release was published/)).toBeVisible();
  expect(screen.getByRole('link', {name: 'Open approved release'})).toHaveAttribute('href', '/approved-releases?id=7');
  const calls = vi.mocked(requestJson).mock.calls.length;
  await tick(60000);
  expect(requestJson).toHaveBeenCalledTimes(calls);
});

it('shows a failed publication at the decision and resumes updates after an authorized retry', async () => {
  let publish_status = 'publishing';
  vi.mocked(requestJson).mockImplementation(async url => {
    if (url === statusUrl) return {items: [{id: 7, publish_status}]};
    if (url.endsWith('/reassessment')) return {events: []};
    if (url === releaseUrl + '/retry') publish_status = 'queued';
    return {...release, publish_status, can_retry: publish_status === 'failed', publication: {error: 'Registry unavailable'}};
  });
  await act(async () => {render(<ApprovalDetail id="7" data={data}/>);});
  publish_status = 'failed';
  await tick();
  expect(statuses()).toEqual(['complete', 'failed', 'pending', 'pending']);
  expect(screen.getByRole('alert')).toHaveTextContent('Registry unavailable');
  const calls = vi.mocked(requestJson).mock.calls.length;
  await tick(60000);
  expect(requestJson).toHaveBeenCalledTimes(calls);
  await act(async () => {fireEvent.click(screen.getByRole('button', {name: 'Retry publication'}));});
  expect(requestJson).toHaveBeenCalledWith(releaseUrl + '/retry', expect.objectContaining({
    method: 'POST', headers: expect.objectContaining({'X-CSRF-Token': 'csrf'}),
  }));
  expect(screen.queryByRole('alert')).toBeNull();
  expect(screen.getByText(/queued for publication/)).toBeVisible();
  publish_status = 'published';
  await tick();
  expect(screen.getByText(/Done. The release was published/)).toBeVisible();
});

it('retains the release view and retries when the final details temporarily fail to load', async () => {
  let publish_status = 'publishing', offline = false;
  vi.mocked(requestJson).mockImplementation(async url => {
    if (url === statusUrl) return {items: [{id: 7, publish_status}]};
    if (url.endsWith('/revision')) throw new ApiError('No revision', 404);
    if (offline) throw new Error('Offline');
    return {...release, publish_status};
  });
  await act(async () => {render(<ReleaseDetail id="7" data={data}/>);});
  publish_status = 'published';
  offline = true;
  await tick();
  expect(screen.getByText(/Publishing and verifying the release/)).toBeVisible();
  expect(screen.getByRole('alert')).toHaveTextContent('Retrying automatically');
  offline = false;
  await tick(4200);
  expect(screen.getByText(/Done. The release was published/)).toBeVisible();
  expect(screen.queryByRole('alert')).toBeNull();
});

it('polls only active rows on the releases list and cancels on unmount', async () => {
  let publish_status = 'queued';
  vi.mocked(requestJson).mockImplementation(async url => url === statusUrl
    ? {items: [{id: 7, publish_status}]}
    : {items: [{...release, publish_status}, {...release, id: 8, service_name: 'Cache', publish_status: 'published'}]});
  await act(async () => {render(<Releases data={data}/>);});
  expect(requestJson).toHaveBeenCalledWith(statusUrl, expect.anything());
  publish_status = 'publishing';
  await tick();
  expect(screen.getByText('Publishing')).toBeVisible();
  const request = vi.mocked(requestJson).mock.calls.find(([url]) => url === statusUrl);
  cleanup();
  expect(request?.[1]?.signal?.aborted).toBe(true);
});

it('clears details when an active release disappears from the authorized status response', async () => {
  let visible = true;
  const row = {...release, publish_status: 'publishing'};
  vi.mocked(requestJson).mockImplementation(async url => {
    if (url === statusUrl) return {items: visible ? [row] : []};
    if (url.endsWith('/reassessment')) return {events: []};
    if (!visible) throw new ApiError('This review is unavailable.', 403);
    return row;
  });
  await act(async () => {render(<ApprovalDetail id="7" data={data}/>);});
  expect(screen.getByRole('heading', {name: 'Gateway'})).toBeVisible();
  visible = false;
  await tick();
  expect(screen.queryByRole('heading', {name: 'Gateway'})).toBeNull();
  expect(screen.getByRole('alert')).toHaveTextContent('This review is unavailable.');
});

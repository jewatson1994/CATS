import {cleanup, fireEvent, render, screen, waitFor} from '@testing-library/react';
import {afterEach, expect, it, onTestFinished, vi} from 'vitest';
import {requestJson} from '../api';
import {Storage} from './storage';

vi.mock('../api', async original => ({...await original<typeof import('../api')>(), requestJson: vi.fn()}));
afterEach(() => {cleanup(); vi.resetAllMocks();});
const button = (name: string) => screen.getByRole('button', {name});
const change = (name: string, value: string) => fireEvent.change(screen.getByLabelText(name), {target: {value}});
const posts = () => vi.mocked(requestJson).mock.calls.filter(([, options]) => options?.method === 'POST');

function openStorage(heartbeat = new Date().toISOString()) {
  const rules = Object.fromEntries('public failed temporary downloads service patch remediation discovery history archives'
    .split(' ').map(category => [category, {days: 3, action: 'delete'}]));
  const state = {enabled: true, revision: 4, heartbeat, runs: [], disks: [], inventory: {},
    destinations: {mounted: {configured: false}}, policy: {rules, interval: 60, warn: 75,
      accelerate: 85, pause: 90, emergency: 95, backend: 'mounted', prefix: 'cats'}};
  vi.mocked(requestJson).mockImplementation(async (url, options) => {
    if (options?.method === 'POST') return {ok: true};
    const first = String(url).endsWith('offset=0');
    return {...state, more: first, archives: [{id: first ? 'first' : 'second', category: 'public',
      name: first ? 'one' : 'two', size: 12, created_at: heartbeat, backend: 'mounted', removed: first}]};
  });
  render(<Storage data={{csrf_token: 'token'}}/>);
  return screen.findByText('Job storage');
}

it('prevents invalid rules, warns about drafts and submits the correct revision', async () => {
  await openStorage();
  fireEvent.click(button('Retention rules'));
  change('Warn (%)', '92');
  expect(button('Save retention rules')).toBeDisabled();
  fireEvent.click(button('Discard changes'));
  change('Public scans action', 'archive');
  expect(button('Save retention rules')).toBeDisabled();
  change('Public scans action', 'delete');
  change('Public scans days', '6');
  fireEvent.click(button('Overview'));
  expect(button('Run cleanup')).toBeDisabled();
  fireEvent.click(button('Retention rules'));
  fireEvent.click(button('Save retention rules'));
  expect(await screen.findByText(/Retention rules saved/)).toBeInTheDocument();
  const form = posts()[0][1]?.body as FormData;
  expect(form.get('revision')).toBe('4');
  expect(form.get('csrf_token')).toBe('token');
  expect(JSON.parse(String(form.get('policy'))).rules.public.days).toBe(6);
});

it('pages through receipts, handles interrupted cleanup and confirms restore exactly once', async () => {
  const proto = HTMLDialogElement.prototype;
  for (const method of ['showModal', 'close'] as const) {
    const previous = Object.getOwnPropertyDescriptor(proto, method);
    Object.defineProperty(proto, method, {configurable: true, value(this: HTMLDialogElement) {
      this.open = method === 'showModal';
    }});
    onTestFinished(() => {
      if (previous) Object.defineProperty(proto, method, previous);
      else Reflect.deleteProperty(proto, method);
    });
  }
  await openStorage();
  fireEvent.click(button('Archives'));
  fireEvent.click(button('Next'));
  expect(await screen.findByText('two', {selector: 'code'})).toBeInTheDocument();
  expect(screen.getByText(/Cleanup interrupted/)).toBeInTheDocument();
  fireEvent.click(button('Previous'));
  expect(await screen.findByText('one', {selector: 'code'})).toBeInTheDocument();
  fireEvent.click(button('Restore'));
  fireEvent.click(button('Cancel'));
  expect(posts()).toHaveLength(0);
  fireEvent.click(button('Restore'));
  fireEvent.click(button('Confirm restore'));
  await waitFor(() => expect(screen.getByText('Recent activity')).toBeInTheDocument());
  expect(posts()).toHaveLength(1);
  const form = posts()[0][1]?.body as FormData;
  expect(form.get('action')).toBe('restore');
  expect(form.get('archive_id')).toBe('first');
});

it('disables cleanup and preview when the worker has stopped', async () => {
  await openStorage('2020-01-01T00:00:00Z');
  expect(button('Run cleanup')).toBeDisabled();
  expect(button('Preview cleanup')).toBeDisabled();
});

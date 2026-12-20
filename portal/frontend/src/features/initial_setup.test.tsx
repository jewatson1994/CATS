import {fireEvent, render, screen} from '@testing-library/react';
import {afterEach, expect, it, vi} from 'vitest';
import {PAGE_MEDIA_TYPE} from '../api';
import {diagnosticNotices} from '../diagnostics';
import {Page} from './initial_setup';

const sources = {
  kev: {source: 'https://mirror.example/kev.json', default_source: 'https://public.example/kev.json'},
  epss: {source: '', default_source: 'https://public.example/epss.csv.gz'},
  grype: {source: 'https://mirror.example/v6/latest.json', default_source: 'https://public.example/v6/latest.json'},
  trivy: {source: '', default_source: 'ghcr.io/aquasecurity/trivy-db'},
};
const setup = {
  step: 'intelligence', pending: true, automatic: true, csrf_token: 'csrf',
  certificates: [], registries: [], groups: [], security_data_sources: sources,
};

afterEach(() => {
  vi.unstubAllGlobals();
  diagnosticNotices.clear();
  window.history.replaceState({}, '', '/');
});

it.each([true, false])('saves all source fields together with daily refresh set to %s', async automatic => {
  const next = {...setup, step: 'groups', automatic, groups: [{id: 4, name: 'Platform'}]};
  const fetch = vi.fn().mockResolvedValue(new Response(JSON.stringify({schemaVersion: 1, page: 'initial_setup', data: next}),
    {headers: {'content-type': PAGE_MEDIA_TYPE}}));
  vi.stubGlobal('fetch', fetch);
  render(<Page data={{...setup, automatic}}/>);

  expect(screen.getByLabelText(/KEV/i)).toHaveValue(sources.kev.source);
  expect(screen.getByLabelText(/EPSS/i)).toHaveValue('');
  expect(screen.getByLabelText(/Grype/i)).toHaveValue(sources.grype.source);
  expect(screen.getByLabelText(/Trivy/i)).toHaveValue('');
  expect(screen.getByRole('checkbox')).toHaveProperty('checked', automatic);
  fireEvent.change(screen.getByLabelText(/Trivy/i), {target: {value: 'mirror.example:5000/team/db:2'}});
  fireEvent.click(screen.getByRole('button', {name: /save and continue/i}));

  expect(await screen.findByText('Platform')).toBeVisible();
  expect(fetch).toHaveBeenCalledTimes(1);
  const [url, request] = fetch.mock.calls[0];
  expect(new URL(url).pathname).toBe('/admin/initial-setup');
  expect(request.method).toBe('POST');
  expect(request.body).toBeInstanceOf(FormData);
  expect(Object.fromEntries(request.body)).toEqual({
    csrf_token: 'csrf', step: 'groups', save_sources: 'true',
    kev: sources.kev.source, epss: '', grype: sources.grype.source, trivy: 'mirror.example:5000/team/db:2',
    ...(automatic ? {automatic: 'true'} : {}),
  });
});

it('keeps edited locations and the daily refresh choice when a save fails', async () => {
  const error = 'Remote sources must use HTTPS';
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(JSON.stringify({detail: error}),
    {status: 422, headers: {'content-type': 'application/json'}})));
  render(<Page data={setup}/>);
  const edited = 'http://mirror.example/epss.csv.gz';
  fireEvent.change(screen.getByLabelText(/EPSS/i), {target: {value: edited}});
  fireEvent.click(screen.getByRole('checkbox'));
  fireEvent.click(screen.getByRole('button', {name: /save and continue/i}));

  expect(await screen.findByRole('alert')).toHaveTextContent(error);
  expect(screen.getByLabelText(/EPSS/i)).toHaveValue(edited);
  expect(screen.getByRole('checkbox')).not.toBeChecked();
  expect(screen.getByRole('button', {name: /save and continue/i})).toBeEnabled();
});

it('reviews effective sources and finishes with a native POST without resaving any sources', () => {
  render(<Page data={{...setup, step: 'review'}}/>);
  for (const row of Object.values(sources)) {
    expect(screen.getByText(row.source || row.default_source, {exact: false})).toBeVisible();
    if (row.source) expect(screen.queryByText(row.default_source, {exact: false})).not.toBeInTheDocument();
  }
  const finish = screen.getByRole('button', {name: /finish setup/i});
  const form = finish.closest('form')!;
  expect(form).toHaveAttribute('action', '/admin/initial-setup');
  expect(form.method).toBe('post');
  expect(Object.fromEntries(new FormData(form, finish))).toEqual({csrf_token: 'csrf', step: 'complete'});
});

it('discards unsaved mirrors and restores the saved daily refresh choice without posting', () => {
  const fetch = vi.fn();
  vi.stubGlobal('fetch', fetch);
  render(<Page data={{...setup, automatic: false}}/>);
  fireEvent.click(screen.getByRole('checkbox'));
  fireEvent.change(screen.getByLabelText(/KEV/i), {target: {value: ''}});
  fireEvent.change(screen.getByLabelText(/Trivy/i), {target: {value: 'mirror.example/db'}});
  expect(screen.getByRole('button', {name: 'Back'})).toBeDisabled();
  fireEvent.click(screen.getByRole('button', {name: 'Discard changes'}));

  expect(screen.getByRole('checkbox')).not.toBeChecked();
  expect(screen.getByLabelText(/KEV/i)).toHaveValue(sources.kev.source);
  expect(screen.getByLabelText(/Trivy/i)).toHaveValue('');
  expect(screen.getByRole('button', {name: 'Back'})).toBeEnabled();
  expect(fetch).not.toHaveBeenCalled();
});

import {cleanup, fireEvent, render, screen, waitFor} from '@testing-library/react';
import {afterEach, expect, it, vi} from 'vitest';
import {requestJson} from '../api';
import {Destinations} from './oci_registry';

vi.mock('../api', async original => ({...await original<typeof import('../api')>(), requestJson: vi.fn()}));
afterEach(() => {cleanup(); vi.resetAllMocks();});

const config = {csrf_token: 'csrf', can: {'config.manage': {'*': true}}};
const release = {csrf_token: 'csrf', can: {'release.destination.manage': {'*': true}}};
const profiles = '/admin/configuration/registries';
const destinations = '/api/approved-release-destinations';
const button = (name: string) => screen.getByRole('button', {name});
const change = (name: string | RegExp, value: string) => fireEvent.change(screen.getByLabelText(name), {target: {value}});
const posts = () => vi.mocked(requestJson).mock.calls.filter(([, options]) => options?.method === 'POST');

function mockSettings(reject = false) {
  vi.mocked(requestJson).mockImplementation(async (url, options) => {
    if (options?.method === 'POST') {
      if (reject) throw new Error('Pull project already in use.');
      return url === destinations ? {distribution: {pull_repository: 'verified/<service-id>/*'}} : {items: []};
    }
    if (url === profiles) return {items: [{id: '1', display_name: 'Current', endpoint: 'https://example.test',
      username: 'staging', auth_mode: 'credentials', secret_configured: true, use_for_remediation: true}]};
    if (url === destinations) return {items: [], groups: [{id: 5, name: 'Engineering'}]};
    if (url === '/api/oci/upstreams') return [
      {id: 7, name: 'Same registry', endpoint: 'https://registry.example', enabled: true},
      {id: 8, name: 'Wrong registry', endpoint: 'https://other.example', enabled: true},
      {id: 9, name: 'Disabled', endpoint: 'https://registry.example', enabled: false},
    ];
    return [];
  });
}

it('guides private, public and staging setup without fetching release settings for a configuration administrator', async () => {
  mockSettings();
  render(<Destinations data={config}/>);
  await screen.findByRole('button', {name: 'Edit Current'});
  expect(screen.queryByRole('button', {name: 'Release destination'})).toBeNull();
  expect(vi.mocked(requestJson).mock.calls.map(([url]) => url)).toEqual([profiles]);
  fireEvent.click(button('Private registry'));
  expect(screen.getByLabelText('Password or token')).toBeRequired();
  expect(screen.getByLabelText(/Use for patching/)).not.toBeChecked();
  fireEvent.click(button('Cancel'));
  fireEvent.click(button('Public registry'));
  expect(screen.queryByLabelText('Password or token')).toBeNull();
  fireEvent.click(button('Cancel'));
  fireEvent.click(button('Patching'));
  expect(screen.getByLabelText(/Use for patching/)).toBeChecked();
  expect(screen.getByText(/Saving replaces/)).toHaveTextContent('Current');
  change('Registry name', 'Builds');
  change('Registry endpoint', 'https://patch.example');
  change('Username', 'robot');
  change('Password or token', 'token');
  fireEvent.click(screen.getByText('Advanced registry ID'));
  change('Registry ID', 'staging-id');
  fireEvent.click(button('Save registry'));
  await screen.findByText('Registry saved.');
  expect(Object.fromEntries(posts()[0][1]?.body as FormData)).toMatchObject({
    action: 'create', registry_id: 'staging-id',
    auth_mode: 'credentials', username: 'robot', password: 'token', use_for_remediation: 'true', from_registry: 'true', csrf_token: 'csrf',
  });
});

it('asks for new credentials on a host change and warns about removing saved access', async () => {
  mockSettings();
  render(<Destinations data={config}/>);
  fireEvent.click(await screen.findByRole('button', {name: 'Edit Current'}));
  expect(screen.getByLabelText('Username')).toHaveValue('staging');
  expect(screen.getByLabelText('Registry ID')).toHaveAttribute('readonly');
  expect(screen.getByLabelText('Password or token')).toHaveValue('');
  expect(screen.getByLabelText('Password or token')).not.toBeRequired();
  change('Registry endpoint', 'https://new.example');
  expect(screen.getByLabelText('Password or token')).toBeRequired();
  change(/Registry access/, 'none');
  expect(screen.getByRole('alert')).toHaveTextContent('removes the saved credentials');
  fireEvent.click(button('Save registry'));
  await screen.findByText('Registry saved.');
  const body = posts()[0][1]?.body as FormData;
  expect(body.get('registry_id')).toBe('1');
  expect(body.get('action')).toBe('update');
  expect(body.has('password')).toBe(false);
  expect(body.has('username')).toBe(false);
});

async function openRelease() {
  render(<Destinations data={release}/>);
  await screen.findByText('No approved release destinations yet.');
  expect(screen.queryByRole('button', {name: 'Private registry'})).toBeNull();
  expect(vi.mocked(requestJson).mock.calls.map(([url]) => url)).not.toContain(profiles);
  fireEvent.click(button('Release destination'));
  change('Registry name', 'Production');
  change('Registry endpoint', 'https://registry.example');
  change('Namespace', 'approved');
  change('Pull project name (optional)', 'verified');
}

it('previews and saves publication, distinct read credentials and group scope in one request', async () => {
  mockSettings();
  await openRelease();
  expect(screen.getByText('verified/* → approved/*')).toBeVisible();
  change('Registry username', 'publisher');
  change('Registry password / token', 'push-token');
  fireEvent.click(screen.getByText('Permitted groups, custom CA and deployment instructions'));
  fireEvent.click(screen.getByLabelText('Engineering (ID 5)'));
  change(/Pull authentication/, 'separate');
  change('Pull username', 'reader');
  change('Pull password or token', 'pull-token');
  fireEvent.click(button('Save destination and pull route'));
  await screen.findByText(/Pull route verified/);
  expect(posts()).toHaveLength(1);
  const [url, options] = posts()[0];
  expect(url).toBe(destinations);
  expect(options?.headers).toMatchObject({'X-CSRF-Token': 'csrf'});
  expect(JSON.parse(String(options?.body))).toMatchObject({
    endpoint: 'https://registry.example', namespace: 'approved', username: 'publisher', password: 'push-token', group_ids: [5],
    distribution: {upstream: {name: 'Production', username: 'reader', password: 'pull-token'}, project: 'verified'},
  });
});

it('limits reuse to enabled connections for this origin and retains the form after a conflict', async () => {
  mockSettings(true);
  await openRelease();
  expect(screen.queryByRole('option', {name: 'Use Wrong registry'})).toBeNull();
  expect(screen.queryByRole('option', {name: 'Use Disabled'})).toBeNull();
  change(/Pull connection/, '7');
  expect(screen.queryByLabelText(/Pull authentication/)).toBeNull();
  fireEvent.click(button('Save destination and pull route'));
  await screen.findByText('Pull project already in use.');
  expect(screen.getByLabelText('Registry name')).toHaveValue('Production');
  expect(JSON.parse(String(posts()[0][1]?.body)).distribution).toEqual({upstream_id: 7, project: 'verified'});
  change('Namespace', 'nested/project');
  expect(button('Save destination and pull route')).toBeDisabled();
  fireEvent.click(screen.getByLabelText(/Set up the upstream/));
  fireEvent.click(button('Save destination'));
  await waitFor(() => expect(posts()).toHaveLength(2));
  expect(JSON.parse(String(posts()[1][1]?.body))).not.toHaveProperty('distribution');
});

it('keeps a replica on local pull administration and never loads publishing or scanning profiles', async () => {
  mockSettings();
  render(<Destinations data={{...release, cats_mode: 'replica', can: {...config.can, ...release.can}}}/>);
  expect(await screen.findByRole('heading', {name: 'Approved artifact distribution'})).toBeVisible();
  expect(screen.queryByText('Add a registry')).toBeNull();
  expect(vi.mocked(requestJson).mock.calls.every(([url]) => url.startsWith('/api/oci/'))).toBe(true);
});

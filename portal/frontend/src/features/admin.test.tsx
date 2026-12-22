import {cleanup, fireEvent, render, screen, within} from '@testing-library/react';
import {afterEach, beforeEach, describe, expect, it, vi} from 'vitest';
import {Page as Admin} from './admin';
import {Page as Settings} from './configuration';
import {Page as Staging} from './staging';
import {Page as Audit} from './audit';

beforeEach(() => {
  HTMLDialogElement.prototype.showModal = vi.fn(function(this: HTMLDialogElement) {this.setAttribute('open', '');});
});
afterEach(() => {cleanup(); vi.restoreAllMocks(); window.history.replaceState({}, '', '/'); sessionStorage.clear();});
const permissions = {can: {'user.manage': {'*': true}, 'role.manage': {'*': true}, 'config.manage': {'*': true}, 'audit.view': {'*': true}}, csrf_token: 'csrf'};
describe('native administration workflows', () => {
  it('keeps staging out of administration and exposes global settings', () => {
    render(<Admin data={{...permissions, users: [], roles: [], services: [], groups: [], permission_catalog: {}, user_rows: []}}/>);
    expect(screen.queryByRole('link', {name: 'Service staging'})).not.toBeInTheDocument();
    expect(screen.getByRole('link', {name: 'Settings'})).toHaveAttribute('href', '/admin/configuration');
  });
  it('lists accounts in a compact table and opens access details from the username', () => {
    const {container} = render(<Admin data={{...permissions, users: [], roles: [], services: [], groups: [], permission_catalog: {'audit.view': 'Review events'}, user_rows: [
      {user: {id: 1, display_name: 'Jane', username: 'jane', auth_source: 'local', enabled: true, is_self: true}, assignments: [{id: 7, role: 'Reviewer', group: 'Team', service: 'All services in group'}], permissions: ['audit.view']},
      {user: {id: 2, display_name: 'Pat', username: 'pat', auth_source: 'oidc', enabled: false}, assignments: [], permissions: []}]}}/>);
    expect(screen.getAllByRole('columnheader').map(cell => cell.textContent)).toEqual(['Username', 'Enabled', 'Sign-in methods', 'Last login']);
    expect(screen.queryByText('Reviewer')).not.toBeVisible();
    fireEvent.click(screen.getByRole('button', {name: 'jane'}));
    const account = screen.getByRole('dialog', {name: 'Account: jane'});
    expect(within(account).getByText('Reviewer')).toBeVisible();
    expect(within(account).getByText('Team')).toBeVisible();
    expect(account.querySelector('form[action="/admin/assignments"] input[name="user_id"]')).toHaveValue('1');
    expect(account.querySelector('form[action="/admin/assignments"] input[name="csrf_token"]')).toHaveValue('csrf');
    expect(container.querySelectorAll('.account-record')).toHaveLength(1);
    for (const action of ['/admin/users', '/admin/roles', '/admin/assignments', '/admin/groups']) {
      const form = container.querySelector(`form[action="${action}"]`);
      expect(form?.closest('dialog')).not.toBeNull();
      expect(form?.querySelector('input[name="csrf_token"]')).toHaveValue('csrf');
    }
    expect(container.querySelector('.account-assignment')).toHaveTextContent('ReviewerTeamAll services in group');
    fireEvent.click(screen.getByRole('button', {name: 'OIDC (1)'}));
    fireEvent.change(screen.getByLabelText('Find an account'), {target: {value: 'PAT'}});
    expect(container.querySelectorAll('.account-record')).toHaveLength(1);
    expect(container.querySelector('.account-record')).toHaveTextContent('Pat');
    expect(Array.from(container.querySelectorAll('tbody tr > td')).slice(1).map(cell => cell.textContent)).toEqual(['Disabled', 'OIDC', 'Never']);
    fireEvent.change(screen.getByLabelText('Find an account'), {target: {value: 'missing'}});
    expect(screen.getByText('No accounts match this sign-in method and search.')).toBeInTheDocument();
  });
  it('preserves account actions while preventing self-disable/delete and nonlocal reset', () => {
    const {container} = render(<Admin data={{...permissions, users: [], roles: [], services: [], groups: [], permission_catalog: {'audit.view': 'Review events'}, user_rows: [
      {user: {id: 1, display_name: '<script>Jane</script>', username: 'jane', auth_source: 'local', enabled: true, is_self: true}, assignments: [], permissions: ['audit.view']},
      {user: {id: 2, display_name: 'Pat', username: 'pat', auth_source: 'oidc', enabled: false, is_self: false}, assignments: [], permissions: []}]}}/>);
    expect(container.querySelector('script')).toBeNull();
    expect(container.querySelector('form[action="/admin/users/1/toggle"]')).toBeNull();
    expect(container.querySelector('form[action="/admin/users/1/delete"]')).toBeNull();
    expect(container.querySelector('form[action="/admin/users/1/reset-password"] input[name="temporary_password"]')).toHaveAttribute('minlength', '14');
    expect(container.querySelector('form[action="/admin/users/2/reset-password"]')).toBeNull();
    fireEvent.click(screen.getByRole('button', {name: 'OIDC (1)'}));
    expect(container.querySelector('form[action="/admin/users/2/delete"] input[name="csrf_token"]')).toHaveValue('csrf');
    fireEvent.click(screen.getByRole('button', {name: 'pat'}));
    expect(screen.getByRole('button', {name: 'Enable'})).toBeVisible();
  });
  it('preserves staging redirect and single eligible group', () => {
    const {container} = render(<Staging data={{...permissions, next_path: '/admin/staging?saved=1', stage_groups: [{id: 4, name: 'Team'}]}}/>);
    expect(container.querySelector('input[name="group_id"]')).toHaveValue('4');
    expect(container.querySelector('input[name="next_path"]')).toHaveValue('/admin/staging?saved=1');
    expect(screen.getByRole('button', {name: 'Stage service'}).closest('form')).toHaveAttribute('action', '/admin/services/stage');
  });
  it('refreshes a saved Grype mirror source separately from offline uploads', () => {
    window.history.replaceState({}, '', '/admin/configuration#data');
    const source = 'https://mirror.example/grype/v6/latest.json';
    const {container} = render(<Settings data={{...permissions, security_data_sources: {grype: {source}}}}/>);
    const daily = screen.getByRole('checkbox', {name: 'Refresh all four sources daily'});
    expect(daily).toBeChecked();
    expect(daily.closest('form')).toHaveAttribute('action', '/admin/configuration/security-data/automatic');
    const card = screen.getByRole('heading', {name: 'Grype DB'}).parentElement!;
    fireEvent.click(card.querySelector('summary')!);
    const configured = within(card).getByLabelText('Configured source');
    expect(configured).toHaveValue(source);
    expect(configured).toHaveAccessibleDescription(/SHA-256 checksum/);
    const refresh = within(card).getByRole('button', {name: 'Refresh'}).closest('form')!;
    expect(refresh.querySelector('[name="source"]')).toHaveValue(source);
    const archive = screen.getByLabelText('Grype database archive');
    const listing = screen.getByLabelText('Matching latest.json (optional)');
    const form = archive.closest('form')!;
    expect(archive).toBeRequired();
    expect(archive).toHaveAttribute('name', 'file');
    expect(listing).not.toBeRequired();
    expect(listing).toHaveAttribute('name', 'grype_listing');
    expect(listing.closest('form')).toBe(form);
    expect(form).toHaveAttribute('enctype', 'multipart/form-data');
    expect(form).toHaveAttribute('action', '/admin/configuration/security-data/grype');
    expect(within(form).getByRole('button', {name: 'Upload offline data'})).toHaveValue('upload');
    expect(container.querySelectorAll('[name="grype_listing"]')).toHaveLength(1);
  });
  it('renders audit scope, formatted dates and older/collapse links', () => {
    render(<Audit data={{...permissions, configuration: {audit_retention_days: 30, log_level: 'WARNING'}, groups: [{id: 4, name: 'Team'}], selected_group_id: 4,
      shown_count: 20, retained_count: 70, page: 2, page_count: 4, pagination_base: '/admin/audit?group_id=4&page_size=20', events: [{id: 1, created_at: 'Display date', actor: 'jane', action: 'user.created', target_type: 'user', target_id: 2, detail: {username: 'pat'}}]}}/>);
    expect(screen.getByRole('button', {name: 'Save audit policy'}).closest('form')).toHaveAttribute('action', '/admin/audit-policy?group_id=4');
    expect(screen.getByRole('link', {name: 'Show older events'})).toHaveAttribute('href', '/admin/audit?group_id=4&page_size=20&page=3');
    expect(screen.getByRole('link', {name: 'Newer events'})).toHaveAttribute('href', '/admin/audit?group_id=4&page_size=20&page=1');
    expect(screen.getByText('Display date')).toBeInTheDocument();
  });
  it('keeps editor credentials blank and preserves forms and unsaved inputs through search', () => {
    const {container} = render(<Settings data={{...permissions, configuration: {display_timezone: 'UTC', date_format: '%Y-%m-%d', time_format: '%H:%M UTC', identity_mode: 'both'}, timezones: ['UTC'], date_formats: [['%Y-%m-%d', 'ISO']], time_formats: [['%H:%M UTC', 'UTC']],
      oidc: {provider_name: 'Org', client_id: 'client', issuer: 'https://id', client_secret_configured: true}, signing: {configured: true}, validator: {client_key_configured: true},
      registries: [{id: 'prod', display_name: 'Production', endpoint: 'https://registry', username: 'scanner', auth_mode: 'credentials', secret_configured: true}], oidc_mappings: [], package_managers: ['apt'],
      os_definitions: {linux: {name: 'Linux', package_manager: 'apt'}}, repository_policies: {linux: {verify_tls: false, verify_packages: true}}, custom_os: [], edit_os_id: 'linux'}}/>);
    expect(container.querySelector('input[name="client_secret"]')).toHaveValue('');
    expect(container.querySelector('textarea[name="client_key"]')).toBeNull();
    expect(screen.queryByText('Deployment Validation Sandbox')).not.toBeInTheDocument();
    expect(container.querySelector('input[name="registry_id"]')).toBeNull();
    expect(within(screen.getByRole('navigation', {name: 'Settings categories'})).getByRole('link', {name: 'OCI Registry'}))
      .toHaveAttribute('href', '/admin/approved-release-destinations');
    fireEvent.change(container.querySelector('input[name="provider_name"]')!, {target: {value: 'Unsaved name'}});
    fireEvent.change(screen.getByRole('searchbox'), {target: {value: 'registry'}});
    expect(screen.getByRole('link', {name: 'Open OCI Registry'})).toHaveAttribute('href', '/admin/approved-release-destinations');
    expect(container.querySelector('input[name="provider_name"]')).toHaveValue('Unsaved name');
    expect(container.querySelector('form[action="/admin/configuration/oidc"] input[name="csrf_token"]')).toHaveValue('csrf');
    fireEvent.change(screen.getByRole('searchbox'), {target: {value: 'no-such-setting'}});
    expect(screen.getByText('No matching settings found.')).toBeInTheDocument();
    const signingForm = container.querySelector('form[action="/admin/configuration/signing"]');
    expect(signingForm).toHaveAttribute('enctype', 'multipart/form-data');
    const lifetime = signingForm?.querySelector('input[name="approval_validity_days"]');
    expect(lifetime).toBeNull();
    expect(signingForm?.querySelector('input[name="private_key"]')).toHaveAttribute('type', 'file');
    expect(container.querySelector('form[action="/admin/configuration/repositories"] input[name="verify_tls"][type="hidden"]')).toHaveValue('false');
  });
});

it('maps named scopes to IDs without displaying an ID directory', () => {
 window.history.replaceState({}, '', '/admin/configuration#identity-access');
 const {container}=render(<Settings data={{...permissions,oidc_groups:[{id:4,name:'Security team'}],oidc_services:[{id:9,name:'Portal'}],oidc_roles:[{id:2,name:'Reviewer'}]}}/>);
 fireEvent.click(screen.getByRole('button',{name:'Add mapping'}));
 fireEvent.change(screen.getByLabelText('Scope'),{target:{value:'group'}});
 fireEvent.change(screen.getByLabelText('Group'),{target:{value:'4'}});
 const form=container.querySelector('form[action="/admin/configuration/oidc-mappings"]') as HTMLFormElement;
 expect(new FormData(form).get('scope_id')).toBe('4');
 fireEvent.change(screen.getByLabelText('Scope'),{target:{value:'service'}});
 fireEvent.change(screen.getByLabelText('Service'),{target:{value:'9'}});
 expect(new FormData(form).get('scope_id')).toBe('9');
 expect(screen.queryByText(/Group IDs:/)).not.toBeInTheDocument();
});

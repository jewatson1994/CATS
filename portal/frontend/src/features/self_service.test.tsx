import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Page, type SelfServiceData } from './self_service';
const mocks = vi.hoisted(() => ({ request: vi.fn(), retry: vi.fn(), job: null as any }));
vi.mock('../api', () => ({ requestJson: mocks.request, PAGE_MEDIA_TYPE: 'application/vnd.cats.page+json' }));
vi.mock('../hooks/useJob', () => ({ useJob: () => ({ job: mocks.job, error: null, retry: mocks.retry, elapsedSeconds: 2 }) }));
const data: SelfServiceData = {
  mode: 'scan', description: 'Scan images', progress_phases: [['prepare_inputs', 'Prepare inputs']], progress_order: ['prepare_inputs'],
  authenticated_ingest: true, authenticated_services: [{ service_key: 'a', name: 'A' }, { service_key: 'b', name: 'B' }],
  service_version_options: { a: ['1'], b: ['2'] }, ingest_service_id: 'a', ingest_service_version: '1',
};
async function inspectionSettled() {
  await waitFor(() => expect(screen.queryByText('Inspecting Compose documents and variables…')).not.toBeInTheDocument());
  // Submission reads validation published by ComposeFiles' effect after its DOM update.
  await act(async () => {});
}
describe('self service workspace', () => {
  afterEach(() => { cleanup(); vi.restoreAllMocks(); });
  beforeEach(() => { mocks.job = null; mocks.request.mockReset().mockResolvedValue({page: 'self_service', data}); mocks.retry.mockReset(); });

  it('keeps the status visible after file expiry without offering downloads or starting ingest', () => {
    mocks.job = {status: 'complete', phase: 'done', files_expired: true};
    render(<Page data={{...data, job_id: 'expired-job'}}/>);
    expect(screen.getByText(/These job files have expired/)).toBeInTheDocument();
    expect(screen.queryByText('Download artifacts')).toBeNull();
    expect(screen.queryByText('Detailed results')).toBeNull();
    expect(mocks.request).not.toHaveBeenCalled();
  });

  it('forwards the clicked preview submitter and preserves selected Compose files after submission', async () => {
    const NativeFormData = globalThis.FormData;
    const formData = vi.spyOn(globalThis, 'FormData').mockImplementation(function(form?: HTMLFormElement, submitter?: HTMLElement | null) { return new NativeFormData(form, submitter); });
    render(<Page data={data} />);
    const uploads = screen.getByLabelText(/Docker Compose files and companions/) as HTMLInputElement;
    const files = [new File(['services: {}'], 'compose.yaml', {type: 'application/yaml'}), new File(['TAG=1'], '.env'), new File(['bundle'], 'project.zip')];
    mocks.request.mockImplementation(async (url: string) => url === '/api/public/compose/files'
      ? {files: ['compose.yaml', 'compose.prod.yaml'], default_files: [], missing_variables: []}
      : {page: 'self_service', data});
    fireEvent.change(uploads, {target: {files}});
    await screen.findByText('Detected Compose documents (2)');
    await inspectionSettled();
    fireEvent.change(screen.getByLabelText(/Compose file order/), {target: {value: 'compose.yaml\ncompose.prod.yaml'}});
    fireEvent.change(screen.getByLabelText(/Compose profiles/), {target: {value: 'production,monitoring'}});
    await inspectionSettled();
    expect((mocks.request.mock.calls[1][1].body as FormData).get('compose_profiles')).toBe('production,monitoring');
    mocks.request.mockClear(); formData.mockClear();
    const button = screen.getByRole('button', {name: 'Preview Compose'});
    fireEvent.click(button);
    await waitFor(() => expect(button).toBeEnabled());
    expect(formData).toHaveBeenCalledWith(button.closest('form'), button);
    expect((formData.mock.calls[0][0] as HTMLFormElement).querySelector<HTMLInputElement>('[name="compose_uploads"]')?.files).toEqual(files);
    const body = mocks.request.mock.calls[0][1].body as FormData;
    expect(body.get('compose_preview')).toBe('true');
    expect(body.get('compose_files')).toBe('compose.yaml\ncompose.prod.yaml');
    expect(body.get('compose_profiles')).toBe('production,monitoring');
    expect(uploads).toHaveAttribute('multiple');
    expect(uploads).not.toHaveAttribute('accept');
    expect(screen.getByLabelText(/Docker Compose files and companions/)).toBe(uploads);
    expect(uploads.files).toEqual(files);
    fireEvent.click(screen.getByRole('button', {name: 'Start scan'}));
    await waitFor(() => expect(mocks.request).toHaveBeenCalledTimes(2));
    expect((mocks.request.mock.calls[1][1].body as FormData).get('compose_preview')).toBe('false');
  });
  it('requires an archive selection and forwards the dropdown order to preview', async () => {
    mocks.request.mockImplementation(async (url: string) => url === '/api/public/compose/files'
      ? {files: ['app/base.txt', 'app/override.txt'], default_files: [], missing_variables: []}
      : {page: 'self_service', data});
    render(<Page data={data} />);
    fireEvent.change(screen.getByLabelText(/Docker Compose files and companions/), {target: {files: [new File(['bundle'], 'project.zip')]}});
    await screen.findByText('Detected Compose documents (2)');
    await inspectionSettled();
    const preview = screen.getByRole('button', {name: 'Preview Compose'});
    fireEvent.click(preview);
    expect(mocks.request).toHaveBeenCalledTimes(1);
    expect(screen.getByRole('alert')).toHaveTextContent('Choose at least one Compose document');
    fireEvent.change(screen.getByLabelText('app/base.txt'), {target: {value: '1'}});
    fireEvent.change(screen.getByLabelText('app/override.txt'), {target: {value: '2'}});
    fireEvent.click(preview);
    expect(mocks.request).toHaveBeenCalledTimes(1);
    expect(screen.getByRole('alert')).toHaveTextContent('Wait for Compose file inspection to finish.');
    await inspectionSettled();
    fireEvent.click(preview);
    await waitFor(() => expect(preview).toBeEnabled());
    expect(mocks.request).toHaveBeenCalledTimes(3);
    const body = mocks.request.mock.calls[2][1].body as FormData;
    expect(body.get('compose_files')).toBe('app/base.txt\napp/override.txt');
    expect(body.get('compose_preview')).toBe('true');
  });
  it('submits typed variables directly and permits unresolved runtime values', async () => {
    mocks.request.mockResolvedValueOnce({files: ['compose.yaml'], default_files: ['compose.yaml'], missing_variables: [
      {name: 'IMAGE_TAG', required: true, sources: ['compose.yaml'], services: ['web']},
      {name: 'RUNTIME_TOKEN', required: true, sources: ['compose.yaml'], services: ['web']},
    ]});
    render(<Page data={data} />);
    fireEvent.change(screen.getByLabelText(/Docker Compose files and companions/), {target: {files: [new File(['services: {}'], 'compose.yaml')]}});
    fireEvent.change(await screen.findByLabelText('IMAGE_TAG'), {target: {value: 'release-2'}});
    fireEvent.click(screen.getByRole('button', {name: 'Start scan'}));
    await waitFor(() => expect(mocks.request).toHaveBeenCalledTimes(2));
    expect(mocks.request.mock.calls[1][0]).toBe('/scan');
    const body = mocks.request.mock.calls[1][1].body as FormData;
    expect(body.get('compose_variables')).toBe('{"IMAGE_TAG":"release-2"}');
    expect(body.get('compose_preview')).toBe('false');
    expect(screen.getByLabelText('IMAGE_TAG')).toHaveValue('release-2');
  });
  it.each(['complete', 'incomplete'])('shows %s preview inventory without ingesting or presenting scan exports', async status => {
    mocks.job = {status, phase: 'compose_discovery', compose_preview: true, summary: {compose: {
      complete: status === 'complete', images: ['nginx:1'],
      services: [{name: 'web', image: 'nginx:1', status: 'image_and_build', source_files: ['compose.yaml'], configuration: {environment: {TOKEN: '[REDACTED]'}}}],
      issues: [{code: 'build_ignored', message: '<script>unsafe()</script>', service: 'web', source: 'compose.yaml', blocking: false}],
    }}};
    render(<Page data={{...data, job_id: 'preview-' + status, progress_phases: [['prepare_inputs', 'Prepare inputs'], ['compose_discovery', 'Compose discovery'], ['scan_sboms', 'SBOM scan']]}} />);
    await waitFor(() => expect(mocks.request).toHaveBeenCalled());
    expect(mocks.request.mock.calls.some(([url]) => url.includes('/ingest?'))).toBe(false);
    expect(screen.getByRole('region', {name: 'Compose inventory'})).toHaveTextContent('web');
    expect(screen.getByText('image and build')).toBeInTheDocument();
    expect(screen.getByText(/TOKEN/)).toHaveTextContent('[REDACTED]');
    expect(document.querySelector('script')).toBeNull();
    expect(screen.queryByText('Detailed results')).not.toBeInTheDocument();
    expect(screen.queryByText('Download Excel')).not.toBeInTheDocument();
    expect(screen.queryByText('Open HTML overview')).not.toBeInTheDocument();
    expect(screen.getByRole('link', {name: 'Download artifacts'})).toBeInTheDocument();
    expect(screen.getByRole('status')).not.toHaveTextContent('vulnerability result');
    expect(screen.queryByText('SBOM scan')).not.toBeInTheDocument();
  });
  it('cancels a running preview through the existing job endpoint', async () => {
    mocks.job = {status: 'running', phase: 'compose_discovery', compose_preview: true};
    render(<Page data={{...data, job_id: 'preview-cancel'}} />);
    fireEvent.click(screen.getByRole('button', {name: 'Cancel preview'}));
    await waitFor(() => expect(mocks.retry).toHaveBeenCalled());
    expect(mocks.request).toHaveBeenCalledWith('/api/public/jobs/preview-cancel/cancel', {method: 'POST'});
  });
  it('does not expose Compose controls in SBOM mode', () => {
    render(<Page data={{...data, mode: 'sbom'}} />);
    expect(screen.queryByLabelText(/Docker Compose files and companions/)).not.toBeInTheDocument();
    expect(screen.queryByRole('button', {name: 'Preview Compose'})).not.toBeInTheDocument();
  });
  it('preserves submission failures and permits destination changes and repeated retries without remounting', async () => {
    mocks.request.mockResolvedValueOnce({page: 'self_service', data: {...data, status_message: 'Acquisition failed'}})
      .mockRejectedValueOnce(new Error('Worker unavailable'))
      .mockResolvedValueOnce({page: 'self_service', data: {...data, job_id: 'retry-success', ingest_service_id: ''}});
    render(<Page data={data} />);
    const selector = screen.getByLabelText(/Ingest completed scan into/);
    const form = screen.getByRole('button', {name: 'Start scan'}).closest('form')!;
    fireEvent.submit(form);
    await screen.findByText('Acquisition failed');
    expect(selector).toBeEnabled();
    fireEvent.change(selector, {target: {value: 'b'}});
    fireEvent.change(screen.getByLabelText(/Service Version/), {target: {value: '2'}});
    fireEvent.submit(form);
    await screen.findByRole('alert');
    expect(screen.getByRole('alert')).toHaveTextContent('Worker unavailable');
    expect(selector).toHaveValue('b');
    expect(screen.getByRole('button', {name: 'Start scan'})).toBeEnabled();
    fireEvent.submit(form);
    await waitFor(() => expect(screen.getByRole('button', {name: 'Start scan'})).toBeEnabled());
    expect(mocks.request).toHaveBeenCalledTimes(3);
    expect((mocks.request.mock.calls[1][1].body as FormData).get('ingest_service_id')).toBe('b');
  });
  it('retains multipart inputs and resets version when target changes', () => {
    render(<Page data={data} />);
    expect(screen.getByRole('button', { name: 'Start scan' }).closest('form')).toHaveAttribute('enctype', 'multipart/form-data');
    fireEvent.change(screen.getByLabelText(/Ingest completed scan into/), { target: { value: 'b' } });
    expect(screen.getByLabelText(/Service Version/)).toHaveValue('');
    expect(document.querySelector('#ingest-version-options option')).toHaveAttribute('value', '2');
    fireEvent.change(screen.getByLabelText(/Ingest completed scan into/), { target: { value: '' } });
    expect(screen.getByLabelText(/Service Version/)).toBeDisabled();
  });
  it('ignores an older submission resolving after a newer failure', async () => {
    let resolveOld!: (value: unknown) => void;
    mocks.request.mockImplementationOnce(() => new Promise(resolve => { resolveOld = resolve; }))
      .mockRejectedValueOnce(new Error('New attempt failed'));
    render(<Page data={data} />);
    const form = screen.getByRole('button', {name: 'Start scan'}).closest('form')!;
    fireEvent.submit(form);
    fireEvent.submit(form);
    await screen.findByText('New attempt failed');
    resolveOld({page: 'self_service', data: {...data, status_message: 'Stale failure'}});
    await waitFor(() => expect(screen.getByRole('button', {name: 'Start scan'})).toBeEnabled());
    expect(screen.queryByText('Stale failure')).not.toBeInTheDocument();
    expect(screen.getByText('New attempt failed')).toBeInTheDocument();
  });
  it.each(['complete', 'incomplete', 'error', 'cancelled'])('refreshes targets after %s without losing the job outcome', async status => {
    mocks.job = {status, phase: 'prepare_inputs'};
    mocks.request.mockResolvedValue({page: 'self_service', data: {...data,
      authenticated_services: [{service_key: 'c', name: 'Current'}]}});
    render(<Page data={{...data, job_id: `terminal-${status}`, ingest_service_id: ''}} />);
    await screen.findByRole('option', {name: 'Current (c)'});
    fireEvent.change(screen.getByLabelText(/Ingest completed scan into/), {target: {value: 'c'}});
    expect(screen.getByLabelText(/Ingest completed scan into/)).toHaveValue('c');
    expect(screen.getByRole('status')).toHaveTextContent(status === 'error' ? 'Error' : status[0].toUpperCase() + status.slice(1));
    expect(screen.getByRole('button', {name: 'Start scan'})).toBeEnabled();
  });
  it('exposes logs and artifacts on error but disables unavailable results', () => {
    mocks.job = { status: 'error', phase: 'prepare_inputs' };
    render(<Page data={{ ...data, job_id: 'error-test', ingest_service_id: '' }} />);
    expect(screen.getByRole('link', { name: 'View debug log' })).toHaveAttribute('href', '/api/public/jobs/error-test/logs');
    expect(screen.getByText('Detailed results')).toHaveAttribute('aria-disabled', 'true');
    expect(screen.queryByRole('button', { name: 'Cancel scan' })).not.toBeInTheDocument();
  });
  it('ingests once per job scope and allows an explicit retry after failure', async () => {
    mocks.job = { status: 'complete', phase: 'report_results' };
    mocks.request.mockImplementation((url: string) => url === '/scan'
      ? Promise.resolve({page: 'self_service', data})
      : mocks.request.mock.calls.filter(([path]) => path.includes('/ingest?')).length === 1
        ? Promise.reject(new Error('Unavailable')) : Promise.resolve({}));
    const view = render(<Page data={{ ...data, job_id: 'ingest-test' }} />);
    await screen.findByRole('button', { name: 'Retry ingestion' });
    view.rerender(<Page data={{ ...data, job_id: 'ingest-test' }} />);
    expect(mocks.request.mock.calls.filter(([path]) => path.includes('/ingest?'))).toHaveLength(1);
    fireEvent.click(screen.getByRole('button', { name: 'Retry ingestion' }));
    await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Ingested into selected service.'));
    expect(mocks.request.mock.calls.filter(([path]) => path.includes('/ingest?'))).toHaveLength(2);
  });
  it('defaults to safe automatic scope and submits an explicit full service choice', async () => {
    render(<Page data={data} />);
    const scope = screen.getByLabelText('Assessment scope');
    expect(scope).toHaveValue('auto');
    fireEvent.change(scope, {target: {value: 'service'}});
    fireEvent.submit(screen.getByRole('button', {name: 'Start scan'}).closest('form')!);
    await waitFor(() => expect(mocks.request).toHaveBeenCalled());
    expect((mocks.request.mock.calls[0][1].body as FormData).get('ingest_scope')).toBe('service');
    expect(screen.getByText(/only when these inputs cover the whole service/)).toBeInTheDocument();
  });
  it('attaches a completed temporary scan using the newly selected service, version, and scope without rescanning', async () => {
    mocks.job = {status: 'complete', phase: 'done'};
    render(<Page data={{...data, job_id: 'attach-after-completion', ingest_service_id: '', ingest_service_version: ''}} />);
    const attach = screen.getByRole('button', {name: 'Ingest completed scan'});
    expect(attach).toBeDisabled();
    fireEvent.change(screen.getByLabelText(/Ingest completed scan into/), {target: {value: 'b'}});
    expect(attach).toBeDisabled();
    fireEvent.change(screen.getByLabelText(/Service Version/), {target: {value: '2.1'}});
    fireEvent.change(screen.getByLabelText('Assessment scope'), {target: {value: 'service'}});
    expect(mocks.request.mock.calls.some(([url]) => url.includes('/ingest?'))).toBe(false);
    fireEvent.click(attach);
    await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Ingested into selected service.'));
    const mutations = mocks.request.mock.calls.filter(([, options]) => options?.method === 'POST');
    expect(mutations).toHaveLength(1);
    const url = new URL(mutations[0][0], 'https://portal.test');
    expect(url.pathname).toBe('/api/public/jobs/attach-after-completion/ingest');
    expect(Object.fromEntries(url.searchParams)).toEqual({service_id: 'b', service_version: '2.1', scan_scope: 'service'});
    expect(screen.getByRole('link', {name: /Open service B/})).toHaveAttribute('href', '/services/b');
    expect(screen.queryByRole('button', {name: 'Ingest completed scan'})).not.toBeInTheDocument();
  });
  it('shows a post-scan ingestion failure and retries the same destination even if the next-scan form changes', async () => {
    mocks.job = {status: 'incomplete', phase: 'done'};
    mocks.request.mockImplementation((url: string) => url === '/scan'
      ? Promise.resolve({page: 'self_service', data})
      : mocks.request.mock.calls.filter(([path]) => path.includes('/ingest?')).length === 1
        ? Promise.reject(new Error('Service unavailable')) : Promise.resolve({accepted: true}));
    render(<Page data={{...data, job_id: 'manual-ingest-retry', ingest_service_id: ''}} />);
    fireEvent.change(screen.getByLabelText(/Ingest completed scan into/), {target: {value: 'b'}});
    fireEvent.change(screen.getByLabelText(/Service Version/), {target: {value: '2'}});
    fireEvent.click(screen.getByRole('button', {name: 'Ingest completed scan'}));
    expect(await screen.findByRole('alert')).toHaveTextContent('Service unavailable');
    fireEvent.change(screen.getByLabelText(/Ingest completed scan into/), {target: {value: 'a'}});
    fireEvent.click(screen.getByRole('button', {name: 'Retry ingestion'}));
    await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Ingested into selected service.'));
    const requests = mocks.request.mock.calls.filter(([path]) => path.includes('/ingest?'));
    expect(requests).toHaveLength(2);
    expect(requests[0][0]).toBe(requests[1][0]);
    expect(screen.getByRole('link', {name: 'Open service B'})).toBeInTheDocument();
  });

});

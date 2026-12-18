import {render, screen} from '@testing-library/react';
import {expect, it} from 'vitest';
import {HelmAssessments} from './HelmAssessment';

it('opens incomplete chart coverage and identifies static evidence and missing SBOMs', () => {
  render(<HelmAssessments rows={[{
    chart: 'agent', status: 'static', coverage: 'partial',
    images: [{reference: 'internal.example/agent:1', source: 'values', path: 'values.yaml'}],
    diagnostics: [{reason: 'required_values', template: 'templates/agent.yaml', line: 14, value_paths: ['existingSecret']}],
    layers: [{source: 'values[1]', paths: ['agent.enabled'], flags: {'agent.enabled': false}}],
    unscanned_images: ['internal.example/agent:1'],
  }, {chart: 'other', status: 'exact', coverage: 'complete'}]}/>);
  expect(screen.getByText('agent').closest('details')).toHaveAttribute('open');
  expect(screen.getByText('other').closest('details')).not.toHaveAttribute('open');
  expect(screen.getByText(/Static analysis only/)).toBeVisible();
  expect(screen.getByText('templates/agent.yaml:14')).toBeVisible();
  expect(screen.getByText('existingSecret')).toBeVisible();
  expect(screen.getByText('agent.enabled=false')).toBeVisible();
  expect(screen.getByText(/Chart values/)).toBeVisible();
  expect(screen.getByText(/Missing SBOM evidence for internal.example\/agent:1/)).toBeVisible();
});

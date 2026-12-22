interface OverrideLayer {source: string; paths: string[]; flags?: Record<string, boolean>}

export interface ChartAssessment {
  chart: string;
  chart_instance_id?: string;
  chart_identity?: {name?: string; version?: string; digest?: string};
  status: string;
  coverage: string;
  warnings?: string[];
  synthetic_paths?: string[];
  private_operator_values?: boolean;
  diagnostics?: {reason?: string; message?: string; template?: string; line?: number; value_paths?: string[]}[];
  layers?: OverrideLayer[];
  overrides?: {layers?: OverrideLayer[]};
  images?: {reference: string; source: string; path: string}[];
  unscanned_images?: string[];
}

const methods: Record<string, string> = {
  exact: 'Rendered with selected values', assessment: 'Rendered with temporary values',
  static: 'Static analysis only', exact_render: 'Rendered manifest',
  assessment_render: 'Assessment manifest', template: 'Chart template',
  chart_annotation: 'Chart annotation', values: 'Chart values',
};
const describe = (value = '') => methods[value] || value.replaceAll('_', ' ');

export function HelmAssessments({rows}: {rows?: ChartAssessment[]}) {
  if (!rows?.length) return null;
  return <article className="overview-dashboard-card"><h3>Helm assessment coverage</h3>
    {rows.map((row, index) => <details key={row.chart_instance_id || index} open={row.coverage !== 'complete'}>
      <summary><strong>{row.chart_identity?.name || row.chart || 'Helm chart'} {row.chart_identity?.version}</strong> · {row.coverage} · {describe(row.status)}</summary>
      {row.chart_identity?.digest && <p>Chart content digest <code>{row.chart_identity.digest}</code></p>}
      {row.private_operator_values && <p>The scan used private assessment values.</p>}
      {Boolean(row.synthetic_paths?.length) && <p>Temporary values supplied for {row.synthetic_paths?.map((path, i) => <span key={path}>{i > 0 && ', '}<code>{path}</code></span>)}.</p>}
      {row.diagnostics?.map((d, i) => <p key={i}>
        {d.template && <><code>{d.template}{d.line && `:${d.line}`}</code> · </>}
        {d.message || describe(d.reason || 'Render error')}
        {Boolean(d.value_paths?.length) && <> · Check <code>{d.value_paths?.join(', ')}</code></>}</p>)}
{(row.layers || row.overrides?.layers)?.map((layer, i) => <p key={i}>Override layer {layer.source}{layer.paths.length > 0 && <> · <code>{layer.paths.map(path =>
        typeof layer.flags?.[path] === 'boolean' ? `${path}=${layer.flags[path]}` : path).join(', ')}</code></>}</p>)}
      {Boolean(row.warnings?.length) && <p>{row.warnings?.map(describe).join(' · ')}</p>}
      {row.coverage !== 'complete' && <p>Review the chart requirements and rescan with the intended values before approval.</p>}
      {Boolean(row.images?.length) && <ul>{row.images?.map((image, i) => <li key={i}><code>{image.reference}</code> · {describe(image.source)} · {image.path}</li>)}</ul>}
      {Boolean(row.unscanned_images?.length) && <p>Missing SBOM evidence for {row.unscanned_images?.join(', ')}.</p>}
    </details>)}
  </article>;
}

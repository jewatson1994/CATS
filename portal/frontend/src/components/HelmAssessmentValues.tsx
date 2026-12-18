export function HelmAssessmentValues({discovery = false, saved = false}: {discovery?: boolean; saved?: boolean}) {
  return <details className="helm-assessment-values">
    <summary>Custom Helm assessment values</summary>
    <p>These values apply to Helm security assessments. Files apply in the order selected, followed by pasted YAML. {saved ? 'CATS encrypts these inputs for future assessments of this chart.' : discovery ? 'Rerenders reuse these inputs while the Discovery source is retained.' : 'Values apply to all Helm charts in this scan.'}</p>
    <label>Values files<input type="file" name={discovery ? 'assessment_values_files' : 'values_files'} multiple accept=".yaml,.yml"/></label>
    <label>Values YAML<textarea name={discovery ? 'assessment_values' : 'values'} rows={4} autoComplete="off" spellCheck={false}/></label>
  </details>;
}

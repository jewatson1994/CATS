import {PageHeader} from '../components/ui';
import {AccountNav} from './account_shared';
export function Page({ data }: { data: any }) {
  return <div className="account-page"><PageHeader eyebrow="Account" title="Appearance" description="Choose the palette that gives you the clearest contrast and lowest visual strain. This does not affect permissions or service data."/><AccountNav selected="appearance"/><section className="panel padded appearance-panel">{data.saved && <div className="save-confirmation callout callout-success" role="status"><div className="callout-body">Saved successfully.</div></div>}{data.error && <p className="error" role="alert">{data.error}</p>}
    <form method="post" action="/account/appearance">
      <input type="hidden" name="csrf_token" value={data.csrf_token || ''} />
      <input type="hidden" name="next_path" value="/account/appearance" />
      <fieldset><legend>Visual accessibility themes</legend><p className="theme-note">These display options are intended to support different visual preferences. For additional accessibility, use your operating system or browser settings.</p><div className="theme-grid">{Object.entries(data.themes || {}).map(([key, label]) => <label className={`theme-option theme-preview-${key}`} key={key}><input type="radio" name="theme" value={key} defaultChecked={(data.current_user?.theme || 'cats') === key} /><span><strong>{String(label)}</strong></span></label>)}</div></fieldset><button>Save theme</button>
    </form>
  </section></div>;
}

import {useEffect, useId, useRef, useState} from 'react';

export function MachinePasswordDialog({username, password, dismiss}: {
  username: string; password: string; dismiss: () => void;
}) {
  const id = useId();
  const dialog = useRef<HTMLDialogElement>(null);
  const [notice, setNotice] = useState('');
  useEffect(() => {
    const node = dialog.current;
    if (node && !node.open) node.showModal();
    window.addEventListener('pagehide', dismiss);
    return () => window.removeEventListener('pagehide', dismiss);
  }, [dismiss]);
  async function copy() {
    try {
      await navigator.clipboard.writeText(password);
      setNotice('Password copied.');
    } catch {
      setNotice('Clipboard access is unavailable. Select the password and copy it manually.');
    }
  }
  return <dialog ref={dialog} className="review-dialog" aria-labelledby={id} aria-describedby={id + '-help'}
    onCancel={dismiss} onClose={dismiss}>
    <h3 id={id}>Machine account password</h3>
    <p id={id + '-help'}>Save this password now. It is shown only once. If you lose it, rotate the password to generate a new one.</p>
    <p>Registry username <strong>{username}</strong></p>
    <code style={{display: 'block', overflowWrap: 'anywhere', userSelect: 'all'}}>{password}</code>
    <p role="status">{notice}</p>
    <div className="dialog-actions">
      <button type="button" onClick={copy}>Copy password</button>
      <button type="button" className="secondary-button" onClick={dismiss}>Dismiss password</button>
    </div>
  </dialog>;
}

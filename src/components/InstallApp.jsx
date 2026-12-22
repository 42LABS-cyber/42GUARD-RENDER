import { useEffect, useState } from 'react';

export default function InstallApp() {
  const [installPrompt, setInstallPrompt] = useState(null);
  const [showIosHelp, setShowIosHelp] = useState(false);
  const [dismissed, setDismissed] = useState(false);

  useEffect(() => {
    const onPrompt = (event) => {
      event.preventDefault();
      setInstallPrompt(event);
    };
    const onInstalled = () => {
      setInstallPrompt(null);
      setShowIosHelp(false);
      setDismissed(true);
    };
    window.addEventListener('beforeinstallprompt', onPrompt);
    window.addEventListener('appinstalled', onInstalled);

    const isIos = /iphone|ipad|ipod/i.test(window.navigator.userAgent);
    const isStandalone = window.matchMedia('(display-mode: standalone)').matches || window.navigator.standalone;
    if (isIos && !isStandalone) setShowIosHelp(true);

    return () => {
      window.removeEventListener('beforeinstallprompt', onPrompt);
      window.removeEventListener('appinstalled', onInstalled);
    };
  }, []);

  async function install() {
    if (!installPrompt) return;
    await installPrompt.prompt();
    await installPrompt.userChoice;
    setInstallPrompt(null);
  }

  if (dismissed || (!installPrompt && !showIosHelp)) return null;

  return (
    <aside className="install-app-banner" role="region" aria-label="Install 42GUARD">
      <div className="install-app-copy">
        <strong>Install 42GUARD</strong>
        <span>{showIosHelp && !installPrompt ? 'Add 42GUARD to your Home Screen for an app-like experience.' : 'Add the 42GUARD app to your device for quick access.'}</span>
        {showIosHelp && !installPrompt && <small>Tap Share, then “Add to Home Screen”.</small>}
      </div>
      {installPrompt && <button type="button" className="install-app-button" onClick={install}>Install app</button>}
      <button type="button" className="install-app-close" aria-label="Dismiss install prompt" onClick={() => setDismissed(true)}>×</button>
    </aside>
  );
}

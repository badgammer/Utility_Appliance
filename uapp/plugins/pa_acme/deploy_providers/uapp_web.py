"""
Deploy target: THIS appliance's own web UI.

There is nothing to configure. Whatever certificate certbot just issued for the domain this target is attached
to is installed as the certificate the appliance serves its web UI with (uapp.core.webcert does the work:
validate, keep one previous copy, atomic replace, then a watched restart that rolls back on failure).

Typical use: a domain entry for the appliance's own hostname (for example uapp.corp.example.com) with
this target. The "This appliance" page creates exactly that in one step.
"""
import os

from uapp.core import webcert

from .base import BaseDeployProvider, DeployProviderError


class UappWebDeployProvider(BaseDeployProvider):
    def deploy_certificate(self, cert_name: str, cert_path: str, key_path: str,
                           target_entry: dict, domain_name: str = None) -> None:
        try:
            result = webcert.install(cert_path, key_path)
        except webcert.WebCertError as exc:
            raise DeployProviderError(str(exc)) from exc
        info = result["info"]
        if not result["changed"]:
            return                      # identical to what is already installed: nothing to do, no restart
        if not result["watcher_active"]:
            # The certificate IS installed; it just will not be loaded until the UI restarts. Not a failure of
            # the deployment, but the operator needs to know why the browser still shows the old certificate.
            raise DeployProviderError(
                f"The certificate for {info['subject_cn'] or domain_name} was installed, but the restart watcher "
                f"({webcert.WATCHER_UNIT}) is not active, so the web UI will keep serving the old certificate "
                "until it is restarted. Run 'sudo bash ./install.sh' (installs the watcher) or "
                "'sudo systemctl restart uapp-web'.")

    def test_connection(self) -> str:
        d = webcert.tls_dir()
        if not os.path.isdir(d):
            raise DeployProviderError(f"{d} does not exist.")
        if not os.access(d, os.W_OK):
            raise DeployProviderError(f"This service account cannot write to {d}.")
        try:
            info = webcert.read_info()
        except webcert.WebCertError as exc:
            raise DeployProviderError(str(exc)) from exc
        if info is None:
            current = "no certificate is installed yet"
        else:
            kind = "self-signed" if info["self_signed"] else f"issued by {info['issuer_name']}"
            current = f"currently {info['subject_cn'] or info['subject']} ({kind}), {info['days_left']:.0f} days left"
        if not webcert.restart_watcher_active():
            raise DeployProviderError(
                f"{webcert.tls_dir()} is writable ({current}), but the restart watcher {webcert.WATCHER_UNIT} is not "
                "active: a new certificate would not be loaded. Run 'sudo bash ./install.sh'.")
        return f"The web certificate directory is writable and the restart watcher is active; {current}."

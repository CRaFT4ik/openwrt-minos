"""KERNEL IMAGE FEED KEY [CURL_REPO] [--lease], commission in real LuCI.

Run in Debian WSL with Windows node.exe and cached Playwright + Chromium.
NODE_PATH and CHROMIUM_PATH in the Windows environment override the lab cache.
Append --lease to apply a static lease in LuCI, restart Minos and cold boot again.
"""
import secrets
import subprocess
import sys

from arm_guest import until
from luci_proxy import luci_proxy
from test_runtime_doh import ORIGINAL_DHCP, PROXY_CYCLE, main


BROWSER = r"""
const path = require('node:path');
const base = process.env.LOCALAPPDATA;
const {chromium} = require(process.env.NODE_PATH ? 'playwright-core' :
    path.join(base, 'npm-cache/_npx/e41f203b7505f1fb/node_modules/playwright-core'));
const executablePath = process.env.CHROMIUM_PATH || path.join(base,
    'ms-playwright/chromium_headless_shell-1223/chrome-headless-shell-win64/chrome-headless-shell.exe');
const origin = process.argv[1];
const lease = process.argv[2] === 'lease';
if (!/^https:\/\/127\.0\.0\.1:\d+$/.test(origin)) throw Error('expected loopback');
const sensitive = /(?:sysauth|cookie|password|authorization|session|token)\s*["']?\s*[:=]|[a-f0-9]{32,}/i;
const clean = (text, max) => text.split('\n').map(line => sensitive.test(line) ? '[redacted]' : line)
    .join('\n').slice(0, max);
const location = raw => {
    const url = new URL(raw);
    return clean(url.origin + url.pathname, 240);
};
(async () => {
    const browser = await chromium.launch({executablePath, args: [
        '--disable-background-networking', '--no-proxy-server',
        '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1'
    ]});
    let page;
    const errors = [];
    function record(text) {
        if (errors.length < 12) errors.push(clean(text, 300));
    }
    try {
        page = await browser.newPage({ignoreHTTPSErrors:true, serviceWorkers:'block'});
        page.on('pageerror', err => record('JS ' + err.message));
        page.on('console', msg => { if (msg.type() === 'error') record(msg.text()); });
        page.on('response', r => { if (r.status() >= 400) record(r.status() + ' ' + location(r.url())); });
        page.on('requestfailed', r => record(r.failure()?.errorText + ' ' + location(r.url())));
        await page.route('**/*', route => new URL(route.request().url()).origin === origin
            ? route.continue() : route.abort());
        page.setDefaultTimeout(45000);
        const panel = page.locator('#minos-setup');
        const button = name => panel.getByRole('button',{name, exact:true});
        // The Windows loopback forwarder can appear just after the WSL listener.
        // Only retry a refused TCP connection on the first read.
        for (let attempt=0;;attempt++) {
            try {
                const path = lease ? 'network/dhcp' : 'services/minos';
                await page.goto(origin+'/cgi-bin/luci/admin/'+path, {waitUntil:'domcontentloaded'});
                break;
            } catch (error) {
                if (attempt === 5 || !error.message.includes('ERR_CONNECTION_REFUSED')) throw error;
                await new Promise(resolve => setTimeout(resolve, 300));
            }
        }
        // Bootstrap initially renders a hidden form and moves it into a modal
        // after ui.instantiateView('bootstrap.sysauth') resolves.
        const login = page.locator('input[name="luci_password"]:visible');
        await login.or(page.locator(lease ? '#cbi-dhcp:visible' : '#minos-setup:visible')).first().waitFor();
        if (await login.isVisible()) {
            await page.locator('input[name="luci_username"]').fill('root');
            await login.fill('');
            await login.press('Enter');
        }
        if (lease) {
            await page.locator('.cbi-tabmenu > [data-tab="__leases__"] > a').click();
            const hosts = page.locator('#cbi-dhcp-host');
            await hosts.locator('button.cbi-button-add').click();
            const dialog = page.getByRole('dialog');
            await dialog.locator('input[id$=".name"]').fill('minos-lab-lease');
            const ip = dialog.locator('.cbi-dropdown[id$=".ip"]');
            await ip.click();
            const custom = ip.locator('input.create-item-input');
            await custom.fill('192.168.1.177');
            await custom.press('Enter');
            await dialog.locator('button.cbi-button-positive').click();
            await dialog.waitFor({state:'hidden'});
            await hosts.getByText('minos-lab-lease').first().waitFor();
            await Promise.all([
                page.waitForEvent('load'),
                page.locator('.cbi-page-actions .cbi-button-apply').click()
            ]);
            await hosts.getByText('minos-lab-lease').first().waitFor();
            await hosts.getByText('192.168.1.177').first().waitFor();
            console.log('SAMPLE HTTPS LuCI DHCP static lease persisted after Save and Apply');
            return;
        }
        await button('Проверить систему').click();
        await panel.getByLabel('DNS при запуске').selectOption('local_doh');
        await panel.getByLabel('Порты https-dns-proxy').fill('5053, 5054, 5055');
        await panel.getByLabel('HTTPS-адрес проверки').fill('https://209.0.0.4:9443/health');
        await panel.getByLabel(/Исключительное управление/).check();
        await button('Проверить план').click();
        await panel.getByText('127.0.0.1:5053, 127.0.0.1:5054, 127.0.0.1:5055').waitFor();
        await button('Подтвердить запуск после перезагрузки').click();
        await panel.getByText(/План сохранён/).waitFor();
        console.log('SAMPLE HTTPS LuCI accepted owner plan with three DNS proxies');
    } catch (error) {
        if (page && !page.isClosed()) {
            const title = await page.title().catch(() => '');
            const body = await page.locator('body').innerText({timeout:2000}).catch(() => '');
            console.error('SAMPLE LuCI failure', JSON.stringify({
                url:location(page.url()), title:clean(title, 200), body:clean(body, 2000), errors
            }));
            const file = path.join(require('node:os').tmpdir(), 'minos-luci-' + process.pid + '.png');
            const mask = page.locator(sensitive.test(body) ? 'body' : 'input,textarea,[contenteditable]');
            await page.screenshot({path:file, mask:[mask], timeout:5000})
                .then(() => console.error('SAMPLE LuCI screenshot', file))
                .catch(() => console.error('SAMPLE LuCI screenshot unavailable'));
        }
        throw error;
    } finally { await browser.close(); }
})().catch(err => { console.error(clean(err.message, 500)); process.exitCode = 1; });
"""


def browser(lan, action):
    with luci_proxy(lan) as origin:
        if subprocess.run(["node.exe", "-e", BROWSER, origin, action], timeout=180).returncode:
            raise RuntimeError("guest LuCI action failed", action)


def commission(lan, proc):
    browser(lan, "setup")
    # Validate the staged disk, then let arm_guest interrupt this boot.
    marker = secrets.token_hex(16)
    command = ("test -s /etc/minos/first-install && test ! -e /etc/minos/runtime.json "
               "&& /etc/init.d/minos-rescue enabled && sync && echo " + marker + "\n")
    proc.stdin.write(command.encode())
    proc.stdin.flush()
    until(proc, b"\n" + marker.encode(), 25)


class Lease:
    @staticmethod
    def scripts(check):
        identity = r"""
controller() {
 pid=$(pidof minosd) || return 1
 case "$pid" in ''|*[!0-9]*) return 1 ;; esac
 test "$(readlink /proc/$pid/exe)" = /usr/sbin/minosd || return 1
 awk -v pid="$pid" '$1 == pid && $4 == 1 && $22 > 0 {print $1, $22; ok=1} END {exit !ok}' "/proc/$pid/stat"
}
"""
        first = 'set -e\n' + identity + check + r"""
controller >/tmp/lease-owner
cat /proc/sys/kernel/random/boot_id >/root/lease-boot
sha256sum /etc/minos/runtime.json >/root/lease-original
"""
        lease = r"""
test -z "$(uci changes dhcp)"
test "$(uci get 'dhcp.@host[-1].name')" = minos-lab-lease
test "$(uci get 'dhcp.@host[-1].ip')" = 192.168.1.177
sha256sum -c /root/lease-original
"""
        if check.count(ORIGINAL_DHCP) != 1 or check.count(PROXY_CYCLE) != 1:
            raise ValueError("missing first-activation DHCP or proxy lifecycle check")
        # The proxy cycle already ran before the lease edit. Isolate Minos
        # restart and cold recovery from any further DNS service changes.
        verify = check.replace(PROXY_CYCLE, '').replace(
            ORIGINAL_DHCP, lease + 'sha256sum -c /root/lease-saved\n')
        restart = 'set -e\n' + identity + lease + r"""
before=$(cat /tmp/lease-owner)
test "$before" = "$(controller)"
sha256sum /etc/config/dhcp >/root/lease-saved
/etc/init.d/minos restart
""" + verify.replace('if ubus call minos status', 'if now=$(controller) && test "$now" != "$before" && ubus call minos status') + r"""
after=$(controller)
test "$now" = "$after"
test "$before" != "$after"
echo "SAMPLE DHCP lease survived controller restart $before -> $after"
sync
"""
        cold = r"""set -e
previous=$(cat /root/lease-boot)
current=$(cat /proc/sys/kernel/random/boot_id)
test -n "$previous"
test -n "$current"
test "$previous" != "$current"
echo "SAMPLE distinct boot after static lease"
""" + verify
        return first, restart, cold

    @staticmethod
    def apply(lan, proc):
        browser(lan, "lease")
        marker = secrets.token_hex(16)
        command = f"sh /tmp/lease-restart && echo LEASE_OK || echo LEASE_FAILED\necho {marker}\n"
        proc.stdin.write(command.encode())
        proc.stdin.flush()
        lines = until(proc, b"\n" + marker.encode(), 540)
        for line in lines:
            if line.startswith(b"SAMPLE "):
                print(line.decode("ascii", "replace"), flush=True)
        if lines.count(b"LEASE_OK") != 1 or b"LEASE_FAILED" in lines:
            raise RuntimeError("lease restart failed", lines[-15:])


if __name__ == "__main__":
    lease = sys.argv[-1] == "--lease"
    main(*(sys.argv[1:-1] if lease else sys.argv[1:]), browser_action=commission,
         lease_action=Lease if lease else None)

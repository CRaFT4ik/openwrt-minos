"""KERNEL IMAGE FEED KEY [CURL_REPO], like test_runtime_doh but commission in real LuCI.

Run in Debian WSL with Windows node.exe and cached Playwright + Chromium.
NODE_PATH and CHROMIUM_PATH in the Windows environment override the lab cache.
"""
import secrets
import subprocess
import sys

from arm_guest import until
from luci_proxy import luci_proxy
from test_runtime_doh import main


BROWSER = r"""
const path = require('node:path');
const base = process.env.LOCALAPPDATA;
const {chromium} = require(process.env.NODE_PATH ? 'playwright-core' :
    path.join(base, 'npm-cache/_npx/e41f203b7505f1fb/node_modules/playwright-core'));
const executablePath = process.env.CHROMIUM_PATH || path.join(base,
    'ms-playwright/chromium_headless_shell-1223/chrome-headless-shell-win64/chrome-headless-shell.exe');
const origin = process.argv[1];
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
                await page.goto(origin+'/cgi-bin/luci/admin/services/minos', {waitUntil:'domcontentloaded'});
                break;
            } catch (error) {
                if (attempt === 5 || !error.message.includes('ERR_CONNECTION_REFUSED')) throw error;
                await new Promise(resolve => setTimeout(resolve, 300));
            }
        }
        // Bootstrap initially renders a hidden form and moves it into a modal
        // after ui.instantiateView('bootstrap.sysauth') resolves.
        const login = page.locator('input[name="luci_password"]:visible');
        await login.or(page.locator('#minos-setup:visible')).first().waitFor();
        if (await login.isVisible()) {
            await page.locator('input[name="luci_username"]').fill('root');
            await login.fill('');
            await login.press('Enter');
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


def commission(lan, proc):
    with luci_proxy(lan) as origin:
        if subprocess.run(["node.exe", "-e", BROWSER, origin], timeout=180).returncode:
            raise RuntimeError("guest LuCI setup failed")
    # Validate the staged disk, then let arm_guest interrupt this boot.
    marker = secrets.token_hex(16)
    command = ("test -s /etc/minos/first-install && test ! -e /etc/minos/runtime.json "
               "&& /etc/init.d/minos-rescue enabled && sync && echo " + marker + "\n")
    proc.stdin.write(command.encode())
    proc.stdin.flush()
    until(proc, b"\n" + marker.encode(), 25)


if __name__ == "__main__":
    main(*sys.argv[1:], browser_action=commission)

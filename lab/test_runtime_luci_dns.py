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
(async () => {
    const browser = await chromium.launch({executablePath, args: [
        '--disable-background-networking', '--no-proxy-server',
        '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1'
    ]});
    try {
        const page = await browser.newPage({ignoreHTTPSErrors:true, serviceWorkers:'block'});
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
        const login = page.locator('input[name="luci_password"]');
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
    } finally { await browser.close(); }
})().catch(err => { console.error(err.message); process.exitCode = 1; });
"""


def commission(lan, proc):
    with luci_proxy(lan) as origin:
        subprocess.run(["node.exe", "-e", BROWSER, origin], check=True, timeout=160)
    # Validate the staged disk, then let arm_guest interrupt this boot.
    marker = secrets.token_hex(16)
    command = ("test -s /etc/minos/first-install && test ! -e /etc/minos/runtime.json "
               "&& /etc/init.d/minos-rescue enabled && sync && echo " + marker + "\n")
    proc.stdin.write(command.encode())
    proc.stdin.flush()
    until(proc, b"\n" + marker.encode(), 25)


if __name__ == "__main__":
    main(*sys.argv[1:], browser_action=commission)

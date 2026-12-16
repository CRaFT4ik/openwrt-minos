// node --test lab/ui/overview.test.cjs with playwright-core and MINOS_LUCI_CSS
// containing luci.js and bootstrap-{light,dark}-{cascade,mobile}.css.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright-core');
const app = 'luci-app-minos/htdocs/luci-static/resources/minos';
const asset = file => path.join(process.env.MINOS_LUCI_CSS, file);
const screens = '.superpowers/sdd/2026-12-16-minos-ui/screens';
const revision = '9007199254740992';
const edit_id = 'abcd'.repeat(8);
let browser;
before(async () => {
	browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
	fs.mkdirSync(screens, { recursive: true });
});
after(() => browser?.close());

async function open(t, theme = 'light', width = 1120, canEdit = true) {
	const page = await browser.newPage({ viewport: { width, height: 760 }, locale: 'ru' });
	t.after(() => page.close());
	page.setDefaultTimeout(1800);
	await page.route('**/*', route => route.abort());
	await page.setContent(`<!doctype html><html lang="ru" data-darkmode="${theme === 'dark'}">
		<body><div id="maincontent" class="container"><div id="view"></div></div></body></html>`);
	for (const sheet of width < 768 ? ['cascade', 'mobile'] : ['cascade'])
		await page.addStyleTag({ path: asset(`bootstrap-${theme}-${sheet}.css`) });
	await page.addStyleTag({ path: app + '/overview.css' });
	await page.addScriptTag({ path: asset('luci.js') });
	await page.evaluate(async ({ code, revision, edit_id, canEdit }) => {
		window._ = s => s;
		String.prototype.format = function(...a) { return this.replace(/%[sd]/g, () => a.shift()); };
		window.L = Object.create(LuCI.prototype);
		window.E = (...a) => L.dom.create(...a);
		L.Request.get = async url => ({ ok: true, url, text: () => code });
		window.overview = await L.require('minos.overview');
		window.calls = [];
		window.options = {
			canEdit,
			review(request) {
				calls.push(request);
				return { version: 1, base_revision: revision, edit_id, changes: request.patch,
					warnings: request.patch.kill_switch === false ? ['disarm_kill_switch'] : [] };
			},
			prepare(request) { calls.push(request); throw 'unavailable'; },
			cancel() { calls.push('cancel'); }
		};
		window.snapshot = { revision, policy: { client_vpn: true, router_vpn: false, kill_switch: true },
			runtime: { kill_switch: 'error', client_vpn: 'blocked', router_vpn: 'direct' } };
		window.mount = options => {
			window.panel = overview.create(options);
			document.getElementById('view').replaceChildren(panel.node);
			panel.update(snapshot);
		};
		mount(options);
	}, { code: fs.readFileSync(app + '/overview.js', 'utf8'), revision, edit_id, canEdit });
	return page;
}

const box = (p, name) => p.getByRole('checkbox', { name, exact: true });
const button = (p, name) => p.getByRole('button', { name });
async function capture(p, name) {
	assert.ok(await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
	await p.screenshot({ path: screens + '/' + name + '.png', fullPage: true });
}

for (const [theme, width] of [['light', 1120], ['dark', 1120], ['dark', 320], ['light', 375]]) {
	test(`keyboard disarm requires review and explicit acknowledgement, ${theme} ${width}`, async t => {
		const p = await open(t, theme, width);
		assert.equal(await p.getByRole('checkbox').count(), 3);
		const kill = box(p, 'Kill Switch');
		assert.ok(await kill.isChecked());
		assert.match(await p.locator('#view').innerText(), /не установлена/i);
		await capture(p, theme + width);
		await kill.press('Space');
		await p.evaluate(() => panel.update({ ...snapshot, runtime: {} }));
		assert.equal(await kill.isChecked(), false);
		assert.ok(await kill.evaluate(el => document.activeElement === el));
		assert.ok(await box(p, 'VPN для клиентов').isChecked());
		assert.equal(await box(p, 'VPN для роутера').isChecked(), false);
		await button(p, /Проверить/).press('Enter');
		assert.ok(await button(p, /Подтвердить/).isDisabled());
		await capture(p, theme + width + '-review');
		await p.getByRole('checkbox', { name: /риск/ }).press('Space');
		await button(p, /Подтвердить/).press('Enter');
		assert.deepEqual(await p.evaluate(() => calls), [
			{ version: 1, base_revision: revision, patch: { kill_switch: false } },
			{ version: 1, base_revision: revision, edit_id, acknowledge_disarm: true }
		]);
		assert.match(await p.locator('#view').innerText(), /недоступ/i);
		assert.equal(await kill.isChecked(), false);
	});
}

test('poll failure hides live facts, conflict sticks until cancellation, stale poll cannot rewind', async t => {
	const p = await open(t);
	await box(p, 'VPN для клиентов').click();
	await p.evaluate(() => panel.update(null));
	assert.equal(await box(p, 'VPN для клиентов').isChecked(), false);
	assert.doesNotMatch(await p.locator('#view').innerText(), /не установлена/i);
	assert.ok(await button(p, /Проверить/).isDisabled());
	await p.evaluate(() => {
		panel.update({ ...snapshot, revision: '9007199254740993', policy: { ...snapshot.policy, router_vpn: true } });
		panel.update(snapshot);
	});
	assert.match(await p.locator('#view').innerText(), /конфликт/i);
	assert.equal(await box(p, 'VPN для роутера').isChecked(), false);
	await button(p, /Отменить/).click();
	assert.ok(await box(p, 'VPN для роутера').isChecked());
	assert.ok(await box(p, 'VPN для клиентов').isChecked());
});

test('rejects missing permissions, non-functions and hostile labels', async t => {
	const p = await open(t, 'dark', 375, false);
	assert.ok(await box(p, 'Kill Switch').isDisabled());
	await p.evaluate(() => {
		for (const b of document.querySelectorAll('#view button'))
			b.dispatchEvent(new Event('click'));
	});
	assert.deepEqual(await p.evaluate(() => calls), []);
	await p.evaluate(() => {
		mount({ ...options, canEdit: true, review: 'command' });
		panel.update({ ...snapshot, runtime: { kill_switch: '<img src=x onerror=alert()>' } });
	});
	assert.ok(await box(p, 'Kill Switch').isDisabled());
	assert.equal(await p.locator('#view img').count(), 0);
});

test('ordinary review sends both switches, cancel consumes review, no disarm flag', async t => {
	const p = await open(t);
	await box(p, 'VPN для роутера').click();
	await button(p, /Проверить/).click();
	await button(p, /Отменить/).click();
	await box(p, 'VPN для клиентов').click();
	await box(p, 'VPN для роутера').click();
	await button(p, /Проверить/).click();
	await button(p, /Подтвердить/).click();
	assert.deepEqual(await p.evaluate(() => calls.slice(1)), ['cancel',
		{ version: 1, base_revision: revision, patch: { router_vpn: true, client_vpn: false } },
		{ version: 1, base_revision: revision, edit_id }
	]);
});

test('a late review cannot restore consent after interrupted polling', async t => {
	const p = await open(t);
	await p.evaluate(() => mount({ ...options, review: request => new Promise(resolve => {
		window.finish = () => resolve(options.review(request));
	}) }));
	await box(p, 'Kill Switch').click();
	await button(p, /Проверить/).click();
	await p.evaluate(() => {
		panel.update(null);
		panel.update(snapshot);
		finish();
	});
	assert.equal(await p.getByRole('checkbox').count(), 3);
	assert.ok(await button(p, /Проверить/).isEnabled());
});

test('server conflict requires a newer snapshot before editing again', async t => {
	const p = await open(t);
	await p.evaluate(() => mount({ ...options, review() { throw 'conflict'; } }));
	await box(p, 'VPN для клиентов').click();
	await button(p, /Проверить/).click();
	await p.evaluate(() => panel.update(snapshot));
	assert.ok(await button(p, /Отменить/).isDisabled());
	await p.evaluate(() => panel.update({ ...snapshot, revision: '9007199254740993' }));
	await button(p, /Отменить/).click();
	assert.ok(await box(p, 'VPN для клиентов').isChecked());
});

test('missing disarm warning never yields a confirmable draft', async t => {
	const p = await open(t);
	await p.evaluate(() => mount({ ...options, review: req => ({ ...options.review(req), warnings: [] }) }));
	await box(p, 'Kill Switch').click();
	await button(p, /Проверить/).click();
	assert.equal(await button(p, /Подтвердить/).count(), 0);
	assert.match(await p.locator('#view').innerText(), /ошибка проверки/i);
});

for (const early of [false, true]) {
	test('confirmed revision requires matching snapshot, early poll = ' + early, async t => {
		const p = await open(t);
		await p.evaluate(early => {
			window.next = { ...snapshot, revision: '9007199254740993', policy: { ...snapshot.policy, router_vpn: true } };
			mount({ ...options, prepare() {
				if (early) panel.update(next);
				return { revision: next.revision };
			} });
		}, early);
		await box(p, 'VPN для роутера').click();
		await button(p, /Проверить/).click();
		await button(p, /Подтвердить/).click();
		if (!early) {
			await p.evaluate(() => panel.update(snapshot));
			assert.ok(await button(p, /Проверить/).isDisabled());
			assert.ok(await box(p, 'Kill Switch').isDisabled());
			await p.evaluate(() => panel.update(next));
		}
		assert.ok(await box(p, 'Kill Switch').isEnabled());
		assert.ok(await box(p, 'VPN для роутера').isChecked());
		assert.ok(await button(p, /Отменить/).isDisabled());
		assert.doesNotMatch(await p.locator('#view').innerText(), /конфликт/i);
	});
}

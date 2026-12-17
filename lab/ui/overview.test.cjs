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
	const page = await browser.newPage({ viewport: { width, height: 760 }, locale: 'ru', hasTouch: true });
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
		assert.match(await p.locator('.minos-risk').innerText(), /без VPN.*после перезагрузки/i);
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

for (const stage of ['review', 'prepare']) {
	test(`${stage} conflict hides stale facts until a newer snapshot arrives`, async t => {
		const p = await open(t);
		await p.evaluate(stage => {
			snapshot.runtime.kill_switch = 'active';
			mount({ ...options, [stage]() { throw 'conflict'; } });
		}, stage);
		const view = p.locator('#view');
		const router = box(p, 'VPN для роутера');
		const cancel = button(p, /Отменить/);
		assert.match(await view.innerText(), /Защита действует/);
		await router.click();
		await button(p, /Проверить/).click();
		if (stage === 'prepare')
			await button(p, /Подтвердить/).click();

		for (let poll = 0; poll <= 2; poll++) {
			if (poll) await p.evaluate(() => panel.update(snapshot));
			assert.match(await view.innerText(), /Конфликт версий. Ожидаем/);
			assert.equal(await p.getByText('Сейчас · Нет данных', { exact: true }).count(), 3);
			assert.ok(await cancel.isDisabled());
		}
		await p.evaluate(() => panel.update({ ...snapshot, revision: '9007199254740993',
			policy: { ...snapshot.policy, kill_switch: false }, runtime: { kill_switch: 'off' } }));
		assert.match(await view.innerText(), /Защита отключена/);
		assert.match(await view.innerText(), /Конфликт версий. Отмените/);
		assert.ok(await router.isChecked());
		await cancel.click();
		assert.equal(await router.isChecked(), false);
		assert.equal(await box(p, 'Kill Switch').isChecked(), false);
		assert.doesNotMatch(await view.innerText(), /Конфликт версий/);
	});
}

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
			window.next = { revision: '9007199254740993', policy: { ...snapshot.policy, router_vpn: true },
				runtime: { kill_switch: 'active' } };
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
		assert.match(await p.locator('#view').innerText(), /Защита действует/);
	});
}

for (const gesture of ['held Enter', 'double click', 'double tap']) {
	test(gesture + ' cannot confirm an ordinary edit', async t => {
		const p = await open(t, 'dark', gesture === 'double tap' ? 320 : 1120);
		await box(p, 'VPN для клиентов').click();
		const check = button(p, /Проверить/);
		await check.focus();
		if (gesture === 'held Enter') {
			await p.keyboard.down('Enter');
			await p.keyboard.down('Enter');
			await p.keyboard.up('Enter');
		}
		else if (gesture === 'double click')
			await check.dblclick({ delay: 80 });
		else {
			const { x, y, width, height } = await check.boundingBox();
			for (let i = 0; i < 2; i++)
				await p.touchscreen.tap(x + width / 2, y + height / 2);
		}
		assert.equal(await p.evaluate(() => calls.length), 1);
		if (gesture === 'held Enter')
			await p.keyboard.press('Enter');
		else
			await button(p, /Подтвердить/).press('Enter');
		assert.equal(await p.evaluate(() => calls.length), 2);
	});
}

test('old protection must not show during preparation or while waiting for a confirmed snapshot', async t => {
	const p = await open(t);
	await p.evaluate(() => {
		snapshot.runtime.kill_switch = 'active';
		mount({ ...options, prepare: () => new Promise(resolve => {
			window.finish = () => resolve({ revision: '9007199254740993' });
		}) });
	});
	const view = p.locator('#view');
	assert.match(await view.innerText(), /Защита действует/);
	await box(p, 'Kill Switch').click();
	await button(p, /Проверить/).click();
	await p.getByRole('checkbox', { name: /риск/ }).check();
	await button(p, /Подтвердить/).click();
	assert.doesNotMatch(await view.innerText(), /Защита действует/);
	await p.evaluate(() => finish());
	assert.doesNotMatch(await view.innerText(), /Защита действует/);
	await p.evaluate(() => panel.update(snapshot));
	assert.doesNotMatch(await view.innerText(), /Защита действует/);
	await p.evaluate(() => panel.update({
		revision: '9007199254740993', policy: { ...snapshot.policy, kill_switch: false },
		runtime: { kill_switch: 'off' }
	}));
	assert.match(await view.innerText(), /Защита отключена/);
});

test('ambiguous preparation failure discards cached facts until a fresh poll', async t => {
	const p = await open(t);
	await p.evaluate(() => {
		snapshot.runtime.kill_switch = 'active';
		panel.update(snapshot);
	});
	await box(p, 'VPN для роутера').click();
	await button(p, /Проверить/).click();
	await button(p, /Подтвердить/).click();
	assert.doesNotMatch(await p.locator('#view').innerText(), /Защита действует/);
	assert.ok(await box(p, 'VPN для роутера').isChecked());
	await p.evaluate(() => panel.update(snapshot));
	assert.match(await p.locator('#view').innerText(), /Защита действует/);
});

for (const [theme, width, edit] of [['light', 1120, true], ['dark', 320, false]]) {
	test('scenario guide without actions at ' + width, async t => {
		const p = await open(t, theme, width, edit);
		const router = box(p, 'VPN для роутера');
		if (edit) await router.press('Space');
		const guide = p.locator('#minos-overview details');
		const summary = guide.locator('summary');
		assert.equal(await summary.count(), 1);
		assert.match(await summary.innerText(), /Когда применять/);
		assert.equal(await guide.evaluate(el => el.open), false);
		await summary.press('Enter');
		await p.evaluate(() => panel.update({ ...snapshot, runtime: {} }));
		assert.equal(await guide.evaluate(el => el.open && document.activeElement === el.firstElementChild), true);
		const text = await guide.innerText();
		assert.match(text, /При включении Kill Switch.*Защита действует.*при отключении.*Защита отключена/);
		assert.match(text, /Защита не установлена.*прямой выход.*Приостановите.*журнал/);
		for (const expected of [/VPN для клиентов/, /Kill Switch/, /VPN для роутера/, /SSH/, /Сейчас/, /Нет данных/, /Проверить изменения/, /Подтвердить/, /LuCI/, /подписк/])
			assert.match(text, expected);
		assert.doesNotMatch(text, /fw4 |\/etc\/|sysupgrade|service restart/);
		await capture(p, 'guide-' + width);
		await summary.press('Space');
		assert.equal(await guide.evaluate(el => el.open), false);
		assert.equal(await router.isChecked(), edit);
		assert.equal(await router.isDisabled(), !edit);
		assert.deepEqual(await p.evaluate(() => calls), []);
	});
}

test('submit timeout waits for observed policy without suggesting daemon failure or sending again', async t => {
	const p = await open(t, 'dark', 320);
	await p.evaluate(() => mount({ ...options, prepare(request) { calls.push(request); throw 'uncertain'; } }));
	await box(p, 'VPN для роутера').click();
	await button(p, /Проверить/).click();
	await button(p, /Подтвердить/).click();
	const area = p.locator('#minos-overview');
	for (const reason of ['busy', null, 'unavailable']) {
		await p.evaluate(r => panel.update(null, r), reason);
		const text = await area.innerText();
		assert.match(text, /Сверяем настройки/);
		assert.match(text, /Не отправляйте изменение повторно/);
		assert.doesNotMatch(text, /Нет связи со службой|Черновик|Защита действует/);
		assert.ok(await box(p, 'VPN для роутера').isDisabled());
	}
	await p.evaluate(() => {
		const now = performance.now();
		performance.now = () => now + 120000;
		panel.update(null, 'unavailable');
	});
	assert.match(await area.innerText(), /Нет связи со службой/);
	assert.doesNotMatch(await area.innerText(), /Сверяем настройки/);
	assert.match(await area.innerText(), /Не отправляйте изменение повторно/);
	await p.evaluate(() => panel.update({ ...snapshot, revision: '9007199254740993',
		policy: { ...snapshot.policy, router_vpn: true }, runtime: null, blocker: 'no_observation' }));
	assert.doesNotMatch(await area.innerText(), /Сверяем настройки|Не отправляйте|Защита действует/);
	assert.ok(await box(p, 'VPN для роутера').isChecked());
	assert.equal(await p.evaluate(() => calls.filter(c => c.edit_id).length), 1);
});

test('fresh status ends the timeout hint even when a later outage interrupts reconciliation', async t => {
	const p = await open(t);
	await p.evaluate(() => mount({ ...options, prepare() { throw 'uncertain'; } }));
	await box(p, 'VPN для роутера').click();
	await button(p, /Проверить/).click();
	await button(p, /Подтвердить/).click();
	const area = p.locator('#minos-overview');
	assert.match(await area.innerText(), /Сверяем настройки/);
	await p.evaluate(() => {
		panel.update(snapshot);
		panel.update(null, 'unavailable');
	});
	assert.match(await area.innerText(), /Нет связи со службой/);
	assert.doesNotMatch(await area.innerText(), /Сверяем настройки/);
	assert.match(await area.innerText(), /Не отправляйте изменение повторно/);
});

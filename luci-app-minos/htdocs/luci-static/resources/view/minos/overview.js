'use strict';
'require view';
'require poll';
'require rpc';
'require minos.overview as overview';
'require minos.access as accessPanel';

const access = rpc.declare({
	object: 'session', method: 'access', params: ['scope', 'object', 'function'], reject: true
});
const status = rpc.declare({ object: 'minos', method: 'status', reject: true });
const events = rpc.declare({ object: 'minos', method: 'events', reject: true });
const catalog = rpc.declare({ object:'minos', method:'catalog', params:['payload'], reject:true });
const review = rpc.declare({ object: 'minos', method: 'review', params: ['tab', 'payload'], reject: true });
const submit = rpc.declare({ object: 'minos', method: 'submit', params: ['tab', 'payload'], reject: true });
const cancel = rpc.declare({ object: 'minos', method: 'cancel', params: ['tab', 'payload'], reject: true });

async function verifyPermissions() {
	let rights;
	try {
		rights = await Promise.all(['review', 'cancel', 'submit'].map(method =>
			bounded(access('ubus', 'minos', method))));
	}
	catch (_) {
		throw 'unavailable';
	}
	if (!rights.every(r => r?.access === true))
		throw 'denied';
}

// Neither the tab nonce nor the approval survives a page reload. LuCI
// supplies the authenticated editor independently of the method arguments.
async function editor() {
	try {
		await verifyPermissions();
		return Array.from(window.crypto.getRandomValues(new Uint8Array(16)),
			n => n.toString(16).padStart(2, '0')).join('');
	}
	catch (_) {}
	return null;
}

async function bounded(promise, budget = 5000) {
	let timer;
	try {
		return await Promise.race([promise, new Promise((_, reject) => {
			timer = window.setTimeout(() => reject('timeout'), budget);
		})]);
	}
	finally {
		window.clearTimeout(timer);
	}
}

async function request(method, ...args) {
	let response;
	try {
		// Health checks briefly occupy the controller. Retry only explicit
		// busy replies on reads, within the original freshness window.
		const delays = method === catalog || method === status ? [100, 250, 500] : [];
		const end = Date.now() + 5000;
		for (let i = 0; ; i++) {
			const remaining = end - Date.now();
			if (remaining <= 0) throw 'timeout';
			response = await bounded(method(...args), remaining);
			if (i >= delays.length || response?.error !== 'busy' ||
				Object.keys(response).length !== 1 || document.hidden) break;
			await new Promise(resolve => window.setTimeout(resolve, delays[i]));
			if (document.hidden) break;
		}
	}
	catch (_) {
		throw method === submit ? 'uncertain' : 'unavailable';
	}
	if (response && Object.keys(response).length === 1) {
		if (typeof response.error === 'string')
			throw method === submit && response.error === 'unavailable' ? 'uncertain' : response.error;
		if (response.result && typeof response.result === 'object' && !Array.isArray(response.result))
			return response.result;
	}
	throw method === submit ? 'uncertain' : 'malformed';
}

async function snapshot() {
	const expires = Date.now() + 5000;
	try {
		const { revision, policy, runtime } = await request(status);
		const routes = ['vpn', 'direct', 'blocked', 'error'];
		const canApply = routes.includes(runtime?.client_vpn) && routes.includes(runtime?.router_vpn) &&
			['active', 'off', 'error'].includes(runtime?.kill_switch);
		return { data: { revision, policy, runtime, canApply }, expires };
	}
	catch (error) {
		return { data: null, error };
	}
}

function journal() {
	const labels = new Map([
		['started', _('Служба Minos запущена')],
		['applied', _('Настройки применены')],
		['rejected', _('Изменения отклонены')],
		['uncertain', _('Служба не смогла подтвердить состояние настроек')],
		['client_vpn', _('Клиенты используют VPN')],
		['client_direct', _('Клиенты выходят напрямую')],
		['client_blocked', _('Выход клиентов заблокирован')],
		['client_error', _('Ошибка маршрута клиентов')],
		['router_vpn', _('Роутер использует VPN')],
		['router_direct', _('Роутер выходит напрямую')],
		['router_blocked', _('Выход роутера заблокирован')],
		['router_error', _('Ошибка маршрута роутера')],
		['protection_active', _('Kill Switch включён')],
		['protection_off', _('Kill Switch выключен')],
		['protection_error', _('Ошибка Kill Switch')],
		['unavailable', _('Состояние сети неизвестно')]
	]);
	const pause = E('button', { type:'button', 'class':'cbi-button' }, _('Приостановить'));
	const message = E('span', { role:'status' });
	const list = E('ol');
	const node = E('details', { id:'minos-events' }, [
		E('summary', {}, _('Журнал Minos')),
		E('div', {}, [message, pause]),
		E('p', {}, _('Последние 24 события с запуска службы. Время указано для вашего устройства.')),
		list
	]);
	let epoch = 0, pending = false, paused = false, previous;
	function row(event) {
		if (!event || Object.keys(event).length !== 2 || !labels.has(event.code) ||
			!Number.isSafeInteger(event.at) || event.at < 0 || event.at > 253402300799)
			throw 'malformed';
		const date = new Date(event.at * 1000);
		const time = event.at ? E('time', { datetime:date.toISOString() },
			date.toLocaleString(undefined, { day:'2-digit', month:'2-digit', hour:'2-digit',
				minute:'2-digit', second:'2-digit' })) : E('span', {}, _('Без времени'));
		return E('li', {}, [time, E('span', {}, labels.get(event.code))]);
	}
	async function refresh() {
		if (paused || !node.open || pending || document.hidden)
			return;
		const current = ++epoch;
		pending = true;
		try {
			const reply = await request(events);
			if (current !== epoch || !node.open || document.hidden)
				return;
			const rows = reply.events;
			if (Object.keys(reply).length !== 1 || !Array.isArray(rows) || rows.length > 24)
				throw 'malformed';
			const key = JSON.stringify(rows);
			if (key !== previous) {
				list.replaceChildren(...rows.map(row));
				previous = key;
			}
			const text = rows.length ? _('Автообновление включено') : _('Событий пока нет');
			if (message.textContent !== text)
				message.textContent = text;
		}
		catch {
			if (current === epoch)
				message.textContent = _('Журнал не обновлён. Повторим автоматически.');
		}
		finally {
			pending = false;
			if (current !== epoch)
				refresh();
		}
	}
	function reset() {
		epoch++;
		if (paused)
			message.textContent = _('Обновление приостановлено');
		else if (node.open && !document.hidden) {
			message.textContent = _('Обновляем журнал…');
			refresh();
		}
	}
	pause.addEventListener('click', () => {
		paused = !paused;
		pause.textContent = paused ? _('Продолжить') : _('Приостановить');
		reset();
	});
	node.addEventListener('toggle', reset);
	document.addEventListener('visibilitychange', reset);
	return { node, refresh };
}

return view.extend({
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,

	load() {
		return Promise.all([editor(), snapshot()]);
	},

	render([tab, initial]) {
		const log = journal();
		const rowTab = tab && Array.from(window.crypto.getRandomValues(new Uint8Array(16)),
			n => n.toString(16).padStart(2,'0')).join('');
		const rows = accessPanel.create({
			edit: !!rowTab,
			authorize: verifyPermissions,
			catalog: body => request(catalog,JSON.stringify(body)),
			review: body => request(review,rowTab,JSON.stringify(body)),
			cancel: edit_id => request(cancel,rowTab,JSON.stringify({edit_id})),
			submit: body => apply(rowTab,body),
			refresh
		});
		let epoch = 0, submitting = false, expiry, freshUntil;
		const panel = overview.create({
			canEdit: !!tab,
			async authorize() {
				await verifyPermissions();
				if (document.hidden || Date.now() >= freshUntil)
					throw 'expired_edit';
			},
			review: body => request(review, tab, JSON.stringify(body)),
			prepare: body => apply(tab,body),
			async cancel(edit_id) {
				if (edit_id) {
					try {
						await request(cancel, tab, JSON.stringify({ edit_id }));
					}
					catch (error) {
						if (error !== 'expired_edit')
							throw error;
					}
				}
			}
		});

		async function apply(scope,body) {
			if (submitting || document.hidden || Date.now() >= freshUntil)
				throw 'expired_edit';
			// A rollback can keep the same revision. Discard earlier polls
			// and both editors' consent before handing off to the service.
			epoch++;
			submitting = true;
			try {
				rows.suspend();
				if (scope === rowTab)
					panel.update(null,'pending');
				return await request(submit,scope,JSON.stringify(body));
			}
			finally {
				submitting = false;
			}
		}

		function display({ data, error, expires }) {
			window.clearTimeout(expiry);
			freshUntil = expires || 0;
			const remaining = Math.min(5000, expires - Date.now());
			if (data && remaining > 0) {
				panel.update(data);
				rows.update(data,expires);
				expiry = window.setTimeout(() => {panel.update(null); rows.update(null,0);}, remaining);
			}
			else {
				panel.update(null, error);
				rows.update(null,0);
			}
		}
		async function refresh() {
			if (document.hidden || submitting)
				return;
			const ticket = ++epoch;
			const reply = await snapshot();
			if (ticket === epoch)
				display(reply);
		}
		document.addEventListener('visibilitychange', () => {
			epoch++;
			if (document.hidden)
				display({ data: null });
			else
				refresh();
		});
		display(initial);
		poll.add(log.refresh, 3);
		poll.add(refresh, 3);
		return [E('link', { rel: 'stylesheet', href: L.resource('minos/overview.css') }), panel.node, rows.node, log.node];
	}
});

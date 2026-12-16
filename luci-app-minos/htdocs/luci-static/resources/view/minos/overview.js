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
const jobs = rpc.declare({ object:'minos', method:'jobs', params:['payload'], reject:true });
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
		const delays = method === catalog || method === status || method === jobs ? [100, 250, 500] : [];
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

function scheduledFeeds() {
	const labels = new Map([
		['idle','Ожидает проверки'],['blocked','Проверка заблокирована'],
		['checking','Идёт проверка'],['changed','Есть изменения'],['unchanged','Без изменений'],
		['activated','Обновление применено'],['review_required','Требуется подтверждение'],
		['failed','Проверка не удалась'],['backoff','Ожидает повтора'],
		['abandoned','Проверка прервана'],['conflict','Конфликт с настройками']
	]);
	const message = E('p',{role:'status'});
	const list = E('ul');
	const node = E('details',{id:'minos-jobs'},[
		E('summary',{},'Проверки подписок'),
		E('p',{},'Время показано в часовом поясе этого устройства. Чтобы только отслеживать изменения, оставьте «Применять автоматически» выключенным в разделе «Подписки».'),
		message,list
	]);
	let epoch = 0, revision, pending = false;
	function reset() {
		epoch++;
		pending = false;
		list.replaceChildren();
		message.textContent = '';
	}
	function date(seconds) {
		if (seconds === null) return '—';
		if (!Number.isSafeInteger(seconds) || seconds < 0 || seconds > 253402300799)
			throw 'malformed';
		return new Date(seconds*1000).toLocaleString();
	}
	async function refresh() {
		if (pending || !node.open || document.hidden) return;
		if (!revision) {
			message.textContent = 'Нет актуальных данных.';
			return;
		}
		const token = epoch;
		pending = true;
		const items = [], ids = new Set();
		try {
			let page;
			do {
				page = await request(jobs,JSON.stringify({offset:items.length}));
				if (token !== epoch) return;
				if (page.revision !== revision || !Array.isArray(page.jobs) ||
					typeof page.more !== 'boolean' || page.jobs.length > 32 ||
					(!page.jobs.length && page.more) || items.length + page.jobs.length > 128)
					throw 'malformed';
				for (const job of page.jobs) {
					if (job.index !== items.length || typeof job.id !== 'string' ||
						!/^[a-zA-Z0-9_.-]{1,64}$/.test(job.id) || job.id === '.' || job.id === '..' || ids.has(job.id) ||
						typeof job.enabled !== 'boolean' || !labels.has(job.state)) throw 'malformed';
					ids.add(job.id);
					items.push(E('li',{},[
						E('strong',{},document.createTextNode(job.id)),
						E('span',{},job.enabled ? labels.get(job.state) : 'Отключено'),
						E('span',{},document.createTextNode('Последняя попытка · '+date(job.last_attempt))),
						E('span',{},document.createTextNode('Следующая проверка · '+date(job.next)))
					]));
				}
			} while (page.more);
			list.replaceChildren(...items);
			message.textContent = items.length ? '' : 'Подписок пока нет.';
		}
		catch (_) {
			if (token !== epoch) return;
			list.replaceChildren();
			message.textContent = 'Нет актуальных данных. Повторим автоматически.';
		}
		finally {
			if (token === epoch) pending = false;
		}
	}
	node.addEventListener('toggle',()=>{reset();refresh();});
	return {node,update(data) {
		if (revision !== data?.revision) reset();
		revision = data?.revision;
		refresh();
	}};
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
		const schedules = scheduledFeeds();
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
				schedules.update(null);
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
				schedules.update(data);
				expiry = window.setTimeout(() => {panel.update(null); rows.update(null,0); schedules.update(null);}, remaining);
			}
			else {
				panel.update(null, error);
				rows.update(null,0);
				schedules.update(null);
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
		return [E('link', { rel: 'stylesheet', href: L.resource('minos/overview.css') }), panel.node, rows.node, schedules.node, log.node];
	}
});

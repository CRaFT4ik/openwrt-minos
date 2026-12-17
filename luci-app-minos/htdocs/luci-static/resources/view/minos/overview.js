'use strict';
'require view';
'require poll';
'require rpc';
'require minos.overview as overview';
'require minos.access as accessPanel';
'require minos.adoption as adoption';
'require minos.trial as trial';
'require minos.setup as commissioning';

const access = rpc.declare({
	object: 'session', method: 'access', params: ['scope', 'object', 'function'], reject: true
});
const status = rpc.declare({ object: 'minos', method: 'status', reject: true });
const events = rpc.declare({ object: 'minos', method: 'events', reject: true });
const recovery = rpc.declare({ object:'minos',method:'recovery',reject:true });
const reconnect = rpc.declare({ object:'minos',method:'reconnect',params:['tab','payload'],reject:true });
const resolver = rpc.declare({ object:'minos', method:'resolver', reject:true });
const migration = rpc.declare({ object:'minos', method:'migration', reject:true });
const preparation = Object.fromEntries(['propose','proposal','approve','discard',
	'trial_ready','trial_start','trial_poll','trial_finish','trial_cancel'].map(method =>
	[method,rpc.declare({object:'minos',method,params:['tab','payload'],reject:true})]));
const site = rpc.declare({ object: 'minos', method: 'site', reject: true });
const jobs = rpc.declare({ object:'minos', method:'jobs', params:['payload'], reject:true });
const catalog = rpc.declare({ object:'minos', method:'catalog', params:['payload'], reject:true });
const review = rpc.declare({ object: 'minos', method: 'review', params: ['tab', 'payload'], reject: true });
const submit = rpc.declare({ object: 'minos', method: 'submit', params: ['tab', 'payload'], reject: true });
const cancel = rpc.declare({ object: 'minos', method: 'cancel', params: ['tab', 'payload'], reject: true });

const setup = rpc.declare({ object: 'minos', method: 'setup', reject: true });

const ownerMethods = Object.fromEntries(['setup_review', 'setup_poll', 'setup_cancel', 'setup_confirm', 'setup_finish']
	.map(method => [method, rpc.declare({ object:'minos', method, params:['tab','payload'], reject:true })]));

function setupPanel() {
	let validUntil = 0, tab, checking = false, active = false;
	const button = E('button', { type: 'button', class: 'btn cbi-button', click: check }, 'Проверить систему');
	const outcome = E('p', { role:'status', hidden:true });
	const live = () => !node.hidden && !document.hidden && Date.now() < validUntil;
	function busy(state) {
		active = state;
		button.disabled = active || checking;
	}
	async function authorize() {
		const rights = await Promise.all(Object.keys(ownerMethods).map(method => bounded(access('ubus','minos',method))));
		if (!live() || !rights.every(r => r?.access === true)) throw 'denied';
	}
	function receipt(confirmed) {
		outcome.hidden = false;
		outcome.textContent = confirmed
			? 'План сохранён. После перезагрузки проверьте состояние Minos. До успешного запуска защита не подтверждена.'
			: 'Результат записи неизвестен. Проверьте систему перед повторной настройкой.';
		output.textContent = '';
	}
	const form = commissioning.create({
		live, authorize, busy,
		call(method,body) {
			if (!tab || !live() || !Object.hasOwn(ownerMethods,method)) throw 'denied';
			return request(ownerMethods[method],tab,JSON.stringify(body));
		},
		done: () => receipt(true),
		pending: () => receipt(false)
	});
	const messages = new Map(Object.entries({
		eligible: 'Предварительная проверка пройдена. Защита ещё не включена.',
		wan_change: 'Перед включением защиты потребуется изменить автозапуск WAN.',
		installation: 'Проверьте установку компонентов Minos.',
		prior_state: 'Найдены данные предыдущего запуска Minos.',
		files: 'Проверьте файлы настроек и права доступа к ним.',
		pending: 'Сначала примените или отмените отложенные изменения в LuCI.',
		profile: 'Текущая конфигурация пока не поддерживается.',
		topology: 'Схема сети пока не поддерживается.',
		offload: 'Проверьте настройки ускорения трафика в межсетевом экране.',
		engine: 'Не удалось подтвердить версию Xray.'
	}));
	let generation = 0, timer;
	const output = E('p', { role: 'status' });
	const node = E('section', { id: 'minos-setup' }, [
		E('h3', {}, 'Первый запуск Minos'),
		E('p', {}, 'Проверка сети и компонентов не меняет настройки и не включает защиту.'),
		button, outcome, output, form.node
	]);
	function reset() {
		generation++;
		window.clearTimeout(timer);
		checking = false;
		form.reset();
		output.textContent = '';
	}
	function check() {
		if (!live() || active || checking) return;
		reset();
		checking = button.disabled = true;
		output.textContent = 'Проверяем систему…';
		const ticket = generation, until = Date.now() + 15000;
		function close(text) {
			checking = false;
			button.disabled = active;
			output.textContent = text;
			if (text) timer = window.setTimeout(reset, 5000);
		}
		function fresh() {
			if (ticket !== generation) return false;
			if (live() && Date.now() < until) return true;
			close('Время проверки истекло. Повторите проверку.');
			return false;
		}
		async function read() {
			if (!fresh()) return;
			let reply;
			try { reply = await request(setup); }
			catch (_) { reply = null; }
			if (!fresh()) return;
			const code = reply && Object.keys(reply).length === 1 && reply.setup;
			if (code === 'checking') {
				timer = window.setTimeout(read, 500);
				return;
			}
			if (code === 'staged') {
				close('');
				receipt(true);
				return;
			}
			// A cached eligibility sample may predate a write. Only a
			// positive staging receipt can settle an uncertain outcome.
			if (!outcome.hidden) {
				close('Обновите страницу для новой проверки перед настройкой.');
				return;
			}
			if (code === 'eligible' || code === 'wan_change') {
				try {
					await authorize();
					if (!fresh()) return;
					tab ||= Array.from(window.crypto.getRandomValues(new Uint8Array(16)),
						n => n.toString(16).padStart(2,'0')).join('');
					close('');
					output.textContent = messages.get(code);
					form.show(code === 'wan_change');
				}
				catch (_) {
					if (fresh()) close(messages.get(code) + ' Для настройки нужны права владельца. Не удалось подтвердить права текущего сеанса.');
				}
				return;
			}
			close(messages.get(code) || 'Не удалось проверить систему. Повторите проверку.');
		}
		read();
	}
	return { node, update(data, expires) {
		validUntil = expires || 0;
		node.hidden = data?.blocker !== 'not_commissioned' || data.revision !== '0';
		if (node.hidden) reset();
	} };
}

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
		const delays = [catalog,status,jobs,site,resolver,migration,preparation.proposal].includes(method) ? [100, 250, 500] : [];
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
	catch (error) {
		// A timed-out request may still be in flight. Never overlap it
		// with another heartbeat for the same operation.
		if (method===preparation.trial_poll && error==='timeout') throw 'timeout';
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
		const result = await request(status);
		const { revision, policy, runtime, blocker } = result;
		if (Object.keys(result).length === 1 && ['configuration','ownership'].includes(blocker))
			return { diagnostic: blocker, expires };
		if (blocker != null)
			return { data: { revision, policy, blocker, runtime: null, canApply: false }, expires };
		const routes = ['vpn', 'direct', 'blocked', 'error'];
		const canApply = routes.includes(runtime?.client_vpn) && routes.includes(runtime?.router_vpn) &&
			['active', 'off', 'error'].includes(runtime?.kill_switch);
		return { data: { revision, policy, runtime, canApply }, expires };
	}
	catch (error) {
		return { data: null, error };
	}
}

function recoveryPanel() {
	const heading = E('strong'), detail = E('p'), notice = E('p',{role:'status'});
	const retry = E('button',{type:'button','class':'btn cbi-button cbi-button-action'},'Повторить подключение');
	const node = E('section',{id:'minos-recovery',hidden:true},[heading,detail,retry,notice]);
	const tab = Array.from(window.crypto.getRandomValues(new Uint8Array(16)),
		n=>n.toString(16).padStart(2,'0')).join('');
	const permitted = async()=> (await bounded(access('ubus','minos','reconnect')))?.access===true;
	let epoch=0, grant, used, writing=false;
	function reset() {
		node.hidden=true;
		retry.disabled=true;
		grant=null;
	}
	retry.addEventListener('click',async()=>{
		const g=grant, deadline=g?.end;
		if (!g || writing || retry.disabled || document.hidden || Date.now()>=g.end) return;
		writing=true;
		retry.disabled=true;
		try {
			if (!await permitted() || grant!==g || document.hidden || Date.now()>=Math.min(deadline,g.end)) return;
			used=g.ticket;
			const reply=await request(reconnect,tab,JSON.stringify({revision:g.revision,ticket:g.ticket}));
			if (grant?.ticket===used)
				notice.textContent=reply.queued===true ? 'Попытка поставлена в очередь.' : 'Результат неизвестен. Дождитесь обновления.';
		}
		catch (_) {
			if (grant?.ticket===used) notice.textContent='Результат неизвестен. Дождитесь обновления.';
		}
		finally { writing=false; }
	});
	return {node,async update(data,end) {
		const token=++epoch;
		if (!data || data.runtime!==null || !data.revision || document.hidden) return reset();
		if (grant && grant.revision!==data.revision) reset();
		try {
			const r=await request(recovery);
			if (token!==epoch) return;
			if (r.revision!==data.revision || !['waiting','exhausted','queued'].includes(r.state) ||
				!['peer','engine'].includes(r.cause) || typeof r.direct!=='boolean' ||
				!Number.isInteger(r.seconds) || r.seconds<0 || r.seconds>60 ||
				!Number.isInteger(r.attempt) || r.attempt<1 || r.attempt>5 ||
				(r.state!=='waiting' && r.attempt!==5) ||
				(r.state==='queued' && r.seconds!==0) ||
				(r.ticket!==null && (r.state!=='exhausted' || r.seconds!==0 ||
					typeof r.ticket!=='string' || !/^[0-9a-f]{32}$/.test(r.ticket)))) return reset();
			const canRetry=r.ticket!==null && await permitted();
			if (token!==epoch) return;
			if (document.hidden || Date.now()>=end) return reset();
			heading.textContent=r.cause==='peer' ? 'VPN-сервер недоступен' : 'Процесс Xray остановился';
			const action = r.state==='waiting' ? 'Попытка '+r.attempt+' из 5 через '+r.seconds+' с.' :
				r.state==='queued' ? 'Попытка поставлена в очередь.' :
				'Автоматические попытки закончились.'+(r.seconds ? ' Повтор будет доступен через '+r.seconds+' с.' : '');
			detail.textContent=action+(r.direct ? ' Прямой прокси остаётся под контролем Minos.' : '');
			if (!r.ticket || r.ticket!==used) notice.textContent='';
			if (canRetry && grant?.revision===r.revision && grant.ticket===r.ticket) grant.end=end;
			else grant=canRetry ? {revision:r.revision,ticket:r.ticket,end} : null;
			retry.hidden=!canRetry;
			retry.disabled=!canRetry || writing || r.ticket===used;
			node.hidden=false;
		}
		catch (_) { if(token===epoch) reset(); }
	}};
}

function sitePanel() {
	const issues = new Map([
		['netifd','Проверьте состояние сетевых интерфейсов в разделе «Сеть».'],
		['topology','Не удалось сверить устройства с данными ядра.'],
		['lan','Проверьте привязку локальной сети к устройству.'],
		['wan','Проверьте подключение к провайдеру.'],
		['dynamic','Не удалось подтвердить динамическую настройку сети. При смене подключения дождитесь нового адреса и повторной проверки.'],
		['dsa','Не удалось подтвердить привязку портов коммутатора DSA.'],
		['bridge','Проверьте состав портов моста.'],
		['mac_visibility','Minos не подтвердил видимость MAC-адреса клиента. Проверьте условия по MAC в правилах доступа и маршрутизации.'],
		['docker','Сверьте исключения Docker и пробросы портов. Одного совпадения имени моста для переключения недостаточно.'],
		['offload','Отключите ускорение потоков в настройках межсетевого экрана перед переключением.'],
		['controls','Параметры сетевого стека несовместимы с выбранной маршрутизацией.'],
		['unassigned','Уточните правила доступа для сетей без назначения.'],
		['overlap','Проверьте пересечения сетей и правил доступа.'],
		['stale','Состояние сети изменилось. Дождитесь повторной проверки.']
	]);
	const kinds = new Map([['bridge','мост'],['ethernet','Ethernet'],['dsa','DSA'],['other','другое устройство'],['unknown','нет данных']]);
	const acceleration = new Map([['clear','выключено'],['enabled','включено'],['unknown','нет данных']]);
	const message = E('p',{role:'status'}), list = E('ul');
	const node = E('details',{id:'minos-site'},[
		E('summary',{},'Проверка сети перед переключением'),
		E('p',{},'После замены роутера или изменения сетей Docker сверьте подключения и исключения. Проверка не меняет маршруты.'),
		message,list
	]);
	const count = (n,max)=>Number.isSafeInteger(n) && n>=0 && n<=max;
	const line = text=>E('li',{},document.createTextNode(text));
	function link(name,d) {
		if (!kinds.has(d.kind) || !count(d.ports,1024) || [d.ipv4,d.ipv6,d.dynamic].some(b=>typeof b!=='boolean'))
			throw 'malformed';
		const parts = [name,kinds.get(d.kind)];
		if (d.ports) parts.push('портов '+d.ports);
		if (d.ipv4) parts.push('IPv4');
		if (d.ipv6) parts.push('IPv6');
		if (d.dynamic) parts.push('динамическая настройка');
		return line(parts.join(' · '));
	}
	return observation(node,message,list,site,(r,clear)=>{
		const d = r.docker;
		const observed=d.state==='observed';
		if (!['unsupported','observed','unavailable'].includes(r.state) || !Array.isArray(r.blockers) ||
			!['absent','observed','unsupported','unavailable'].includes(d.state) ||
			!count(d.endpoints,1024) || !count(d.publications,512) || !count(d.dormant,1) ||
			(!observed && (d.endpoints || d.publications || d.dormant)) ||
			(d.state==='absent' && d.bridges) || (d.publications && !d.endpoints) ||
			(observed && (d.bridges>d.endpoints || (d.endpoints && !d.bridges))) ||
			(r.state==='observed' && (d.bridges || (!observed && d.state!=='absent'))) ||
			r.blockers.length>issues.size || new Set(r.blockers).size!==r.blockers.length || r.blockers.some(key=>!issues.has(key)) ||
			!acceleration.has(r.offload) || !count(d.bridges,1024) ||
			!count(d.selectors,65536) || !count(d.matched,d.selectors) ||
			(r.state==='unsupported' && !r.blockers.length) ||
			(r.state==='observed' && (r.blockers.length || r.offload!=='clear' ||
				[r.lan,r.wan].some(side=>side.kind==='unknown' || !(side.ipv4 || side.ipv6)))))
			throw 'malformed';
		const reason = key=>key==='offload' && r.offload!=='enabled' ?
			'Сверьте ускорение потоков с настройками межсетевого экрана. Minos не подтвердил его состояние.' : issues.get(key);
		if (r.state==='unavailable') {
			clear('Нет актуальных данных. Повторим автоматически.');
			list.replaceChildren(...r.blockers.map(key=>line(reason(key))));
			return;
		}
		const docker = observed ? [
			line('Подключений к сетям · '+d.endpoints),
			line('Опубликовано портов · '+d.publications),
			line('Неактивных сетей · '+d.dormant)
		] : d.state==='unavailable' ? [line('Проверьте службу Docker. Нет актуальных данных о контейнерах.')] :
			d.state==='unsupported' ? [line('Не удалось сопоставить сети Docker с устройствами OpenWrt.')] : [];
		list.replaceChildren(link('LAN',r.lan),link('WAN',r.wan),
			line('Docker · мостов '+d.bridges+' · совпало условий '+d.matched+' из '+d.selectors),
			...docker,
			line('Ускорение потоков · '+acceleration.get(r.offload)),
			...r.blockers.map(key=>line(reason(key))));
		message.textContent = r.state==='observed' ? 'Наблюдение завершено. Готовность VPN проверяется отдельно.' : 'Есть препятствия для переключения.';
	});
}

function observation(node,message,list,method,render) {
	let epoch = 0, pending = false, revision;
	function clear(text) {
		list.replaceChildren();
		message.textContent = text;
	}
	async function refresh() {
		if (pending || !node.open || !revision || document.hidden) return;
		const token = epoch;
		pending = true;
		try {
			const r = await request(method);
			if (token !== epoch) return;
			if (r.revision !== revision) throw 'stale';

			if (r.state === 'checking') return clear('Проверяем настройки…');
			render(r,clear);

		}
		catch (_) { if (token===epoch) clear('Нет актуальных данных. Повторим автоматически.'); }
		finally { if (token===epoch) pending = false; }
	}
	function reset() {
		epoch++;
		pending = false;
		clear('');
	}
	node.addEventListener('toggle',()=>{reset();refresh();});
	return {node,update(data) {
		if (revision !== data?.revision) reset();
		revision = data?.revision;
		if (!revision) return clear('Нет актуальных данных.');
		refresh();
	}};
}

function migrationPanel() {
	const message=E('p',{role:'status'}), list=E('ul');
	const node=E('details',{id:'minos-migration'},[
		E('summary',{},'Проверка настроек PassWall2'),
		E('p',{},'Перед переносом сверьте основной профиль Xray, порты прокси и исключения в цепочках IPv4 PassWall2. Эта проверка не показывает фактический маршрут пакетов.'),
		message,list
	]);
	const bypass=new Map([
		['none','Нет включённых исключений для мостов.'],
		['matched','Исключения мостов совпадают с настройками в проверенных цепочках IPv4 PassWall2.'],
		['different','Исключения мостов расходятся с настройками. Перед переносом проверьте, для каких мостов PassWall2 пропускает только порт 53, а для каких все порты.'],
		['unsupported','Не удалось однозначно определить исключения мостов в правилах IPv4 PassWall2. Отложите перенос.'],
		['unavailable','Правила IPv4 PassWall2 недоступны. Повторим проверку автоматически.']
	]);
	const paths=new Map([
		['matched','Параметры локальных прокси совпадают с файлами Xray. Для проверки выхода нужен запрос через каждый прокси.'],
		['missing','Нет файла локального прокси. Проверьте запуск PassWall2.'],
		['different','Параметры локальных прокси расходятся с файлами Xray. Сверьте адреса, порты и выбранные выходы перед переносом.'],
		['unsupported','Не удалось сопоставить настройки прокси с файлами Xray. Отложите перенос.'],
		['unavailable','Файлы локальных прокси недоступны. Повторим проверку автоматически.'],
		['disabled','Нет активных профилей прокси.']
	]);
	const sockets=new Map([
		['observed','TCP-порты принадлежат ожидаемым процессам Xray.'],
		['wildcard6','Xray принимает TCP на всех адресах IPv6. Доступность через IPv4 требует отдельной проверки.'],
		['missing','Нет ожидаемого TCP-порта локального прокси. Проверьте запуск PassWall2.'],
		['different','Проверьте адреса и владельцев TCP-портов локальных прокси. Они расходятся с настройками.'],
		['unavailable','Не удалось проверить владельцев TCP-портов. Повторим автоматически.'],
		['disabled','Нет включённых локальных прокси в сохранённых настройках.']
	]);
	const routing=new Map([
		['matched','Правила в файле Xray совпадают с настройками основного профиля.'],
		['different','Правила в файле Xray расходятся с настройками основного профиля. Отложите перенос и проверьте порядок правил и выходы.'],
		['missing','Файл маршрутизации Xray не найден. Проверьте, включён ли основной профиль PassWall2.'],
		['unsupported','Не удалось сопоставить все правила или выходы Xray. Отложите перенос.'],
		['unavailable','Файл Xray недоступен. Повторим проверку автоматически.']
	]);
	const states=new Map([
		['missing','Конфигурация PassWall2 не найдена.'],
		['pending','В PassWall2 есть несохранённые изменения. Примените или отмените их в LuCI.'],
		['invalid','Проверьте формат настроек PassWall2.'],
		['unavailable','Настройки пока недоступны. Повторим автоматически.'],
		['unsupported','Часть настроек требует ручной проверки.'],
		['observed','Сохранённые настройки прочитаны.']
	]);
	const fields=[['nodes','Узлы'],['profiles','Профили маршрутизации'],['rules','Правила'],
		['acls','Правила доступа'],['listeners','Секции локальных прокси (socks)'],['subscriptions','Подписки']];
	return observation(node,message,list,migration,(r,clear)=>{
		const compared=['matched','different'].includes(r.bypass);
		if (!states.has(r.state) || (r.state==='observed' ? !routing.has(r.routing) : r.routing!=='unchecked') ||
			(r.state==='observed' ? !bypass.has(r.bypass) || (r.bypass==='none')!==(r.enabled===0) :
				r.bypass!=='unchecked' || r.enabled!==0) ||
			[r.enabled,r.full,r.dns,r.expected_full].some(n=>!Number.isInteger(n) || n<0 || n>r.acls) ||
			r.expected_full>r.enabled || r.full+r.dns>r.enabled || (!compared && (r.full || r.dns)) ||
			(r.bypass==='matched' && (r.full!==r.expected_full || r.full+r.dns!==r.enabled)) ||
			(r.state==='observed' ? !sockets.has(r.sockets) : r.sockets!=='unchecked') ||
			(r.state==='observed' ? !paths.has(r.proxy_paths) : r.proxy_paths!=='unchecked') ||
			((r.proxy_paths==='disabled')!==(r.sockets==='disabled')) ||
			(r.proxy_paths==='matched' && r.routing!=='matched') ||
			!Number.isInteger(r.sections) || r.sections<0 || r.sections>4096 ||
			['mapped','unknown',...fields.map(([key])=>key)].some(k=>!Number.isInteger(r[k]) || r[k]<0 || r[k]>r.sections) ||
			fields.reduce((n,[k])=>n+r[k],0)>r.sections || r.mapped+r.unknown>r.sections ||
			(['pending','missing'].includes(r.state) && (r.sections || r.reason!=='none')) ||
			(r.state==='invalid' && !['limit','duplicate','syntax','policy'].includes(r.reason)) ||
			(r.state==='unavailable' && (r.sections || !['source','stale'].includes(r.reason))) ||
			(r.state==='unsupported' && (!r.sections || r.reason!=='unknown')) ||
			(r.state==='observed' && (!r.sections || r.mapped!==r.sections || r.reason!=='none')))
			throw 'malformed';
		if (!['observed','unsupported'].includes(r.state))
			return clear(r.reason==='limit' ? 'Превышен допустимый размер конфигурации.' :
				r.reason==='duplicate' ? 'Проверьте повторяющиеся записи PassWall2.' : states.get(r.state));
		message.textContent=r.state==='observed' ? routing.get(r.routing) : states.get(r.state);
		list.replaceChildren(...(r.state==='observed' ? [E('li',{},paths.get(r.proxy_paths)),E('li',{},sockets.get(r.sockets)),E('li',{},bypass.get(r.bypass))] : []),
			...(compared ? [
				E('li',{},'Возврат из цепочки IPv4 PassWall2 по мостам. Все порты TCP и UDP · '+r.full+' (в настройках · '+r.expected_full+')'),
				E('li',{},'Только порт 53 · '+r.dns+' (в настройках · '+(r.enabled-r.expected_full)+')')
			] : []),
			E('li',{},'Распознано секций · '+r.mapped+' из '+r.sections),
			...fields.map(([k,label])=>E('li',{},label+' · '+r[k])),
			...(r.unknown ? [E('li',{},'Требуют проверки · '+r.unknown)] : []));
	});
}

function resolverPanel() {
	const message = E('p',{role:'status'}), list = E('ul');
	const node = E('details',{id:'minos-resolver'},[
		E('summary',{},'Как работает DNS'),
		E('p',{},'Здесь сравниваются настройки Minos и серверы dnsmasq. Совпадение не подтверждает шифрование каждого запроса.'),
		message,list
	]);
	const intent = new Map([['system','системный'],['local','локальный'],['tunnel','через туннель'],['doh','DNS через HTTPS']]);
	const path = new Map([['unknown','нет данных'],['system','системные серверы'],['local','локальные серверы'],['mixed','смешанный режим']]);
	const proxy = new Map([['unknown','нет данных'],['absent','не установлен'],['stopped','остановлен'],['running','работает']]);
	const reasons = new Map([
		['none',''],['pending','Есть несохранённые изменения. Сохраните или отмените их в LuCI.'],
		['inventory','Не удалось получить состояние DNS.'],['stale','Настройки изменились. Ждём обновления.'],
		['ownership','Нужно проверить, какая служба управляет DNS.'],['endpoint','Не удалось сверить адреса серверов DNS.'],
		['unsupported','Minos не распознал схему DNS.']
	]);
	const states = new Map([
		['aligned','Назначения совпадают.'],['mismatch','Назначения расходятся. Сверьте профиль DNS и настройки dnsmasq.'],
		['unconfirmed','Не удалось подтвердить совпадение.']
	]);
	return observation(node,message,list,resolver,(r,clear)=>{
		if (!reasons.has(r.reason) || !intent.has(r.intent)) throw 'malformed';
		if (r.state==='unavailable') return clear(reasons.get(r.reason) || 'Нет актуальных данных.');
		const count = (n,max)=>Number.isSafeInteger(n) && n>=0 && n<=max;
		if (!states.has(r.state) || !proxy.has(r.proxy) || r.proxy==='unknown' || !path.has(r.path) ||
			!count(r.servers,128) || !count(r.listeners,16) || !count(r.exceptions,4096) ||
			!count(r.bootstrap,512) || !count(r.ecs,16) ||
			(r.listeners>0)!==(r.proxy==='running') || (r.servers===0)!==(r.path==='unknown') ||
			r.backup!==(r.automatic && r.proxy==='running') ||
			(r.proxy==='running' && (r.ecs>r.listeners || r.bootstrap<r.listeners || r.bootstrap>32*r.listeners)) ||
			(r.proxy==='stopped' && (!r.bootstrap || r.ecs>r.bootstrap)) ||
			(r.proxy==='absent' && (r.bootstrap || r.ecs || r.automatic || r.force_dns)) ||
			![r.no_resolv,r.automatic,r.backup,r.force_dns].every(b=>typeof b==='boolean')) throw 'malformed';
		const aligned = r.intent==='system' && r.path==='system' ||
			r.intent==='local' && r.path==='local' && r.no_resolv && r.servers===r.listeners;
		if (r.state==='aligned' && (!aligned || r.reason!=='none' || r.automatic || r.backup || r.force_dns))
			throw 'malformed';
		const lines = [
			'Профиль Minos · '+intent.get(r.intent),
			'dnsmasq · '+path.get(r.path)+' · серверов '+r.servers,
			r.no_resolv ? 'Серверы из resolv.conf отключены' : 'Серверы из resolv.conf разрешены',
			'https-dns-proxy · '+proxy.get(r.proxy)+' · слушателей '+r.listeners,
			'Прямые исключения · '+r.exceptions,
			'Серверы начального разрешения имён · '+r.bootstrap,
			'ECS · '+r.ecs+(r.ecs ? ' · в URL задан параметр подсети' : '')
		];
		if (r.automatic) lines.push('Для https-dns-proxy включено управление серверами dnsmasq');
		if (r.backup) lines.push('Есть резервная копия настроек dnsmasq. При остановке прокси список серверов может измениться.');
		if (r.force_dns) lines.push('В настройках https-dns-proxy включён перехват DNS');
		list.replaceChildren(...lines.map(text=>E('li',{},document.createTextNode(text))));
		message.textContent = [states.get(r.state),reasons.get(r.reason)].filter(Boolean).join(' ');
	});
}

function scheduledFeeds() {
	const labels = new Map([
		['idle','Ожидает проверки'],['blocked','Проверка заблокирована'],
		['checking','Идёт проверка'],['changed','Есть изменения'],['unchanged','Без изменений'],
		['activated','Обновление применено'],['review_required','Нужна ручная проверка'],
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
		const outage = recoveryPanel();
		const first = setupPanel();
		const network = sitePanel(), dns = resolverPanel(), inventory = migrationPanel();
		const api = {
			edit: !!tab,
			async authorize(methods) {
				const rights=await Promise.all(methods.map(m=>bounded(access('ubus','minos',m))));
				if(!rights.every(r=>r?.access===true))throw 'denied';
			},
			call: (method,body)=>request(preparation[method],tab,JSON.stringify(body))
		};
		let switching=false;
		const journey=trial.create({
			...api,
			suspend() {
				if (switching || submitting || document.hidden || Date.now()>=freshUntil) return false;
				switching=true;
				epoch++;
				rows.suspend(true);
				display({data:null});
				log.node.open=false;
				dashboard.hidden=true;
				return true;
			},
			resume() {
				switching=false;
				dashboard.hidden=false;
				refresh();
			}
		});
		const project=adoption.create({...api,trial:journey});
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
			if (switching || submitting || document.hidden || Date.now() >= freshUntil)
				throw 'expired_edit';
			// A rollback can keep the same revision. Discard earlier polls
			// and both editors' consent before handing off to the service.
			epoch++;
			submitting = true;
			try {
				rows.suspend();
				project.update(null);
				first.update(null);
				outage.update(null);
				schedules.update(null); network.update(null); dns.update(null); inventory.update(null);
				if (scope === rowTab)
					panel.update(null,'pending');
				return await request(submit,scope,JSON.stringify(body));
			}
			finally {
				submitting = false;
			}
		}

		function display({ data, error, expires, diagnostic }) {
			window.clearTimeout(expiry);
			freshUntil = data ? expires : 0;
			const remaining = Math.min(5000, expires - Date.now());
			const restricted = !!diagnostic && remaining > 0;
			controls.hidden = restricted;
			notice.hidden = !restricted;
			if (restricted) {
				reason.textContent = diagnostic === 'ownership' ?
					'Разрешение на первый запуск изменилось или недоступно.' :
					'Не удалось проверить настройки первого запуска.';
				rows.suspend(true);
				expiry = window.setTimeout(() => display({data:null}), remaining);
			}
			if (data && remaining > 0) {
				panel.update(data);
				first.update(data,expires);
				outage.update(data,expires);
				rows.update(data,expires);
				project.update(data,expires);
				schedules.update(data); network.update(data); dns.update(data); inventory.update(data);
				expiry = window.setTimeout(() => display({data:null}), remaining);
			}
			else {
				panel.update(null, restricted ? 'origin' : error);
				first.update(null);
				outage.update(null);
				rows.update(null,0);
				project.update(null);
				schedules.update(null); network.update(null); dns.update(null); inventory.update(null);
			}
		}
		async function refresh() {
			if (switching || document.hidden || submitting)
				return;
			const ticket = ++epoch;
			const reply = await snapshot();
			if (ticket === epoch)
				display(reply);
		}
		document.addEventListener('visibilitychange', () => {
			epoch++;
			if (switching) return;
			if (document.hidden)
				display({ data: null });
			else
				refresh();
		});
		const reason = E('p');
		const notice = E('section',{id:'minos-diagnostic',role:'alert',hidden:true},[
			E('h2',{},['Minos · Только диагностика']), reason,
			E('p',{},['Настройки DNS и состояние защиты не подтверждены. Изменения заблокированы. Проверьте журнал и восстановите настройки из доверенной резервной копии перед повторным запуском службы.'])
		]);
		const controls=E('div',{},[panel.node,first.node,outage.node,network.node,dns.node,inventory.node,project.node,rows.node,schedules.node]);
		const dashboard=E('div',{id:'minos-dashboard'},[notice,controls,log.node]);
		display(initial);
		poll.add(()=>switching?undefined:log.refresh(), 3);
		poll.add(refresh, 3);
		return [E('link', { rel: 'stylesheet', href: L.resource('minos/overview.css') }), journey.node, dashboard];
	}
});

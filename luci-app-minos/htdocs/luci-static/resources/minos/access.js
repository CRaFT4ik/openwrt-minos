'use strict';
'require baseclass';
'require minos.overview as policy';
'require minos.routes as routing';
'require minos.profiles as profiles';
'require minos.sources as sources';

function text(value) {
	return document.createTextNode(String(value));
}

function button(label, fn, primary) {
	const element = E('button', { type:'button', 'class':'cbi-button' + (primary ? ' cbi-button-action important' : '') }, label);
	element.addEventListener('click', fn);
	return element;
}

function routeName(route) {
	if (route?.node) return 'Узел · ' + route.node;
	if (route?.profile) return 'Профиль · ' + route.profile;
	if (route?.protect) return 'Профиль · ' + route.protect.profile + ' · DNS ' + route.protect.dns;
	return new Map([['direct','Напрямую'],['default','По умолчанию'],['block','Блокировать'],
		['bypass','Напрямую, вне Kill Switch']]).get(route) || 'Неизвестный маршрут';
}

function sourceList(selector) {
	return selector.sources.map(s => s.ip ?? s.mac).join(', ');
}
function portList(selector) {
	return selector.ports.map(r => r.start === r.end ? r.start : r.start + '-' + r.end).join(', ');
}
function describe(item) {
	if ((item.kind && !item.bind) || Object.keys(item).length === 1) return sources.describe(item);
	if (item.resolver || item.schedule) return profiles.describe(item,routeName);
	if (item.alternatives || item.bindings) return routing.describe(item,{sourceList,portList,routeName});
	const enabled = item.enabled ? 'Включено' : 'Выключено';
	if (item.selector) {
		const s = item.selector;
		return [enabled, s.bridge, sourceList(s) || 'Все источники', s.transport === 'both' ? 'TCP и UDP' :
			s.transport.toUpperCase(), portList(s) || 'Все порты', routeName(item.action)].filter(Boolean).join(' · ');
	}
	return [enabled, item.bind.includes(':') ? '[' + item.bind + ']:' + item.port : item.bind + ':' + item.port,
		item.kind === 'http' ? 'HTTP' : item.kind === 'mixed_udp' ? 'SOCKS + HTTP и UDP' : 'SOCKS + HTTP',
		routeName(item.route), item.authenticated ? 'С авторизацией' : 'Без авторизации'].join(' · ');
}

function canonicalBind(value) {
	if (!value.includes(':')) return value;
	if (!/^[a-f0-9:.]+$/i.test(value)) throw 'invalid';
	const address = new URL('http://[' + value + ']/').hostname.slice(1,-1);
	// Rust displays IPv4-mapped addresses with the last four octets in decimal.
	const mapped = /^::ffff:([a-f0-9]+):([a-f0-9]+)$/.exec(address);
	if (!mapped) return address;
	return '::ffff:' + mapped.slice(1).flatMap(group => {
		const n = parseInt(group,16);
		return [n >> 8,n & 255];
	}).join('.');
}

function controls(form) {
	function field(label, el, hint) {
		el.setAttribute('aria-label',label);
		form.append(E('label', {}, [E('span', {}, label), el]));
		if (hint) form.append(E('small', {}, hint));
		return el;
	}
	function input(label, value, hint) {
		return field(label, E('input', { type:'text', value, autocomplete:'off', spellcheck:'false' }), hint);
	}
	function select(label, options, value) {
		const el = field(label, E('select', {}, options.map(([key, name]) =>
			E('option', { value:key }, text(name)))));
		el.value = value;
		return el;
	}
	return {field,input,select};
}

function selectorFields(node, s = {sources:[],ports:[],transport:'both'}) {
	const {input,select} = controls(node);
	const bridge = input('Мост', s.bridge ?? '', 'Например, br-dkr-gw-dir. Пустое поле подходит для всех мостов.');
	const sources = input('Источники',sourceList(s),'IP-адреса, сети CIDR или MAC-адреса через запятую.');
	const ports = input('Порты назначения',portList(s),'Например, 443, 8000-8090. Пустое поле означает все порты.');
	const transport = select('Протокол',[['both','TCP и UDP'],['tcp','TCP'],['udp','UDP']],s.transport);
	const tokens = el => el.value.trim() ? el.value.split(',').map(t=>t.trim()) : [];
	return () => {
		return {
			bridge:bridge.value.trim() || null, transport:transport.value,
			sources:tokens(sources).map(v=>/^(?:[a-f\d]{2}:){5}[a-f\d]{2}$/i.test(v)?{mac:v}:{ip:v}),
			ports:tokens(ports).map(v=>{
				const range = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(v);
				if (!range) throw 'invalid';
				const start = Number(range[1]), end = Number(range[2] ?? start);
				if (!start || end < start || end > 65535) throw 'invalid';
				return {start,end};
			})
		};
	};
}

function fields(section, current, refs) {
	const form = E('div', { 'class':'minos-fields' });
	const {field,input,select} = controls(form);
	if (section === 'node_details' || section === 'feeds')
		return sources.fields(section,current,refs,{form,field,input,select});
	if (profiles.tabs.some(([key])=>key===section))
		return [form,profiles.fields(section,current,refs,{form,field,input,select,routeName,canonicalBind})];
	const id = input('Идентификатор', current?.id ?? '', 'Латинские буквы, цифры, дефис, точка или подчёркивание.');
	id.disabled = !!current;
	if (section === 'rules' || section === 'route_profiles') {
		const value = routing.fields(form,section,current,refs,{selector:selectorFields,button,routeName});
		return [form,()=>({id:id.value.trim(),...value()})];
	}
	const enabled = field('Включено', E('input',{type:'checkbox'}));
	enabled.checked = current?.enabled ?? true;
	const base = () => ({ id:id.value.trim(), enabled:enabled.checked });
	if (section === 'listeners') {
		const kind = select('Протокол', [['mixed','SOCKS + HTTP'],['mixed_udp','SOCKS + HTTP и UDP'],['http','HTTP']],
			current?.kind ?? 'mixed');
		const bind = input('Адрес прослушивания',current?.bind ?? '127.0.0.1',
			'127.0.0.1 доступен на самом роутере. Адрес 0.0.0.0 или :: открывает прослушивание на IPv4 и IPv6.');
		const port = input('Порт',current?.port ?? '10800');
		const routes = [...refs.profiles.map(x=>({profile:x.id})),...refs.nodes.map(x=>({node:x.id})),'block','direct'];
		const route = select('Маршрут',routes.map(r=>[JSON.stringify(r),routeName(r)]),
			JSON.stringify(current?.route ?? routes[0]));
		form.append(E('p',{},current?.authenticated ? 'Существующие данные авторизации сохранятся.' :
			'Без авторизации. Ограничьте входящие подключения через firewall4.'));
		return [form, () => {
			if (!/^\d{1,5}$/.test(port.value) || +port.value < 1 || +port.value > 65535 || !route.value) throw 'invalid';
			return {...base(),kind:kind.value,bind:canonicalBind(bind.value.trim()),port:Number(port.value),
				route:JSON.parse(route.value),authenticated:current?.authenticated ?? false};
		}];
	}
	const readSelector = selectorFields(form,current?.selector);
	const protect = current?.action?.protect;
	const action = select('Действие',[['protect','Защитить'],['bypass','Напрямую, вне Kill Switch']],
		current?.action === 'bypass' ? 'bypass' : 'protect');
	const choices = rows => rows.map(r=>[r.id,r.id]);
	const profile = select('Профиль',choices(refs.profiles),protect?.profile ?? refs.profiles[0]?.id);
	const dns = select('DNS',choices(refs.dns),protect?.dns ?? refs.dns[0]?.id);
	function sync() {
		for (const el of [profile,dns]) el.parentElement.hidden = action.value === 'bypass';
	}
	action.addEventListener('change',sync);
	sync();
	return [form, () => {
		const selector = readSelector();
		if (action.value === 'bypass' && !selector.bridge && !selector.sources.length) throw 'scope';
		return {...base(),selector,action:action.value === 'bypass' ? 'bypass' :
			{protect:{profile:profile.value,dns:dns.value}}};
	}];
}

function equal(a,b) {
	if (a === b) return true;
	if (!a || !b || typeof a !== 'object' || typeof b !== 'object' ||
		Array.isArray(a) !== Array.isArray(b) || Object.keys(a).length !== Object.keys(b).length) return false;
	return Object.keys(a).every(k=>Object.prototype.hasOwnProperty.call(b,k) && equal(a[k],b[k]));
}

return baseclass.extend({
	create(api) {
		const message = E('p',{role:'status'});
		const body = E('div');
		const tools = E('div',{'class':'minos-tools'});
		const node = E('section',{id:'minos-access'},[tools,message,body]);
		let epoch = 0, section, base, state, pending = false, approval, expiry, fresh = 0, reconciliation;
		const tabs = [['acls','Правила доступа'],['listeners','Локальные прокси'],
			['rules','Правила маршрутизации'],['route_profiles','Профили маршрутизации'],
			['node_details','Узлы'],['feeds','Источники подписок'],...profiles.tabs];
		const freshForApply = () => state?.canApply && state.revision === base && Date.now() < fresh && !document.hidden;
		function invalidate() {
			epoch++;
			window.clearTimeout(expiry);
			if (approval) api.cancel(approval).catch(()=>{});
			approval = null;
			body.replaceChildren();
		}
		function fail(reason) {
			const messages = new Map([
				['denied','Нет прав. Обновите страницу для проверки доступа.'],
				['conflict','Настройки изменились. Откройте раздел снова.'],
				['mismatch','Ответ службы не совпадает с запросом. Откройте раздел снова.'],
				['expired_edit','Срок проверки истёк. Проверьте изменения снова.'],
				['no_changes','Настройки не изменились.'],
				['rejected','Изменение отклонено. Сохранены прежние настройки.'],
				['scope','Укажите мост или источники для исключения.'],
				['secure','Для ввода приватных данных нужен защищённый доступ.'],
				['dormant','Снимите флажок автоматического применения или включите проверки.'],
				['oversize','Изменение больше 4096 байт. Разделите условия между несколькими правилами.'],
				['duplicate','Правило повторяется в профиле. Уберите повтор или выберите другое правило.'],
				['invalid','Проверьте значения полей и диапазоны портов.'],
				['malformed','Проверьте идентификатор, адреса, ссылки и занятость портов.'],
				['uncertain','Результат неизвестен. Сверьте сохранённые настройки перед следующей правкой.']
			]);
			const hint = policy.unsaved(reason);
			message.textContent = hint ?? messages.get(reason) ?? 'Не удалось получить данные. Откройте раздел снова.';
			if (hint && body.querySelector('input[type=password]'))
				message.textContent += ' Для повторной проверки введите приватные данные заново.';
		}
		function suspend(clearDraft = false) {
			state = null;
			fresh = 0;
			// An in-flight review must also expire. Do not send a competing
			// cancel RPC while dispatching the other editor's transaction.
			if (clearDraft || approval || (body.inert && !pending)) {
				approval = null;
				invalidate();
				if (section) fail('expired_edit');
			}
		}
		function update(data,until) {
			state = data;
			fresh = until;
			// A permission lookup is still cancellable. Only a dispatched
			// submit must wait for reconciliation before processing updates.
			if ((pending && !approval) || !section) return;
			if (reconciliation && state && state.revision !== reconciliation.before) {
				const notice = state.revision === reconciliation.after ? 'Настройки применены.' :
					'Результат неизвестен. Сверьте сохранённые настройки перед следующей правкой.';
				open(section,notice);
				return;
			}
			if (base && state && state.revision !== base) {
				invalidate();
				base = null;
				fail('conflict');
			}
			else if (approval && !freshForApply()) {
				invalidate();
				fail('expired_edit');
			}
		}
		async function read(key,ticket) {
			const rows = [];
			let total;
			do {
				const page = await api.catalog({section:key,offset:rows.length});
				if (ticket !== epoch || page.revision !== base) throw 'conflict';
				if (page.section !== key || page.offset !== rows.length || !Number.isInteger(page.total) ||
					page.total < 0 || page.total > 1024 || (total !== undefined && total !== page.total) ||
					!Array.isArray(page.items) || page.items.length > 24 ||
					rows.length + page.items.length > page.total || (!page.items.length && rows.length < page.total) ||
					page.items.some(r=>typeof r?.id !== 'string')) throw 'mismatch';
				total = page.total;
				rows.push(...page.items);
			} while (rows.length < total);
			return rows;
		}
		async function open(key,notice='') {
			if (pending) return;
			reconciliation = null;
			invalidate();
			const ticket = epoch;
			section = key;
			base = state?.revision;
			for (const b of tools.children) b.setAttribute('aria-pressed',String(b.dataset.section === key));
			if (!base) return fail('unavailable');
			message.textContent = 'Загрузка…';
			try {
				const rows = await read(key,ticket);
				if (ticket !== epoch) return;
				message.textContent = notice || (key === 'node_details' ? 'Узлы из подписок обновляются вместе с источником.' :
					key === 'feeds' ? 'Новые источники создаются без автоматической загрузки. Расписание задаётся в разделе «Подписки».' :
					key === 'dns_profiles' ? 'Проверьте доступность выбранного источника и привяжите профиль в правилах доступа.' :
					key === 'subscription_schedules' ? 'Расписания существующих подписок. Адреса и фильтры сохранятся без изменений.' :
					key === 'updates' ? 'Сохранённое расписание не подтверждает запуск обновлений.' :
					key === 'rules' ? 'После создания правила укажите его маршрут в профиле.' :
					key === 'route_profiles' ? 'Порядок привязок определяет, куда отправится трафик.' :
					key === 'acls' ?
					'Сначала проверяются верхние правила. Прямые исключения обходят VPN и Kill Switch.' :
					'Для подключения укажите адрес и порт прокси на устройстве. Входящий доступ задаётся в firewall4.');
				if (api.edit && key !== 'subscription_schedules' && !(key==='updates' && rows.length===5))
					body.append(button('Добавить',()=>edit(null,rows.length,rows),true));
				if (!rows.length) body.append(E('p',{},'Записей пока нет.'));
				rows.forEach((item,index)=>{
					const actions = E('div',{'class':'minos-tools'});
					const row = E('article',{},[E('strong',{},text(item.id)),E('p',{},text(describe(item))),actions]);
					if (api.edit && !(key==='node_details' && item.subscription)) {
						const op = (op,index) => review({section,op,id:item.id,...(index == null ? {} : {index})}, item);
						actions.append(button('Изменить',()=>edit(item,index,rows)));
						if (key === 'acls' && index) actions.append(button('Выше',()=>op('move',index-1)));
						if (key === 'acls' && index < rows.length-1) actions.append(button('Ниже',()=>op('move',index+1)));
						if (key !== 'subscription_schedules' && !item.resolver?.doh)
							actions.append(button('Удалить',()=>op('remove')));
					}
					body.append(row);
				});
			} catch (error) {
				if (epoch === ticket) { body.replaceChildren(); fail(error); }
			}
		}
		async function edit(item,index,rows) {
			invalidate();
			const ticket = epoch;
			message.textContent = 'Загрузка…';
			try {
				const refs = {existing:rows.map(r=>r.id)};
				const needs = {acls:['profiles','dns'],listeners:['profiles','nodes'],rules:[],
					route_profiles:['profiles','nodes','rule_ids'],dns_profiles:['nodes','profiles'],
					subscription_schedules:['nodes'],updates:['nodes'],node_details:['profiles'],feeds:[]};
				for (const key of needs[section])
					refs[key] = await read(key,ticket);
				if (ticket !== epoch) return;
				const [form,value] = fields(section,item,refs);
				message.textContent = item ? 'Изменение записи' : 'Новая запись';
				body.append(form,E('div',{'class':'minos-tools'},[
					button('Проверить',()=>{
						try {
							const {private:secret,...next} = value();
							review({section,op:item?'replace':'insert',id:next.id,...(item?{}:{index}),value:next},item,secret);
						} catch (error) { fail(error); }
					},true),button('Отменить',()=>open(section))
				]));
			} catch (error) { if (epoch === ticket) fail(error); }
		}
		async function review(row,old,secret) {
			if (pending) return;
			if (!state) return fail('unavailable');
			const ticket = ++epoch;
			const revision = base;
			body.inert = true;
			try {
				await api.authorize();
				if (ticket !== epoch) return;
				const payload = {version:1,base_revision:revision,patch:{row}};
				if (secret) payload.private = secret;
				if (new TextEncoder().encode(JSON.stringify(payload)).length > 4096) throw 'oversize';
				const reply = await api.review(payload);
				if (ticket !== epoch) return;
				if (reply.version !== 1 || reply.base_revision !== revision ||
					typeof reply.edit_id !== 'string' || !/^[a-f0-9]{32}$/.test(reply.edit_id) ||
					!equal(reply.changes,{row}) || !equal(reply.warnings,['access_change'])) throw 'mismatch';
				approval = reply.edit_id;
				const title = {insert:'Добавить',replace:'Изменить',move:'Переместить',remove:'Удалить'}[row.op];
				message.textContent = title + ' «' + row.id + '»' + (row.index == null ? '' : ' на позицию ' + (row.index+1));
				const agree = E('input',{type:'checkbox'});
				// Preserve the editor itself, never a copy of the request. Private
				// controls were cleared by sources.fields before the review.
				const editor = Array.from(body.childNodes);
				const apply = button('Применить',()=>submit(ticket,agree,editor),true);
				apply.disabled = true;
				agree.addEventListener('change',()=>{apply.disabled = !agree.checked || !freshForApply();});
				body.replaceChildren();
				if (old) body.append(E('p',{},text('Сейчас · ' + describe(old))));
				if (row.value) body.append(E('p',{},text('После применения · ' + describe(row.value))));
				if (old && row.value?.kind === 'vless') body.append(E('p',{},
					'Ссылка полностью заменит параметры VLESS. Тайм-аут составит 60 с. Фрагментация и шум выключатся. Отпечаток будет взят из ссылки без прежнего переопределения.'));
				if (row.value?.kind === 'feed') body.append(E('p',{},old ?
					'Новый адрес будет использоваться при следующей загрузке. Существующее расписание сохранится.' :
					'Автоматическая загрузка выключена. Расписание можно задать отдельно.'));
				body.append(E('p',{},section === 'feeds' || section === 'node_details' ?
					'Проверьте идентификатор. Изменение затронет все связанные профили. Ссылки и адреса скрыты.' :
					section === 'dns_profiles' ? 'Проверьте маршрут DNS и доступность серверов. Ошибка может нарушить разрешение имён.' :
					section === 'updates' || section === 'subscription_schedules' ? 'Проверьте время, маршрут и разрешение автоматического применения.' :
					section === 'rules' || section === 'route_profiles' ?
					'Изменение затронет все связанные профили. Прямой маршрут выводит трафик без VPN.' :
					section === 'listeners' ?
					'Прямой прокси работает вне Kill Switch. Проверьте, кому разрешён доступ в firewall4.' :
					'Исключения и порядок правил могут разрешить прямой выход в интернет без Kill Switch.'),
					E('label',{},[agree,text(' Подтверждаю изменение доступа')]),
					E('div',{'class':'minos-tools'},[apply,button('Отменить',()=>open(section))]));
				if (!freshForApply()) body.append(E('p',{},'Для применения нужны подтверждённые данные службы.'));
				expiry = window.setTimeout(()=>{if (ticket === epoch && approval) {invalidate();fail('expired_edit');}},30000);
			} catch (error) { if (ticket === epoch) fail(error); }
			finally { body.inert = false; }
		}
		async function submit(ticket,agree,editor) {
			if (!agree.checked || pending || ticket !== epoch || !approval || !freshForApply()) return;
			pending = true;
			body.inert = true;
			const id = approval, before = base;
			let attempted = false, refusal;
			try {
				await api.authorize();
				if (ticket !== epoch || !freshForApply() || !agree.checked) throw 'expired_edit';
				attempted = true;
				approval = null;
				body.replaceChildren();
				message.textContent = 'Применяем изменения…';
				const answer = await api.submit({version:1,base_revision:base,edit_id:id,acknowledge_access:true});
				if (typeof answer.revision !== 'string' || !/^[1-9][0-9]{0,19}$/.test(answer.revision) ||
					BigInt(answer.revision) > 18446744073709551615n ||
					BigInt(answer.revision) <= BigInt(before)) throw 'uncertain';
				reconciliation = {before,after:answer.revision};
				message.textContent = 'Обновляем сохранённые настройки…';
			} catch (error) {
				if (attempted && policy.unsaved(error)) {
					if (ticket === epoch && before === base && !document.hidden) refusal = error;
					else fail(error);
				}
				else if (attempted && !['denied','conflict','expired_edit','rejected'].includes(error)) {
					reconciliation = {before};
					fail('uncertain');
				}
				else fail(error);
			} finally { pending = false; body.inert = false; }
			invalidate();
			if (refusal) {
				body.replaceChildren(...editor);
				fail(refusal);
			}
			else base = null;
			// A newer revision invalidates the restored form on refresh.
			if (attempted) await api.refresh();
		}
		for (const [key,label] of tabs) {
			const b = button(label,()=>open(key));
			b.dataset.section = key;
			tools.append(b);
		}
		return {node,update,suspend};
	}
});

'use strict';
'require baseclass';

const notes = {
	direct_ipset_replaced:'Для прямых маршрутов Minos заменяет механизм ipset PassWall2.',
	randomized_fingerprint:'Включён случайный отпечаток TLS.',
	insecure_tls:'В исходной конфигурации отключена проверка сертификата узла.',
	stale_schedule:'Устаревшие параметры расписания пропущены.',
	insecure_subscription:'Обновление небезопасной подписки требует проверки TLS.',
	inactive_local_keywords:'Неактивные локальные фильтры пропущены.',
	bridge_override:'Фактическое исключение охватывает дополнительные порты.',
	bridge_narrowed:'После перехода исключение сузится до записанных портов.',
	dns_path:'Обработку DNS возьмёт на себя Minos.',
	edns_privacy:'Задана подсеть EDNS. Её может видеть DNS-сервер.',
	guard_immediate:'Защита клиентов действует с начала переключения.',
	dual_stack_guard:'Защита распространяется и на IPv6.',
	firewall4_input:'Доступ клиентов к прокси регулируют правила входящего трафика firewall4.',
	legacy_metadata:'Служебные поля PassWall2 пропущены.',
	system_resolver:'Будет использоваться системный DNS. Шифрование зависит от его настроек.',
	local_doh_ownership:'Minos будет управлять связью dnsmasq с локальным DNS over HTTPS.',
	wildcard6:'У PassWall2 обнаружен прокси на всех IPv6-адресах.'
};
const failures = {
	source:'Не удалось прочитать сохранённые настройки PassWall2.',
	profiles:'Не удалось сверить файлы Xray с настройками.',
	sockets:'Не удалось подтвердить, что порты принадлежат ожидаемым процессам.',
	bridges:'Не удалось сопоставить исключения мостов с действующими правилами.',
	dns:'Выбранный путь DNS не подтверждён. Проверьте раздел DNS.',
	health:'Проверьте HTTPS-адрес, интервал и тайм-аут. Для удалённых узлов адрес обязателен.',
	unsupported:'В исходных настройках есть неподдерживаемые параметры.',
	changed:'Исходные данные изменились.',
	expired:'Время подтверждения истекло.',
	consent:'Подтвердите все изменения.',
	denied:'Недостаточно прав.',
	busy:'Служба занята.'
};
const counts=['sections','nodes','profiles','rules','acls','subscriptions','listeners','exposed',
	'widened','saved_full','effective_full','local_doh'];
function valid(s, choices) {
	return s && counts.every(k=>Number.isSafeInteger(s[k]) && s[k]>=0 && s[k]<=4096) &&
		s.sections>0 && s.profiles>0 && s.profiles<=128 && s.nodes<=1024 && s.acls<=1024 &&
		s.rules<=1024 && s.subscriptions<=128 && s.listeners<=128 &&
		s.nodes+s.profiles+s.rules+s.acls+s.subscriptions<=s.sections &&
		(!s.wildcard6 || s.exposed>0) &&
		(s.dns==='local'?s.local_doh>0 && s.local_doh<=16:s.local_doh===0) &&
		s.exposed<=s.listeners && s.effective_full<=s.acls && s.saved_full<=s.acls &&
		s.widened===(choices.bridges==='effective'?s.effective_full-s.saved_full:0) &&
		s.effective_full>=s.saved_full && typeof s.wildcard6==='boolean' &&
		s.health===choices.health && s.dns===choices.dns && s.bridges===choices.bridges &&
		Array.isArray(s.warnings) && s.warnings.length<=Object.keys(notes).length &&
		new Set(s.warnings).size===s.warnings.length &&
		s.warnings.includes('bridge_override')===(s.widened>0) &&
		s.warnings.includes('bridge_narrowed')===(s.effective_full>s.saved_full && s.bridges==='saved') &&
		s.warnings.includes('local_doh_ownership')===(s.dns==='local') &&
		s.warnings.includes('system_resolver')===(s.dns==='system') &&
		s.warnings.includes('wildcard6')===s.wildcard6 &&
		s.warnings.every(k=>typeof k==='string' && Object.hasOwn(notes,k));
}
function action(text,click) {
	return E('button',{type:'button',class:'btn cbi-button',click},[text]);
}
function select(items) {
	return E('select',{},Object.entries(items).map(([value,label])=>E('option',{value},[label])));
}
function field(name,input) { return E('label',{},[name,input]); }
function nonce(value) {
	return typeof value==='string' && /^[a-f0-9]{32}$/.test(value) && !/^0+$/.test(value);
}

return baseclass.extend({
	create(api) {
		const dns=select({original:'Как в PassWall2',local:'Локальный DNS over HTTPS',system:'Системный DNS'});
		const bridges=select({saved:'Только записанные порты',effective:'По правилам IPv4 PassWall2'});
		const probe=E('input',{type:'url',autocomplete:'off',spellcheck:'false',placeholder:'https://…'});
		const interval=E('input',{type:'number',min:10,value:60});
		const timeout=E('input',{type:'number',min:1,max:30,value:5});
		const message=E('p',{role:'status'}), details=E('div');
		const start=action('Проверить настройки',begin);
		const cancel=action('Отменить проект',()=>reset('Проект снят с просмотра.'));
		cancel.hidden=true;
		const node=E('details',{id:'minos-adoption'},[
			E('summary',{},['Подготовить перенос из PassWall2']),
			E('p',{},['Для первой настройки Minos. Проект хранится в памяти до двух минут с начала проверки. Подтверждение оставляет трафик на PassWall2.']),
			field('Обработка DNS',dns),field('Исключения сетевых мостов',bridges),
			field('Адрес проверки VPN с ответом HTTP 204',probe),
			E('p',{},['Укажите доверенный HTTPS-адрес для удалённых узлов. Для одних прямых маршрутов оставьте поле пустым.']),
			field('Интервал в секундах',interval),field('Тайм-аут в секундах',timeout),
			start,cancel,message,details
		]);
		let current, revision, until=0, timer, expiry;
		node.hidden=!api.edit;
		function fresh() { return revision==='0' && Date.now()<until && !document.hidden; }
		function reset(reason) {
			const old=current;
			current=null;
			clearTimeout(timer);
			clearTimeout(expiry);
			details.replaceChildren();
			message.textContent=reason;
			cancel.hidden=true;
			start.disabled=!fresh();
			if(old?.sent) api.call('discard',old.key).catch(()=>{});
		}
		function fail(job,error) {
			if(current!==job)return;
			const reason=typeof error==='string' && Object.hasOwn(failures,error)?failures[error]:'Проект недоступен.';
			reset(reason+' Повторите проверку.');
		}
		function check(job,r,states) {
			if(current!==job || !fresh() || Date.now()>=job.deadline)throw 'expired';
			if(r.id!==job.key.id || r.base_revision!==revision || !states.includes(r.state))throw 'invalid';
			const extra={review:['summary','review_id'],prepared:['summary','ticket'],failed:['reason']};
			const fields=['id','base_revision','state',...(extra[r.state] || [])];
			if(Object.keys(r).length!==fields.length || !fields.every(k=>Object.hasOwn(r,k)))throw 'invalid';
		}
		async function begin() {
			if(current || !fresh())return;
			const id=Array.from(crypto.getRandomValues(new Uint8Array(16)),b=>b.toString(16).padStart(2,'0')).join('');
			const job=current={key:{id,base_revision:revision},deadline:Date.now()+120000,
				choices:{dns:dns.value,bridges:bridges.value,health:!!probe.value}};
			start.disabled=true;
			cancel.hidden=false;
			message.textContent='Сверяем настройки с работающими службами…';
			expiry=setTimeout(()=>fail(job,'expired'),120000);
			try {
				await api.authorize(['propose','proposal','discard']);
				if(current!==job || !fresh())throw 'expired';
				if(probe.value && (!probe.value.startsWith('https://') || ![probe,interval,timeout].every(i=>i.value && i.checkValidity())))throw 'health';
				const health=probe.value?{probe:probe.value,interval_secs:interval.valueAsNumber,timeout_secs:timeout.valueAsNumber}:null;
				job.sent=true;
				const r=await api.call('propose',{...job.key,...job.choices,health});
				check(job,r,['checking']);
				read(job);
			}
			catch(error){fail(job,error);}
		}
		async function read(job) {
			try {
				const r=await api.call('proposal',job.key);
				check(job,r,job.confirming?['confirming','prepared','failed']:['checking','review','failed']);
				if(r.state==='failed')throw r.reason;
				if(['checking','confirming'].includes(r.state)){
					timer=setTimeout(()=>read(job),750);
					return;
				}
				if(!valid(r.summary,job.choices))throw 'invalid';
				if(job.confirming){
					if(!nonce(r.ticket) || r.ticket===job.key.id || r.ticket===job.review)throw 'invalid';
					if(JSON.stringify(job.summary)!==JSON.stringify(r.summary))throw 'changed';
					job.ticket=r.ticket;
					offer(job);
					message.textContent='Проект подтверждён. Трафик по-прежнему обслуживает PassWall2.';
					return;
				}
				if(!nonce(r.review_id) || r.review_id===job.key.id)throw 'invalid';
				job.review=r.review_id;
				job.summary=r.summary;
				show(job,r.review_id);
			}
			catch(error){fail(job,error);}
		}
		function eligible(job) {
			return current===job && node.open && node.isConnected && !node.hidden &&
				fresh() && Date.now()<job.deadline;
		}
		async function offer(job) {
			try {
				if (!await api.trial.ready() || !eligible(job)) return;
			}
			catch { return; }
			const launch=action('Начать пробный переход',async()=>{
				if (launch.disabled || !eligible(job)) return;
				launch.disabled=true;
				try {
					if (!await api.trial.ready(true)) throw 'denied';
					if (!eligible(job)) throw 'expired';
					// Hand off once. Closing the project must not send a discard
					// after the controller has consumed its preparation ticket.
					job.sent=false;
					reset('');
					probe.value='';
					api.trial.start({...job.key,ticket:job.ticket});
				}
				catch(error) {fail(job,error);}
			});
			details.append(E('p',{},['Minos временно заменит PassWall2 и изменит маршруты и обработку DNS. Связь может прерваться. На проверку будет до 120 секунд. Для сохранения потребуется отдельное подтверждение.']),
				E('p',{},['Оставьте вкладку открытой. После 20 секунд без связи служба начнёт возврат к PassWall2.']),launch);
		}
		function show(job,review_id) {
			const s=job.summary;
			message.textContent='Сверьте изменения и подтвердите проект.';
			const checks={};
			function consent(key,text) {
				checks[key]=E('input',{type:'checkbox',change:()=>{ok.disabled=!Object.values(checks).every(c=>c.checked);}});
				return E('label',{},[checks[key],' '+text]);
			}
			const ok=action('Подтвердить проект',async()=>{
				if(current!==job || ok.disabled || job.confirming)return;
				job.confirming=true;
				const body={...job.key,review_id,reviewed:checks.reviewed.checked,wider:!!checks.wider?.checked,exposure:!!checks.exposure?.checked};
				controls.remove();
				message.textContent='Повторно сверяем исходные данные…';
				try {
					await api.authorize(['propose','proposal','discard','approve']);
					if(current!==job || !fresh() || Date.now()>=job.deadline)throw 'expired';
					const r=await api.call('approve',body);
					check(job,r,['confirming']);
					read(job);
				}
				catch(error){fail(job,error);}
			});
			ok.disabled=true;
			const controls=E('div');
			if(s.widened)controls.append(consent('wider','Разрешаю расширить исключения на все порты. Затронуто правил — '+s.widened+'.'));
			if(s.exposed)controls.append(consent('exposure','Разрешаю прослушивание за пределами роутера с ограничениями firewall4. Прокси — '+s.exposed+'.'));
			controls.append(consent('reviewed','Я проверил параметры и различия.'),ok);
			details.replaceChildren(
				E('p',{},['Разделов — '+s.sections+', узлов — '+s.nodes+', профилей — '+s.profiles+', правил — '+s.rules+
					', правил доступа — '+s.acls+', подписок — '+s.subscriptions+', активных прокси — '+s.listeners+'.']),
				E('p',{},['Исключения на все порты. Сохранено — '+s.saved_full+', действует — '+s.effective_full+
					', в проекте — '+(s.saved_full+s.widened)+'. Локальных серверов DoH — '+s.local_doh+'.']),
				E('ul',{},s.warnings.map(k=>E('li',{},[notes[k]]))),controls);
		}
		for(const input of [dns,bridges,probe,interval,timeout])
			input.addEventListener('input',()=>{if(current)reset('Параметры изменились. Повторите проверку.');});
		window.addEventListener('pagehide',()=>{probe.value='';reset('');});
		node.addEventListener('toggle',()=>{if(!node.open){probe.value='';reset('');}});
		return {node,update(data,expires){
			const changed=revision!==data?.revision;
			revision=data?.revision;
			node.hidden=!api.edit || revision!=='0';
			until=expires || 0;
			if(changed || !fresh())reset(current?'Статус изменился. Повторите проверку.':'');
			start.disabled=!!current || !fresh();
		}};
	}
});

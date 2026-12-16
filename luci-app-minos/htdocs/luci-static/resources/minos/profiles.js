'use strict';
'require baseclass';

const days = [
	['daily','Каждый день'],['monday','Понедельник'],['tuesday','Вторник'],['wednesday','Среда'],
	['thursday','Четверг'],['friday','Пятница'],['saturday','Суббота'],['sunday','Воскресенье']
];
const components = [['geosite','GeoSite'],['geoip','GeoIP'],['xray','Xray'],['geoview','GeoView'],['minos','Minos']];
const names = {dns_profiles:'Профили DNS',subscription_schedules:'Подписки',updates:'Обновления'};

function time(s) {
	return [s.hour,s.minute].map(n=>String(n).padStart(2,'0')).join(':');
}
function routeSelect(ctx,label,selected,options) {
	return ctx.select(label,options.map(r=>[JSON.stringify(r),ctx.routeName(r)]),JSON.stringify(selected));
}
function checkbox(ctx,label,checked) {
	const input = ctx.field(label,E('input',{type:'checkbox'}));
	input.checked = checked;
	return input;
}
function split(value) {
	return value.trim() ? value.trim().split(/[,\s]+/) : [];
}

function schedule(section,current,refs,ctx) {
	const {form,select,field} = ctx;
	const id = section === 'updates' ?
		select('Компонент',components.filter(([key])=>current?.id===key || !refs.existing.includes(key)),
			current?.id ?? components.find(([key])=>!refs.existing.includes(key))?.[0]) :
		ctx.input('Подписка',current.id);
	id.disabled = !!current;
	const s = current?.schedule ?? {check:false,automatic:false,weekday:'daily',hour:0,minute:0,route:'direct'};
	const check = checkbox(ctx,'Проверять обновления',s.check);
	const automatic = checkbox(ctx,'Применять автоматически',s.automatic);
	function sync() {
		automatic.disabled = !check.checked && !automatic.checked;
	}
	sync();
	check.addEventListener('change',()=>{
		if (!check.checked) automatic.checked = false;
		sync();
	});
	automatic.addEventListener('change',sync);
	const day = select('День недели',days,s.weekday);
	const at = field('Время на роутере',E('input',{type:'time',value:time(s)}));
	const options = ['direct',...refs.nodes.map(n=>({node:n.id}))];
	if (s.route?.profile || s.route === 'block') options.push(s.route);
	const route = routeSelect(ctx,'Маршрут загрузки',s.route,options);
	form.append(E('p',{},'Для загрузки выберите прямой маршрут или отдельный узел. При недоступности узла прямой маршрут автоматически не подставляется.'));
	return () => {
		if (!check.checked && automatic.checked) throw 'dormant';
		if (!/^\d\d:\d\d$/.test(at.value) || !route.value || !id.value || !day.value) throw 'invalid';
		const [hour,minute] = at.value.split(':').map(Number);
		return {id:id.value,schedule:{check:check.checked,automatic:automatic.checked,weekday:day.value,
			hour,minute,route:JSON.parse(route.value)}};
	};
}

function dns(current,refs,ctx) {
	const {form,select,input,field,canonicalBind} = ctx;
	const id = input('Идентификатор',current?.id ?? '');
	id.disabled = !!current;
	const r = current?.resolver ?? 'system';
	const choices = [['system','Системный DNS'],['dnsmasq','dnsmasq и локальный DoH'],['tunnel_tcp','TCP через узел']];
	if (r.doh) choices.push(['doh','Сохранённый сервер DoH']);
	const kind = select('Источник DNS',choices,r === 'system' ? r : Object.keys(r)[0]);
	kind.disabled = !!r.doh;
	const explanation = E('p');
	form.append(explanation);
	const local = input('Локальные серверы DoH',r.dnsmasq?.local_doh.join(', ') ?? '');
	const upstream = input('Сервер DNS и порт',r.tunnel_tcp?.upstream ?? '');
	const node = select('Узел DNS',refs.nodes.map(n=>[n.id,n.id]),r.tunnel_tcp?.node ?? refs.nodes[0]?.id);
	const route = r.doh ? routeSelect(ctx,'Маршрут DoH',r.doh.route,['direct','block',
		...refs.nodes.map(n=>({node:n.id})),...refs.profiles.map(p=>({profile:p.id}))]) : null;
	function update() {
		local.parentElement.hidden = kind.value !== 'dnsmasq';
		for (const el of [upstream,node]) el.parentElement.hidden = kind.value !== 'tunnel_tcp';
		explanation.textContent = {
			system:'Используются настройки OpenWrt. Этот выбор сам по себе не шифрует запросы.',
			dnsmasq:'Нужны dnsmasq и запущенные локальные службы DoH. Укажите адреса через запятую, например 127.0.0.1:5053.',
			tunnel_tcp:refs.nodes.length ? 'Укажите IP и порт, например 9.9.9.9:53 или [2001:db8::1]:53.' :
				'Сначала добавьте узел для туннеля.',
			doh:'Адрес сервера скрыт и сохранится при изменении маршрута. Для другого источника создайте отдельный профиль.'
		}[kind.value];
	}
	kind.addEventListener('change',update);
	update();
	const intercept = checkbox(ctx,'Перехватывать порт 53',current?.intercept_53 ?? true);
	const block = checkbox(ctx,'Блокировать порт 853',current?.block_853 ?? true);
	const fake = checkbox(ctx,'FakeDNS',current?.fake_dns ?? false);
	const boot = input('Начальные серверы DNS',current?.bootstrap.join(', ') ?? '','IP-адреса через запятую.');
	const subnet = input('Подсеть EDNS',current?.edns_subnet ?? '','Необязательное поле. Сервер DNS получит сведения об этой сети.');
	const hosts = field('Локальные записи',E('textarea',{rows:3,spellcheck:'false'}),
		'Одна строка на домен. Например, lab.example 192.0.2.1 2001:db8::1');
	hosts.value = (current?.hosts ?? []).map(h=>[h.domain,...h.addresses].join(' ')).join('\n');
	function address(value) {
		if (r.dnsmasq?.local_doh.includes(value) || r.tunnel_tcp?.upstream === value) return value;
		const match = /^(?:\[([a-f\d:.]+)\]|([\d.]+)):(\d{1,5})$/i.exec(value.trim());
		if (!match || +match[3]<1 || +match[3]>65535) throw 'invalid';
		return (match[1]?'['+canonicalBind(match[1])+']':match[2])+':'+Number(match[3]);
	}
	return () => {
		let resolver;
		switch (kind.value) {
		case 'system': resolver='system'; break;
		case 'dnsmasq': resolver={dnsmasq:{local_doh:split(local.value).map(address)}}; break;
		case 'doh': resolver={doh:{route:JSON.parse(route.value)}}; break;
		case 'tunnel_tcp':
			if (!node.value) throw 'invalid';
			resolver={tunnel_tcp:{upstream:address(upstream.value),node:node.value}};
			break;
		default: throw 'invalid';
		}
		return {id:id.value.trim(),resolver,intercept_53:intercept.checked,block_853:block.checked,
			fake_dns:fake.checked,bootstrap:split(boot.value).map(canonicalBind),edns_subnet:subnet.value.trim()||null,
			hosts:hosts.value.split('\n').filter(line=>line.trim()).map(line=>{
				const [domain,...addresses]=split(line);
				return {domain,addresses:addresses.map(canonicalBind)};
			})};
	};
}

return baseclass.extend({
	tabs:Object.entries(names),
	fields(section,item,refs,ctx) {
		return section === 'dns_profiles' ? dns(item,refs,ctx) : schedule(section,item,refs,ctx);
	},
	describe(item,routeName) {
		const s = item.schedule;
		if (s) return [s.check ? 'Проверки включены' : 'Проверки выключены',
			s.automatic ? 'автоприменение разрешено' : 'автоприменение выключено',
			new Map(days).get(s.weekday),time(s),routeName(s.route)].join(' · ');
		const r = item.resolver;
		return [r==='system' ? 'Системный DNS' : r.dnsmasq ? 'dnsmasq · '+r.dnsmasq.local_doh.join(', ') :
			r.doh ? 'DoH · '+routeName(r.doh.route) : 'TCP · '+r.tunnel_tcp.upstream+' через '+r.tunnel_tcp.node,
			item.intercept_53?'Перехват 53 включён':'Без перехвата 53',item.block_853?'853 заблокирован':'Без блокировки 853',
			item.fake_dns?'FakeDNS включён':'FakeDNS выключен',item.edns_subnet && 'EDNS '+item.edns_subnet,
			item.bootstrap.length ? 'Начальные серверы '+item.bootstrap.join(', ') : '',
			...item.hosts.map(h=>h.domain+' → '+h.addresses.join(', '))].filter(Boolean).join(' · ');
	}
});

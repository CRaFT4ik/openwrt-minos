'use strict';
'require baseclass';

const protocolLabels = [['http','HTTP'],['tls','TLS'],['bittorrent','BitTorrent'],['quic','QUIC'],['dns','DNS']];
const strategies = [['as_is','Без разрешения IP'],['ip_if_non_match','Искать IP при отсутствии совпадения'],['ip_on_demand','Искать IP по требованию']];
const sniffing = [['off','Выключено'],['route_only','Только для маршрутизации'],['override','Подменять адрес назначения']];
const matcher = [['hybrid','Гибридный'],['linear','Линейный']];
const domainKinds = new Set(['suffix','full','geosite','keyword','regexp']);

function format(items) {
	return items.map(x => {
		const [kind,value] = Object.entries(x)[0];
		return kind === 'ip' ? value : kind + ':' + value;
	});
}
function lines(input, ip) {
	return input.value.split('\n').filter(s=>s.trim()).map(line=>{
		if (ip) return line.startsWith('geoip:') ? {geoip:line.slice(6)} : {ip:line.trim()};
		const i = line.indexOf(':');
		if (i < 0) return {suffix:line.trim()};
		const kind = line.slice(0,i);
		if (!domainKinds.has(kind)) throw 'invalid';
		return {[kind]:line.slice(i+1)};
	});
}
function text(value) {
	return document.createTextNode(String(value));
}

function field(node,label,element,hint) {
	element.setAttribute('aria-label',label);
	node.append(E('label',{},[E('span',{},label),element]));
	if (hint) node.append(E('small',{},hint));
	return element;
}
function toggle(node,label,value) {
	const input = field(node,label,E('input',{type:'checkbox'}));
	input.checked = value;
	return input;
}
function choice(node,label,options,selected) {
	const element = field(node,label,E('select',{},options.map(([value,name])=>E('option',{value},text(name)))));
	element.value = selected;
	return element;
}
function rows(parent, initial, build, title, action, limit, button, ordered) {
	const items = [], holder = E('div');
	const add = button(action,()=>append(null));
	parent.append(holder,add);
	function refresh() {
		add.disabled = items.length >= limit;
		for (const [i,item] of items.entries()) {
			const controls = E('div',{'class':'minos-tools'});
			const move = n => {
				items.splice(i,1);
				items.splice(i+n,0,item);
				refresh();
			};
			if (ordered && i) controls.append(button('Выше',()=>move(-1)));
			if (ordered && i+1<items.length) controls.append(button('Ниже',()=>move(1)));
			if (ordered || items.length>1) controls.append(button('Убрать',()=>{
				items.splice(i,1); item.node.remove(); refresh();
			}));
			item.caption.replaceChildren(text(title+' '+(i+1)),controls);
			holder.append(item.node);
		}
	}
	function append(value, defer=false) {
		const caption = E('div',{'class':'minos-row-title'});
		const node = E('section',{'class':'minos-subrow'},[caption]);
		items.push({node,caption,value:build(node,value)});
		if (!defer) refresh();
	}
	for (const value of initial) append(value,true);
	refresh();
	return () => items.map(item=>item.value());
}
function rule(parent, current, helpers) {
	parent.append(E('p',{},'Условия внутри варианта действуют вместе. Достаточно совпадения с одним из вариантов.'));
	return rows(parent,current?.alternatives ?? [null],(node,a)=>{
		const area = (label,list,hint) => field(node,label,E('textarea',{rows:3,spellcheck:'false'},
			text(format(list ?? []).join('\n'))),hint);
		const domains = area('Домены',a?.domains,'По одному в строке. Например, geosite:category-ru, full:example.org или suffix:example.org. Также доступны keyword: и regexp:.');
		const exclude = area('Исключить домены',a?.exclude_domains,'Используйте тот же формат, что для доменов.');
		const ips = area('IP назначения',a?.ips,'По одному адресу, подсети или категории в строке. Например, geoip:ru.');
		const selector = helpers.selector(node,a?.selector);
		const checks = protocolLabels.map(([id,label])=>[id,toggle(node,label,a?.protocols.includes(id) ?? false)]);
		return () => {
			const selected = checks.filter(([,el])=>el.checked).map(([id])=>id);
			const original = a?.protocols ?? [];
			const unchanged = selected.length === new Set(original).size && original.every(id=>selected.includes(id));
			const protocols = unchanged ? original : selected;
			return {selector:selector(),domains:lines(domains,false),exclude_domains:lines(exclude,false),ips:lines(ips,true),protocols};
		};
	},'Вариант','Добавить вариант',64,helpers.button,false);
}
function profile(parent,current,refs,helpers) {
	const strategy = choice(parent,'Разрешение адресов',strategies,current?.strategy ?? 'as_is');
	const sniff = choice(parent,'Определение домена',sniffing,current?.sniffing ?? 'route_only');
	const match = choice(parent,'Поиск домена',matcher,current?.matcher ?? 'hybrid');
	const geo = toggle(parent,'GeoView для IP',current?.geoview_ip ?? false);
	const fake = toggle(parent,'FakeDNS',current?.fake_dns ?? false);
	const routes = ['block','direct',...refs.nodes.map(n=>({node:n.id})),
		...refs.profiles.filter(p=>p.id!==current?.id).map(p=>({profile:p.id}))];
	function target(node,label,route,binding) {
		const all = binding ? ['default',...routes] : routes;
		return choice(node,label,all.map(r=>[JSON.stringify(r),helpers.routeName(r)]),JSON.stringify(route));
	}
	const fallback = target(parent,'Если ничего не подошло',current?.fallback ?? 'block',false);
	parent.append(E('p',{},'Проверка идёт сверху вниз до первого совпадения. «По умолчанию» использует маршрут профиля.'));
	const bindings = rows(parent,current?.bindings ?? [],(node,b)=>{
		const rule = choice(node,'Правило',refs.rule_ids.map(r=>[r.id,r.id]),b?.rule ?? refs.rule_ids[0]?.id);
		const enabled = toggle(node,'Использовать правило',b?.enabled ?? true);
		const route = target(node,'Маршрут',b?.route ?? 'default',true);
		const fakeDns = toggle(node,'FakeDNS для правила',b?.fake_dns ?? false);
		return () => {
			if (!rule.value || !route.value) throw 'invalid';
			return {rule:rule.value,enabled:enabled.checked,route:JSON.parse(route.value),fake_dns:fakeDns.checked};
		};
	},'Приоритет','Связать правило',1024,helpers.button,true);
	if (!refs.rule_ids.length) parent.append(E('p',{},'Сначала создайте правило маршрутизации.'));
	return () => {
		const selected = bindings();
		if (new Set(selected.map(b=>b.rule)).size !== selected.length) throw 'duplicate';
		return {strategy:strategy.value,sniffing:sniff.value,matcher:match.value,geoview_ip:geo.checked,
			fake_dns:fake.checked,bindings:selected,fallback:JSON.parse(fallback.value)};
	};
}
return baseclass.extend({
	fields(parent,section,item,refs,helpers) {
		if (section === 'rules') {
			const alternatives = rule(parent,item,helpers);
			return () => ({alternatives:alternatives()});
		}
		return profile(parent,item,refs,helpers);
	},
	describe(item,helpers) {
		if (item.alternatives) return item.alternatives.map((a,i)=>[
			'Вариант '+(i+1),a.domains.length ? 'Домены — '+format(a.domains).join(', ') : '',
			a.exclude_domains.length ? 'Исключить домены — '+format(a.exclude_domains).join(', ') : '',
			a.ips.length ? 'IP назначения — '+format(a.ips).join(', ') : '',
			a.protocols.length ? 'Протоколы — '+a.protocols.join(', ') : '',
			a.selector.bridge && 'Мост — '+a.selector.bridge,
			a.selector.sources.length ? 'Источники — '+helpers.sourceList(a.selector) : '',
			a.selector.ports.length ? 'Порты назначения — '+helpers.portList(a.selector) : '',
			'Транспорт — '+(a.selector.transport === 'both' ? 'TCP и UDP' : a.selector.transport.toUpperCase())
		].filter(Boolean).join(' · ')).join(' ИЛИ ');
		const label = (options,key)=>new Map(options).get(key);
		return [label(strategies,item.strategy),label(sniffing,item.sniffing),label(matcher,item.matcher),
			item.geoview_ip ? 'GeoView включён' : 'GeoView выключен',item.fake_dns ? 'FakeDNS включён' : 'FakeDNS выключен',
			...item.bindings.map((b,i)=>(i+1)+'. '+b.rule+' → '+helpers.routeName(b.route)+(b.enabled?'':' (выключено)')+
				(b.fake_dns?' (FakeDNS)':'')),'Остальное → '+helpers.routeName(item.fallback)].join(' · ');
	}
});

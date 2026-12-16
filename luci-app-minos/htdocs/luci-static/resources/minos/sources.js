'use strict';
'require baseclass';

const types = [['vless','VLESS · REALITY Vision'],['socks','SOCKS'],['shunt','Профиль маршрутизации']];
function kindOf(item) {
	return item?.kind === 'vless_reality_vision' ? 'vless' : item?.kind;
}
return baseclass.extend({
	describe(item) {
		const kind = kindOf(item);
		return [new Map(types).get(kind) || 'Подписка HTTPS',item.profile,
			item.subscription && 'Из подписки '+item.subscription,
			item.fingerprint,item.insecure && 'Проверьте параметры TLS'].filter(Boolean).join(' · ');
	},
	fields(section,item,refs,ctx) {
		const {input,select,form,field} = ctx;
		const id = input('Идентификатор',item?.id ?? '','Публичное имя. Не вводите сюда ссылку или пароль.');
		id.disabled = !!item;
		const feed = section === 'feeds';
		const type = feed ? null : select('Тип узла',types,kindOf(item) ?? 'vless');
		if (type) type.disabled = !!item;
		const secure = window.isSecureContext && (location.protocol === 'https:' ||
			['127.0.0.1','[::1]','localhost'].includes(location.hostname));
		const tip = E('p');
		form.append(tip);
		const area = E('div');
		form.append(area);
		const kind = ()=>feed?'feed':type.value;
		let read;
		function build() {
			area.replaceChildren();
			read = null;
			const k = kind();
			if (k === 'shunt') {
				tip.textContent = 'Узел передаёт трафик выбранному профилю. Циклические ссылки запрещены.';
				const profile = select('Профиль',refs.profiles.map(r=>[r.id,r.id]),item?.profile ?? refs.profiles[0]?.id);
				area.append(profile.parentElement);
				read = () => {
					if (!profile.value) throw 'invalid';
					return {profile:profile.value};
				};
				return;
			}
			if (!secure) {
				tip.textContent = 'Для ввода приватных данных откройте LuCI через HTTPS.';
				return;
			}
			tip.textContent = feed ? 'Введите полный HTTPS URL. При замене адреса расписание и фильтры сохранятся.' :
				k === 'vless' ? 'Поддерживается одна ссылка VLESS с REALITY и Vision. Новые параметры полностью заменят настройки узла.' :
				'Поддерживаются узлы SOCKS без авторизации.';
			const secret = field(feed?'URL подписки':k==='vless'?'Ссылка VLESS':'Адрес узла',
				E('input',{type:'password',autocomplete:'new-password',spellcheck:'false',autocapitalize:'none'}));
			area.append(secret.parentElement);
			const port = k==='socks'?input('Порт','1080'):null;
			if (port) area.append(port.parentElement);
			read = () => {
				const raw = secret.value.trim();
				secret.value = '';
				if (!raw) throw 'invalid';
				if (k==='vless' && raw.startsWith('vless://') && !/vless:\/\//i.test(raw.slice(8)))
					return {private:{link:raw}};
				if (k==='feed' && raw.startsWith('https://')) return {private:{url:raw}};
				if (k==='socks' && /^\d{1,5}$/.test(port.value) && +port.value>0 && +port.value<=65535)
					return {private:{host:raw,port:Number(port.value)}};
				throw 'invalid';
			};
		}
		type?.addEventListener('change',build);
		build();
		return [form,()=>{
			if (!read) throw 'secure';
			return {id:id.value.trim(),kind:kind(),...read()};
		}];
	}
});

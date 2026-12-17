'use strict';
'require baseclass';

function button(label, click) {
	return E('button', { type:'button', class:'btn cbi-button', click }, [label]);
}
function nonce(s) {
	return typeof s === 'string' && /^[0-9a-f]{32}$/.test(s) && !/^0+$/.test(s);
}
function exact(result, names) {
	return result && typeof result === 'object' && !Array.isArray(result) && Object.keys(result).length === names.length &&
		names.every(name => Object.hasOwn(result, name));
}
function listeners(text) {
	const list = text.split(',').map(p => p.trim());
	if (list.length > 16 || new Set(list).size !== list.length ||
		list.some(p => !/^[1-9]\d{0,4}$/.test(p) || +p > 65535 || p === '53')) return null;
	return list.map(p => '127.0.0.1:' + p);
}
function endpoint(url, ip) {
	let parsed;
	try { parsed = new URL(url); } catch { return false; }
	if (!/^https:\/\/[^/?#]/.test(url) || /[\s\\#"]/.test(url) || /^https:\/\/[^/?]*@/.test(url) ||
		parsed.username || parsed.password || parsed.port === '0') return false;
	const literal = parsed.hostname.startsWith('[') || /^\d+(\.\d+){3}$/.test(parsed.hostname);
	if (!ip) return literal;
	if (!/^[\da-fA-F.:]+$/.test(ip)) return false;
	try {
		const host = new URL('https://' + (ip.includes(':') ? '[' + ip + ']' : ip)).hostname;
		return (host.startsWith('[') || host === ip && /^\d+(\.\d+){3}$/.test(host)) &&
			(!literal || host === parsed.hostname);
	} catch { return false; }
}

return baseclass.extend({
	create(api) {
		const url = E('input', {type:'url', autocomplete:'off', spellcheck:'false', maxlength:4096, placeholder:'https://…'});
		const ip = E('input', {type:'text', autocomplete:'off', spellcheck:'false', maxlength:45});
		const dns = E('select', {autocomplete:'off'}, [
			E('option', {value:'system'}, ['Системный DNS']),
			E('option', {value:'local_doh'}, ['Локальный https-dns-proxy'])
		]);
		const ports = E('input', {type:'text', autocomplete:'off', spellcheck:'false', maxlength:128});
		const portField = E('label', {}, ['Порты https-dns-proxy', ports]);
		const explanation = E('p');
		const exclusive = E('input', {type:'checkbox', autocomplete:'off'});
		const wan = E('input', {type:'checkbox', autocomplete:'off'});
		const start = button('Проверить план', begin);
		const submit = button('Подтвердить запуск после перезагрузки', confirm);
		const cancel = button('Отменить', discard);
		const message = E('p', {role:'status'});
		const fields = E('div', {class:'minos-setup-fields'}, [
			E('label', {}, ['HTTPS-адрес проверки', url]),
			E('p', {}, ['Укажите доверенный адрес с ответом HTTP 204. Minos будет проверять через него работу VPN. Не вставляйте ссылки с паролями или токенами.']),
			E('label', {}, ['IP-адрес сервера', ip]),
			E('p', {}, ['Для доменного имени укажите публичный IP сервера проверки. Если IP уже есть в адресе, оставьте поле пустым.']),
			E('label', {}, ['DNS при запуске', dns]), explanation, portField,
			E('label', {}, [exclusive, ' Исключительное управление. У меня есть резервная копия и локальный доступ к роутеру. Другие VPN, перенаправления DNS, ускорение трафика и обходные маршруты отключены.'])
		]);
		const target = E('p'), address = E('p'), resolution = E('p');
		const change = E('label', {}, [wan, ' Изменить автозапуск WAN. Minos будет управлять запуском WAN. При сбое можно потерять доступ через WAN или загрузить прежнюю сеть без защиты. Проверьте состояние после перезагрузки.']);
		const plan = E('div', {class:'minos-setup-plan'}, [
			E('h4', {}, ['План первого запуска']), target, address, resolution,
			E('p', {}, ['Сейчас сеть не изменится. После перезагрузки при успешном запуске Minos сам роутер будет выходить в интернет напрямую. Доступ клиентов в интернет будет заблокирован до подключения VPN.']),
			change
		]);
		const actions = E('div', {class:'minos-setup-actions'});
		const node = E('section', {id:'minos-setup-form', hidden:true}, [
			fields, message, actions
		]);
		let current, running = false, denied = false, wanChange, timer, expiry;

		function render() {
			api.busy(running || !!current);
			const review = current?.phase === 'review';
			fields.hidden = start.hidden = denied || !!current;
			url.disabled = ip.disabled = exclusive.disabled = dns.disabled = running || !!current;
			const local = dns.value === 'local_doh';
			ports.disabled = running || !!current || !local;
			portField.hidden = !local;
			explanation.textContent = local ?
				'Для уже настроенной службы https-dns-proxy. Укажите через запятую все её порты на 127.0.0.1. Список должен совпадать с настройками dnsmasq. Minos не устанавливает эту службу. При первом запуске Minos изменит настройку dnsmasq, чтобы роутер использовал только локальный DNS.' :
				'Используйте обычный DNS роутера. Если dnsmasq уже обращается к https-dns-proxy, выберите локальную службу.';
			start.disabled = denied || running || !exclusive.checked || !url.value;
			if (review) {
				if (!plan.parentNode) node.insertBefore(plan, message);
				if (wanChange && !change.parentNode) plan.append(change);
				else if (!wanChange) change.remove();
			}
			else plan.remove();
			if (!current) actions.replaceChildren(start);
			else if (review) actions.replaceChildren(submit, cancel);
			else actions.replaceChildren(cancel);
			wan.disabled = running || !review;
			submit.disabled = running || !review || (wanChange && !wan.checked);
			cancel.hidden = !current;
			cancel.disabled = running;
		}
		function clear() {
			clearTimeout(timer);
			clearTimeout(expiry);
			current = null;
			denied = false;
			wan.checked = exclusive.checked = false;
			dns.value = 'system';
			ports.value = '5053, 5054, 5055';
			resolution.textContent = '';
			url.value = ip.value = target.textContent = address.textContent = message.textContent = '';
			render();
		}
		function reset() {
			const uncertain = current?.finishing;
			node.hidden = true;
			clear();
			if (uncertain) api.pending();
		}
		function show(changeWan) {
			if (current || typeof changeWan !== 'boolean' || document.hidden || running || !api.live()) return;
			wanChange = changeWan;
			clear();
			node.hidden = false;
		}
		function valid(job) {
			if (current !== job) return false;
			if (node.hidden || !node.isConnected || document.hidden || !node.getClientRects().length ||
				getComputedStyle(node).visibility !== 'visible' || !api.live() || Date.now() >= job.end) {
				reset();
				return false;
			}
			return true;
		}
		function begin() {
			if (current || start.disabled || !exclusive.checked || running || node.hidden) return;
			if (!endpoint(url.value, ip.value)) {
				message.textContent = 'Проверьте HTTPS-адрес без логина и пароля. Для доменного имени нужен IP-адрес.';
				return;
			}
			const local = dns.value === 'local_doh' ? listeners(ports.value) : null;
			if (dns.value !== 'system' && !local) {
				message.textContent = 'Проверьте порты. Укажите от 1 до 16 разных номеров от 1 до 65535 через запятую, без ведущих нулей. Порт 53 занят системным DNS.';
				return;
			}
			let operation;
			try {
				operation = Array.from(crypto.getRandomValues(new Uint8Array(16)),
					b => b.toString(16).padStart(2, '0')).join('');
			} catch {}
			if (!nonce(operation)) {
				message.textContent = 'Браузер не смог создать код запроса. Обновите страницу.';
				return;
			}
			const job = current = {operation, local, url:url.value, ip:ip.value || null, phase:'checking', end:Date.now()+120000};
			expiry = setTimeout(() => {
				if (current !== job) return;
				if (job.finishing) return reset();
				clear();
				message.textContent = 'Время подтверждения истекло. Проверьте план заново.';
			}, 120000);
			message.textContent = 'Проверяем условия запуска…';
			run(job, 'setup_review');
		}
		function confirm() {
			if (running || submit.disabled || current?.phase !== 'review' || !exclusive.checked || (wanChange && !wan.checked)) return;
			current.phase = 'confirming';
			message.textContent = 'Повторно проверяем условия запуска. Оставьте вкладку открытой.';
			run(current, 'setup_confirm');
		}
		function discard() {
			if (!current || running || cancel.disabled) return;
			clearTimeout(timer);
			run(current, 'setup_cancel');
		}
		function later(job, method) {
			timer = setTimeout(() => run(job, method), 600);
		}
		async function run(job, method) {
			if (running || !valid(job)) return;
			running = true;
			render();
			try {
				if (await api.authorize() === false) throw 'denied';
				if (!valid(job)) return;
				const body = {operation:job.operation};
				if (method === 'setup_review') {
					Object.assign(body, {url:job.url, ip:job.ip, exclusive:true});
					if (job.local) body.local_doh = job.local;
				}
				if (method === 'setup_confirm' || method === 'setup_finish') {
					if (!exclusive.checked || (wanChange && !wan.checked)) throw 'denied';
					body.review = job.review;
					if (method === 'setup_confirm') Object.assign(body, {exclusive:true, wan_change:wanChange});
					else job.finishing = true;
				}
				const r = await api.call(method, body);
				if (!valid(job)) return;
				if (method === 'setup_cancel') {
					if (!exact(r, [])) throw 'malformed';
					clear();
					message.textContent = 'План отменён.';
					return;
				}
				if (r?.operation !== job.operation) throw 'malformed';
				if (method === 'setup_review' || method === 'setup_poll') {
					if (!exact(r, ['operation','review','wan_change'])) throw 'malformed';
					if (r.review === null && r.wan_change === null) return later(job, 'setup_poll');
					if (method !== 'setup_poll' || !nonce(r.review) || r.review === job.operation || r.wan_change !== wanChange)
						throw 'malformed';
					job.review = r.review;
					job.phase = 'review';
					target.textContent = job.url;
					address.hidden = !job.ip;
					address.textContent = job.ip || '';
					resolution.textContent = job.local ?
						'Системный dnsmasq будет отправлять запросы в https-dns-proxy на ' + job.local.join(', ') + '. После перезагрузки Minos отключит автозамену списка DNS в dnsmasq (localuse=0). Пока локальный DNS недоступен, роутер не сможет обращаться к сайтам по имени. Если порты не совпадут, Minos не запустит VPN.' :
						'Системный DNS роутера.';
					message.textContent = 'Сверьте адрес и последствия запуска. На подтверждение есть две минуты с начала проверки.';
					return;
				}
				if (!exact(r, ['operation','staged']) || typeof r.staged !== 'boolean' ||
					(method === 'setup_confirm' && r.staged)) throw 'malformed';
				job.finishing = false;
				if (!r.staged) return later(job, 'setup_finish');
				reset();
				api.done();
			}
			catch (error) {
				if (current !== job) return;
				// The controller reserves this refusal for checks before
				// the writer starts, even on the final confirmation call.
				if (error === 'unsupported_dns' && method !== 'setup_cancel') {
					clear();
					if (job.local) {
						dns.value = 'local_doh';
						ports.value = job.local.map(s => s.split(':')[1]).join(', ');
					}
					message.textContent = 'План не сохранён. Проверьте DNS. ' + (job.local ?
						'Убедитесь, что https-dns-proxy работает на всех указанных портах, а dnsmasq использует только эти порты без резервного DNS. Отключите автоматическую перезапись серверов и принудительное перенаправление DNS в настройках https-dns-proxy.' :
						'Убедитесь, что dnsmasq использует доступные внешние серверы. Если работает локальный https-dns-proxy, выберите его и укажите порты.');
					return;
				}
				if (job.finishing) return reset();
				clear();
				denied = error === 'denied';
				message.textContent = denied ? 'Не удалось подтвердить права. Обновите страницу.' :
					error === 'busy' ? 'Служба занята. Проверьте план позже.' :
					'Служба не подтвердила план. Проверьте систему и адрес, затем начните заново.';
			}
			finally {
				running = false;
				render();
			}
		}
		function changeDns() {
			if (current || running) return;
			exclusive.checked = false;
			message.textContent = '';
			render();
		}
		dns.addEventListener('change', changeDns);
		ports.addEventListener('input', changeDns);
		url.addEventListener('input', render);
		exclusive.addEventListener('change', render);
		wan.addEventListener('change', render);
		document.addEventListener('visibilitychange', () => { if (document.hidden) reset(); });
		window.addEventListener('pagehide', reset);
		reset();
		return {node, show, reset};
	}
});

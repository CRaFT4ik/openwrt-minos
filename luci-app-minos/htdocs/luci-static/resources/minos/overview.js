'use strict';
'require baseclass';

const fields = {
	client_vpn: ['VPN для клиентов', 'Трафик устройств в локальной сети и выбранных мостов Docker.'],
	router_vpn: ['VPN для роутера', 'Новые исходящие соединения роутера. Ответы на SSH с WAN идут напрямую.'],
	kill_switch: ['Kill Switch', 'Блокирует прямой выход защищённых клиентов, даже если VPN остановлен.']
};
const keys = Object.keys(fields);
const protection = { active: 'Защита действует', off: 'Защита отключена', error: 'Защита не установлена' };
const routing = { vpn: 'Через VPN', direct: 'Напрямую', blocked: 'Заблокировано', error: 'Ошибка VPN' };
const errors = {
	malformed: 'Ошибка проверки данных.',
	expired_edit: 'Срок проверки истёк. Проверьте изменения снова.',
	no_changes: 'Нет изменений для проверки.',
	disarm_required: 'Нужно подтвердить отключение Kill Switch.',
	unavailable: 'Служба недоступна. Дождитесь обновления данных.',
	denied: 'Недостаточно прав. Обновите страницу для проверки доступа.',
	busy: 'Контроллер занят. Дождитесь обновления данных.',
	stale: 'Получена более ранняя версия настроек. Дождитесь актуальных данных.',
	rejected: 'Изменение отклонено. Сохранены прежние настройки.',
	pending: 'Предыдущее изменение ещё не завершено. Дождитесь обновления.',
	uncertain: 'Результат применения неизвестен. Сверьте настройки после обновления. Не отправляйте изменение повторно.'
};

// The controller guarantees these exact errors precede any durable edit.
// Never use a backend message, user input or an unknown code as guidance.
const constraints = new Map([
	['unsupported_nodes', 'Узлы. Поддерживается один узел VLESS REALITY Vision, добавленный вручную. Укажите IP-адрес сервера и фиксированный отпечаток TLS. Для замены измените существующий узел.'],
	['unsupported_dns', 'DNS. Выберите «Системный DNS» с прямыми upstream или существующий dnsmasq с работающими локальными портами https-dns-proxy. Для локального режима нужны no-resolv и точное совпадение портов в активной и сохранённой конфигурации. Автоматическую перезапись upstream и принудительный DNS пакета выключите в его настройках. Оставьте включённым перехват порта 53.'],
	['unsupported_listeners', 'Локальные прокси. Используйте адрес 127.0.0.1 и HTTP или SOCKS + HTTP без UDP. Включите основной прокси с профилем main и до двух прямых прокси. Выберите разные порты от 1024 до 65535, кроме служебных 17991–17992, 23000–23005, 24000 и 25000.'],
	['unsupported_routes', 'Маршрутизация. Оставьте профиль main без дополнительных правил. Выберите для него блокировку или единственный настроенный узел.'],
	['unsupported_acl', 'Правила доступа. Эта конфигурация Minos пока не поддерживает отдельные исключения и правила для устройств. Отмените правку в этом разделе.'],
	['unsupported_client_vpn', 'VPN для клиентов должен быть включён. Верните флажок и проверьте остальные изменения.'],
	['unsupported_policy', 'Политика не поддерживается в текущей конфигурации Minos. Отмените последнюю правку и проверьте изменения по отдельности.'],
	['port_busy', 'Порт занят. В локальных прокси выберите другой свободный порт от 1024 до 65535. Проверьте, не использует ли его другая служба.']
]);
function unsaved(reason) {
	const hint = constraints.get(reason);
	return hint && 'Изменения не сохранены. ' + hint;
}

const blockers = {
	not_commissioned: 'Первичная настройка Minos не завершена. Проверьте параметры сети и DNS перед запуском.',
	configuration: 'Minos не смог загрузить настройки. Проверьте конфигурацию службы.',
	topology: 'Не удалось подтвердить сетевые интерфейсы. Проверьте WAN, LAN и сети Docker.',
	resolver: 'Minos не подтвердил работу DNS. Сверьте выбранные серверы с активными в разделе DNS.',
	engine: 'Minos не подтвердил готовность Xray. Проверьте установленную версию и журнал.',
	ownership: 'Не удалось подтвердить, кто управляет маршрутизацией. Проверьте активные службы VPN.',
	recovery: 'Восстановление не завершено. Проверьте состояние подключения и журнал.'
};

function lookup(map, key, fallback) {
	return typeof key === 'string' && Object.prototype.hasOwnProperty.call(map, key) ? map[key] : fallback;
}

function validRevision(revision) {
	return typeof revision === 'string' && /^(0|[1-9][0-9]{0,19})$/.test(revision) &&
		(revision.length < 20 || revision <= '18446744073709551615');
}

function verified(reply, revision, patch) {
	const warnings = reply?.warnings;
	return reply?.version === 1 && reply.base_revision === revision &&
		typeof reply.edit_id === 'string' && /^[a-f0-9]{32}$/.test(reply.edit_id) &&
		Array.isArray(warnings) && (patch.kill_switch === false
			? warnings.length === 1 && warnings[0] === 'disarm_kill_switch'
			: warnings.length === 0) &&
		reply.changes && Object.keys(reply.changes).length === Object.keys(patch).length &&
		Object.keys(patch).every(k => reply.changes[k] === patch[k]);
}

function show(node, text) {
	if (node.textContent !== text)
		node.textContent = text;
}

function guide() {
	const scenarios = [
		['Устройства в сети', 'Включите «VPN для клиентов», чтобы направлять трафик по правилам Minos. Если при сбое VPN прямой выход недопустим, оставьте Kill Switch включённым. Защищённые устройства могут временно остаться без интернета.'],
		['Приложения роутера', 'Включите «VPN для роутера», если самому роутеру нужен VPN. Для устройств в сети этот флажок не нужен. Ответы на входящие SSH-подключения с WAN идут напрямую.'],
		['Изменение маршрута', 'Выберите «Проверить изменения», сверьте список и нажмите «Подтвердить». Дождитесь обновления строк «Сейчас». При включении Kill Switch ожидайте статус «Защита действует», при отключении — «Защита отключена». Если видите «Нет данных», проверьте связь с роутером и дождитесь актуального статуса.'],
		['Ошибка защиты', 'Статус «Защита не установлена» означает, что возможен прямой выход. Приостановите передачу чувствительных данных. Проверьте последнее изменение и результат возврата в журнале.'],
		['Подписки и порты', 'Для настройки подписок откройте «Источники подписок». Изменить порты можно в разделе «Локальные прокси».']
	];
	return E('details', { class: 'minos-guide' }, [
		E('summary', {}, ['Когда применять изменения']),
		E('dl', {}, scenarios.flatMap(([label, hint]) => [E('dt', {}, [label]), E('dd', {}, [hint])]))
	]);
}

return baseclass.extend({
	unsaved,
	create({ canEdit, review, prepare, cancel, authorize } = {}) {
		let editable = canEdit === true && [review, prepare, cancel].every(fn => typeof fn === 'function');
		let latest, base, selected, editId, busy, unavailable, reviewTimer;
		let canApply = false, revoked = false;
		let targetRevision, runtime, blocker, checkingUntil = 0, lostReply = false;
		let generation = 0;
		let online = false, conflict = false, message = '';
		const inputs = {}, facts = {}, changes = {};
		const rows = keys.map(k => {
			const [title, description] = fields[k];
			const id = 'minos-' + k;
			inputs[k] = E('input', { id, type: 'checkbox', 'aria-describedby': id + '-help ' + id + '-change' });
			facts[k] = E('span', { class: 'minos-fact', role: 'status' });
			changes[k] = E('strong', { id: id + '-change' });
			return E('div', { class: 'minos-row' }, [
				E('label', { for: id }, [inputs[k], title]),
				E('div', { id: id + '-help' }, [description, changes[k]]),
				facts[k]
			]);
		});
		const state = E('span', { role: 'status' });
		const alert = E('div', { role: 'alert' });
		const notice = E('div', { class: 'minos-notice', role: 'status' });
		const danger = E('div', { class: 'minos-risk', role: 'status' });
		const ack = E('input', { type: 'checkbox', id: 'minos-disarm' });
		const consent = E('label', { for: 'minos-disarm' }, [ack, 'Понимаю риск прямого выхода без VPN']);
		const reset = E('button', { type: 'button', class: 'cbi-button cbi-button-neutral' }, ['Отменить']);
		const primary = { type: 'button', class: 'cbi-button cbi-button-action important' };
		const action = E('button', primary, ['Проверить изменения']);
		const confirm = E('button', primary, ['Подтвердить']);
		const confirmation = E('div', { class: 'minos-confirm' }, [confirm]);
		const node = E('section', { id: 'minos-overview', 'aria-label': 'Minos' }, [
			E('h2', {}, ['Minos']),
			E('div', { class: 'minos-head' }, [E('h3', {}, ['Маршрутизация']), state]),
			notice, ...rows,
			E('p', {}, ['Kill Switch не распространяется на роутер, исключения ACL и локальные прокси с прямым выходом.']),
			danger, alert, consent,
			E('div', { class: 'minos-actions' }, [reset, action, confirmation]),
			guide()
		]);

		function patch() {
			const result = {};
			if (base)
				for (const k of keys)
					if (selected[k] !== base.policy[k])
						result[k] = selected[k];
			return result;
		}

		function render() {
			const delta = patch();
			const dirty = Object.keys(delta).length > 0;
			const disarm = delta.kill_switch === false;
			const waiting = conflict && base.revision === latest.revision;
			const checking = lostReply && performance.now() < checkingUntil && !online && !conflict &&
				(unavailable == null || ['uncertain', 'busy', 'unavailable'].includes(unavailable));
			const locked = !editable || !base || !online || !!busy || !!targetRevision || conflict;
			for (const k of keys) {
				const value = online && !targetRevision && !waiting ? runtime?.[k] : null;
				const label = lookup(k === 'kill_switch' ? protection : routing, value, 'Нет данных');
				facts[k].classList.toggle('minos-error', value === 'error');
				show(facts[k], 'Сейчас · ' + label);
				inputs[k].disabled = locked || !!editId;
				inputs[k].indeterminate = !base;
				inputs[k].checked = selected?.[k] === true;
				show(changes[k], k in delta ? (delta[k] ? 'Включить' : 'Выключить') : '');
			}
			show(state, !editable ? 'Только чтение' : busy ? 'Запрос…' :
				checking ? 'Сверяем настройки' : targetRevision ? 'Ожидаем обновления' : editId ? 'Проверьте изменения' :
				dirty ? 'Черновик' : base ? 'Сохранённые настройки' : '');
			show(danger, disarm ? 'Если работающий туннель оборвётся, клиенты могут выйти в интернет без VPN. После перезагрузки Minos сначала проверяет туннель. Если VPN-сервер недоступен при запуске, выход клиентов останется заблокированным.' : '');
			let hint = '';
			if (checking)
				hint = 'Контроллер мог продолжить применение. Страница автоматически запросит актуальное состояние.';
			else if (!online && unavailable === 'unavailable')
				hint = 'Нет связи со службой Minos. Проверьте доступ к роутеру. Если другие страницы LuCI открываются, уточните у администратора, включена ли служба.';
			else if (online && !canApply)
				hint = lookup(blockers, blocker, 'Нет подтверждённых данных о сети.') + ' ' +
					(editable ? 'Настройки можно проверить. Применение пока недоступно.' : 'Состояние защиты неизвестно.');
			show(notice, hint);
			const issue = !online && !hint && lookup(errors, unavailable, 'Данные недоступны. Ожидаем обновления.');
			show(alert, [
				waiting ? 'Конфликт версий. Ожидаем новые настройки.' : conflict && 'Конфликт версий. Отмените черновик и проверьте актуальные настройки.',
				revoked && errors.denied,
				issue !== message && issue !== errors.denied && issue,
				message
			].filter(Boolean).join(' '));
			consent.hidden = !editId || !disarm || !canApply;
			reset.hidden = !editable;
			action.hidden = !editable || (!!editId && disarm);
			confirmation.hidden = !editId;
			reset.disabled = !!targetRevision || waiting || !!busy || (!dirty && !conflict);
			action.disabled = locked || !online || !dirty || !!editId;
			confirm.disabled = locked || !canApply || !editId || (disarm && !ack.checked);
		}

		function invalidate() {
			window.clearTimeout(reviewTimer);
			generation++;
			editId = null;
			ack.checked = false;
		}

		function restore() {
			lostReply = false;
			base = latest;
			selected = { ...base.policy };
			invalidate();
			message = '';
			conflict = false;
		}

		// The status poll may arrive before the host confirms the transaction.
		function reconcile() {
			if (targetRevision) {
				if (targetRevision === true || BigInt(latest.revision) < BigInt(targetRevision))
					return;
				if (targetRevision === latest.revision && keys.every(k => latest.policy[k] === selected[k]))
					restore();
				else
					conflict = true;
				targetRevision = null;
			}
			// A lost submit reply cannot identify the writer. Only reconcile
			// the saved policy. Runtime facts still come from the status poll.
			else if (lostReply && !conflict && BigInt(latest.revision) > BigInt(base.revision) &&
				keys.every(k => latest.policy[k] === selected[k]))
				restore();
			else if (!conflict && !Object.keys(patch()).length)
				restore();
			else if (latest.revision !== base.revision || keys.some(k => latest.policy[k] !== base.policy[k]))
				conflict = true;
		}

		function revoke() {
			editable = false;
			revoked = true;
			if (latest)
				restore();
			else
				invalidate();
		}

		function update(data, error) {
			if (error === 'origin' && latest) {
				targetRevision = null;
				restore();
			}
			if (error === 'denied')
				revoke();
			let available = !!data && validRevision(data.revision) &&
				keys.every(k => typeof data.policy?.[k] === 'boolean');
			if (available && latest && BigInt(data.revision) < BigInt(latest.revision)) {
				available = false;
				error = 'stale';
			}
			const allowed = available && data.blocker == null && data.canApply !== false;
			if (allowed !== canApply)
				invalidate();
			canApply = allowed;
			online = available;
			unavailable = error;
			blocker = online ? data.blocker : null;
			runtime = online && blocker == null ? Object.fromEntries(keys.map(k => [k, data.runtime?.[k]])) : null;
			if (online) {
				checkingUntil = 0;
				latest = { revision: data.revision, policy: Object.fromEntries(keys.map(k => [k, data.policy[k]])) };
				reconcile();
			}
			if (!online || conflict)
				invalidate();

			render();
		}

		for (const k of keys)
			inputs[k].addEventListener('change', () => {
				if (!inputs[k].disabled) {
					lostReply = false;
					selected[k] = inputs[k].checked;
					message = '';
					render();
				}
			});
		ack.addEventListener('change', render);

		async function run(operation, pointer = false) {
			busy = true;
			message = '';
			render();
			try {
				await operation();
			}
			catch (error) {
				invalidate();
				if (error === 'denied')
					revoke();
				else if (error === 'conflict')
					conflict = true;
				else
					message = unsaved(error) || lookup(errors, error, errors.unavailable);
			}
			finally {
				busy = false;
				render();
				if (editId)
					(consent.hidden ? confirm : ack).focus({ preventScroll: pointer && consent.hidden });
				else if (!action.disabled)
					action.focus();
				else if (!reset.disabled)
					reset.focus();
				else if (!inputs.client_vpn.disabled)
					inputs.client_vpn.focus();
			}
		}

		reset.addEventListener('click', () => {
			if (!editable || reset.disabled)
				return;
			const id = editId;
			invalidate();
			run(async () => {
				await cancel(id);
				restore();
			});
		});
		node.addEventListener('keydown', event => {
			if (event.repeat && event.key === 'Enter')
				event.preventDefault();
		});

		function submit(event) {
			if (!editable || event.currentTarget.disabled || (event.currentTarget === confirm) !== !!editId)
				return;
			run(send, event.detail > 0);
		}
		action.addEventListener('click', submit);
		confirm.addEventListener('click', submit);

		async function send() {
			lostReply = false;
			// Let polls and visibility changes invalidate the current review
			// while LuCI rechecks all write permissions. Never resume stale consent.
			if (authorize) {
				const ticket = generation;
				await authorize();
				if (ticket !== generation || !editable || !online || conflict)
					return;
			}
			const header = { version: 1, base_revision: base.revision };
			const delta = patch();
			if (editId) {
				if (!canApply)
					return;
				const request = { ...header, edit_id: editId };
				if (delta.kill_switch === false) {
					if (!ack.checked)
						throw 'disarm_required';
					request.acknowledge_disarm = true;
				}
				invalidate();
				// Only the hint expires. Keep reconciling without replaying the edit.
				checkingUntil = performance.now() + 75000;
				targetRevision = true;
				runtime = null;
				render();
				try {
					const result = await prepare(request);
					if (!result || !validRevision(result.revision) ||
						BigInt(result.revision) <= BigInt(base.revision))
						throw 'malformed';
					targetRevision = result.revision;
				}
				catch (error) {
					targetRevision = null;
					runtime = null;
					canApply = false;
					if (error === 'uncertain' || error === 'malformed') {
						lostReply = true;
						online = false;
						unavailable = 'uncertain';
						throw 'uncertain';
					}
					throw error;
				}
				finally {
					reconcile();
				}
			}
			else {
				const token = generation;
				const deadline = Date.now() + 120000;
				const reply = await review({ ...header, patch: { ...delta } });
				if (token !== generation)
					return;
				if (!verified(reply, base.revision, delta))
					throw 'malformed';
				if (online && !conflict) {
					ack.checked = false;
					editId = reply.edit_id;
					reviewTimer = window.setTimeout(() => {
						invalidate();
						message = errors.expired_edit;
						render();
					}, Math.min(120000, deadline - Date.now()));
				}
			}
		}

		render();
		return { node, update };
	}
});

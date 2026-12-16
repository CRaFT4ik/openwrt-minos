'use strict';
'require view';
'require poll';
'require rpc';
'require minos.overview as overview';

const access = rpc.declare({
	object: 'session', method: 'access', params: ['scope', 'object', 'function'], reject: true
});
const status = rpc.declare({ object: 'minos', method: 'status', reject: true });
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

async function bounded(promise) {
	let timer;
	try {
		return await Promise.race([promise, new Promise((_, reject) => {
			timer = window.setTimeout(() => reject('timeout'), 5000);
		})]);
	}
	finally {
		window.clearTimeout(timer);
	}
}

async function request(method, ...args) {
	let response;
	try {
		response = await bounded(method(...args));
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

return view.extend({
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,

	load() {
		return Promise.all([editor(), snapshot()]);
	},

	render([tab, initial]) {
		let epoch = 0, submitting = false, expiry, freshUntil;
		const panel = overview.create({
			canEdit: !!tab,
			async authorize() {
				await verifyPermissions();
				if (document.hidden || Date.now() >= freshUntil)
					throw 'expired_edit';
			},
			review: body => request(review, tab, JSON.stringify(body)),
			async prepare(body) {
				// A status request started before the apply cannot restore
				// stale facts after a rejected or interrupted transaction.
				epoch++;
				submitting = true;
				try {
					return await request(submit, tab, JSON.stringify(body));
				}
				finally {
					submitting = false;
				}
			},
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

		function display({ data, error, expires }) {
			window.clearTimeout(expiry);
			freshUntil = expires || 0;
			const remaining = Math.min(5000, expires - Date.now());
			if (data && remaining > 0) {
				panel.update(data);
				expiry = window.setTimeout(() => panel.update(null), remaining);
			}
			else {
				panel.update(null, error);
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
		poll.add(refresh, 3);
		return [E('link', { rel: 'stylesheet', href: L.resource('minos/overview.css') }), panel.node];
	}
});

// Offline Chromium, cached LuCI loader, synthetic RPC only.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright-core');
const app = 'luci-app-minos/htdocs/luci-static/resources/';
const revision = '9007199254740993';
const asset = file => path.join(process.env.MINOS_LUCI_CSS, file);
let browser;
before(async () => {
	browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH,
		args: ['--disable-background-networking', '--host-resolver-rules=MAP * ~NOTFOUND'] });
});
after(() => browser?.close());

test('menu entry needs read permission', () => {
	const menu = JSON.parse(fs.readFileSync('luci-app-minos/root/usr/share/luci/menu.d/luci-app-minos.json'));
	const entry = menu['admin/services/minos'];
	assert.deepEqual(entry.action, { type: 'view', path: 'minos/overview' });
	assert.deepEqual(entry.depends, { acl: ['minos-read'] });
});

async function open(t, { width = 1100, missing = '', mode = '', secure = false } = {}) {
	const p = await browser.newPage({ viewport: { width, height: 800 }, locale: 'ru' });
	t.after(() => p.close());
	p.setDefaultTimeout(2500);
	await p.route('**/*', route => route.abort());
	if (secure) {
		await p.route('https://router.invalid/',route=>route.fulfill({contentType:'text/html',body:'<!doctype html>'}));
		await p.goto('https://router.invalid/');
	}
	await p.setContent('<!doctype html><html lang="ru"><body><div class="container" id="maincontent"><div id="view"></div></div></body></html>');
	for (const sheet of width < 768 ? ['cascade', 'mobile'] : ['cascade'])
		await p.addStyleTag({ path: asset('bootstrap-light-' + sheet + '.css') });
	await p.addStyleTag({ path: app + 'minos/overview.css' });
	await p.addScriptTag({ path: asset('luci.js') });
	const sources = {
		'minos/adoption.js': fs.existsSync(app+'minos/adoption.js') ? fs.readFileSync(app+'minos/adoption.js','utf8') : '',
		'minos/setup.js': fs.readFileSync(app+'minos/setup.js','utf8'),
		'minos/trial.js': fs.existsSync(app+'minos/trial.js') ? fs.readFileSync(app+'minos/trial.js','utf8') : '',
		'view/minos/overview.js': fs.readFileSync(app + 'view/minos/overview.js', 'utf8'),
		'minos/overview.js': fs.readFileSync(app + 'minos/overview.js', 'utf8'),
		'minos/access.js': fs.existsSync(app+'minos/access.js') ? fs.readFileSync(app+'minos/access.js','utf8') : '',
		'minos/routes.js': fs.existsSync(app+'minos/routes.js') ? fs.readFileSync(app+'minos/routes.js','utf8') : '',
		'minos/profiles.js': fs.existsSync(app+'minos/profiles.js') ? fs.readFileSync(app+'minos/profiles.js','utf8') : '',
		'minos/sources.js': fs.existsSync(app+'minos/sources.js') ? fs.readFileSync(app+'minos/sources.js','utf8') : '',
		'rpc.js': "'use strict';'require baseclass';return baseclass.extend({declare(options){return (...args)=>window.rpcCall(options,args)}});"
	};
	await p.evaluate(async ({ sources, revision, missing, mode }) => {
		window._ = s => s;
		String.prototype.format = function(...a) { return this.replace(/%[sd]/g, () => a.shift()); };
		window.L = LuCI.prototype;
		L.loaded = true;
		L.resource = p => '/cached/' + p;
		L.hasViewPermission = () => true;
		window.E = (...a) => L.dom.create(...a);
		L.Request.get = async url => ({ ok: true, url, text: () => sources[url.substring(url.indexOf('/')+1)] });
		const tasks = [];
		L.Poll.add = (fn, interval) => { tasks.push(fn); window.interval = interval; };
		window.refresh = () => Promise.all(tasks.map(fn => fn()));
		window.statusMode = mode;
		window.snapshot = { revision, policy: { client_vpn:true, router_vpn:false, kill_switch:true },
			runtime: { client_vpn:'vpn', router_vpn:'direct', kill_switch:'active' } };
		window.calls = [];
		window.rpcCall = async (options,args) => {
			const { object,method,params } = options;
			calls.push({object,method,params,args});
			if (method === 'setup') return window.setupReply();
			if (method.startsWith('setup_')) return window.ownerReply(method,JSON.parse(args[1]));
			if (method === 'events') return window.eventReply();
			if (method === 'jobs') return window.jobsReply(JSON.parse(args[0]));
			if (method === 'site') return window.siteReply();
			if (method === 'resolver') return window.resolverReply();
			if (method === 'migration') return {result:window.inventory};
			if (method.startsWith('trial_'))
				return window.trialRpc?.(method,JSON.parse(args[1])) || {result:{enabled:false}};
			if (['propose','proposal','discard','approve'].includes(method))
				return window.proposals(method,JSON.parse(args[1]));
			if (method === 'recovery') return window.retryReport?.() || {error:'unavailable'};
			if (method === 'reconnect') return window.retryWrite(JSON.parse(args[1]));
			if (window.accessReply && ['catalog','review','submit','cancel'].includes(method))
				return accessReply(method,JSON.parse(args.at(-1)));
			if (object === 'session' && method === 'access') {
				if (missing === 'transport') throw new Error('private');
				if (window.pauseAccess && args[2] === 'submit')
					return new Promise(resolve => { window.resumeAccess = () => resolve({ access: true }); });
				return {access:args[2] !== missing && args[2] !== window.revoked};
			}
			if (method === 'status') {
				if (statusMode === 'configuration' || statusMode === 'ownership')
					return {result:{blocker:statusMode}};
				if (statusMode === 'offline') throw new Error('private');
				if (statusMode === 'wait') return new Promise(resolve => { window.pollDone = resolve; });
				if (statusMode === 'partial') return { result: { ...snapshot, runtime: { client_vpn: 'vpn' } } };
				if (statusMode === 'preview') return { result: { ...snapshot, runtime: null } };
				return {result:structuredClone(snapshot)};
			}
			const body = JSON.parse(args[1]);
			if (method === 'review') return {result:{version:1,base_revision:body.base_revision,edit_id:'a'.repeat(32),
				changes:body.patch,warnings:body.patch.kill_switch === false ? ['disarm_kill_switch'] : []}};
			if (method === 'cancel') return {result:{}};
			if (method === 'submit') {
				if (window.submitFailure) return {error:submitFailure};
				if (window.submitLost) throw new Error('private');
				return {result:{revision:'9007199254740994'}};
			}
			throw new Error('unexpected RPC');
		};
		await L.require('view.minos.overview');
	}, {sources,revision,missing,mode});
	await p.locator(mode==='configuration' || mode==='ownership' ? '#minos-diagnostic' : '#minos-overview').waitFor();
	return p;
}
const button = (p,name) => p.getByRole('button',{name});
const box = (p,name) => p.getByRole('checkbox',{name});
const view = p => p.locator('#minos-overview');
const poll = (p,mode='') => p.evaluate(mode => {statusMode=mode; return refresh();}, mode);

async function adoptionPanel(t,missing='') {
	const p=await open(t,{width:320,missing});
	await p.evaluate(()=>{
		snapshot.revision='0';
		window.proposals=(method,b)=>{
			const {id,base_revision}=b;
			const reply=state=>({result:{id,base_revision,state}});
			if(method==='propose'){
				window.plan=b;
				window.approved=null;
				return reply('checking');
			}
			if(method==='approve'){window.approved=b;return reply('confirming');}
			if(method==='discard')return reply('discarded');
			const result=reply(approved?'prepared':'review').result;
			if(!approved)result.review_id='b'.repeat(32);
			else result.ticket='c'.repeat(32);
			result.summary={sections:38,nodes:8,profiles:2,rules:11,acls:5,subscriptions:1,listeners:3,
				exposed:1,wildcard6:true,widened:1,saved_full:1,effective_full:2,local_doh:0,
				warnings:['wildcard6','bridge_override'],dns:plan.dns,bridges:plan.bridges,health:true};
			if(window.bad)result.id='0'.repeat(32);
			if(window.delay)return new Promise(resolve=>{window.finish=()=>resolve({result});});
			return {result};
		};
	});
	await poll(p);
	const a=p.locator('#minos-adoption');
	await a.locator('summary').click();
	await a.locator('select').last().selectOption('effective');
	await a.locator('input[type=url]').fill('https://probe.invalid/private');
	return [p,a];
}

test('adoption requires separate consent, scoped confirmation and never submits traffic changes',async t=>{
	const [p,a]=await adoptionPanel(t);
	await button(a,'Проверить настройки').click();
	const ok=button(a,'Подтвердить проект');
	await ok.waitFor();
	assert.equal(await a.getByRole('checkbox').count(),3);
	for(const c of await a.getByRole('checkbox').all()){
		assert.ok(await ok.isDisabled());
		await c.check();
	}
	assert.ok(await a.evaluate(el=>el.scrollWidth<=el.clientWidth+1));
	await ok.click();
	await a.getByText(/Проект подтверждён/).waitFor();
	const [plan,accepted,methods]=await p.evaluate(()=>[plan,approved,calls.map(c=>c.method)]);
	assert.match(plan.id,/^[0-9a-f]{32}$/);
	assert.deepEqual(accepted,{id:plan.id,review_id:'b'.repeat(32),base_revision:'0',wider:true,reviewed:true,exposure:true});
	assert.equal(methods.includes('submit'),false);
	assert.ok(!(await a.innerHTML()).includes('probe.invalid'));
	await p.evaluate(()=>snapshot.revision='9007199254740994');
	await poll(p);
	assert.doesNotMatch(await a.innerText(),/Проект подтверждён/);
});

test('adoption drops late results after edits and rejects mismatched operation ids',async t=>{
	const [p,a]=await adoptionPanel(t);
	await p.evaluate(()=>window.delay=true);
	await button(a,'Проверить настройки').click();
	await p.waitForFunction(()=>window.finish);
	await a.locator('select').first().selectOption('system');
	await p.evaluate(()=>{finish();window.delay=false;window.bad=true;});
	await p.waitForFunction(()=>calls.some(c=>c.method==='discard'));
	await button(a,'Проверить настройки').click();
	await a.getByText(/Повторите проверку/).waitFor();
	assert.equal(await a.getByRole('checkbox').count(),0);
});

test('adoption never requests a proposal without permission',async t=>{
	const [p,a]=await adoptionPanel(t,'propose');
	await button(a,'Проверить настройки').click();
	await a.getByText(/Недостаточно прав/).waitFor();
	assert.equal(await p.evaluate(()=>calls.some(c=>c.method==='propose')),false);
});

test('adoption checks scope again at approval and cannot reuse a stale review',async t=>{
	const [p,a]=await adoptionPanel(t);
	await button(a,'Проверить настройки').click();
	const ok=button(a,'Подтвердить проект');
	await ok.waitFor();
	for(const c of await a.getByRole('checkbox').all())await c.check();
	await p.evaluate(()=>window.revoked='proposal');
	await ok.click();
	await a.getByText(/Недостаточно прав/).waitFor();
	assert.equal(await p.evaluate(()=>calls.some(c=>c.method==='approve')),false);
	await p.evaluate(()=>{window.revoked=null;snapshot.revision='1';});
	await poll(p);
	assert.ok(await a.isHidden());
});

test('adoption blocks inconsistent DNS, counts, warnings and empty nonces',async t=>{
	const [p,a]=await adoptionPanel(t);
	await p.evaluate(()=>{
		const original=proposals;
		window.proposals=(m,b)=>{
			const r=original(m,b);
			if(m==='proposal'){
				if(window.invalid)Object.assign(r.result.summary,window.invalid);
				else r.result.review_id='0'.repeat(32);
			}
			return r;
		};
	});
	for(const patch of [{sections:65535},{nodes:55555},{local_doh:3},{warnings:[]},{exposed:0},
		{sections:20},{warnings:['wildcard6','wildcard6','bridge_override']},null]){
		await p.evaluate(x=>window.invalid=x,patch);
		await button(a,'Проверить настройки').click();
		await a.getByText(/Повторите проверку/).waitFor();
		assert.equal(await a.getByRole('checkbox').count(),0);
	}
});

test('adoption rejects replies mixing incompatible stages',async t=>{
	const [p,a]=await adoptionPanel(t);
	await p.evaluate(()=>{
		const original=proposals;
		window.proposals=(m,b)=>{
			const r=original(m,b);
			if(r.result.state===window.phase)Object.assign(r.result,window.extra);
			return r;
		};
	});
	for(const [phase,extra] of [['checking',{ticket:'c'.repeat(32)}],['review',{reason:'expired'}],
		['confirming',{review_id:'b'.repeat(32)}],['prepared',{reason:'expired'}]]){
		await p.evaluate(([stage,fields])=>{window.phase=stage;window.extra=fields;},[phase,extra]);
		await button(a,'Проверить настройки').click();
		if(['confirming','prepared'].includes(phase)){
			const ok=button(a,'Подтвердить проект');
			await ok.waitFor();
			for(const c of await a.getByRole('checkbox').all())await c.check();
			await ok.click();
		}
		await a.getByText(/Повторите проверку/).waitFor();
		assert.equal(await a.getByRole('checkbox').count(),0);
	}
});

test('adoption accepts only a distinct private preparation ticket and never echoes it',async t=>{
	const [p,a]=await adoptionPanel(t);
	await p.evaluate(()=>{
		const original=proposals;
		window.proposals=(m,b)=>{
			const r=original(m,b);
			if(r.result.state==='prepared')r.result.ticket=window.ticket;
			return r;
		};
	});
	for(const ticket of [null,'0'.repeat(32),'b'.repeat(32),'private_value','d'.repeat(32)]){
		await p.evaluate(x=>window.ticket=x,ticket);
		await button(a,'Проверить настройки').click();
		const ok=button(a,'Подтвердить проект');
		await ok.waitFor();
		for(const c of await a.getByRole('checkbox').all())await c.check();
		await ok.click();
		await a.getByText(ticket==='d'.repeat(32)?/Проект подтверждён/:/Повторите проверку/).waitFor();
		if(ticket)assert.ok(!(await a.innerHTML()).includes(ticket));
	}
});

async function trialPanel(t,mode='') {
	const [p,a]=await adoptionPanel(t);
	p.setDefaultTimeout(7500);
	await p.evaluate(mode=>{
		window.trialMode=mode;
		window.trialRpc=(method,body)=>{
			if(method==='trial_ready')return {result:{enabled:trialMode!=='disabled'}};
			if(body.id!==plan.id)throw Error('wrong id');
			const answer=state=>({result:{id:body.id,state}});
			switch(method){
			case 'trial_start':
				if(trialMode==='not-admitted')return {error:'busy'};
				window.stage='testing';
				window.beginBody=body;
				if(trialMode==='lost')throw Error('lost');
				return answer('starting');
			case 'trial_poll':
				if(stage!=='testing')return answer(stage);
				const v=answer('testing');
				v.result.remaining=trialMode==='late'?0:105;
				v.result.confirmation='e'.repeat(32);
				if(trialMode==='mismatch')v.result.id='4'.repeat(32);
				return v;
			case 'trial_finish':
				if(trialMode==='busy'){
					window.trialMode='';
					return {error:'busy'};
				}
				window.finalBody=body;
				window.stage='committed';
				snapshot.revision='1';
				if(trialMode==='lost')throw Error('lost');
				return answer('committing');
			case 'trial_cancel':
				window.stage='restored';
				return answer('restoring');
			default:throw Error('unexpected method');
			}
		};
	},mode);
	await button(a,'Проверить настройки').click();
	const ok=button(a,'Подтвердить проект');
	await ok.waitFor();
	for(const c of await a.getByRole('checkbox').all())await c.check();
	await ok.click();
	await a.getByText(/Проект подтверждён/).waitFor();
	const panel=p.locator('#minos-trial');
	const start=button(a,'Начать пробный переход');
	if(mode!=='disabled')await start.click({timeout:2000});
	return {p,panel,start};
}

test('trial stays unavailable when the daemon has no verified owner', async t=>{
	const {p,start}=await trialPanel(t,'disabled');
	await p.waitForFunction(()=>calls.some(c=>c.method==='trial_ready'),null,{timeout:1500});
	assert.ok(await start.isHidden());
	assert.equal(await p.evaluate(()=>calls.some(c=>c.method==='trial_start')),false);
});

test('trial starts over after a busy refusal without polling an unaccepted job',async t=>{
	const {p,panel}=await trialPanel(t,'not-admitted');
	await panel.getByText('Переход отклонён',{exact:true}).waitFor();
	assert.deepEqual(await p.evaluate(()=>calls.map(c=>c.method).filter(m=>['trial_start','trial_poll'].includes(m))),['trial_start']);
	await p.locator('#minos-dashboard').waitFor();
	const form=p.locator('#minos-adoption');
	assert.equal(await form.locator('input[type=url]').inputValue(),'');
	assert.equal(await form.getByRole('checkbox').count(),0);
});

test('trial recovers lost start and finish replies without repeating writes',async t=>{
	const {p,panel}=await trialPanel(t,'lost');
	const confirm=button(panel,'Оставить Minos');
	await confirm.waitFor();
	assert.ok(await confirm.isDisabled());
	assert.ok(await panel.evaluate(el=>el.scrollWidth<=el.clientWidth+1));
	await poll(p);
	assert.ok(await confirm.isDisabled());
	await panel.getByRole('checkbox').check();
	await confirm.click();
	await panel.getByText(/Minos включён/).first().waitFor();
	const {id,begin,finish,methods,tabs}=await p.evaluate(()=>({
		id:plan.id,begin:beginBody,finish:finalBody,methods:calls.map(c=>c.method),
		tabs:calls.filter(c=>c.method.startsWith('trial_')||c.method==='approve').map(c=>c.args[0])
	}));
	assert.deepEqual(begin,{id,base_revision:'0',ticket:'c'.repeat(32)});
	assert.deepEqual(finish,{id,confirmation:'e'.repeat(32)});
	assert.equal(new Set(tabs).size,1);
	for(const m of ['trial_start','trial_finish'])assert.equal(methods.filter(v=>v===m).length,1);
	assert.ok(!methods.includes('submit'));
	const html=await panel.innerHTML();
	for(const secret of [id,begin.ticket,finish.confirmation])assert.ok(!html.includes(secret));
});

test('trial restores without consent and never commits when cancelled',async t=>{
	const {p,panel}=await trialPanel(t);
	await button(panel,'Вернуть PassWall2').click();
	await panel.getByText(/PassWall2 восстановлен/).first().waitFor();
	assert.deepEqual(await p.evaluate(()=>calls.filter(c=>['trial_cancel','trial_finish'].includes(c.method))
		.map(c=>c.method)),['trial_cancel']);
});

test('trial ignores cross-job evidence and expired testing replies',async t=>{
	for(const mode of ['mismatch','late']){
		const {p,panel}=await trialPanel(t,mode);
		await p.waitForFunction(()=>calls.some(c=>c.method==='trial_poll'));
		await p.waitForTimeout(100);
		const ok=button(panel,'Оставить Minos');
		assert.ok(await ok.isHidden() || await ok.isDisabled());
		assert.equal(await p.evaluate(()=>calls.some(c=>c.method==='trial_finish')),false);
	}
});

test('trial cannot finish after authority is revoked during testing',async t=>{
	const {p,panel}=await trialPanel(t);
	const ok=button(panel,'Оставить Minos');
	await ok.waitFor();
	await panel.getByRole('checkbox').check();
	await p.evaluate(()=>window.revoked='trial_finish');
	await ok.click();
	await p.waitForTimeout(150);
	assert.equal(await p.evaluate(()=>calls.some(c=>c.method==='trial_finish')),false);
	assert.ok(await ok.isHidden() || await ok.isDisabled());
});

test('trial requests fresh consent after an explicit busy refusal',async t=>{
	const {p,panel}=await trialPanel(t,'busy');
	const ok=button(panel,'Оставить Minos');
	await ok.waitFor();
	const consent=panel.getByRole('checkbox');
	await consent.check();
	await ok.click();
	await p.waitForFunction(()=>calls.filter(c=>c.method==='trial_poll').length>=2);
	await consent.waitFor();
	assert.equal(await consent.isChecked(),false);
	assert.ok(await ok.isDisabled());
	assert.equal(await p.evaluate(()=>calls.filter(c=>c.method==='trial_finish').length),1);
	await button(panel,'Вернуть PassWall2').click();
	await panel.getByText(/PassWall2 восстановлен/).first().waitFor();
});

test('trial drops consent and stops heartbeat while the tab is hidden',async t=>{
	const {p,panel}=await trialPanel(t);
	const ok=button(panel,'Оставить Minos');
	await ok.waitFor();
	await panel.getByRole('checkbox').check();
	const before=await p.evaluate(()=>{
		Object.defineProperty(document,'hidden',{value:true,configurable:true});
		document.dispatchEvent(new Event('visibilitychange'));
		return calls.filter(c=>c.method==='trial_poll').length;
	});
	await p.waitForTimeout(3600);
	assert.equal(await p.evaluate(()=>calls.filter(c=>c.method==='trial_poll').length),before);
	assert.ok(await ok.isHidden() || await ok.isDisabled());
	assert.equal(await p.evaluate(()=>calls.some(c=>c.method==='trial_finish')),false);
});

async function accessPanel(t, options) {
	const p = await open(t,options);
	await p.evaluate(() => {
		window.data = {
			feeds:[{id:'eVPN'}],node_details:[{id:'exit',subscription:'eVPN',kind:'vless_reality_vision',
				insecure:false,profile:null,fingerprint:'chrome'}],
			dns_profiles:[{id:'local',resolver:'system',intercept_53:true,block_853:true,
				fake_dns:false,bootstrap:[],hosts:[],edns_subnet:null}],
			subscription_schedules:[{id:'eVPN',schedule:{automatic:true,check:true,weekday:'friday',
				hour:4,minute:0,route:'direct'}}],updates:[],
			rules:[],rule_ids:[{id:'local'},{id:'media'}],
			route_profiles:[{id:'main',strategy:'ip_if_non_match',sniffing:'route_only',geoview_ip:true,
				fake_dns:false,matcher:'hybrid',fallback:{node:'exit'},bindings:[
					{rule:'local',route:'direct',enabled:true,fake_dns:false},
					{rule:'media',route:'default',enabled:false,fake_dns:true}]}],
			acls:[{id:'docker',enabled:true,selector:{bridge:'br-dkr-gw-dir',sources:[],ports:[],transport:'both'},action:'bypass'}],
			listeners:[{id:'proxy',enabled:true,bind:'127.0.0.1',port:10800,kind:'mixed_udp',route:{profile:'main'},authenticated:true}],
			nodes:[{id:'exit'}],profiles:[{id:'main'}],dns:[{id:'local'}]
		};
		window.accessReply = (method, body) => {
			const revision = snapshot.revision;
			if (method === 'catalog') {
				const {section,offset} = body;
				return {result:{revision, section, offset, total:data[section].length, items:data[section].slice(offset,offset+1)}};
			}
			if (method === 'review') {
				window.change = body.patch.row;
				return {result:{version:1,base_revision:revision,edit_id:'c'.repeat(32),
					changes:window.mismatch?{}:body.patch,warnings:['access_change']}};
			}
			if (method === 'cancel') return {result:{}};
			if (method === 'submit') {
				window.accepted = body;
				snapshot.revision = String(BigInt(revision)+1n);
				return {result:{revision:snapshot.revision}};
			}
		};
	});
	return [p,p.locator('#minos-access')];
}

async function recoveryPanel(t,missing='') {
	const p = await open(t,{width:320,missing});
	await p.evaluate(()=>{
		snapshot.runtime=null;
		window.outage={revision:snapshot.revision,state:'exhausted',cause:'peer',direct:true,
			seconds:0,attempt:5,ticket:'5'.repeat(32)};
		window.retryReport=()=>({result:structuredClone(outage)});
		window.retryWrite=()=>({result:{queued:true}});
	});
	await poll(p);
	return [p,p.locator('#minos-recovery')];
}

test('recovery action never replays after lost response or double click',async t=>{
	const [p,section]=await recoveryPanel(t);
	const retry=section.getByRole('button',{name:'Повторить подключение'});
	await retry.waitFor({timeout:1500});
	assert.match(await section.innerText(),/прямой прокси/i);
	await p.evaluate(()=>{window.retryWrite=()=>{throw new Error('private');};});
	await retry.evaluate(b=>{b.click();b.click();});
	await section.getByText(/Результат неизвестен/).waitFor();
	await poll(p);
	assert.equal(await retry.isEnabled(),false);
	const writes=await p.evaluate(()=>calls.filter(c=>c.method==='reconnect'));
	assert.equal(writes.length,1);
	assert.deepEqual(JSON.parse(writes[0].args[1]),{revision,ticket:'5'.repeat(32)});
	assert.doesNotMatch(await section.innerText(),/private|55555555/);
});

test('recovery action handles read-only, cooldown and a new observed generation',async t=>{
	const [p,section]=await recoveryPanel(t,'reconnect');
	await section.getByText(/Автоматические попытки/).waitFor({timeout:1500});
	assert.equal(await section.locator('button:enabled').count(),0);
	await p.evaluate(()=>Object.assign(outage,{state:'waiting',attempt:2,seconds:8,ticket:null,direct:false}));
	await poll(p);
	assert.match(await section.innerText(),/2 из 5/);
	assert.doesNotMatch(await section.innerText(),/прямой прокси/i);
	await p.evaluate(()=>{snapshot.revision='12';});
	await poll(p);
	assert.equal(await section.isVisible(),false);
});

test('recovery action rechecks permission and ignores delayed authorization after recovery',async t=>{
	const [p,section]=await recoveryPanel(t);
	const retry=section.getByRole('button',{name:'Повторить подключение'});
	await retry.waitFor();
	await p.evaluate(()=>{
		const original=rpcCall;
		window.rpcCall=(o,args)=>o.method==='access' && args[2]==='reconnect' ?
			new Promise(resolve=>window.releaseRetry=()=>resolve({access:true})) : original(o,args);
	});
	await retry.click();
	await p.waitForFunction(()=>window.releaseRetry!=null);
	await p.evaluate(()=>{snapshot.runtime={client_vpn:'vpn',router_vpn:'direct',kill_switch:'active'};});
	await poll(p);
	await p.evaluate(()=>releaseRetry());
	await p.waitForTimeout(80);
	assert.equal(await p.evaluate(()=>calls.filter(c=>c.method==='reconnect').length),0);
	assert.equal(await section.isVisible(),false);
});

test('recovery action survives an identical poll during permission check',async t=>{
	const [p,section]=await recoveryPanel(t);
	const retry=section.getByRole('button',{name:'Повторить подключение'});
	await retry.waitFor();
	await p.evaluate(()=>{
		const original=rpcCall;
		window.rpcCall=(o,args)=>{
			if (o.method==='access' && args[2]==='reconnect') {
				window.rpcCall=original;
				return new Promise(resolve=>window.releaseRetry=()=>resolve({access:true}));
			}
			return original(o,args);
		};
	});
	await retry.click();
	await p.waitForFunction(()=>window.releaseRetry!=null);
	await poll(p);
	await p.evaluate(()=>releaseRetry());
	await p.waitForFunction(()=>calls.some(c=>c.method==='reconnect'),null,{timeout:1500});
	assert.equal(await p.evaluate(()=>calls.filter(c=>c.method==='reconnect').length),1);
});

test('recovery action rejects an impossible cooldown on a queued attempt',async t=>{
	const [p,section]=await recoveryPanel(t);
	await section.locator('button').waitFor();
	await p.evaluate(()=>Object.assign(outage,{state:'queued',seconds:1,ticket:null}));
	await poll(p);
	assert.equal(await section.isVisible(),false);
});

test('recovery action separates acknowledgement from successful recovery',async t=>{
	const [p,section]=await recoveryPanel(t);
	const retry=section.getByRole('button',{name:'Повторить подключение'});
	await retry.click({timeout:1500});
	await section.getByText(/Попытка поставлена в очередь/).waitFor();
	assert.doesNotMatch(await section.innerText(),/VPN подключён/);
	await p.evaluate(()=>Object.assign(outage,{ticket:null,seconds:42}));
	await poll(p);
	assert.match(await section.innerText(),/42 с/);
	assert.equal(await section.locator('button:enabled').count(),0);
	await p.evaluate(()=>{snapshot.runtime={client_vpn:'vpn',router_vpn:'direct',kill_switch:'active'};});
	await poll(p);
	assert.equal(await section.isVisible(),false);
});

test('migration inventory reads only on demand and drops stale or malformed counts',async t=>{
	const p=await open(t,{width:320});
	const section=p.locator('#minos-migration');
	assert.equal(await p.evaluate(()=>calls.some(c=>c.method==='migration')),false);
	await p.evaluate(()=>window.inventory={revision:snapshot.revision,state:'observed',reason:'none',routing:'missing',sockets:'missing',
		proxy_paths:'missing',bypass:'none',enabled:0,expected_full:0,full:0,dns:0,
		sections:7,nodes:1,profiles:1,rules:1,acls:0,listeners:0,subscriptions:0,mapped:7,unknown:0});
	await section.locator('summary').click({timeout:1500});
	await section.getByText(/Узлы · 1/).waitFor({timeout:1500});
	assert.match(await section.innerText(),/Файл маршрутизации Xray не найден/);
	for(const [state,label] of [['matched',/Параметры локальных прокси совпадают/],['missing',/Нет файла локального прокси/],
		['different',/Параметры локальных прокси расходятся/],['unsupported',/Не удалось сопоставить настройки прокси/],
		['unavailable',/Файлы локальных прокси недоступны/],['disabled',/Нет активных профилей прокси/]]) {
		await p.evaluate(state=>Object.assign(inventory,{proxy_paths:state,routing:'matched',
			sockets:state==='disabled'?'disabled':'missing'}),state);
		await poll(p);
		assert.match(await section.innerText(),label);
		if(state!=='matched') assert.doesNotMatch(await section.innerText(),/Параметры локальных прокси совпадают/);
	}
	await p.evaluate(()=>Object.assign(inventory,{proxy_paths:'missing',sockets:'missing'}));
	for (const [sockets,label] of [['observed',/TCP-порты принадлежат ожидаемым процессам Xray/],
		['wildcard6',/IPv6.*IPv4/],['missing',/Нет ожидаемого TCP-порта/],
		['different',/Проверьте адреса и владельцев/],['unavailable',/Не удалось проверить владельцев/],
		['disabled',/Нет включённых локальных прокси/]]) {
		await p.evaluate(s=>Object.assign(inventory,{sockets:s,proxy_paths:s==='disabled'?'disabled':'missing'}),sockets);
		await poll(p);
		assert.match(await section.innerText(),label);
	}
	await p.evaluate(()=>Object.assign(inventory,{proxy_paths:'missing',sockets:'missing'}));
	for (const [routing,label] of [['matched',/Правила в файле Xray совпадают/],
		['different',/Правила в файле Xray расходятся/],['unsupported',/Не удалось сопоставить/],
		['unavailable',/Файл Xray недоступен/]]) {
		await p.evaluate(r=>inventory.routing=r,routing);
		await poll(p);
		const text=await section.innerText();
		assert.match(text,label);
		if(routing!=='matched') assert.doesNotMatch(text,/Правила в файле Xray совпадают/);
	}
	assert.ok(await section.evaluate(s=>s.scrollWidth<=s.clientWidth+1));
	for (const patch of [{nodes:8},{mapped:-1},{revision:'stale'},{reason:'private.invalid'},{unknown:1},
		{proxy_paths:'matched',routing:'different'},{sockets:'disabled'},{proxy_paths:'disabled'},
		{proxy_paths:'private.invalid'},{proxy_paths:'unchecked'},{sockets:'private.invalid'},{sockets:'unchecked'},{routing:'private.invalid'},{routing:'unchecked'},{mapped:6},
		{state:'unsupported',reason:'unknown',routing:'matched',mapped:6,unknown:1},
		{state:'unsupported',reason:'unknown',routing:'unchecked',mapped:6,unknown:2},{state:'unsupported',mapped:6}]) {
		await p.evaluate(patch=>{window.good=inventory;window.inventory={...inventory,...patch};},patch);
		await poll(p);
		assert.match(await section.innerText(),/Нет актуальных данных/);
		assert.doesNotMatch(await section.innerText(),/Узлы ·|private.invalid/);
		await p.evaluate(()=>window.inventory=good);
	}
	await p.evaluate(()=>Object.assign(inventory,{state:'unsupported',reason:'unknown',routing:'unchecked',sockets:'unchecked',proxy_paths:'unchecked',bypass:'unchecked',mapped:6,unknown:1}));
	await poll(p);
	assert.match(await section.innerText(),/Требуют проверки · 1/);
	await p.evaluate(()=>window.inventory={revision:snapshot.revision,state:'pending',reason:'none',routing:'unchecked',sockets:'unchecked',
		proxy_paths:'unchecked',bypass:'unchecked',enabled:0,expected_full:0,full:0,dns:0,
		sections:0,nodes:0,profiles:0,rules:0,acls:0,listeners:0,subscriptions:0,mapped:0,unknown:0});
	await poll(p);
	assert.match(await section.innerText(),/несохранённые изменения/);
	assert.doesNotMatch(await section.innerText(),/Узлы ·/);
});

test('migration inventory distinguishes full bridge returns from port 53 and discards stale evidence',async t=>{
	const p=await open(t,{width:320});
	const section=p.locator('#minos-migration');
	await p.evaluate(()=>window.inventory={revision:snapshot.revision,state:'observed',reason:'none',routing:'matched',sockets:'observed',
		sections:9,nodes:1,profiles:1,rules:1,acls:3,listeners:0,subscriptions:0,mapped:9,unknown:0,
		proxy_paths:'matched',bypass:'different',enabled:2,expected_full:1,full:2,dns:0});
	await section.locator('summary').click({timeout:1500});
	await section.getByText(/Исключения мостов расходятся/).waitFor({timeout:1500});
	assert.match(await section.innerText(),/Все порты TCP и UDP · 2.*настройках · 1/);
	for(const patch of [{bypass:'matched',full:1,dns:1},{bypass:'different',full:1,dns:1},
		{bypass:'unsupported',full:0,dns:0},{bypass:'unavailable',full:0,dns:0}]) {
		await p.evaluate(patch=>Object.assign(inventory,patch),patch);
		await poll(p);
		const text=await section.innerText();
		if(patch.bypass==='matched') assert.match(text,/Только порт 53 · 1/);
		else assert.doesNotMatch(text,/Исключения мостов совпадают/);
		if(!patch.full) assert.doesNotMatch(text,/Все порты TCP и UDP/);
	}
	await p.evaluate(()=>window.base={...inventory});
	for(const patch of [{enabled:4},{enabled:0},{expected_full:3},{full:1},{dns:1},{bypass:'none'},
		{bypass:'matched',full:2},{bypass:'matched',full:1},{bypass:'private.invalid'}]) {
		await p.evaluate(patch=>window.inventory={...base,...patch},patch);
		await poll(p);
		assert.match(await section.innerText(),/Нет актуальных данных/);
		assert.doesNotMatch(await section.innerText(),/Все порты TCP и UDP|private.invalid/);
	}
});

async function resolverPanel(t) {
	const p = await open(t,{width:320});
	await p.evaluate(()=>{
		window.dnsState = {revision:snapshot.revision,state:'aligned',intent:'local',path:'local',proxy:'running',
			servers:3,listeners:3,exceptions:4,bootstrap:3,ecs:1,no_resolv:true,automatic:false,backup:false,force_dns:false,reason:'none'};
		window.resolverReply = ()=>({result:dnsState});
	});
	return [p,p.locator('#minos-resolver')];
}

test('DNS inventory separates local configuration from transport and lists exceptions',async t=>{
	const [p,section]=await resolverPanel(t);
	assert.equal(await p.evaluate(()=>calls.filter(c=>c.method==='resolver').length),0);
	await section.locator('summary').click({timeout:1500});
	await section.getByText(/Назначения совпадают/).waitFor({timeout:1500});
	assert.match(await section.innerText(),/Прямые исключения · 4/);
	assert.match(await section.innerText(),/ECS · 1/);
	assert.match(await section.innerText(),/подсети/);
	await p.evaluate(()=>Object.assign(dnsState,{state:'unconfirmed',automatic:true,backup:true,reason:'ownership'}));
	await poll(p);
	assert.match(await section.innerText(),/резервная копия/);
	assert.doesNotMatch(await section.innerText(),/Назначения совпадают/);
	assert.ok(await section.evaluate(s=>s.scrollWidth<=s.clientWidth+1));
	await p.evaluate(()=>Object.assign(dnsState,{state:'mismatch',proxy:'absent',path:'system',listeners:0,bootstrap:0,automatic:false,ecs:0,backup:false,force_dns:false}));
	await poll(p);
	assert.match(await section.innerText(),/не установлен/);
	assert.doesNotMatch(await section.innerText(),/Назначения совпадают|ECS · 1/);
});

test('DNS inventory suppresses placeholder and stale or malformed counts',async t=>{
	const [p,section]=await resolverPanel(t);
	await p.evaluate(()=>Object.assign(dnsState,{state:'unavailable',reason:'pending'}));
	await section.locator('summary').click({timeout:1500});
	await section.getByText(/несохранённые изменения/).waitFor({timeout:1500});
	assert.doesNotMatch(await section.innerText(),/ECS|Запущен|Прямые исключения/);
	for(const patch of [{revision:'99'},{proxy:'private.example'},{exceptions:-1},{ecs:1.5},{reason:'https://private.example'},
		{listeners:17},{servers:129},{exceptions:4097},{ecs:17},{bootstrap:513},{proxy:'absent'},{automatic:true},
		{force_dns:true},{backup:true},{no_resolv:false},{servers:2},{intent:'tunnel'},
		{state:'unconfirmed',proxy:'absent',listeners:0},{bootstrap:0},{ecs:4},{state:'mismatch',backup:true},
		{state:'mismatch',proxy:'stopped',listeners:0,bootstrap:1,ecs:2}]){
		await p.evaluate(patch=>window.resolverReply=()=>({result:{...dnsState,state:'aligned',reason:'none',...patch}}),patch);
		await poll(p);
		assert.match(await section.innerText(),/Нет актуальных данных/);
		assert.doesNotMatch(await section.innerText(),/private.example|Прямые исключения/);
	}
});

async function sitePanel(t) {
	const p = await open(t,{width:320});
	await p.evaluate(()=>{
		window.report = {revision:snapshot.revision,state:'unsupported',
			lan:{kind:'bridge',ipv4:true,ipv6:true,dynamic:false,ports:3},
			wan:{kind:'ethernet',ipv4:true,ipv6:false,dynamic:true,ports:0},
			docker:{bridges:3,selectors:2,matched:1,state:'observed',endpoints:3,publications:2,dormant:1},offload:'enabled',blockers:['docker','offload']};
		window.siteReply = ()=>({result:report});
	});
	return [p,p.locator('#minos-site')];
}

test('site preflight explains conflicts on demand without granting activation',async t=>{
	const [p,section]=await sitePanel(t);
	await poll(p);
	assert.equal(await p.evaluate(()=>calls.filter(c=>c.method==='site').length),0);
	await section.locator('summary').click({timeout:1500});
	await section.getByText(/Отключите ускорение/).waitFor({timeout:1500});
	assert.match(await section.innerText(),/1 из 2/);
	await p.evaluate(()=>{report.blockers=['mac_visibility'];});
	await poll(p);
	assert.match(await section.innerText(),/видимость MAC-адреса клиента/);
	assert.ok(await section.evaluate(s=>s.scrollWidth<=s.clientWidth+1));
	await p.evaluate(()=>Object.assign(report,{state:'checking',blockers:[]}));
	await poll(p);
	assert.doesNotMatch(await section.innerText(),/1 из 2|IPv4|Отключите/);
	await p.evaluate(()=>Object.assign(report,{state:'observed',offload:'clear',docker:{bridges:0,matched:0,selectors:0,state:'absent',endpoints:0,publications:0,dormant:0}}));
	await poll(p);
	assert.match(await section.innerText(),/Наблюдение завершено/);
	assert.equal(await section.locator('button').count(),0);
});

test('site preflight distinguishes Docker endpoints from bridge selectors and drops stale claims',async t=>{
	const [p,section]=await sitePanel(t);
	await section.locator('summary').click({timeout:1500});
	await section.getByText(/Подключений к сетям · 3/).waitFor({timeout:1500});
	assert.match(await section.innerText(),/Опубликовано портов · 2/);
	assert.match(await section.innerText(),/Неактивных сетей · 1/);
	assert.ok(await section.evaluate(s=>s.scrollWidth<=s.clientWidth+1));
	for (const patch of [{state:'private.invalid'},{endpoints:-1},{dormant:1.5},
		{endpoints:1025},{publications:513},{dormant:2},{state:'absent'},{state:'unavailable'}]) {
		await p.evaluate(patch=>window.siteReply=()=>({result:{...report,docker:{...report.docker,...patch}}}),patch);
		await poll(p);
		assert.match(await section.innerText(),/Нет актуальных данных/);
		assert.doesNotMatch(await section.innerText(),/Опубликовано портов|private.invalid/);
	}
	await p.evaluate(()=>window.siteReply=()=>({result:{...report,docker:{...report.docker,state:'unavailable',endpoints:0,publications:0,dormant:0}}}));
	await poll(p);
	assert.match(await section.innerText(),/Проверьте службу Docker/);
	assert.doesNotMatch(await section.innerText(),/Опубликовано портов/);
});

test('site preflight rejects contradictory Docker readiness',async t=>{
	const [p,section]=await sitePanel(t);
	await section.locator('summary').click({timeout:1500});
	for (const patch of [{state:'unavailable',bridges:0},{state:'absent',bridges:3},{state:'observed',bridges:3,publications:2}]) {
		await p.evaluate(patch=>Object.assign(report,{state:'observed',offload:'clear',blockers:[],
			docker:{selectors:0,matched:0,endpoints:0,publications:0,dormant:0,...patch}}),patch);
		await poll(p);
		assert.match(await section.innerText(),/Нет актуальных данных/);
		assert.doesNotMatch(await section.innerText(),/Опубликовано портов|Наблюдение завершено/);
	}
});

test('site preflight drops positive DSA status when WAN loses its lease',async t=>{
	const [p,section]=await sitePanel(t);
	await p.evaluate(()=>{
		Object.assign(report,{state:'observed',offload:'clear',blockers:[],docker:{bridges:0,selectors:0,matched:0,state:'absent',endpoints:0,publications:0,dormant:0}});
		report.wan.kind='dsa';
	});
	await section.locator('summary').click({timeout:1500});
	await section.getByText(/WAN · DSA · IPv4 · динамическая настройка/).waitFor({timeout:1500});
	await p.evaluate(()=>{report.wan.ipv4=false;});
	await poll(p);
	assert.match(await section.innerText(),/Нет актуальных данных/);
	assert.doesNotMatch(await section.innerText(),/Наблюдение завершено|WAN · DSA/);
	await p.evaluate(()=>Object.assign(report,{state:'unsupported',blockers:['dynamic','wan']}));
	await poll(p);
	assert.match(await section.innerText(),/дождитесь нового адреса/i);
	assert.ok(await section.evaluate(s=>s.scrollWidth<=s.clientWidth+1));
	await p.evaluate(()=>{report.wan.ipv4=true;report.state='observed';report.blockers=[];});
	await poll(p);
	assert.match(await section.innerText(),/Наблюдение завершено/);
	assert.doesNotMatch(await section.innerText(),/дождитесь нового адреса/i);
});

test('site preflight rejects stale and untrusted reports',async t=>{
	const [p,section]=await sitePanel(t);
	await section.locator('summary').click({timeout:1500});
	await section.getByText(/Отключите ускорение/).waitFor({timeout:1500});
	for(const patch of [{revision:'99'},{blockers:['private-url']},{blockers:['wan','wan']},
		{blockers:Array(15).fill('wan')},{docker:{bridges:0,selectors:1,matched:4}}]){
		await p.evaluate(patch=>window.siteReply=()=>({result:{...report,...patch}}),patch);
		await poll(p);
		assert.match(await section.innerText(),/Нет актуальных данных/);
		assert.doesNotMatch(await section.innerText(),/private-url|Отключите|IPv4/);
	}
});

test('site preflight does not recommend disabling an unknown offload setting',async t=>{
	const [p,section]=await sitePanel(t);
	await p.evaluate(()=>{report.offload='unknown';});
	await section.locator('summary').click();
	await section.getByText(/Сверьте ускорение/).waitFor({timeout:1500});
	assert.doesNotMatch(await section.innerText(),/Отключите/);
	await p.evaluate(()=>{report.state='unavailable';report.blockers=['netifd'];});
	await poll(p);
	assert.match(await section.innerText(),/Проверьте состояние сетевых интерфейсов/);
	assert.doesNotMatch(await section.innerText(),/IPv4|Docker · мостов/);
});

test('site preflight applies backend limits before accepting a complete report',async t=>{
	const [p,section]=await sitePanel(t);
	await p.evaluate(()=>Object.assign(report,{state:'observed',offload:'clear',blockers:[],
		docker:{state:'observed',bridges:0,endpoints:0,selectors:0,matched:0,dormant:1,publications:0}}));
	await section.locator('summary').click();
	await section.getByText(/Наблюдение завершено/).waitFor();
	for(const patch of [{lan:{kind:'unknown'}},{wan:{ports:1025}},{docker:{bridges:1025}},{docker:{selectors:65537}}]){
		await p.evaluate(patch=>{
			const [key]=Object.keys(patch);
			window.siteReply=()=>({result:{...report,[key]:{...report[key],...patch[key]}}});
		},patch);
		await poll(p);
		assert.match(await section.innerText(),/Нет актуальных данных/);
	}
});

test('site preflight ignores a pending result after closing the panel',async t=>{
	const [p,section]=await sitePanel(t);
	await p.evaluate(()=>{window.siteReply=()=>new Promise(resolve=>{window.siteDone=resolve;});});
	await section.locator('summary').click();
	await p.waitForFunction(()=>window.siteDone!=null);
	await section.locator('summary').click();
	await p.waitForTimeout(70);
	await p.evaluate(()=>siteDone({result:report}));
	await poll(p);
	assert.equal(await section.locator('li').count(),0);
});

async function jobsPanel(t) {
	const p = await open(t,{width:320});
	await p.evaluate(()=>{
		window.job = {id:'office',index:0,enabled:true,state:'changed',last_attempt:1800000123,next:1800086523};
		window.jobsReply = ({offset})=>({result:{revision:snapshot.revision,jobs:[job],more:false}});
	});
	return [p,p.locator('#minos-jobs')];
}

test('scheduled feed results load on demand and distinguish changes from deployment',async t=>{
	const [p,section]=await jobsPanel(t);
	await poll(p);
	assert.equal(await p.evaluate(()=>calls.filter(c=>c.method==='jobs').length),0);
	await section.locator('summary').click();
	await section.getByText('office',{exact:true}).waitFor();
	assert.match(await section.innerText(),/Есть изменения/);
	assert.match(await section.innerText(),/Следующая проверка/);
	assert.ok(await section.evaluate(s=>s.scrollWidth<=s.clientWidth+1));
	await p.evaluate(()=>{job.state='failed';job.next=null;});
	await poll(p);
	await section.getByText('Проверка не удалась',{exact:true}).waitFor();
	assert.doesNotMatch(await section.innerText(),/Есть изменения/);
	await section.locator('summary').click();
	await section.getByText('office',{exact:true}).waitFor({state:'detached'});
});

test('scheduled feed shows automatic activation and separates unsafe proposals',async t=>{
	const [p,section]=await jobsPanel(t);
	await section.locator('summary').click();
	await section.getByText('Есть изменения',{exact:true}).waitFor();
	for (const [state,label] of [['activated','Обновление применено'],['review_required','Нужна ручная проверка']]) {
		await p.evaluate(state=>{job.state=state;},state);
		await poll(p);
		await section.getByText(label,{exact:true}).waitFor({timeout:2000});
		assert.ok(await section.evaluate(s=>s.scrollWidth<=s.clientWidth+1));
	}
	assert.doesNotMatch(await section.innerText(),/Обновление применено/);
});

test('scheduled feed drops mixed revision pages and malformed private fields',async t=>{
	const [p,section]=await jobsPanel(t);
	await p.evaluate(()=>{
		window.jobsReply=({offset})=>({result:{revision:offset?'400':snapshot.revision,
			jobs:[{...job,index:offset,id:offset?'second':'first'}],more:offset===0}});
	});
	await section.locator('summary').click();
	await section.getByText(/Нет актуальных данных/).waitFor();
	assert.doesNotMatch(await section.innerText(),/first|second/);
	await p.evaluate(()=>{
		window.jobsReply=()=>({result:{revision:snapshot.revision,
			jobs:[{...job,id:'https://private.invalid/key',state:'private'}],more:false}});
	});
	await poll(p);
	assert.doesNotMatch(await section.innerText(),/private/);
});

test('scheduled feed ignores late reports after navigation or a revision change',async t=>{
	const [p,section]=await jobsPanel(t);
	await p.evaluate(()=>{window.jobsReply=()=>new Promise(resolve=>{window.jobsDone=resolve;});});
	await section.locator('summary').click();
	await p.waitForFunction(()=>window.jobsDone!=null);
	await p.evaluate(()=>{
		const revision=snapshot.revision;
		snapshot.revision='12';
		window.jobsReply=()=>({result:{revision:'12',jobs:[],more:false}});
		window.oldJobs=()=>jobsDone({result:{revision,jobs:[job],more:false}});
	});
	await poll(p);
	await p.evaluate(()=>oldJobs());
	await section.getByText(/Подписок пока нет/).waitFor();
	assert.doesNotMatch(await section.innerText(),/office/);
});

test('peer busy replies retry catalogue reads without replaying submissions',async t=>{
	const [p,area] = await accessPanel(t);
	await p.evaluate(()=>{
		const original=window.accessReply;
		window.busyReads=0;
		window.attempts=0;
		window.accessReply=(method,body)=>{
			if (method==='catalog' && body.section==='route_profiles' && ++busyReads<=2) return {error:'busy'};
			if (method==='submit') { attempts++; return {error:'busy'}; }
			return original(method,body);
		};
	});
	await area.getByText('Профили маршрутизации',{exact:true}).click();
	await area.getByRole('button',{name:'Изменить'}).click({timeout:2600});
	assert.equal(await p.evaluate(()=>busyReads),3);
	await area.getByLabel('Если ничего не подошло').selectOption({label:'Блокировать'});
	await area.getByRole('button',{name:'Проверить'}).click();
	await area.getByRole('checkbox',{name:/Подтверждаю/}).check();
	await area.getByRole('button',{name:'Применить'}).click();
	await p.waitForFunction(()=>attempts===1);
	await p.waitForTimeout(1200);
	assert.equal(await p.evaluate(()=>attempts),1);
});

test('sources-panel rejects multiple pasted links even after input line folding',async t=>{
	const [p,area] = await accessPanel(t,{secure:true});
	await area.getByText('Узлы',{exact:true}).click();
	await area.getByRole('button',{name:'Добавить'}).click();
	await area.getByLabel('Идентификатор').fill('manual');
	const input = area.getByLabel('Ссылка VLESS');
	await input.focus();
	await p.keyboard.insertText('vless://fixture@one.invalid:443#label\nvless://fixture@two.invalid:443');
	await area.getByRole('button',{name:'Проверить'}).click();
	await area.getByText(/Проверьте значения полей/).waitFor({timeout:1500});
	assert.equal(await p.evaluate(()=>calls.some(c=>c.method==='review')),false);
});

const editMethods = p => p.evaluate(()=>calls.filter(c=>['review','submit'].includes(c.method)).map(c=>c.method));

for (const [code,tab,prefix,label,value] of [
	['unsupported_nodes','Узлы','Узлы','Идентификатор','second'],
	['unsupported_dns','Профили DNS','DNS','Локальные записи','lab.example 192.0.2.1'],
	['unsupported_listeners','Локальные прокси','Локальные прокси','Адрес прослушивания','0.0.0.0'],
	['unsupported_routes','Профили маршрутизации','Маршрутизация','Если ничего не подошло','Блокировать'],
	['unsupported_acl','Правила доступа','Правила доступа','Порты назначения','443, 8000-8090']
]) {
	test('policy refusal at review keeps public fields for '+code,async t=>{
		const [p,area] = await accessPanel(t,{secure:true,width:360});
		await p.evaluate(code=>{
			const reply=accessReply;
			window.accessReply=(method,body)=>method==='review'?{error:code}:reply(method,body);
		},code);
		await area.getByText(tab,{exact:true}).click();
		await button(area,code==='unsupported_nodes'?'Добавить':'Изменить').click();
		const field=area.getByLabel(label);
		if(code==='unsupported_routes') await field.selectOption({label:value});
		else await field.fill(value);
		const before=await field.inputValue();
		if(code==='unsupported_nodes') await area.getByLabel('Ссылка VLESS').fill('vless://fixture-marker@node.invalid:443');
		await button(area,'Проверить').click();
		await area.getByText('Изменения не сохранены. '+prefix).waitFor({timeout:2000});
		await poll(p);
		assert.deepEqual(await editMethods(p),['review']);
		assert.doesNotMatch(await area.innerText(),/неизвестен|не подтвержд/);
		assert.equal(await button(area,'Применить').count(),0);
		assert.equal(await field.inputValue(),before);
		assert.ok(await button(area,'Проверить').isEnabled());
		if(code==='unsupported_nodes') {
			assert.equal(await area.getByLabel('Ссылка VLESS').inputValue(),'');
			assert.equal(await p.evaluate(()=>document.body.innerHTML.includes('fixture-marker')),false);
		}
		await area.getByText(code==='unsupported_nodes'?'Профили DNS':'Узлы',{exact:true}).click();
		await button(area,'Добавить').waitFor();
		assert.doesNotMatch(await area.innerText(),/Изменения не сохранены/);
	});
}

test('policy refusal after a tab switch leaves the newly selected editor available',async t=>{
	const [p,area]=await accessPanel(t);
	await p.evaluate(()=>{
		const reply=accessReply;
		window.accessReply=(method,body)=>method==='review'?
			new Promise(resolve=>{window.finishDns=()=>resolve({error:'unsupported_dns'});}):reply(method,body);
	});
	await area.getByText('Профили DNS',{exact:true}).click();
	await button(area,'Изменить').click();
	await area.getByLabel('FakeDNS',{exact:true}).check();
	await button(area,'Проверить').click();
	await p.waitForFunction(()=>window.finishDns);
	await area.getByText('Локальные прокси',{exact:true}).click();
	await p.evaluate(()=>finishDns());
	await button(area,'Изменить').waitFor();
	assert.doesNotMatch(await area.innerText(),/Изменения не сохранены/);
	await button(area,'Изменить').click();
	assert.equal(await area.getByLabel('Порт',{exact:true}).inputValue(),'10800');
	assert.deepEqual(await editMethods(p),['review']);
});

test('policy refusal at submit allows a port correction only with fresh review and consent',async t=>{
	const [p,area]=await accessPanel(t,{width:360});
	await p.evaluate(()=>{
		const reply=accessReply;
		let busy=true;
		window.accessReply=(method,body)=>{
			if(method==='submit' && busy) { busy=false; return {error:'port_busy'}; }
			const answer=reply(method,body);
			if(method==='review' && !busy) answer.result.edit_id='d'.repeat(32);
			return answer;
		};
	});
	await area.getByText('Локальные прокси',{exact:true}).click();
	await button(area,'Добавить').click();
	await area.getByLabel('Идентификатор').fill('extra');
	await area.getByLabel('Протокол').selectOption('http');
	await area.getByLabel('Маршрут').selectOption({label:'Напрямую'});
	const port=area.getByLabel('Порт',{exact:true});
	await port.fill('11802');
	await button(area,'Проверить').click();
	await box(area,/Подтверждаю/).check();
	await button(area,'Применить').click();
	await area.getByText('Изменения не сохранены. Порт занят').waitFor({timeout:2000});
	await poll(p);
	await poll(p);
	assert.doesNotMatch(await area.innerText(),/неизвестен|не подтвержд/);
	assert.equal(await button(area,'Применить').count(),0);
	assert.deepEqual(await editMethods(p),['review','submit']);
	assert.equal(await port.inputValue(),'11802');
	await port.fill('11803');
	await button(area,'Проверить').click();
	assert.ok(await button(area,'Применить').isDisabled());
	assert.equal(await box(area,/Подтверждаю/).isChecked(),false);
	assert.deepEqual(await p.evaluate(()=>[change.value.id,change.value.port,change.value.kind,change.value.route]),
		['extra',11803,'http','direct']);
	await box(area,/Подтверждаю/).check();
	await button(area,'Применить').click();
	await p.waitForFunction(()=>window.accepted);
	assert.deepEqual(await editMethods(p),['review','submit','review','submit']);
	assert.deepEqual(await p.evaluate(()=>calls.filter(c=>c.method==='submit').map(c=>JSON.parse(c.args[1]).edit_id)),
		['c'.repeat(32),'d'.repeat(32)]);
});

for (const [code,label,prefix] of [['unsupported_client_vpn','VPN для клиентов','VPN для клиентов'],
	['unsupported_policy','VPN для роутера','Политика']]) {
	test('policy refusal at submit keeps overview choice for '+code,async t=>{
		const p=await open(t);
		await p.evaluate(code=>{window.submitFailure=code;},code);
		await box(p,label).click();
		const choice=await box(p,label).isChecked();
		await button(p,'Проверить изменения').click();
		await button(p,'Подтвердить').click();
		await view(p).getByText('Изменения не сохранены. '+prefix).waitFor({timeout:2000});
		await poll(p);
		assert.doesNotMatch(await view(p).innerText(),/неизвестен|не подтвержд/);
		assert.deepEqual(await editMethods(p),['review','submit']);
		assert.equal(await button(p,'Подтвердить').count(),0);
		assert.equal(await box(p,label).isChecked(),choice);
		assert.ok(await button(p,'Проверить изменения').isEnabled());
	});
}

test('sources-panel protects managed nodes and excludes private values from review or submission',async t=>{
	const [p,area] = await accessPanel(t,{secure:true,width:360});
	await area.getByText('Узлы',{exact:true}).click();
	await area.getByText(/eVPN/).first().waitFor();
	assert.equal(await area.getByRole('button',{name:'Удалить'}).count(),0);
	await area.getByRole('button',{name:'Добавить'}).click();
	await area.getByLabel('Идентификатор').fill('manual');
	const input = area.getByLabel('Ссылка VLESS');
	assert.equal(await input.getAttribute('type'),'password');
	await input.fill('vless://fixture-marker@node.invalid:443');
	await area.getByRole('button',{name:'Проверить'}).click();
	await area.getByRole('checkbox',{name:/Подтверждаю/}).check();
	assert.equal(await p.evaluate(()=>document.body.innerHTML.includes('fixture-marker')),false);
	assert.equal(await input.count(),0);
	assert.deepEqual(await p.evaluate(()=>change.value),{id:'manual',kind:'vless'});
	await area.getByRole('button',{name:'Применить'}).click();
	await p.waitForFunction(()=>window.accepted);
	assert.deepEqual(await p.evaluate(()=>calls.filter(c=>JSON.stringify(c.args).includes('fixture-marker')).map(c=>c.method)),['review']);
});

test('sources-panel never sends hidden form data when switching from VLESS to a shunt',async t=>{
	const [p,area] = await accessPanel(t,{secure:true});
	await area.getByText('Узлы',{exact:true}).click();
	await area.getByRole('button',{name:'Добавить'}).click();
	await area.getByLabel('Идентификатор').fill('other');
	await area.getByLabel('Ссылка VLESS').fill('vless://fixture-marker@node.invalid:443');
	await area.getByLabel('Тип узла').selectOption('shunt');
	await area.getByRole('button',{name:'Проверить'}).click();
	await area.getByRole('checkbox',{name:/Подтверждаю/}).waitFor();
	assert.equal(await p.evaluate(()=>JSON.stringify(calls).includes('fixture-marker')),false);
	assert.deepEqual(await p.evaluate(()=>change.value),{id:'other',kind:'shunt',profile:'main'});
});

test('sources-panel replacement warns about effects on manual node settings',async t=>{
	const [p,area] = await accessPanel(t,{secure:true});
	await p.evaluate(()=>data.node_details[0].subscription=null);
	await area.getByText('Узлы',{exact:true}).click();
	await area.getByRole('button',{name:'Изменить'}).click();
	assert.ok(await area.getByLabel('Тип узла').isDisabled());
	await area.getByLabel('Ссылка VLESS').fill('vless://fixture-marker@node.invalid:443');
	await area.getByRole('button',{name:'Проверить'}).click();
	await area.getByRole('checkbox',{name:/Подтверждаю/}).waitFor();
	assert.match(await area.innerText(),/60 с/);
	assert.match(await area.innerText(),/фрагментац/i);
});

test('sources-panel refuses private entry over an insecure origin',async t=>{
	const [p,area]=await accessPanel(t);
	await area.getByText('Источники подписок',{exact:true}).click();
	await area.getByRole('button',{name:'Изменить'}).click();
	await area.getByText(/через HTTPS/).waitFor();
	assert.equal(await area.locator('input[type=password]:enabled').count(),0);
	assert.ok(!await p.evaluate(()=>window.change));
});

test('sources-panel erases private URL after rejected review',async t=>{
	const [p,area]=await accessPanel(t,{secure:true});
	await area.getByText('Источники подписок',{exact:true}).click();
	await area.getByRole('button',{name:'Изменить'}).click();
	const input = area.getByLabel('URL подписки');
	await input.fill('https://feed.invalid/list?key=fixture-marker');
	await p.evaluate(()=>window.mismatch=true);
	await area.getByRole('button',{name:'Проверить'}).click();
	await area.getByText(/не совпадает/).waitFor();
	assert.equal(await input.inputValue(),'');
	assert.equal(await p.evaluate(()=>document.body.innerHTML.includes('fixture-marker')),false);
});

test('profiles-panel requires explicit resolution of a dormant automatic flag',async t=>{
	const [p,area] = await accessPanel(t);
	await p.evaluate(()=>data.subscription_schedules[0].schedule.check=false);
	await area.getByText('Подписки',{exact:true}).click();
	await area.getByRole('button',{name:'Изменить'}).click();
	assert.ok(await area.getByLabel('Применять автоматически').isChecked());
	await area.getByRole('button',{name:'Проверить',exact:true}).click();
	await area.getByText(/Снимите флажок/).waitFor();
	assert.ok(!await p.evaluate(()=>window.change));
	await area.getByLabel('Применять автоматически').uncheck();
	await area.getByRole('button',{name:'Проверить',exact:true}).click();
	await area.getByRole('checkbox',{name:/Подтверждаю/}).waitFor();
	assert.match(await area.getByText(/^Сейчас ·/).innerText(),/автоприменение разрешено/);
	assert.match(await area.getByText(/^После применения ·/).innerText(),/автоприменение выключено/);
});

test('profiles-panel preserves a stored scoped IPv6 socket on unrelated edits',async t=>{
	const [p,area] = await accessPanel(t);
	await p.evaluate(()=>data.dns_profiles[0].resolver={dnsmasq:{local_doh:['[::1%2]:5053']}});
	await area.getByText('Профили DNS',{exact:true}).click();
	await area.getByRole('button',{name:'Изменить'}).click();
	await area.getByLabel('FakeDNS',{exact:true}).check();
	await area.getByRole('button',{name:'Проверить'}).click();
	await area.getByRole('checkbox',{name:/Подтверждаю/}).waitFor();
	assert.deepEqual(await p.evaluate(()=>change.value.resolver),{dnsmasq:{local_doh:['[::1%2]:5053']}});
});

test('profiles-panel DNS selects the three loopback proxies and preserves host records',async t=>{
	const [p,area] = await accessPanel(t,{width:320});
	await area.getByText('Профили DNS',{exact:true}).click();
	await area.getByRole('button',{name:'Изменить'}).click();
	await area.getByLabel('Источник DNS').selectOption('dnsmasq');
	await area.getByLabel('Локальные серверы DoH').fill('127.0.0.1:5053, 127.0.0.1:5054, 127.0.0.1:5055');
	await area.getByLabel('Локальные записи').fill('lab.example 192.0.2.1 2001:db8::1');
	await area.getByRole('button',{name:'Проверить'}).click();
	await area.getByRole('checkbox',{name:/Подтверждаю/}).waitFor();
	assert.deepEqual(await p.evaluate(()=>change.value),{id:'local',
		resolver:{dnsmasq:{local_doh:['127.0.0.1:5053','127.0.0.1:5054','127.0.0.1:5055']}},
		intercept_53:true,block_853:true,fake_dns:false,bootstrap:[],edns_subnet:null,
		hosts:[{domain:'lab.example',addresses:['192.0.2.1','2001:db8::1']}]});
	assert.match(await area.innerText(),/5055/);
	assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
});

test('profiles-panel DoH endpoint cannot be exposed or lost',async t=>{
	const [p,area] = await accessPanel(t);
	await p.evaluate(()=>data.dns_profiles[0].resolver={doh:{route:'direct'}});
	await area.getByText('Профили DNS',{exact:true}).click();
	await area.getByRole('button',{name:'Изменить'}).click();
	assert.ok(await area.getByLabel('Источник DNS').isDisabled());
	assert.equal(await area.locator('input[type=url]').count(),0);
	await area.getByLabel('FakeDNS',{exact:true}).check();
	await area.getByRole('button',{name:'Проверить'}).click();
	await area.getByRole('checkbox',{name:/Подтверждаю/}).waitFor();
	assert.deepEqual(await p.evaluate(()=>change.value.resolver),{doh:{route:'direct'}});
});

test('profiles-panel edits a subscription schedule with node download and no URL',async t=>{
	const [p,area] = await accessPanel(t);
	await area.getByText('Подписки',{exact:true}).click();
	assert.equal(await area.getByRole('button',{name:'Добавить'}).count(),0);
	await area.getByRole('button',{name:'Изменить'}).click();
	assert.equal(await area.getByLabel('Время на роутере').inputValue(),'04:00');
	await area.getByLabel('Маршрут загрузки').selectOption({label:'Узел · exit'});
	await area.getByLabel('Время на роутере').fill('05:30');
	await area.getByRole('button',{name:'Проверить'}).click();
	await area.getByRole('checkbox',{name:/Подтверждаю/}).waitFor();
	assert.deepEqual(await p.evaluate(()=>change.value),{id:'eVPN',schedule:{check:true,automatic:true,
		weekday:'friday',hour:5,minute:30,route:{node:'exit'}}});
});

test('profiles-panel can schedule checks without automatic installation',async t=>{
	const [p,area] = await accessPanel(t);
	await area.getByText('Обновления',{exact:true}).click();
	await area.getByRole('button',{name:'Добавить'}).click();
	await area.getByLabel('Компонент').selectOption('xray');
	await area.getByLabel('Проверять обновления').check();
	await area.getByLabel('День недели').selectOption('saturday');
	await area.getByLabel('Время на роутере').fill('06:00');
	await area.getByLabel('Маршрут загрузки').selectOption({label:'Напрямую'});
	await area.getByRole('button',{name:'Проверить',exact:true}).click();
	await area.getByRole('checkbox',{name:/Подтверждаю/}).waitFor();
	assert.deepEqual(await p.evaluate(()=>change.value),{id:'xray',schedule:{check:true,automatic:false,
		weekday:'saturday',hour:6,minute:0,route:'direct'}});
});

test('routing-panel builds OR alternatives with GeoSite, GeoIP and explicit source constraints',async t=>{
	const [p,area] = await accessPanel(t,{width:350});
	await area.getByText('Правила маршрутизации',{exact:true}).click();
	await area.getByRole('button',{name:'Добавить',exact:true}).click();
	await area.getByLabel('Идентификатор').fill('local');
	await area.getByLabel('Домены',{exact:true}).fill('geosite:category-ru\nfull:example.test');
	await area.getByLabel('Исключить домены').fill('suffix:skip.test');
	await area.getByLabel('Источники').fill('192.0.2.0/24');
	await area.getByRole('button',{name:'Добавить вариант'}).click();
	await area.getByLabel('IP назначения').last().fill('geoip:ru\n2001:db8::/32');
	await area.getByLabel('BitTorrent').last().check();
	await area.getByRole('button',{name:'Проверить'}).click();
	await area.getByRole('checkbox',{name:/Подтверждаю/}).waitFor();
	const change = await p.evaluate(()=>window.change);
	assert.equal(change.section,'rules');
	const [first,second] = change.value.alternatives;
	assert.deepEqual(first.domains,[{geosite:'category-ru'},{full:'example.test'}]);
	assert.deepEqual(first.exclude_domains,[{suffix:'skip.test'}]);
	assert.deepEqual(first.selector.sources,[{ip:'192.0.2.0/24'}]);
	assert.deepEqual(second.ips,[{geoip:'ru'},{ip:'2001:db8::/32'}]);
	assert.deepEqual(second.protocols,['bittorrent']);
	assert.match(await area.innerText(),/skip\.test/);
	assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
});

for (const add of [true,false]) test('routing-panel preserves duplicate protocols unless edited '+add,async t=>{
	const [p,area] = await accessPanel(t);
	await p.evaluate(()=>data.rules.push({id:'local',alternatives:[{
		selector:{sources:[],ports:[],transport:'both',bridge:null},
		domains:[],exclude_domains:[],ips:[],protocols:['http','http']
	}]}));
	await area.getByText('Правила маршрутизации',{exact:true}).click();
	await area.getByRole('button',{name:'Изменить'}).click();
	await area.getByLabel('Мост',{exact:true}).fill('br-lan');
	if (add) await area.getByLabel('TLS',{exact:true}).check();
	await area.getByRole('button',{name:'Проверить'}).click();
	await area.getByRole('checkbox',{name:/Подтверждаю/}).waitFor();
	assert.deepEqual(await p.evaluate(()=>change.value.alternatives[0].protocols),['http',add?'tls':'http']);
});

test('routing-panel clearly distinguishes IP source from destination in before and after rows',async t=>{
	const [p,area] = await accessPanel(t);
	await p.evaluate(()=>data.rules.push({id:'local',alternatives:[{
		selector:{sources:[{ip:'192.0.2.1'}],ports:[],transport:'both',bridge:null},
		domains:[],exclude_domains:[],ips:[],protocols:[]
	}]}));
	await area.getByText('Правила маршрутизации',{exact:true}).click();
	await area.getByRole('button',{name:'Изменить'}).click();
	await area.getByLabel('Источники').fill('');
	await area.getByLabel('IP назначения').fill('192.0.2.1');
	await area.getByRole('button',{name:'Проверить'}).click();
	await area.getByRole('checkbox',{name:/Подтверждаю/}).waitFor();
	assert.match(await area.getByText(/^Сейчас ·/).innerText(),/Источники — 192\.0\.2\.1/);
	assert.match(await area.getByText(/^После применения ·/).innerText(),/IP назначения — 192\.0\.2\.1/);
});

test('routing-panel refuses oversized drafts before RPC and keeps all text',async t=>{
	const [p,area] = await accessPanel(t);
	await area.getByText('Правила маршрутизации',{exact:true}).click();
	await area.getByRole('button',{name:'Добавить',exact:true}).click();
	await area.getByLabel('Идентификатор').fill('large');
	const list=Array.from({length:200},(_,i)=>'suffix:example-'+i+'.test').join('\n');
	await area.getByLabel('Домены',{exact:true}).fill(list);
	await area.getByRole('button',{name:'Проверить'}).click();
	await area.getByText(/4096/).waitFor();
	assert.equal(await area.getByLabel('Домены',{exact:true}).inputValue(),list);
	assert.ok(!await p.evaluate(()=>window.change));
});

test('routing-panel rejects duplicate profile bindings before sending',async t=>{
	const [p,area] = await accessPanel(t);
	await area.getByText('Профили маршрутизации',{exact:true}).click();
	await area.getByRole('button',{name:'Изменить'}).click();
	await area.getByLabel('Правило',{exact:true}).last().selectOption('local');
	await area.getByRole('button',{name:'Проверить'}).click();
	await area.getByText(/повторяется/).waitFor();
	assert.ok(!await p.evaluate(()=>window.change));
});

test('routing-panel reorders bindings without dropping flags and excludes self reference',async t=>{
	const [p,area] = await accessPanel(t);
	await area.getByText('Профили маршрутизации',{exact:true}).click();
	await area.getByRole('button',{name:'Изменить'}).click();
	assert.equal(await area.locator('option').filter({hasText:'Профиль · main'}).count(),0);
	await area.getByRole('button',{name:'Выше'}).click();
	await area.getByLabel('Если ничего не подошло').selectOption({label:'Блокировать'});
	await area.getByRole('button',{name:'Проверить'}).click();
	await area.getByRole('checkbox',{name:/Подтверждаю/}).waitFor();
	assert.deepEqual(await p.evaluate(()=>change.value),await p.evaluate(()=>({...data.route_profiles[0],
		fallback:'block',bindings:data.route_profiles[0].bindings.slice().reverse()})));
});

test('access-panel preserves proxy auth and requires explicit approval for direct access',async t=>{
	const [p,area] = await accessPanel(t,{width:320});
	await area.getByText('Локальные прокси',{exact:true}).click();
	await area.getByRole('button',{name:'Изменить'}).click();
	await area.getByLabel('Порт',{exact:true}).fill('10801');
	await area.getByLabel('Маршрут',{exact:true}).selectOption({label:'Напрямую'});
	await area.getByRole('button',{name:'Проверить'}).click();
	const confirm=area.getByRole('button',{name:'Применить'});
	await confirm.waitFor();
	assert.ok(await confirm.isDisabled());
	assert.deepEqual(await p.evaluate(()=>change),{section:'listeners',id:'proxy',op:'replace',
		value:{id:'proxy',enabled:true,bind:'127.0.0.1',port:10801,kind:'mixed_udp',route:'direct',authenticated:true}});
	assert.match(await area.innerText(),/firewall4/);
	assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
	await area.getByRole('checkbox',{name:/Подтверждаю/}).check();
	await confirm.click();
	await p.waitForFunction(()=>window.accepted);
	assert.deepEqual(await p.evaluate(()=>accepted),{version:1,base_revision:revision,edit_id:'c'.repeat(32),acknowledge_access:true});
});

test('access-panel detects altered review and stale Docker ACL revisions',async t=>{
	const [p,area] = await accessPanel(t);
	await area.getByText('Правила доступа',{exact:true}).click();
	await area.getByRole('button',{name:'Изменить'}).click();
	await area.getByLabel('Порты назначения').fill('443, 8000-8090');
	await area.getByLabel('Источники').fill('2001:db8::/64, AA:BB:CC:DD:EE:FF');
	await p.evaluate(()=>window.mismatch=true);
	await area.getByRole('button',{name:'Проверить'}).click();
	await area.getByText(/не совпадает/).waitFor();
	assert.equal(await area.getByRole('button',{name:'Применить'}).count(),0);
	assert.deepEqual(await p.evaluate(()=>change.value.selector),{sources:[{ip:'2001:db8::/64'},{mac:'AA:BB:CC:DD:EE:FF'}],
		ports:[{start:443,end:443},{start:8000,end:8090}],bridge:'br-dkr-gw-dir',transport:'both'});
	await p.evaluate(()=>snapshot.revision='10');
	await poll(p);
	await area.getByText(/изменились/).waitFor();
	assert.ok(!await p.evaluate(()=>window.accepted));
});

test('access-panel inserts a proxy on an existing profile and rejects revoked permissions',async t=>{
	const [p,area] = await accessPanel(t);
	await area.getByText('Локальные прокси',{exact:true}).click();
	await area.getByRole('button',{name:'Добавить'}).click();
	await area.getByLabel('Идентификатор').fill('extra');
	await area.getByLabel('Порт',{exact:true}).fill('10802');
	await area.getByRole('button',{name:'Проверить'}).click();
	await area.getByRole('checkbox',{name:/Подтверждаю/}).check();
	assert.deepEqual(await p.evaluate(()=>change.value.route),{profile:'main'});
	await p.evaluate(()=>window.revoked='submit');
	await area.getByRole('button',{name:'Применить'}).click();
	await area.getByText(/Нет прав/).waitFor();
	assert.ok(!await p.evaluate(()=>window.accepted));
});

test('access-panel refuses unscoped bypass and preserves the form',async t=>{
	const [p,area] = await accessPanel(t);
	await area.getByText('Правила доступа',{exact:true}).click();
	await area.getByRole('button',{name:'Добавить'}).click();
	await area.getByLabel('Идентификатор').fill('exempt');
	await area.getByLabel('Действие').selectOption('bypass');
	await area.getByRole('button',{name:'Проверить'}).click();
	await area.getByText(/Укажите мост/).waitFor();
	assert.ok(!await p.evaluate(()=>window.change));
	await area.getByLabel('Мост',{exact:true}).fill('br-dkr-gw-dir');
	await area.getByRole('button',{name:'Проверить'}).click();
	await area.getByRole('checkbox',{name:/Подтверждаю/}).waitFor();
	assert.equal(await p.evaluate(()=>change.value.action),'bypass');
	assert.equal(await p.evaluate(()=>change.index),1);
});

test('access-panel reconciles a lost delete reply without replay or claiming success',async t=>{
	const [p,area] = await accessPanel(t);
	await area.getByText('Правила доступа',{exact:true}).click();
	await area.getByRole('button',{name:'Удалить'}).click();
	await area.getByRole('checkbox',{name:/Подтверждаю/}).check();
	await p.evaluate(()=>{
		const next = accessReply;
		window.accessReply = (method,body) => {
			const result = next(method,body);
			if (method === 'submit') {
				data.acls=[];
				throw new Error('lost');
			}
			return result;
		};
	});
	await area.getByRole('button',{name:'Применить'}).click();
	await poll(p);
	await area.getByText('Записей пока нет.').waitFor();
	assert.match(await area.innerText(),/неизвестен/);
	assert.equal(await p.evaluate(()=>calls.filter(c=>c.method==='submit').length),1);
});

for (const mode of ['partial','offline']) test('access-panel revokes pending approval across '+mode+' status',async t=>{
	const [p,area] = await accessPanel(t,{width:350});
	await area.getByText('Правила доступа',{exact:true}).click();
	await area.getByRole('button',{name:'Удалить'}).click();
	await area.getByRole('checkbox',{name:/Подтверждаю/}).check();
	await p.evaluate(()=>window.pauseAccess=true);
	await area.getByRole('button',{name:'Применить'}).click();
	await p.waitForFunction(()=>window.resumeAccess);
	await poll(p,mode);
	await poll(p);
	await p.evaluate(()=>window.resumeAccess());
	await p.evaluate(()=>new Promise(r=>requestAnimationFrame(r)));
	assert.equal(await p.evaluate(()=>calls.filter(c=>c.method==='submit').length),0);
	assert.equal(await area.getByRole('checkbox',{name:/Подтверждаю/}).count(),0);
});

test('access-panel normalizes an expanded IPv6 loopback before review',async t=>{
	const [p,area] = await accessPanel(t);
	await area.getByText('Локальные прокси',{exact:true}).click();
	await area.getByRole('button',{name:'Изменить'}).click();
	await area.getByLabel('Адрес прослушивания').fill('0:0:0:0:0:0:0:1');
	await area.getByRole('button',{name:'Проверить'}).click();
	await area.getByRole('checkbox',{name:/Подтверждаю/}).waitFor();
	assert.equal(await p.evaluate(()=>change.value.bind),'::1');
});

test('access-panel read-only can page but cannot mutate',async t=>{
	const [p,area]=await accessPanel(t,{missing:'submit'});
	await p.evaluate(()=>data.acls.push({...data.acls[0],id:'second'}));
	await area.getByText('Правила доступа',{exact:true}).click();
	await area.getByText(/second/).first().waitFor();
	assert.equal(await area.getByRole('button',{name:'Изменить'}).count(),0);
	assert.equal(await area.getByRole('button',{name:'Добавить'}).count(),0);
});

test('journal is lazy, read-only, bounded and refreshes without exposing unknown event fields', async t => {
	const p = await open(t, { width:320, missing:'submit' });
	const log = p.locator('#minos-events');
	assert.equal(await p.evaluate(() => calls.some(c => c.method === 'events')), false);
	await p.evaluate(() => {
		window.rows = [{at:1771111111,code:'started'}];
		window.eventReply = () => ({result:{events:rows}});
	});
	await log.locator('summary').click();
	await log.getByText('Служба Minos запущена').waitFor();
	assert.equal(await log.locator('time').getAttribute('datetime'), new Date(1771111111000).toISOString());
	await p.evaluate(() => rows.unshift({at:0,code:'protection_active'}));
	await poll(p);
	assert.match(await log.locator('li').first().innerText(), /Kill Switch включён/);
	await p.evaluate(() => rows.unshift({at:2,code:'<img src=x>PRIVATE'}));
	await poll(p);
	assert.doesNotMatch(await log.innerText(), /PRIVATE/);
	assert.match(await log.innerText(), /не обновлён/);
	assert.equal(await log.locator('li').count(),2);
	await p.evaluate(() => { rows = Array(25).fill({at:0,code:'applied'}); });
	await poll(p);
	assert.equal(await log.locator('li').count(),2);
	await p.evaluate(() => { rows = [{at:0,code:'rejected'}]; });
	await poll(p);
	assert.equal(await log.locator('li').count(),1);
	assert.match(await log.innerText(), /отклонены/);
	assert.ok(await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
	assert.ok(await p.evaluate(() => calls.filter(c => c.object === 'minos').every(c =>
		['status','events'].includes(c.method) && !c.args.length)));
});

test('journal queues resume during a pending read without waiting for another poll', async t => {
	const p = await open(t);
	const log = p.locator('#minos-events');
	await p.evaluate(() => {
		window.eventReply = () => new Promise(resolve => { window.sendEvents = resolve; });
	});
	await log.locator('summary').click();
	await p.waitForFunction(() => !!window.sendEvents);
	await button(p,'Приостановить').click();
	await button(p,'Продолжить').click();
	await p.evaluate(() => {
		window.eventReply = () => ({result:{events:[{at:0,code:'started'}]}});
		sendEvents({result:{events:[]}});
	});
	await log.getByText('Служба Minos запущена').waitFor();
	assert.equal(await p.evaluate(() => calls.filter(c=>c.method==='events').length),2);
});

test('journal ignores late replies while paused or closed and recovers after service restart', async t => {
	const p = await open(t);
	const log = p.locator('#minos-events');
	await p.evaluate(() => {
		window.eventReply = () => new Promise(resolve => { window.sendEvents = resolve; });
	});
	await log.locator('summary').click();
	await p.waitForFunction(() => !!window.sendEvents);
	await button(p,'Приостановить').click();
	await p.evaluate(() => sendEvents({result:{events:[{at:0,code:'applied'}]}}));
	await poll(p);
	assert.equal(await log.locator('li').count(),0);
	assert.equal(await p.evaluate(() => calls.filter(c=>c.method==='events').length),1);
	await p.evaluate(() => { window.eventReply = () => ({error:'unavailable'}); });
	await button(p,'Продолжить').click();
	await log.getByText(/не обновлён/).waitFor();
	await p.evaluate(() => { window.eventReply = () => ({result:{events:[]}}); });
	await poll(p);
	assert.match(await log.innerText(), /Событий пока нет/);
	await log.locator('summary').click();
	const before = await p.evaluate(() => calls.length);
	await poll(p);
	assert.deepEqual(await p.evaluate(n => calls.slice(n).map(c=>c.method),before),['status']);
});

for (const missing of ['review','cancel','submit','transport']) {
	test('denied or unknown ' + missing + ' locks the editor despite menu permission', async t => {
		const p=await open(t,{missing});
		assert.match(await view(p).innerText(),/Только чтение/);
		assert.ok(await box(p,'Kill Switch').isDisabled());
		assert.equal(await button(p,'Проверить изменения').count(),0);
		assert.equal(await p.locator('.cbi-page-actions').count(),0);
		const calls=await p.evaluate(()=>calls.filter(c=>c.object==='session'));
		assert.deepEqual(calls.map(c=>c.args[2]).sort(),['cancel','review','submit']);
		for (const c of calls) {
			assert.deepEqual(c.params,['scope','object','function']);
			assert.deepEqual(c.args.slice(0,2),['ubus','minos']);
		}
	});
}

test('disabled service, preview, scoped cancellation and complete observation',async t=>{
	const p=await open(t,{width:320,mode:'offline'});
	assert.ok(await box(p,'Kill Switch').isDisabled());
	assert.match(await view(p).innerText(),/служб/i);
	await poll(p,'preview');
	assert.match(await view(p).innerText(),/Применение пока недоступно/);
	await box(p,'Kill Switch').click();
	await button(p,'Проверить изменения').click();
	assert.ok(await button(p,'Подтвердить').isDisabled());
	assert.equal(await box(p,/риск/).count(),0);
	assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
	await button(p,'Отменить').click();
	assert.deepEqual(await p.evaluate(()=>JSON.parse(calls.find(c=>c.method==='cancel').args[1])),{edit_id:'a'.repeat(32)});
	await poll(p,'partial');
	await box(p,'VPN для роутера').click();
	await button(p,'Проверить изменения').click();
	assert.ok(await button(p,'Подтвердить').isDisabled());
	await poll(p);
	assert.equal(await button(p,'Подтвердить').count(),0);
	assert.ok(await button(p,'Проверить изменения').isEnabled());
});

test('scoped disarm, exact decimal revision, polling, review loss and reconciliation',async t=>{
	const p=await open(t);
	assert.equal(await p.evaluate(()=>interval),3);
	assert.equal(await p.locator('link[href*="minos/overview.css"]').count(),1);
	await box(p,'Kill Switch').click();
	await button(p,'Проверить изменения').click();
	await box(p,/риск/).check();
	await poll(p,'offline');
	await poll(p);
	assert.equal(await box(p,/риск/).count(),0);
	await button(p,'Проверить изменения').click();
	assert.ok(await button(p,'Подтвердить').isDisabled());
	await box(p,/риск/).check();
	await button(p,'Подтвердить').click();
	assert.doesNotMatch(await view(p).innerText(),/Защита действует/);
	const writes=await p.evaluate(()=>calls.filter(c=>c.object==='minos'&&c.method!=='status'));
	assert.deepEqual(writes.map(c=>c.method),['review','review','submit']);
	const tab=writes[0].args[0];
	assert.match(tab,/^[0-9a-f]{32}$/);
	for(const w of writes){assert.deepEqual(w.params,['tab','payload']);assert.equal(w.args[0],tab);}
	assert.deepEqual(JSON.parse(writes[2].args[1]),{version:1,base_revision:revision,edit_id:'a'.repeat(32),acknowledge_disarm:true});
	await p.evaluate(()=>{snapshot.revision='9007199254740994';snapshot.policy.kill_switch=false;snapshot.runtime.kill_switch='off';});
	await poll(p);
	assert.match(await view(p).innerText(),/Защита отключена/);
	const q=await open(t);
	await box(q,'Kill Switch').click();
	await button(q,'Проверить изменения').click();
	assert.notEqual(await q.evaluate(()=>calls.find(c=>c.method==='review').args[0]),tab);
});

for (const error of ['rejected','uncertain','lost']) {
	test('no automatic submit after '+error,async t=>{
		const p=await open(t);
		await p.evaluate(e=>{if(e==='lost')window.submitLost=true;else window.submitFailure=e;},error);
		await box(p,'VPN для роутера').click();
		await button(p,'Проверить изменения').click();
		await button(p,'Подтвердить').click();
		const text=await view(p).innerText();
		assert.match(text,error==='rejected'?/отклон/i:/неизвест|не подтвержд/i);
		assert.doesNotMatch(text,/private|Защита действует/);
		await poll(p);
		await poll(p);
		assert.equal(await p.evaluate(()=>calls.filter(c=>c.method==='submit').length),1);
		assert.equal(await button(p,'Подтвердить').count(),0);
	});
}


for (const result of ['match', 'different', 'edited']) {
	test('delayed policy after a lost reply — '+result, async t => {
		const p = await open(t);
		await p.evaluate(() => { window.submitLost = true; });
		await box(p,'VPN для роутера').click();
		await button(p,'Проверить изменения').click();
		await button(p,'Подтвердить').click();
		await poll(p,'offline');
		await poll(p);
		assert.match(await view(p).innerText(),/Результат применения неизвестен/);
		if (result === 'edited')
			await box(p,'Kill Switch').click();
		await p.evaluate(result => {
			snapshot.revision = (BigInt(snapshot.revision) + 2n).toString();
			snapshot.policy.router_vpn = true;
			snapshot.policy.kill_switch = result === 'match';
		}, result);
		await poll(p,'preview');
		const text = await view(p).innerText();
		if (result === 'match') {
			assert.doesNotMatch(text,/Конфликт версий|Результат применения неизвестен|Черновик/);
			assert.match(text,/Сохранённые настройки/);
			assert.match(text,/Нет данных/);
			assert.ok(await button(p,'Проверить изменения').isDisabled());
		} else {
			assert.match(text,/Конфликт версий/);
		}
		assert.equal(await p.evaluate(() => calls.filter(c => c.method==='submit').length),1);
	});
}

test('an older response cannot extend freshness or enable confirmation', async t => {
	const p = await open(t);
	await box(p, 'VPN для роутера').click();
	await button(p, 'Проверить изменения').click();
	await p.evaluate(() => { snapshot.revision = '9007199254740992'; });
	await poll(p);
	assert.doesNotMatch(await view(p).innerText(), /Защита действует/);
	assert.equal(await button(p, 'Подтвердить').count(), 0);
	await p.evaluate(() => { snapshot.revision = '9007199254740994'; });
	await poll(p);
	assert.match(await view(p).innerText(), /Конфликт версий/);
	await button(p, 'Отменить').click();
	assert.equal(await box(p, 'VPN для роутера').isChecked(), false);
});

test('server timeout after submission requires fresh status and review', async t => {
	const p = await open(t);
	await p.evaluate(() => { window.submitFailure = 'unavailable'; });
	await box(p, 'VPN для роутера').click();
	await button(p, 'Проверить изменения').click();
	await button(p, 'Подтвердить').click();
	assert.ok(await button(p, 'Проверить изменения').isDisabled());
	assert.match(await view(p).innerText(), /неизвестен/);
	await poll(p);
	assert.ok(await button(p, 'Проверить изменения').isEnabled());
	assert.equal(await button(p, 'Подтвердить').count(), 0);
});

test('a late poll started before a rejected apply cannot restore protection', async t => {
	const p = await open(t);
	await box(p, 'VPN для роутера').click();
	await button(p, 'Проверить изменения').click();
	await p.evaluate(() => {
		statusMode = 'wait';
		window.pendingPoll = refresh();
		window.submitFailure = 'rejected';
	});
	await button(p, 'Подтвердить').click();
	await p.evaluate(() => { pollDone({ result: snapshot }); return pendingPoll; });
	assert.doesNotMatch(await view(p).innerText(), /Защита действует/);
	await poll(p);
	assert.match(await view(p).innerText(), /Защита действует/);
});

test('review lease ends in the browser, even with repeated status refreshes', async t => {
	const p = await open(t);
	await p.clock.install();
	await box(p, 'Kill Switch').click();
	await button(p, 'Проверить изменения').click();
	await box(p, /риск/).check();
	for (let i=0; i<31; i++) {
		await p.clock.fastForward(4000);
		await poll(p);
	}
	assert.equal(await button(p, 'Подтвердить').count(), 0);
	assert.match(await view(p).innerText(), /Срок проверки истёк/);
});


test('rejection cannot reuse the last runtime evidence for a new approval', async t => {
	const p = await open(t);
	await p.evaluate(() => { window.submitFailure = 'rejected'; });
	await box(p, 'VPN для роутера').click();
	await button(p, 'Проверить изменения').click();
	await button(p, 'Подтвердить').click();
	await button(p, 'Проверить изменения').click();
	assert.ok(await button(p, 'Подтвердить').isDisabled());
	await poll(p);
	assert.equal(await button(p, 'Подтвердить').count(), 0);
});

for (const stage of ['review', 'submit', 'response']) {
	test('denial during ' + stage + ' locks editing until reload', async t => {
		const p = await open(t);
		await box(p, 'Kill Switch').click();
		if (stage !== 'review') {
			await button(p, 'Проверить изменения').click();
			await box(p, /риск/).check();
		}
		await p.evaluate(stage => {
			if (stage === 'response') window.submitFailure = 'denied';
			else window.revoked = 'submit';
		}, stage);
		await button(p, stage === 'review' ? 'Проверить изменения' : 'Подтвердить').click();
		await p.evaluate(() => { window.revoked = ''; });
		await poll(p);
		await poll(p);
		assert.match(await view(p).innerText(), /Недостаточно прав/);
		assert.match(await view(p).innerText(), /Только чтение/);
		assert.equal(await button(p, 'Проверить изменения').count(), 0);
		assert.equal(await button(p, 'Подтвердить').count(), 0);
		assert.equal(await box(p, /риск/).count(), 0);
		assert.ok(await box(p, 'Kill Switch').isDisabled());
		assert.ok(await box(p, 'Kill Switch').isChecked());
		assert.equal(await p.evaluate(() => calls.filter(c => c.method === 'submit').length), stage === 'response' ? 1 : 0);
		assert.equal(await p.evaluate(() => calls.filter(c => c.method === 'review').length), stage === 'review' ? 0 : 1);
	});
}

for (const loss of ['hidden', 'partial', 'conflict']) {
	test('permission check cannot outlive ' + loss + ' during confirmation', async t => {
		const p = await open(t);
		await box(p, 'Kill Switch').click();
		await button(p, 'Проверить изменения').click();
		await box(p, /риск/).check();
		await p.evaluate(() => { window.pauseAccess = true; });
		await button(p, 'Подтвердить').click();
		await p.evaluate(async loss => {
			if (loss === 'hidden') {
				Object.defineProperty(document, 'hidden', { value: true, configurable: true });
				document.dispatchEvent(new Event('visibilitychange'));
				delete document.hidden;
			}
			else {
				if (loss === 'partial') statusMode = 'partial';
				if (loss === 'conflict') snapshot.revision = '9007199254740994';
				await refresh();
			}
			statusMode = '';
			await refresh();
			window.resumeAccess?.();
		}, loss);
		await poll(p);
		assert.equal(await p.evaluate(() => calls.filter(c => c.method === 'submit').length), 0);
		assert.equal(await box(p, /риск/).count(), 0);
	});
}

async function approveDelete(area) {
	await area.getByText('Правила доступа',{exact:true}).click();
	await button(area,'Удалить').click();
	await box(area,/Подтверждаю/).check();
}

for (const writer of ['overview','access']) {
	test('shared application invalidates late status and other consent from '+writer,async t=>{
		const [p,area] = await accessPanel(t);
		await p.evaluate(()=>{
			const next = accessReply;
			window.accessReply = (method,body) => {
				if (method === 'review' && !body.patch.row)
					return {result:{version:1,base_revision:body.base_revision,edit_id:'a'.repeat(32),
						changes:body.patch,warnings:[]}};
				if (method === 'submit')
					return new Promise(resolve=>{window.rejectApply=()=>resolve({error:'rejected'});});
				return next(method,body);
			};
		});
		await approveDelete(area);
		await box(view(p),'VPN для роутера').check();
		await button(view(p),'Проверить изменения').click();
		const overviewConfirm = button(view(p),'Подтвердить');
		const accessConfirm = button(area,'Применить');
		await overviewConfirm.waitFor();
		// Pause the other submit between user consent and RPC dispatch.
		await p.evaluate(()=>{window.pauseAccess=true;});
		await (writer==='overview'?accessConfirm:overviewConfirm).click();
		await p.waitForFunction(()=>window.resumeAccess);
		await p.evaluate(()=>{
			window.pauseAccess=false;
			statusMode='wait';
			window.pendingPoll=refresh();
			window.early=pollDone;
		});
		await (writer==='overview'?overviewConfirm:accessConfirm).click();
		await p.waitForFunction(()=>window.rejectApply);
		await p.evaluate(async()=>{
			early({result:snapshot});
			await pendingPoll;
			statusMode='';
			await refresh();
		});
		assert.doesNotMatch(await view(p).innerText(),/Защита действует/);
		assert.equal(await overviewConfirm.count(),0);
		assert.equal(await accessConfirm.count(),0);
		assert.equal(await p.evaluate(()=>calls.filter(c=>c.method==='status').length),2);
		await p.evaluate(()=>rejectApply());
		await poll(p);
		await view(p).getByText(/Защита действует/).first().waitFor();
		await p.evaluate(()=>{
			resumeAccess();
			return new Promise(resolve=>requestAnimationFrame(resolve));
		});
		assert.equal(await overviewConfirm.count()+await accessConfirm.count(),0);
		assert.equal(await p.evaluate(()=>calls.filter(c=>c.method==='submit').length),1);
	});
}

test('explicit rejection then skipped revision requires matching status',async t=>{
	const [p,area]=await accessPanel(t);
	await p.evaluate(()=>{
		const next=accessReply;
		let rejected=false;
		window.accessReply=(method,body)=>{
			if (method!=='submit') return next(method,body);
			if (!rejected) {rejected=true; return {error:'rejected'};}
			return {result:{revision:String(BigInt(snapshot.revision)+2n)}};
		};
	});
	await approveDelete(area);
	await button(area,'Применить').click();
	await area.getByText(/отклонено/).waitFor();
	assert.doesNotMatch(await area.innerText(),/неизвестен/);
	await approveDelete(area);
	await button(area,'Применить').click();
	await poll(p);
	assert.doesNotMatch(await area.innerText(),/Настройки применены/);
	await p.evaluate(()=>{
		snapshot.revision=String(BigInt(snapshot.revision)+2n);
		data.acls=[];
	});
	await poll(p);
	await area.getByText('Настройки применены.').waitFor();
	assert.equal(await p.evaluate(()=>calls.filter(c=>c.method==='submit').length),2);
});


for (const reply of ['09007199254740994','18446744073709551616','9007199254740995']) {
	test('access-panel cannot confirm malformed or mismatched revision '+reply,async t=>{
		const [p,area]=await accessPanel(t);
		await approveDelete(area);
		await p.evaluate(reply=>{
			const next=accessReply;
			window.accessReply=(method,body)=>{
				if (method!=='submit') return next(method,body);
				snapshot.revision='9007199254740994';
				return {result:{revision:reply}};
			};
		},reply);
		await button(area,'Применить').click();
		await area.getByText(/Результат неизвестен/).waitFor();
		await poll(p);
		assert.doesNotMatch(await area.innerText(),/Настройки применены/);
		assert.equal(await p.evaluate(()=>calls.filter(c=>c.method==='submit').length),1);
	});
}
test('DNS diagnostic status hides editors and keeps events and status polling live',async t=>{
	const p=await open(t,{width:320,mode:'configuration'});
	const notice=p.locator('#minos-diagnostic');
	const log=p.locator('#minos-events');
	async function diagnostic(reason) {
		assert.ok(await notice.isVisible());
		assert.match(await notice.innerText(),/Только диагностика/);
		assert.match(await notice.innerText(),reason);
		assert.ok(await view(p).isHidden());
		assert.ok(await p.locator('#minos-access').isHidden());
		assert.equal(await p.locator('#minos-dashboard :is(input,select,textarea,button):not(#minos-events *):visible').count(),0);
		assert.doesNotMatch(await p.locator('#minos-dashboard').innerText(),/9007199254740993|Сейчас · Через VPN/);
		assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
	}
	await diagnostic(/Не удалось проверить настройки первого запуска/);
	await p.evaluate(()=>{
		window.rows=[{at:0,code:'started'}];
		window.eventReply=()=>({result:{events:rows}});
	});
	await log.locator('summary').click();
	await log.getByText('Служба Minos запущена').waitFor();
	await p.evaluate(()=>{window.rows=[{at:0,code:'rejected'}];});
	await poll(p,'ownership');
	await diagnostic(/Разрешение на первый запуск изменилось или недоступно/);
	assert.doesNotMatch(await notice.innerText(),/Не удалось проверить настройки первого запуска/);
	assert.match(await log.innerText(),/отклонены/);
	await poll(p);
	assert.ok(await notice.isHidden());
	assert.ok(await box(p,'VPN для роутера').isEnabled());
	await box(p,'VPN для роутера').click();
	await poll(p,'configuration');
	await diagnostic(/Не удалось проверить настройки первого запуска/);
	await p.evaluate(()=>{window.snapshot={blocker:'ownership',extra:'private-marker'};});
	await poll(p);
	assert.ok(await notice.isHidden());
	assert.doesNotMatch(await p.locator('#minos-dashboard').innerText(),/private-marker/);
	const methods=await p.evaluate(()=>calls.filter(c=>c.object!=='session').map(c=>c.method));
	assert.equal(methods.filter(m=>m==='status').length,5);
	assert.ok(methods.filter(m=>m==='events').length>=2);
	assert.deepEqual([...new Set(methods)],['status','events']);
});

test('activation blocker suppresses contradictory runtime and expires on fresh observation', async t => {
	const p = await open(t, {width:320});
	await p.evaluate(() => { snapshot.blocker = 'not_commissioned'; });
	await poll(p);
	assert.match(await view(p).innerText(), /Первичная настройка Minos не завершена/);
	assert.doesNotMatch(await view(p).innerText(), /Сейчас · Через VPN/);
	await box(p,'VPN для роутера').click();
	await button(p,'Проверить изменения').click();
	assert.ok(await button(p,'Подтвердить').isDisabled());
	await button(p,'Отменить').click();
	await p.evaluate(() => { snapshot.blocker = '<script>private-key</script>'; });
	await poll(p);
	assert.doesNotMatch(await view(p).innerText(), /private-key|Первичная настройка/);
	assert.match(await view(p).innerText(), /Применение пока недоступно/);
	assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
	await p.evaluate(() => { delete snapshot.blocker; });
	await poll(p);
	assert.doesNotMatch(await view(p).innerText(), /Применение пока недоступно|Первичная настройка/);
	await box(p,'VPN для роутера').click();
	await button(p,'Проверить изменения').click();
	assert.ok(await button(p,'Подтвердить').isEnabled());
});

test('first setup checks the system only on request, never starts protection or shows stale evidence', async t => {
	const p = await open(t, { width: 320 });
	await p.evaluate(() => {
		snapshot.revision = '0';
		snapshot.runtime = null;
		snapshot.blocker = 'not_commissioned';
		window.setupReply = () => ({result: {setup: 'topology'}});
	});
	await poll(p);
	const panel = p.locator('#minos-setup');
	const check = panel.getByRole('button', { name: 'Проверить систему' });
	assert.ok(await check.isVisible());
	assert.equal(await p.evaluate(() => calls.filter(c => c.method === 'setup').length), 0);
	await check.click();
	await panel.getByText(/Схема сети пока не поддерживается/).waitFor();
	await p.evaluate(() => { window.setupReply = () => ({result: {setup: 'wan_change'}}); });
	await check.click();
	await panel.getByText(/автозапуск WAN/).waitFor();
	assert.doesNotMatch(await panel.innerText(), /Защита действует/);
	assert.ok(await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
	await p.evaluate(() => { window.setupReply = () => ({result: {setup: 'eligible', secret: 'private'}}); });
	await check.click();
	await panel.getByText(/Не удалось проверить/).waitFor();
	assert.doesNotMatch(await panel.innerText(), /private|автозапуск WAN/);
	await p.evaluate(() => { window.setupReply = () => new Promise(resolve => window.finishSetup = resolve); });
	await check.click();
	await p.evaluate(() => { snapshot.blocker = 'engine'; });
	await poll(p);
	await p.evaluate(() => finishSetup({result: {setup: 'eligible'}}));
	assert.ok(await panel.isHidden());
	assert.equal(await p.evaluate(() => calls.filter(c => c.method === 'submit').length), 0);
});

async function startOwner(t, missing) {
	const p = await open(t,{width:320, missing});
	await p.evaluate(() => {
		snapshot.revision = '0';
		snapshot.blocker = 'not_commissioned';
		snapshot.runtime = null;
		window.setupReply = () => ({result:{setup:'wan_change'}});
		window.ownerReply = (method, body) => {
			const operation = body.operation;
			const review = 'a'.repeat(32);
			switch (method) {
			case 'setup_review': return {result:{operation,review:null,wan_change:null}};
			case 'setup_poll': return {result:{operation,review,wan_change:true}};
			case 'setup_confirm': return {result:{operation,staged:false}};
			case 'setup_finish': return {result:{operation,staged:true}};
			case 'setup_cancel': return {result:{}};
			}
		};
	});
	await poll(p);
	const panel = p.locator('#minos-setup');
	await panel.getByRole('button',{name:'Проверить систему'}).click();
	await panel.getByText(/автозапуск WAN/).first().waitFor();
	return {p,panel};
}

async function requestOwnerPlan(panel) {
	const url='https://209.0.0.4:9443/health';
	await panel.getByLabel('HTTPS-адрес проверки').fill(url);
	const check=panel.getByRole('button',{name:'Проверить план'});
	await panel.getByLabel(/Исключительное управление/).check();
	await check.click();
	return url;
}

async function prepareOwner(t) {
	const {p,panel} = await startOwner(t);
	const url=await requestOwnerPlan(panel);
	const confirm=panel.getByRole('button',{name:'Подтвердить запуск после перезагрузки'});
	await confirm.waitFor();
	assert.ok((await panel.innerText()).includes(url));
	assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth <= innerWidth));
	assert.ok(await confirm.isDisabled());
	await panel.getByLabel(/Изменить автозапуск WAN/).check();
	return {p,panel,confirm};
}

test('owner setup DNS defaults to System and omits local_doh for legacy requests',async t=>{
	const {p,panel}=await startOwner(t);
	const mode=panel.getByLabel('DNS при запуске');
	const ports=panel.getByLabel('Порты https-dns-proxy');
	assert.equal(await mode.inputValue(),'system');
	assert.ok(await ports.isHidden());
	const url=await requestOwnerPlan(panel);
	await button(panel,'Подтвердить запуск после перезагрузки').waitFor();
	assert.match(await panel.innerText(),/Системный DNS/);
	const request=await p.evaluate(()=>JSON.parse(calls.find(c=>c.method==='setup_review').args[1]));
	assert.equal(request.url,url);
	assert.equal(Object.hasOwn(request,'local_doh'),false);
});

test('owner setup DNS rejects malformed local ports before requesting review',async t=>{
	const {p,panel}=await startOwner(t);
	await panel.getByLabel('DNS при запуске').selectOption('local_doh');
	const ports=panel.getByLabel('Порты https-dns-proxy');
	for(const invalid of ['', '0', '53', '65536', '05053', '5053, 5053', '5053,,5055', '127.0.0.1:5053',
		Array.from({length:17},(_,i)=>5053+i).join(',')]) {
		await ports.fill(invalid);
		await requestOwnerPlan(panel);
		await panel.getByText(/Проверьте порты/).waitFor({timeout:1500});
		assert.equal(await p.evaluate(()=>calls.filter(c=>c.method.startsWith('setup_')).length),0,invalid);
	}
});

test('owner setup DNS reviews the exact local order and sends endpoints only for review',async t=>{
	const {p,panel}=await startOwner(t);
	const exclusive=panel.getByLabel(/Исключительное управление/);
	await exclusive.check();
	await panel.getByLabel('DNS при запуске').selectOption('local_doh');
	assert.equal(await exclusive.isChecked(),false);
	await exclusive.check();
	await panel.getByLabel('Порты https-dns-proxy').fill('5055, 5053, 5054');
	assert.equal(await exclusive.isChecked(),false);
	await requestOwnerPlan(panel);
	const confirm=button(panel,'Подтвердить запуск после перезагрузки');
	await confirm.waitFor();
	assert.ok(await panel.getByLabel('DNS при запуске').isDisabled());
	assert.ok(await panel.getByLabel('Порты https-dns-proxy').isDisabled());
	assert.match(await panel.innerText(),/127\.0\.0\.1:5055.*127\.0\.0\.1:5053.*127\.0\.0\.1:5054/s);
	assert.ok(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
	await panel.getByLabel(/Изменить автозапуск WAN/).check();
	await confirm.click();
	await panel.getByText(/План сохранён/).waitFor();
	const requests=await p.evaluate(()=>calls.filter(c=>c.method.startsWith('setup_')));
	assert.deepEqual(requests.map(c=>c.method),['setup_review','setup_poll','setup_confirm','setup_finish']);
	const [review,...rest]=requests.map(c=>JSON.parse(c.args[1]));
	assert.deepEqual(review.local_doh,['127.0.0.1:5055','127.0.0.1:5053','127.0.0.1:5054']);
	assert.ok(rest.every(body=>!Object.hasOwn(body,'local_doh') && body.operation===review.operation));
});

test('owner setup DNS changing to System after cancellation needs a fresh review and consent',async t=>{
	const {p,panel}=await startOwner(t);
	const mode=panel.getByLabel('DNS при запуске');
	await mode.selectOption('local_doh');
	await panel.getByLabel('Порты https-dns-proxy').fill('5053');
	await requestOwnerPlan(panel);
	const confirm=button(panel,'Подтвердить запуск после перезагрузки');
	await panel.getByLabel(/Изменить автозапуск WAN/).check();
	assert.ok(await confirm.isEnabled());
	await button(panel,'Отменить').click();
	await panel.getByText(/План отменён/).waitFor();
	assert.ok(await confirm.isHidden());
	assert.equal(await mode.inputValue(),'system');
	assert.equal(await panel.getByLabel(/Исключительное управление/).isChecked(),false);
	await requestOwnerPlan(panel);
	await confirm.waitFor();
	assert.ok(await confirm.isDisabled());
	assert.doesNotMatch(await panel.innerText(),/127\.0\.0\.1:5053/);
	const requests=await p.evaluate(()=>calls.filter(c=>c.method.startsWith('setup_')));
	assert.deepEqual(requests.map(c=>c.method),['setup_review','setup_poll','setup_cancel','setup_review','setup_poll']);
	const [first,,cancel,second]=requests.map(c=>JSON.parse(c.args[1]));
	assert.equal(first.operation,cancel.operation);
	assert.notEqual(first.operation,second.operation);
	assert.deepEqual(first.local_doh,['127.0.0.1:5053']);
	assert.equal(Object.hasOwn(second,'local_doh'),false);
});

for(const stage of ['setup_review','setup_poll','setup_finish']) {
	test('owner setup DNS explicit refusal permits fresh correction after '+stage,async t=>{
		const {p,panel}=await startOwner(t);
		await p.clock.install();
		await p.evaluate(stage=>{
			const reply=ownerReply;
			let refused=false;
			window.ownerReply=(method,body)=>{
				if(method===stage && !refused) {
					refused=true;
					return {error:'unsupported_dns'};
				}
				const response=reply(method,body);
				if(refused && method==='setup_poll') response.result.review='b'.repeat(32);
				return response;
			};
		},stage);
		const mode=panel.getByLabel('DNS при запуске');
		const ports=panel.getByLabel('Порты https-dns-proxy');
		const ip=panel.getByLabel('IP-адрес сервера');
		const wan=panel.getByLabel(/Изменить автозапуск WAN/);
		const confirm=button(panel,'Подтвердить запуск после перезагрузки');
		async function approve() {
			await wan.check();
			await confirm.click();
			await p.clock.runFor(650);
		}
		await mode.selectOption('local_doh');
		await ports.fill('5055, 5099');
		await ip.fill('209.0.0.4');
		await requestOwnerPlan(panel);
		await p.clock.runFor(650);
		if(stage==='setup_finish') await approve();
		const message=panel.getByText(/План не сохранён\. Проверьте DNS\./);
		await message.waitFor();
		await p.clock.runFor(1500);
		await poll(p);
		assert.match(await message.innerText(),/https-dns-proxy.*dnsmasq/);
		assert.doesNotMatch(await panel.innerText(),/Результат записи неизвестен|План сохранён/);
		assert.equal(await mode.inputValue(),'local_doh');
		assert.equal(await ports.inputValue(),'5055, 5099');
		assert.equal(await ip.inputValue(),'');
		assert.equal(await panel.getByLabel('HTTPS-адрес проверки').inputValue(),'');
		assert.equal(await panel.getByLabel(/Исключительное управление/).isChecked(),false);
		assert.ok(await confirm.isHidden());
		const steps=['setup_review','setup_poll','setup_confirm','setup_finish'];
		const prior=steps.slice(0,steps.indexOf(stage)+1);
		const requests=()=>p.evaluate(()=>calls.filter(c=>c.method.startsWith('setup_')));
		assert.deepEqual((await requests()).map(c=>c.method),prior);
		await ports.fill('5055, 5053');
		await requestOwnerPlan(panel);
		await p.clock.runFor(650);
		assert.ok(await confirm.isDisabled());
		assert.equal(await wan.isChecked(),false);
		await approve();
		await panel.getByText(/План сохранён/).waitFor();
		const all=await requests();
		assert.deepEqual(all.map(c=>c.method),[...prior,...steps]);
		const [review,,consent,finish]=all.slice(prior.length).map(c=>JSON.parse(c.args[1]));
		assert.notEqual(review.operation,JSON.parse(all[0].args[1]).operation);
		assert.deepEqual(review.local_doh,['127.0.0.1:5055','127.0.0.1:5053']);
		assert.equal(consent.review,'b'.repeat(32));
		assert.deepEqual(finish,{operation:review.operation,review:consent.review});
	});
}

test('owner setup requires fresh authority, explicit WAN consent and a single finish', async t=>{
	const {p,panel,confirm}=await prepareOwner(t);
	await confirm.click();
	await panel.getByText(/План сохранён/).waitFor();
	const requests=await p.evaluate(()=>calls.filter(c=>c.method.startsWith('setup_')));
	assert.deepEqual(requests.map(c=>c.method),['setup_review','setup_poll','setup_confirm','setup_finish']);
	const [start,,approve,finish]=requests.map(c=>JSON.parse(c.args[1]));
	assert.match(start.operation,/^[a-f0-9]{32}$/);
	assert.equal(start.exclusive,true);
	assert.deepEqual(approve,{operation:start.operation,review:'a'.repeat(32),exclusive:true,wan_change:true});
	assert.deepEqual(finish,{operation:start.operation,review:'a'.repeat(32)});
	assert.equal(new Set(requests.map(c=>c.args[0])).size,1);
	assert.ok(await confirm.isHidden());
});

test('owner setup hides proposal on missing permission',async t=>{
	const {panel}=await startOwner(t,'setup_finish');
	assert.ok(await panel.getByLabel('HTTPS-адрес проверки').isHidden());
});

test('owner setup revocation prevents confirmation from a reviewed tab',async t=>{
	const {p,panel,confirm}=await prepareOwner(t);
	await p.evaluate(()=>{window.revoked='setup_finish';});
	await confirm.click();
	await panel.getByText(/Не удалось подтвердить права/).waitFor();
	assert.ok(await confirm.isHidden());
	assert.ok(await panel.getByLabel('HTTPS-адрес проверки').isHidden());
	assert.ok(await button(panel,'Проверить план').isHidden());
	assert.equal(await p.evaluate(()=>calls.filter(c=>['setup_confirm','setup_finish'].includes(c.method)).length),0);
});

test('owner setup reports a lost finish without replay and reconciles by read only',async t=>{
	const {p,panel,confirm}=await prepareOwner(t);
	await p.clock.install();
	await p.evaluate(()=>{
		const reply=ownerReply;
		window.ownerReply=(method,body)=>{
			if (method==='setup_finish') throw new Error('private');
			return reply(method,body);
		};
	});
	await confirm.click();
	await p.clock.runFor(650);
	await panel.getByText(/Результат записи неизвестен/).waitFor();
	await p.clock.runFor(1300);
	assert.doesNotMatch(await panel.innerText(),/План сохранён|private|209\.0\.0\.4/);
	assert.ok(await confirm.isHidden());
	// The cached WAN result from before the write cannot settle a lost reply.
	await button(panel,'Проверить систему').click();
	await panel.getByText(/Обновите страницу для новой проверки/).waitFor();
	assert.match(await panel.innerText(),/Результат записи неизвестен/);
	assert.ok(await panel.getByLabel('HTTPS-адрес проверки').isHidden());
	await p.evaluate(()=>{window.setupReply=()=>({result:{setup:'staged'}});});
	await button(panel,'Проверить систему').click();
	await panel.getByText(/План сохранён/).waitFor();
	assert.deepEqual(await p.evaluate(()=>calls.filter(c=>c.method.startsWith('setup')).map(c=>c.method)),
		['setup','setup_review','setup_poll','setup_confirm','setup_finish','setup','setup']);
});

test('owner setup renews rights between a pending finish and its receipt',async t=>{
	const {p,panel,confirm}=await prepareOwner(t);
	const check=button(panel,'Проверить систему');
	assert.ok(await check.isDisabled());
	await p.clock.install();
	await p.evaluate(()=>{
		const reply=ownerReply;
		let pending=true;
		window.ownerReply=(method,body)=>{
			if (method==='setup_finish' && pending) {
				pending=false;
				return {result:{operation:body.operation,staged:false}};
			}
			return reply(method,body);
		};
	});
	await confirm.click();
	await p.clock.runFor(650);
	assert.equal(await p.evaluate(()=>calls.filter(c=>c.method==='setup_finish').length),1);
	assert.ok(await check.isDisabled());
	await check.dispatchEvent('click');
	assert.equal(await p.evaluate(()=>calls.filter(c=>c.method==='setup').length),1);
	assert.doesNotMatch(await panel.innerText(),/План сохранён|Результат записи неизвестен/);
	await p.clock.runFor(650);
	await panel.getByText(/План сохранён/).waitFor();
	assert.ok(await check.isEnabled());
	await p.clock.runFor(1300);
	const events=await p.evaluate(()=>calls.filter(c=>c.method==='access' || c.method.startsWith('setup_')));
	const [first,last]=events.flatMap((c,i)=>c.method==='setup_finish'?[i]:[]);
	assert.deepEqual(events.filter(c=>c.method!=='access').map(c=>c.method),
		['setup_review','setup_poll','setup_confirm','setup_finish','setup_finish']);
	assert.deepEqual(events[first].args,events[last].args);
	assert.ok(events.slice(first+1,last).some(c=>c.object==='session' && c.args[2]==='setup_finish'));
});

test('owner setup releases a timed out system check even when permissions arrive late',async t=>{
	const {p,panel}=await startOwner(t);
	const check=button(panel,'Проверить систему');
	await p.clock.install();
	await p.evaluate(()=>{window.setupReply=()=>({result:{setup:'checking'}});});
	await check.click();
	for (let i=0;i<4;i++) {
		await p.clock.runFor(3000);
		await poll(p);
	}
	await p.evaluate(()=>{
		const invoke=rpcCall;
		window.setupReply=()=>({result:{setup:'eligible'}});
		window.rpcCall=(options,args)=>{
			if (options.object==='session' && args[2]==='setup_finish')
				return new Promise(resolve=>{window.allowSetup=()=>resolve({access:true});});
			return invoke(options,args);
		};
	});
	await p.clock.runFor(600);
	await p.waitForFunction(()=>window.allowSetup);
	assert.ok(await check.isDisabled());
	await p.clock.runFor(2600);
	await p.evaluate(()=>window.allowSetup());
	await panel.getByText(/Время проверки истекло/).waitFor();
	assert.ok(await check.isEnabled());
	assert.ok(await panel.getByLabel('HTTPS-адрес проверки').isHidden());
	assert.equal(await p.evaluate(()=>calls.filter(c=>c.method.startsWith('setup_')).length),0);
});

test('owner setup refuses a WAN decision that changed after the system check',async t=>{
	const {p,panel}=await startOwner(t);
	await p.evaluate(()=>{
		const reply=ownerReply;
		window.ownerReply=(method,body)=>{
			const response=reply(method,body);
			if (method==='setup_poll') response.result.wan_change=false;
			return response;
		};
	});
	await requestOwnerPlan(panel);
	await panel.getByText(/Служба не подтвердила план/).waitFor();
	assert.ok(await button(panel,'Подтвердить запуск после перезагрузки').isHidden());
	assert.equal(await panel.getByLabel('HTTPS-адрес проверки').inputValue(),'');
	assert.ok(!await panel.getByLabel(/Исключительное управление/).isChecked());
	assert.deepEqual(await p.evaluate(()=>calls.filter(c=>c.method.startsWith('setup_')).map(c=>c.method)),
		['setup_review','setup_poll']);
});

for (const stage of ['setup_confirm','setup_finish']) {
	test('owner setup hidden during delayed rights cannot send '+stage,async t=>{
		const {p,panel,confirm}=await prepareOwner(t);
		await p.clock.install();
		await p.evaluate(stage=>{
			const invoke=rpcCall;
			window.rpcCall=(options,args)=>{
				if (options.object==='session' && args[2]==='setup_finish' &&
					(stage==='setup_confirm' || calls.some(c=>c.method==='setup_confirm'))) {
					return new Promise(resolve=>{window.allowSetup=()=>resolve({access:true});});
				}
				return invoke(options,args);
			};
		},stage);
		await confirm.click();
		await p.clock.runFor(650);
		await p.waitForFunction(()=>window.allowSetup);
		await p.evaluate(()=>{
			Object.defineProperty(document,'hidden',{value:true,configurable:true});
			document.dispatchEvent(new Event('visibilitychange'));
			delete document.hidden;
			document.dispatchEvent(new Event('visibilitychange'));
			window.allowSetup();
		});
		await p.clock.runFor(1300);
		assert.ok(await confirm.isHidden());
		assert.doesNotMatch(await panel.innerText(),/План сохранён|209\.0\.0\.4/);
		assert.deepEqual(await p.evaluate(()=>calls.filter(c=>['setup_confirm','setup_finish'].includes(c.method)).map(c=>c.method)),
			stage==='setup_confirm'?[]:['setup_confirm']);
	});
}

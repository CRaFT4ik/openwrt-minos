'use strict';
'require baseclass';

const methods = ['trial_ready','trial_start','trial_poll','trial_finish','trial_cancel'];
const results = {
	committed: ['Minos включён', 'Служба подтвердила переход и сохранила настройки.'],
	restored: ['PassWall2 восстановлен', 'Служба проверила работу прежних настроек.'],
	refused: ['Переход отклонён', 'Служба не приняла этот запрос. Подготовьте проект заново.'],
	uncertain: ['Результат не подтверждён', 'Не повторяйте переключение. Проверьте доступ к роутеру и обновите страницу, чтобы сверить состояние служб.']
};

function button(text,click) {
	return E('button',{type:'button',class:'btn cbi-button',click},[text]);
}
function exact(r,keys) {
	return r && !Array.isArray(r) && Object.keys(r).length===keys.length && keys.every(k=>Object.hasOwn(r,k));
}
function validate(job,r,expected) {
	const testing = r?.state==='testing';
	if (!exact(r,testing ? ['id','state','remaining','confirmation'] : ['id','state']) ||
		r.id!==job.id || !expected.includes(r.state)) throw 'malformed';
	if (testing && (!Number.isInteger(r.remaining) || r.remaining<1 || r.remaining>job.remaining ||
		typeof r.confirmation!=='string' || !/^[a-f0-9]{32}$/.test(r.confirmation) ||
		/^0+$/.test(r.confirmation) || [job.id,job.ticket].includes(r.confirmation) ||
		(job.nonce && job.nonce!==r.confirmation))) throw 'malformed';
}

return baseclass.extend({
	create(api) {
		const heading=E('h3',{role:'status'}), detail=E('p'), clock=E('strong');
		const consent=E('input',{type:'checkbox',autocomplete:'off'});
		const keep=button('Оставить Minos',()=>decide(true));
		const cancel=button('Вернуть PassWall2',()=>decide(false));
		const close=button('Закрыть',()=>{node.hidden=true;});
		const controls=E('div',{},[
			clock,
			E('p',{},['Проверьте SSH со стороны WAN, маршруты клиентов, DNS, исключения Docker, опубликованные сервисы и доступ к LuCI.']),
			E('p',{},['Оставьте вкладку открытой. После 20 секунд без связи служба начнёт возврат к PassWall2.']),
			E('label',{},[consent,' Я проверил доступ и работу сети.']),
			E('div',{},[keep,cancel])
		]);
		const node=E('section',{id:'minos-trial',hidden:true,tabindex:-1},[heading,detail,controls,close]);
		let current, timer, ticker, epoch=0;
		function visible() {
			return !document.hidden && node.isConnected && !node.hidden &&
				node.getClientRects().length>0 && getComputedStyle(node).visibility==='visible';
		}
		function fresh(job) {
			return current===job && visible() && !job.pending && job.phase==='testing' &&
				Date.now()<job.fresh && Date.now()<job.end;
		}
		function lock(clear=true) {
			if(clear) consent.checked=false;
			consent.disabled=keep.disabled=cancel.disabled=true;
		}
		function render() {
			const job=current;
			if (job && !node.isConnected) return terminal('uncertain');
			if (!job || job.phase!=='testing') return;
			if (!fresh(job)) {
				lock(!job.pending || !visible() || Date.now()>=job.fresh || Date.now()>=job.end);
				clock.textContent='Уточняем оставшееся время…';
				return;
			}
			clock.textContent='Осталось '+Math.ceil((job.end-Date.now())/1000)+' с';
			consent.disabled=cancel.disabled=false;
			keep.disabled=!consent.checked;
		}
		consent.addEventListener('change',render);
		function show(phase) {
			controls.hidden=phase!=='testing';
			heading.textContent=phase==='starting'?'Подготовка перехода':
				phase==='committing'?'Сохраняем Minos':
				phase==='restoring'?'Возвращаем PassWall2':'Проверка связи';
			detail.textContent=phase==='testing'?'Пробный переход действует.':
				'Ждём подтверждения службы. Не закрывайте вкладку.';
		}
		function terminal(state) {
			clearTimeout(timer);
			clearInterval(ticker);
			current=null;
			lock();
			controls.hidden=true;
			[heading.textContent,detail.textContent]=results[state];
			close.hidden=state==='uncertain';
			if (!close.hidden) api.resume();
		}
		function schedule(job,delay=3000) {
			clearTimeout(timer);
			if (current===job && visible())
				timer=setTimeout(()=>read(job),delay);
		}
		// A posted decision is never retried. Only its corresponding
		// asynchronous transition or a compatible final result is valid.
		const transitions={
			starting:['starting','testing','refused','restoring','restored','uncertain'],
			testing:['testing','restoring','restored','uncertain'],
			committing:['committing','committed','restoring','restored','uncertain'],
			restoring:['restoring','restored','uncertain']
		};
		async function read(job) {
			if (current!==job || job.pending || !visible()) return;
			if (Date.now()>=job.limit || (job.offlineUntil && Date.now()>=job.offlineUntil)) return terminal('uncertain');
			const generation=epoch;
			job.pending=true;
			lock(false);
			try {
				await api.authorize(methods);
				if (current!==job || epoch!==generation || !visible()) return;
				const at=Date.now();
				if (at>=job.limit || (job.offlineUntil && at>=job.offlineUntil)) return terminal('uncertain');
				const r=await api.call('trial_poll',{id:job.id});
				if (current!==job || epoch!==generation || !visible()) return;
				validate(job,r,transitions[job.phase]);
				if (Object.hasOwn(results,r.state)) return terminal(r.state);
				job.phase=r.state;
				job.offlineUntil=0;
				if (r.state==='testing') {
					job.nonce=r.confirmation;
					job.remaining=r.remaining;
					job.end=Math.min(job.end,at+r.remaining*1000);
					job.fresh=at+5000;
				}
				show(job.phase);
			}
			catch (error) {
				if (current!==job || epoch!==generation) return;
				if (error!=='busy' && error!=='unavailable') return terminal('uncertain');
				if (error==='unavailable') {
					if (!job.offlineUntil) job.offlineUntil=Date.now()+20000;
					if (Date.now()>=job.offlineUntil) return terminal('uncertain');
				}
				job.fresh=0;
				lock();
				detail.textContent=error==='busy'?'Служба занята. Ждём результата…':
					'Нет связи со службой. Результат пока неизвестен.';
			}
			finally {
				job.pending=false;
				if(current===job) {
					render();
					schedule(job,epoch===generation?3000:0);
				}
			}
		}
		async function post(job,method,body) {
			job.pending=true;
			show(job.phase);
			try {
				const r=await api.call(method,body);
				if(current===job) validate(job,r,[job.phase]);
			}
			catch(error) {
				if (current!==job) return;
				if (error!=='unavailable' && error!=='busy') return terminal('uncertain');
				if (error==='busy' && method==='trial_start') return terminal('refused');
				if (error==='busy') {
					// The controller explicitly refused admission. Only a
					// new poll and new consent may authorize another click.
					job.phase='testing';
					job.fresh=0;
					lock();
					heading.textContent='Проверка связи';
					detail.textContent='Служба занята. После проверки примите решение ещё раз.';
				}
				else detail.textContent='Ответ не получен. Проверяем результат…';
			}
			finally {
				job.pending=false;
				schedule(job,0);
			}
		}
		async function decide(commit) {
			const job=current;
			if (!job || !fresh(job) || (commit && !consent.checked)) return;
			clearTimeout(timer);
			const generation=epoch;
			job.pending=true;
			lock(false);
			try {
				await api.authorize(methods);
			}
			catch {
				if(current===job) terminal('uncertain');
				return;
			}
			job.pending=false;
			if (current!==job) return;
			if (generation!==epoch || !fresh(job) || (commit && !consent.checked)) {
				lock();
				schedule(job,0);
				return;
			}
			lock();
			job.phase=commit?'committing':'restoring';
			post(job,commit?'trial_finish':'trial_cancel',commit?{id:job.id,confirmation:job.nonce}:{id:job.id});
		}
		document.addEventListener('visibilitychange',()=>{
			if(!current) return;
			epoch++;
			current.fresh=0;
			lock();
			clearTimeout(timer);
			if (!current.pending) schedule(current,0);
		});
		window.addEventListener('pagehide',()=>{if(current)terminal('uncertain');});
		return {
			node,
			async ready(launch=false) {
				if (current || document.hidden) return false;
				await api.authorize(methods);
				const r=await api.call('trial_ready',{});
				if (!exact(r,['enabled']) || r.enabled!==true) return false;
				if (launch) await api.authorize(methods);
				return true;
			},
			start(body) {
				if(current || !api.suspend()) return;
				const job=current={id:body.id,ticket:body.ticket,phase:'starting',remaining:120,
					fresh:0,end:Infinity,limit:Date.now()+320000};
				lock();
				close.hidden=true;
				node.hidden=false;
				node.focus();
				if (!visible()) return terminal('uncertain');
				ticker=setInterval(render,500);
				post(job,'trial_start',body);
			}
		};
	}
});

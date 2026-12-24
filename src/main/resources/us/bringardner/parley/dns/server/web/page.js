/*
 * The Parley DNS server's page: its zones and records, the default records, and whether a domain uses them.
 * It looks as Parley Mail Admin's DNS page does (page.css), in the colours of the host's theme.
 * A host imports it and calls mount(element, { call }), where call(method, path, body) reaches the server
 * and gives a promise of its answer. Every text from the server is put in the page with textContent.
 */

const SHARED = '\u0000shared';

/** h('tag.class', {attributes}, children...) */
function h(spec, attrs, ...kids) {
	const [tag, ...classes] = spec.split('.');
	const el = document.createElement(tag || 'div');
	if (classes.length) el.className = classes.join(' ');
	for (const [k, v] of Object.entries(attrs || {})) {
		if (v === null || v === undefined || v === false) continue;
		if (k.startsWith('on')) el.addEventListener(k.substring(2), v);
		else if (k === 'value') el.value = v;
		else el.setAttribute(k, v === true ? '' : v);
	}
	for (const k of kids.flat()) {
		if (k !== null && k !== undefined && k !== false) el.appendChild(k instanceof Node ? k : document.createTextNode(String(k)));
	}
	return el;
}

const plain = name => String(name).toLowerCase().replace(/\.+$/, '');

function relative(name, domain) {
	const n = plain(name), d = plain(domain);
	if (n === d) return '@';
	return n.endsWith('.' + d) ? n.substring(0, n.length - d.length - 1) : n + '.';
}

const panel = (title, tools, ...body) => h('section.panel', null, h('header', null, h('h2', null, title), tools), h('div.body', null, body));

export function mount(element, options) {
	const call = options.call;
	const status = h('div');
	const listId = 'parley-dns-zones';
	const list = h('datalist', { id: listId });
	const pick = h('input.pick', { type: 'text', list: listId, autocomplete: 'off', spellcheck: 'false', placeholder: 'Type a zone', 'aria-label': 'Zone' });
	const sharedButton = h('button.small', { type: 'button', onclick: () => show(SHARED) }, 'Default records');
	const count = h('span.muted');
	const newButton = h('button.small', { type: 'button', onclick: makeZone }, 'New zone');
	const toasts = h('div.toasts', { role: 'status' });
	const body = h('div');
	const root = h('div.parley-dns', null,
		h('p.muted', null, 'Every domain has the default records unless you switch that off. A domain\'s own record replaces a default of the same name and type. Changes are made on the DNS server at once.'),
		status, h('div.pager', null, h('span', null, 'Zone'), pick, list, sharedButton, newButton, count), body, toasts);
	element.replaceChildren(root);

	let current = null;
	let zone = null;
	let known = [];
	let defaults = false;

	/** A notice at the bottom right, which goes by itself */
	function say(text, bad) {
		const t = h('div.toast.' + (bad ? 'bad' : 'ok'), null, text);
		toasts.appendChild(t);
		setTimeout(() => t.remove(), bad ? 9000 : 4500);
	}

	const fail = e => say(e.message, true);

	const choose = () => {
		const v = plain(pick.value.trim());
		if (known.includes(v) && v !== current) show(v);
	};
	pick.addEventListener('focus', () => pick.select());
	pick.addEventListener('input', choose);
	pick.addEventListener('change', () => {
		choose();
		if (current && current !== SHARED) pick.value = current;
	});

	function drawStatus(s) {
		known = s.zones.map(z => z.name.toLowerCase());
		list.replaceChildren(...known.map(z => h('option', { value: z })));
		count.textContent = known.length + (known.length === 1 ? ' zone' : ' zones');
		defaults = !!s.sharedZone;
		sharedButton.hidden = !s.sharedZone;
		newButton.hidden = !s.sharedZone;
		const reload = h('button.small', { type: 'button', onclick: async () => {
			try {
				drawStatus(await call('POST', '/reload'));
				say('Zones read again');
				if (current) show(current);
			} catch (e) { fail(e); }
		} }, 'Reload zones');
		const state = s.state === 'RUNNING' ? '.ok' : s.state === 'FAILED' ? '.bad' : '';
		status.replaceChildren(panel('DNS server', reload,
			h('dl.facts', null,
				h('dt', null, 'State'), h('dd', null, h('span.badge' + state, null, s.state.toLowerCase())),
				h('dt', null, 'Port'), h('dd.mono', null, s.port),
				h('dt', null, 'Recursion'), h('dd', null, s.recursion ? h('span.warn-text', null, 'on (it answers for any name)') : 'off'),
				h('dt', null, 'Zones'), h('dd', null, s.zones.length),
				h('dt', null, 'Zone folder'), h('dd.mono', null, s.zoneDirectory || ''),
				s.sharedZone ? [h('dt', null, 'Default records file'), h('dd.mono', null, s.sharedZone)] : null),
			(s.errors || []).map(e => h('div.err', null, e))));
	}

	async function show(name) {
		current = name;
		pick.value = name === SHARED ? '' : name;
		sharedButton.classList.toggle('primary', name === SHARED);
		try {
			const z = await call('GET', name === SHARED ? '/shared' : '/zones/' + encodeURIComponent(name));
			if (current !== name) return; // another was chosen meanwhile
			zone = z;
			draw();
		} catch (e) {
			body.replaceChildren();
			fail(e);
		}
	}

	const shared = () => current === SHARED;
	const nameOf = r => shared() ? r.name : relative(r.name, zone.domain);
	const zoneName = () => shared() ? 'the default records' : zone.domain;
	const path = op => (shared() ? '/shared/' : '/zones/' + encodeURIComponent(current) + '/') + op;

	function draw() {
		const z = zone;
		if (!shared() && !z.exists) {
			body.replaceChildren(panel(z.domain, null, h('p', null, 'The server has no zone ' + z.domain + '.')));
			return;
		}
		const about = shared()
			? 'These are the default records: every domain that uses them has them under its own name. '
				+ '@ is the domain itself and www is www.<domain>; a name ending in a dot is the same for every domain. '
				+ 'A change is served at once; the file before it is kept as ' + z.file + '.previous.'
			: z.inheritFrom
				? z.domain + ' has the default records and ' + z.ownRecords + ' record(s) of its own.'
				: z.domain + ' has only its own records. Changes to the default records don\'t reach it.';
		const locked = !shared() && z.readOnly;
		const types = (z.types || []).map(t => t.name);
		const button = (label, action, danger) => h('button.small' + (danger ? '.danger' : ''), { type: 'button', onclick: action }, label);
		const actions = r => {
			if (locked || !types.includes(r.type)) return null;
			if (r.inherited) return button('Change for this domain', () => edit(r));
			return [button('Edit', () => edit(r)), r.type === 'SOA' ? null : button('Delete', () => remove(r), true)];
		};
		body.replaceChildren(
			shared() ? null : defaultsSwitch(z, locked),
			h('p.muted', null, about),
			locked ? h('div.banner', null, 'These records can\'t be changed here: ' + z.readOnly) : '',
			panel('Records', locked ? null : h('button.small', { type: 'button', onclick: () => edit(null) }, 'Add record'),
				h('div.table-wrap', null, h('table', null,
					h('thead', null, h('tr', null, ['Name', 'Type', 'TTL', 'Value'].map(t => h('th', null, t)),
						shared() ? null : h('th', null, ''), h('th', null, ''))),
					h('tbody', null, z.records.map(r => h('tr' + (r.inherited ? '.inherited' : ''), null,
						h('td.mono', null, nameOf(r)), h('td.mono', null, r.type), h('td.mono', null, r.ttl), h('td.mono', null, r.data),
						shared() ? null : h('td', null, r.inherited ? h('span.badge', null, 'default') : h('span.badge.ok', null, 'own')),
						h('td.actions', null, actions(r)))))))));
	}

	/** "Use default records": asked about before it is changed */
	function defaultsSwitch(z, locked) {
		const on = !!z.inheritFrom;
		const why = locked ? '' : !defaults ? 'there are no default records' : !on && z.signed ? 'a signed domain can\'t use them' : '';
		const box = h('input', { type: 'checkbox', checked: on, disabled: !!(locked || why) });
		box.addEventListener('change', async () => {
			const use = box.checked;
			box.checked = on; // until the server has done it
			const answer = await ask((use ? 'Use' : 'Stop using') + ' the default records for ' + z.domain, h('p', null, use
				? 'Records of ' + z.domain + ' that are the same as a default will follow the default records again. Its records that differ are kept.'
				: z.domain + ' gets its own copy of the default records as they are now. Later changes to the default records will not reach it.'),
				use ? 'Use default records' : 'Stop using them',
				() => call('POST', '/zones/' + encodeURIComponent(current) + '/defaults', { use }));
			if (answer) {
				zone = answer;
				say('Saved');
				draw();
			}
		});
		return h('label.switch', null, box, h('span', null, 'Use default records'), why ? h('span.muted', null, '(' + why + ')') : null);
	}

	/**
	 * A question in a modal dialog. onOk may send a change; the dialog stays open, saying why, when it fails.
	 * Gives what onOk gave, or null when it was cancelled.
	 */
	function ask(title, content, okLabel, onOk) {
		return new Promise(resolve => {
			const problem = h('div.error');
			const ok = h('button.primary', { type: 'submit' }, okLabel);
			const cancel = h('button', { type: 'button', onclick: () => dialog.close() }, 'Cancel');
			const x = h('button.x', { type: 'button', title: 'Close', 'aria-label': 'Close', onclick: () => dialog.close() }, '\u00d7');
			const form = h('form', null, h('header', null, h('h2', null, title), x),
				h('div.body', null, content, problem), h('footer', null, cancel, ok));
			const dialog = h('dialog.modal', null, form);
			let result = null;
			form.addEventListener('submit', async ev => {
				ev.preventDefault();
				problem.textContent = '';
				ok.disabled = true;
				try {
					result = await onOk();
					dialog.close();
				} catch (e) {
					problem.textContent = e.message;
				} finally {
					ok.disabled = false;
				}
			});
			// a click on what is behind the dialog cancels it
			dialog.addEventListener('mousedown', ev => { if (ev.target === dialog) dialog.close(); });
			dialog.addEventListener('close', () => {
				dialog.remove();
				resolve(result);
			});
			root.appendChild(dialog);
			dialog.showModal();
			const first = form.querySelector('.body input, .body select, .body textarea') || ok;
			first.focus();
		});
	}

	const row = (label, input) => h('label.row', null, h('span', null, label), input);

	/**
	 * The record form. Add (r null): records of a type at a name, one per value line. Override (r inherited):
	 * the zone's own set of that name and type, which replaces the inherited one. Edit (r own): any of its name,
	 * type, TTL and value. The types and their examples come from the server.
	 */
	async function edit(r) {
		const changing = r && !r.inherited;
		const soa = r && r.type === 'SOA';
		const types = (zone.types || []).filter(t => soa || t.name !== 'SOA');
		const name = h('input', { type: 'text', value: r ? nameOf(r) : '', placeholder: '@ or www' });
		const type = h('select', null, types.map(t => h('option', { value: t.name }, t.name)));
		type.value = r ? r.type : (types.some(t => t.name === 'A') ? 'A' : (types[0] || {}).name);
		if (soa) {
			name.disabled = true;
			type.disabled = true;
		}
		const ttl = h('input', { type: 'number', min: '0', value: r ? String(r.ttl) : '3600' });
		const values = h('textarea', { rows: changing ? '2' : '4', spellcheck: 'false' });
		values.value = changing ? r.data : r ? zone.records.filter(x => x.name === r.name && x.type === r.type && x.inherited).map(x => x.data).join('\n') : '';
		const example = h('div.muted.mono');
		const hint = () => {
			const t = types.find(x => x.name === type.value);
			const ex = t && t.example ? t.example : '';
			values.placeholder = (changing ? '' : 'One per line, ') + 'e.g. ' + ex;
			example.textContent = ex ? 'Example: ' + ex : '';
		};
		type.addEventListener('change', hint);
		hint();
		const title = !r ? 'Add records to ' + zoneName() : (r.inherited ? 'Change for this domain: ' : 'Edit ') + nameOf(r) + ' ' + r.type;
		const note = !r ? 'The values are added to the records of this name and type (one per line); the TTL becomes the TTL of the whole set.'
			: r.inherited ? 'These values become ' + zone.domain + '\'s own ' + r.type + ' records at this name, in place of the default ' + r.type + ' records there.'
			: soa ? 'The serial is raised by itself if you don\'t give a higher one.'
			: 'Change any field. The TTL becomes the TTL of every record of the new name and type.';
		const lines = () => values.value.split('\n').map(x => x.trim()).filter(x => x);
		const answer = await ask(title, [h('p.muted', null, note), h('div.form', null, row('Name', name), row('Type', type), row('TTL (s)', ttl),
			row(changing ? 'Value' : 'Values', values), example)], 'Save', () => changing
				? call('POST', path('change'), { name: r.name, type: r.type, data: r.data, newName: name.value, newType: type.value, ttl: ttl.value, newData: lines().join(' ') })
				: call('POST', path('add'), { name: name.value, type: type.value, ttl: ttl.value, values: lines() }));
		if (answer) {
			zone = answer;
			say('Saved');
			draw();
		}
	}

	async function remove(r) {
		const after = !shared() && zone.inheritFrom ? ' (if it was the last one of this name and type, the default comes back)' : '';
		const answer = await ask('Delete ' + nameOf(r) + ' ' + r.type, h('p', null, r.data + after), 'Delete',
			() => call('POST', path('delete'), { name: r.name, type: r.type, data: r.data }));
		if (answer) {
			zone = answer;
			say('Deleted');
			draw();
		}
	}

	async function makeZone() {
		const name = h('input', { type: 'text', placeholder: 'example.com', spellcheck: 'false' });
		const answer = await ask('New zone', [h('p.muted', null, 'Only for a domain that isn\'t in the system. It gets the default records under its own name; you add or change records afterwards.'),
			h('div.form', null, row('Domain', name))], 'Make the zone', () => {
			if (!name.value.trim()) throw new Error('Give the domain\'s name');
			return call('POST', '/zones/' + encodeURIComponent(plain(name.value.trim())));
		});
		if (answer) {
			say('Zone made');
			await load(answer.domain);
		}
	}

	async function load(wanted) {
		try {
			const s = await call('GET', '/status');
			drawStatus(s);
			const name = wanted || (current === SHARED ? SHARED : known.includes(current) ? current : known[0]);
			if (name) await show(name);
			else if (s.sharedZone) await show(SHARED);
			else body.replaceChildren(h('div.empty', null, 'No zones'));
		} catch (e) { fail(e); }
	}

	load();
}

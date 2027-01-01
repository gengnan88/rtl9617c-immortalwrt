'use strict';
'require view';
'require form';
'require uci';
'require fs';
'require dom';

var STATUS_FILE = '/tmp/mini-frps.status';

function pad2(n) { return n < 10 ? '0' + n : '' + n; }

function fmtTime(ts) {
	ts = parseInt(ts, 10) || 0;
	if (!ts) return '-';
	var d = new Date(ts * 1000);
	return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) + ' '
		+ pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
}

function fmtDuration(sec) {
	sec = Math.max(0, parseInt(sec, 10) || 0);
	var d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600),
	    m = Math.floor((sec % 3600) / 60), s = sec % 60;
	if (d > 0) return d + ' 天 ' + h + ' 小时 ' + m + ' 分';
	if (h > 0) return h + ' 小时 ' + m + ' 分';
	if (m > 0) return m + ' 分 ' + s + ' 秒';
	return s + ' 秒';
}

function fmtBytes(b) {
	b = parseFloat(b) || 0;
	if (b < 1024) return b.toFixed(0) + ' B';
	if (b < 1048576) return (b / 1024).toFixed(1) + ' KB';
	if (b < 1073741824) return (b / 1048576).toFixed(2) + ' MB';
	return (b / 1073741824).toFixed(2) + ' GB';
}

function kvTable(rows) {
	return E('table', { 'class': 'table' }, rows.map(function(r) {
		return E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td', 'style': 'width:32%;color:#666' }, r[0]),
			E('td', { 'class': 'td', 'style': 'font-weight:600' }, r[1])
		]);
	}));
}

function listTable(headers, rows) {
	var trs = [E('tr', { 'class': 'tr table-titles' }, headers.map(function(h) {
		return E('th', { 'class': 'th' }, h);
	}))];
	rows.forEach(function(cols) {
		trs.push(E('tr', { 'class': 'tr' }, cols.map(function(c) {
			return E('td', { 'class': 'td' }, c);
		})));
	});
	return E('table', { 'class': 'table' }, trs);
}

function buildStatus(st) {
	var out = [];

	if (!st) {
		out.push(E('div', { 'style': 'padding:6px 0;color:#666' },
			'服务未运行，或尚未生成状态数据。启用并保存应用后，这里每 3 秒自动刷新。'));
		return out;
	}

	var s = st.summary || {};
	out.push(E('h4', { 'style': 'margin:10px 0 6px' }, '运行状态'));
	out.push(kvTable([
		['服务状态', '运行中（PID ' + st.pid + '）'],
		['监听端口', String(st.bind_port)],
		['启动时间', fmtTime(st.started_at) + '（已运行 ' + fmtDuration(st.uptime) + '）'],
		['客户端 / 代理通道', (s.clients || 0) + ' 个客户端 / ' + (s.proxies || 0) + ' 条代理通道'],
		['活动连接 / 累计连接', (s.active_connections || 0) + ' 活动 / ' + (s.total_connections || 0) + ' 累计'
			+ (s.pending ? '（排队 ' + s.pending + '）' : '')],
		['累计流量', '入站(外部→隧道) ' + fmtBytes(s.bytes_in) + '，出站(隧道→外部) ' + fmtBytes(s.bytes_out)]
	]));

	var clients = st.clients || [];
	out.push(E('h4', { 'style': 'margin:14px 0 6px' }, '已连接客户端（' + clients.length + '）'));
	if (clients.length) {
		out.push(listTable(['run_id', '客户端地址', '协议', '登录时间', '代理数'], clients.map(function(c) {
			return [c.run_id, c.peer || '-', (c.protocol || 'v2'), fmtTime(c.connected_at), String(c.proxies || 0)];
		})));
	} else {
		out.push(E('div', { 'style': 'color:#666;padding:4px 0' }, '暂无客户端连接'));
	}

	var proxies = st.proxies || [];
	out.push(E('h4', { 'style': 'margin:14px 0 6px' }, '代理通道（' + proxies.length + '）'));
	if (proxies.length) {
		out.push(listTable(['代理名称', '远程端口', '协议', '所属客户端 run_id', '注册时间', '当前连接', '累计连接'], proxies.map(function(p) {
			return [p.name, String(p.remote_port), (p.protocol || 'v2'), p.run_id || '-', fmtTime(p.registered_at),
				String(p.active_connections || 0), String(p.total_connections || 0)];
		})));
	} else {
		out.push(E('div', { 'style': 'color:#666;padding:4px 0' }, '暂无已注册的代理通道'));
	}

	var conns = st.connections || [];
	out.push(E('h4', { 'style': 'margin:14px 0 6px' }, '活动连接（' + conns.length + '）'));
	if (conns.length) {
		out.push(listTable(['代理', '协议', '外部地址', '建立时间', '持续', '入站流量', '出站流量'], conns.map(function(c) {
			return [c.proxy || '-', (c.protocol || 'v2'), c.peer || '-', fmtTime(c.started_at), fmtDuration(c.duration),
				fmtBytes(c.bytes_in), fmtBytes(c.bytes_out)];
		})));
	} else {
		out.push(E('div', { 'style': 'color:#666;padding:4px 0' }, '当前无活动连接'));
	}

	return out;
}

return view.extend({
	load: function() {
		return uci.load('mini-frps');
	},

	render: function() {
		var m, s, o;
		var statusBox = E('div', { 'class': 'cbi-section' });

		function refresh() {
			return fs.read(STATUS_FILE).then(function(text) {
				var st = null;
				try { st = JSON.parse(text); } catch (e) { st = null; }
				dom.content(statusBox, [E('h3', {}, '运行状态与连接信息')].concat(buildStatus(st)));
			}).catch(function() {
				dom.content(statusBox, [E('h3', {}, '运行状态与连接信息')].concat(buildStatus(null)));
			});
		}

		m = new form.Map('mini-frps', _('mini-frps 服务端'),
			_('自研极简 C 版 frp 服务端：支持 frp wire protocol v1（TLS + yamux + AES-128-CFB 控制流，兼容官方 frpc 0.70 与 Lucky 内置 frpc 默认配置）和 v2（AES-256-GCM，兼容 mini-frpc），仅支持 TCP 代理与 token 鉴权。'));

		s = m.section(form.NamedSection, 'main', 'mini-frps', _('服务设置'));
		s.addremove = false;
		s.anonymous = false;

		o = s.option(form.Flag, 'enabled', _('启用服务'));
		o.default = '0';
		o.rmempty = false;
		o.description = _('开启后开机自动启动并开始监听端口；关闭后停止服务。');

		o = s.option(form.Value, 'bind_port', _('监听端口'));
		o.datatype = 'port';
		o.default = '7000';
		o.rmempty = false;
		o.description = _('frpc 客户端连接的服务端端口，默认 7000。');

		o = s.option(form.Value, 'token', _('鉴权 Token'));
		o.default = '112233';
		o.rmempty = false;
		o.description = _('必须与 frpc 客户端配置的 token 一致，默认 112233，请改成自己的字符串。');

		refresh();
		window.setInterval(refresh, 3000);

		return m.render().then(function(mapEl) {
			return E('div', {}, [statusBox, mapEl]);
		});
	}
});

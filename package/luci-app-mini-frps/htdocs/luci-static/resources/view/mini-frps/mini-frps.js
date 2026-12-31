'use strict';
'require view';
'require form';
'require uci';

return view.extend({
	load: function() {
		return uci.load('mini-frps');
	},

	render: function() {
		var m, s, o;

		m = new form.Map('mini-frps', _('mini-frps 服务端'),
			_('自研极简 C 版 frp 服务端（frp wire protocol v2），仅支持 TCP 代理与 token 鉴权，兼容 mini-frpc 客户端。'));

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

		return m.render();
	}
});

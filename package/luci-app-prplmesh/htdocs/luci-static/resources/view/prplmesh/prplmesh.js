'use strict';
'require view';
'require form';
'require fs';
'require ui';

function addFlag(s, name, title, description, defval) {
	var o = s.option(form.Flag, name, title, description);
	o.rmempty = false;
	if (defval !== undefined)
		o.default = defval;
	return o;
}

return view.extend({
	render: function() {
		var m = new form.Map('prplmesh', _('prplMesh EasyMesh'),
			_('配置 prplMesh Controller / Agent。保存并应用后，procd 会根据 prplmesh UCI 变更自动 reload 服务。') +
			' <br>' +
			_('注意：Agent 依赖 hostapd 控制 socket，无线前台 AP 的 ifname 必须与 mandatory_interfaces 对应（例如 wlan0、wlan1）。'));

		/* 全局配置 /etc/config/prplmesh 中的 config prplmesh 'config' */
		var s = m.section(form.NamedSection, 'config', 'prplmesh', _('全局设置'));
		s.addremove = false;

		addFlag(s, 'enabled', _('启用 prplMesh'), _('必须启用后 init 脚本才会启动 controller / agent。'), '0');

		var o = s.option(form.ListValue, 'management_mode', _('运行模式'),
			_('Controller + Agent：本机既做控制器又做代理；Controller：仅控制器；Agent：仅代理。'));
		o.value('Multi-AP-Controller-and-Agent', _('Controller + Agent（单机主路由）'));
		o.value('Multi-AP-Controller', _('仅 Controller'));
		o.value('Multi-AP-Agent', _('仅 Agent'));
		o.rmempty = false;

		o = s.option(form.Value, 'backhaul_wire_iface', _('有线回程接口'),
			_('有线回程使用的网络接口/网桥，默认 br-lan。'));
		o.placeholder = 'br-lan';
		o.rmempty = false;

		o = s.option(form.ListValue, 'backhaul_band', _('回程频段'), _('无线回程优先频段，auto 为自动。'));
		o.value('auto', _('自动'));
		o.value('2g', _('2.4 GHz'));
		o.value('5g', _('5 GHz'));
		o.value('6g', _('6 GHz'));
		o.optional = true;

		o = s.option(form.Value, 'mandatory_interfaces', _('强制接口（hostapd socket 名）'),
			_('逗号分隔，例如 wlan0,wlan1。Agent 会等待 /var/run/hostapd/<接口> socket 出现。'));
		o.placeholder = 'wlan0,wlan1';
		o.rmempty = false;

		o = s.option(form.Value, 'ssid', _('Mesh SSID'), _('前台 BSS 使用的 SSID；留空时使用 bss_profile 中的单独配置。'));
		o.optional = true;

		o = s.option(form.Value, 'key_passphrase', _('Mesh 密码'), _('前台 BSS 的预共享密钥。'));
		o.password = true;
		o.optional = true;

		addFlag(s, 'wired_backhaul', _('允许有线回程'), null, '1');
		addFlag(s, 'gateway', _('作为网关'), null, '1');
		addFlag(s, 'master', _('作为主节点'), null, '1');
		addFlag(s, 'band_steering', _('频段引导（Band Steering）'), null, '1');
		addFlag(s, 'client_11k_roaming', _('802.11k 漫游辅助'), null, '1');
		addFlag(s, 'client_roaming', _('客户端漫游'), null, '1');
		addFlag(s, 'load_balancing', _('负载均衡'), null, '0');
		addFlag(s, 'dfs_reentry', _('DFS 信道重入'), null, '1');
		addFlag(s, 'exclude_hostap_iface', _('排除 hostap 接口'), null, '0');
		addFlag(s, 'use_explicit_bss_profiles', _('使用显式 BSS 配置'), _('使用下方 bss_profile 段定义前台/回程 BSS。'), '1');

		o = s.option(form.Value, 'roaming_hysteresis_percent_bonus', _('漫游迟滞加分（%）'));
		o.datatype = 'range(0,100)';
		o.placeholder = '10';
		o.optional = true;

		o = s.option(form.Value, 'steering_disassoc_timer_msec', _('引导解关联定时器（ms）'));
		o.datatype = 'uinteger';
		o.placeholder = '200';
		o.optional = true;

		o = s.option(form.Value, 'link_metrics_request_interval_sec', _('链路测量请求间隔（秒）'));
		o.datatype = 'uinteger';
		o.placeholder = '60';
		o.optional = true;

		/* wifi-device 段：radio0 / radio1 */
		var r = m.section(form.TypedSection, 'wifi-device', _('射频 / hostapd 控制接口'));
		r.anonymous = false;
		r.addremove = false;

		o = r.option(form.Value, 'hostap_iface', _('hostap 控制接口'),
			_('对应 /var/run/hostapd/<接口>，例如 wlan0、wlan1。'));
		o.placeholder = 'wlan0';
		o.optional = true;

		o = r.option(form.Value, 'wireless_section', _('wireless section'), _('对应 /etc/config/wireless 中的 section 名。'));
		o.optional = true;

		o = r.option(form.Value, 'wireless_device', _('wireless device'), _('对应 wireless 中的 radio 设备名，例如 radio0。'));
		o.optional = true;

		o = r.option(form.Value, 'hostap_iface_steer_vaps', _('引导 VAP 接口'), _('用于引导的 VAP hostap 接口名。'));
		o.optional = true;

		o = r.option(form.Flag, 'dcs_enable', _('启用 DCS'), null);
		o.rmempty = false;

		/* bss_profile 段：main_24_5 / main_6 */
		var b = m.section(form.TypedSection, 'bss_profile', _('BSS 配置（bss_profile）'));
		b.anonymous = false;
		b.addremove = false;

		o = b.option(form.Value, 'ssid', _('BSS SSID'));
		o.optional = true;

		o = b.option(form.Value, 'key', _('BSS 密码'));
		o.password = true;
		o.optional = true;

		o = b.option(form.Value, 'encryption', _('加密方式'),
			_('由 prplMesh/hostapd 解释，例如 sae-mixed、sae、wpa2 等，保持与固件默认值一致即可。'));
		o.placeholder = 'sae-mixed';
		o.optional = true;

		o = b.option(form.Value, 'bands', _('频段'), _('空格分隔，例如 2g 5g 或 6g。'));
		o.placeholder = '2g 5g';
		o.optional = true;

		o = b.option(form.Flag, 'fronthaul', _('前台 BSS'), null);
		o.rmempty = false;

		o = b.option(form.Flag, 'backhaul', _('回程 BSS'), null);
		o.rmempty = false;

		return m.render().then(function(formEl) {
			var restartBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-action important',
				'click': function() {
					restartBtn.disabled = true;
					return fs.exec('/etc/init.d/prplmesh', [ 'restart' ]).then(function(res) {
						var ok = res && res.code === 0;
						ui.addNotification(null, E('p', {},
							ok ? _('prplMesh 服务已重启。') : _('重启失败：') + ((res && res.stderr) || '')),
							ok ? 'info' : 'error');
					}).catch(function(err) {
						ui.addNotification(null, E('p', {}, _('重启失败：') + err.message), 'error');
					}).finally(function() {
						restartBtn.disabled = false;
					});
				}
			}, _('重启 prplMesh 服务'));

			return E('div', {}, [
				formEl,
				E('div', { 'class': 'cbi-section' }, [
					E('h3', {}, _('服务控制')),
					E('p', {}, _('保存并应用后通常会自动重载；如未生效或修改了无线接口，可手动重启服务。')),
					restartBtn
				])
			]);
		});
	}
});

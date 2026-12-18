'use strict';
'require view';
'require rpc';
'require ui';
'require poll';

var getStatus = rpc.declare({ object: 'tgeek-dns', method: 'status', expect: { '': {} } });
var startJob = rpc.declare({ object: 'tgeek-dns', method: 'start', params: [ 'action', 'confirm', 'group' ], expect: { '': {} } });

function items(values, empty) {
    if (!Array.isArray(values) || !values.length)
        return E('p', { 'class': 'tdge-muted' }, [ empty ]);
    return E('ul', { 'class': 'tdge-list' }, values.map(function(v) { return E('li', {}, [ String(v) ]); }));
}
function section(title, children) {
    return E('div', { 'class': 'tdge-card' }, [ E('h3', {}, [ title ]) ].concat(children));
}
function statusLabel(s) {
    return ({ running:'运行中', success:'成功', failed:'失败', interrupted:'中断', committed:'迁移成功',
              rolled_back:'已回滚', trial:'试运行', inactive:'未接管', applying:'接管中', rolling_back:'恢复中', rollback_failed:'回滚不完整', no_changes:'无须清理' })[s] || s || '未执行';
}
function button(label, handler, disabled, primary) {
    return E('button', { 'type': 'button', 'class': 'btn cbi-button ' + (primary ? 'cbi-button-action' : 'cbi-button-neutral'),
        'disabled': disabled ? 'disabled' : null, 'click': handler }, [ label ]);
}
return view.extend({
    handleSaveApply: null,
    handleSave: null,
    handleReset: null,

    load: function() { return getStatus(); },

    render: function(data) {
        var self = this;
        var body = E('div', { 'class': 'tdge-body' });
        var style = E('style', {}, [
            '.tdge-body{display:grid;gap:12px}.tdge-card{border:1px solid var(--border-color,#d5d9e0);border-radius:10px;padding:16px;min-width:0}',
            '.tdge-card h3{margin:0 0 12px;color:inherit;font-size:16px}.tdge-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(155px,1fr));gap:10px}',
            '.tdge-tile{border:1px solid var(--border-color,#d5d9e0);border-radius:8px;padding:12px;overflow-wrap:anywhere}.tdge-muted{opacity:.76}',
            '.tdge-actions{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0}.tdge-list{padding-left:1.4em;overflow-wrap:anywhere}',
            '.tdge-positive{color:#16834a;font-weight:600}.tdge-warning{color:#e07b21;font-weight:600}.tdge-fail{color:#bd3434;font-weight:600}',
            '.tdge-tests{display:grid;gap:6px}.tdge-row{display:flex;justify-content:space-between;gap:12px;align-items:center;border-bottom:1px solid var(--border-color,#e1e5ea);padding:7px 0}'
        ]);
        function notify(msg) { ui.addNotification(null, E('p', {}, [ msg ])); }
        var lastRender = null;
        function refresh(d) {
            d = d || {};
            var signature = JSON.stringify(d) + String(self.starting === true);
            if (signature === lastRender) return;
            lastRender = signature;
            var j = d.job || {}, plan = d.plan || {}, m = d.migration || {}, t = d.test || {}, c = d.check || {};
            var busy = j.state === 'running' || self.starting === true;
            var prod = d.production || {}, pp = d.production_plan || {}, pr = d.production_result || {};
            var prodBusy = !!prod.active || ['applying','rolling_back','rollback_failed'].indexOf(prod.state) >= 0;
            var prodBlocked = Array.isArray(pp.blockers) && pp.blockers.length > 0;
            var ready = !!pp.plan_id && !prodBlocked && !prodBusy && !busy;
            var canStop = (prod.state === 'trial' || prod.state === 'committed') && !busy;
            var names = (Array.isArray(pp.groups) ? pp.groups.slice() : []);
            if (prod.group && names.indexOf(prod.group)<0) names.unshift(prod.group);
            if (!self.selectedGroup || names.indexOf(self.selectedGroup)<0) self.selectedGroup=prod.group;
            var selection = E('select', {'class':'cbi-input-select', 'disabled': (busy || prodBusy || names.length<2) ? 'disabled':null,
                'change':function(ev){self.selectedGroup=ev.target.value;}}, names.map(function(n){
                    return E('option', {'value':n,'selected': n===self.selectedGroup?'selected':null}, [n]);
                }));
            var blocked = Array.isArray(plan.blockers) && plan.blockers.length > 0;
            var canApply = !!plan.plan_id && !blocked && !plan.no_changes && !busy && !prodBusy;
            var canRollback = m.state === 'committed' && !busy && !prodBusy;
            function launch(action, confirm, group) {
                if (self.starting) return;
                self.starting = true;
                return startJob(action, confirm === true, group || '').then(function(r) {
                    if (!r.ok) notify(r.message || '无法启动操作');
                }).catch(function(err) { notify('操作请求失败，请检查 RPC 服务。'); })
                .finally(function() { self.starting = false; return getStatus().then(refresh); });
            }
            function ask(action, label, desc) {
                ui.showModal(label, [
                    E('p', {}, [ desc ]),
                    E('p', { 'class': 'tdge-warning' }, [ '请使用局域网 IP 或现场控制台；操作期间不要修改网络配置。' ]),
                    E('div', { 'class': 'right tdge-actions' }, [
                        button('取消', ui.hideModal, false, false),
                        button('确认执行', function() { ui.hideModal(); launch(action, true); }, false, true)
                    ])
                ]);
            }
            var actions = E('div', { 'class': 'tdge-actions' }, [
                button('扫描旧补丁', function() { launch('scan', false); }, busy || prodBusy, true),
                button('确认迁移', function() { ask('apply','确认清理旧 DNS 补丁','已通过扫描的操作将先备份后执行，可能短暂重启 MosDNS/Nikki；失败自动回滚。'); }, !canApply, true),
                button('安全回退', function() { ask('rollback','回退上次迁移','只恢复本次迁移涉及的文件；如迁移后有配置变更，将拒绝覆盖。'); }, !canRollback, false)
            ]);
            var planContent = plan.plan_id ? [
                E('p', { 'class': blocked ? 'tdge-fail' : 'tdge-positive' }, [ blocked ? '存在阻断项，不能自动迁移' : (plan.no_changes ? '没有已知旧补丁需要清理' : '扫描通过，可确认迁移') ]),
                items(plan.blockers, '无阻断项。'),
                E('h4', {}, ['计划操作']), items(plan.actions,'无变更。'),
                E('h4', {}, ['风险提示']), items(plan.warnings,'无额外提示。')
            ] : [ E('p', { 'class': 'tdge-muted' }, ['先扫描当前路由器。扫描不修改生产 DNS。']) ];
            var testRows = (t.tests || []).map(function(x) {
                return E('div', { 'class': 'tdge-row' }, [
                    E('span', {}, [ String(x.test) ]),
                    E('span', { 'class': x.passed ? 'tdge-positive' : 'tdge-fail' }, [ x.passed ? '通过' : '失败' ])
                ]);
            });
            body.replaceChildren(
                section('DNS Engine 状态', [
                    E('div', { 'class': 'tdge-grid' }, [
                        E('div', { 'class':'tdge-tile' }, [E('small', {}, ['版本']), E('h4', {}, [d.version || '未连接'])]),
                        E('div', { 'class':'tdge-tile' }, [E('small', {}, ['运行模式']), E('h4', {}, [d.production_active?'双路径 DNS':'隔离预览'])]),
                        E('div', { 'class':'tdge-tile' }, [E('small', {}, ['生产接管']), E('h4', {}, [statusLabel(prod.state)])]),
                        E('div', { 'class':'tdge-tile' }, [E('small', {}, ['后台任务']), E('h4', {}, [statusLabel(j.state)])])
                    ]),
                    E('p', { 'class': 'tdge-muted' }, [ j.message || '安装后不会自动改变现有 DNS。' ])
                ]),
                section('生产接管 · 53 / 5335 / 1053 / 5354', [
                    E('p',{},['代理设备使用 Nikki 原生设备 DNS 控制；绕过设备使用真实 IP 的 MosDNS 53。国内共享缓存 16000 条。']),
                    E('div',{'class':'tdge-actions'},[
                        E('label',{},['国外 DNS 代理组']), selection,
                        button('保存代理组',function(){launch('prod-group',true,self.selectedGroup);},busy||prodBusy||names.length<2,false),
                        button('正式接管预检',function(){launch('prod-check',false);},busy||prodBusy,true)
                    ]),
                    E('div',{'class':'tdge-actions'},[
                        button('正式接管（五分钟试运行）',function(){ask('prod-start','确认生产 DNS 接管','将备份并短暂重启 DNS 与 Nikki。试运行后必须在五分钟内实测代理和绕过终端并确认，否则自动尝试恢复。');},!ready,true),
                        button('确认试运行通过',function(){ask('prod-confirm','确认保留生产接管','请先确认真实代理设备、完全绕过设备、IPv6、内网主机名以及国外 DNS 出口均工作正常。确认后开机自动接管。');},prod.state!=='trial'||busy,true),
                        button('停止接管 / 安全回退',function(){ask('prod-stop','恢复原版 DNS','恢复接管前的 DHCP/Nikki 配置与原版 MosDNS，接管后配置有修改时会拒绝覆盖。');},!canStop,false)
                    ]),
                    E('p',{},['当前代理组：'+(prod.group||'—')]),
                    prod.state==='trial' ? E('p',{'class':'tdge-warning'},['确认截止：'+new Date(prod.trial_until*1000).toLocaleString()+'。未确认即尝试回退。']):E('span'),
                    prod.cache_hits!=null ? E('p',{},['国内共享缓存累计命中：'+prod.cache_hits]):E('span'),
                    prod.warning ? E('p',{'class':'tdge-warning'},[prod.warning]):E('span'),
                    prod.backup ? E('p',{'class':'tdge-muted'},['接管备份：'+prod.backup]):E('span'),
                    prod.error ? E('p',{'class':'tdge-fail'},[prod.error]):E('span'),
                    items(prod.rollback_errors,''),
                    pr.ok===false ? E('p',{'class':'tdge-fail'},[pr.message||'操作失败']):E('span'),
                    pp.plan_id ? E('p',{'class':prodBlocked?'tdge-fail':'tdge-positive'},[prodBlocked?'预检存在阻断项':'预检通过，可确认试运行']):E('p',{'class':'tdge-muted'},['先点击预检，获取代理组列表并检查当前网络。']),
                    pp.proxy_verification ? E('div',{},[
                        E('p',{'class':pp.proxy_verification.ok?'tdge-positive':'tdge-fail'},[pp.proxy_verification.message]),
                        E('p',{'class':'tdge-muted'},[(pp.proxy_verification.chain||[]).map(function(v){
                            return v.name+' ('+v.type+(v.source==='provider'?' · 订阅节点':'')+')';
                        }).join(' → ')])
                    ]):E('span'),
                    items(pp.blockers,''),
                    items(pp.warnings,''),
                    pp.acl ? E('p',{},['已启用代理规则：'+pp.acl.lan_proxy_rules+'；绕过规则：'+pp.acl.lan_bypass_rules]):E('span')
                ]),
                section('旧补丁迁移', [ actions ].concat(planContent).concat([
                    E('p', {}, ['迁移结果：' + statusLabel(m.state)]),
                    m.backup ? E('p', { 'class':'tdge-muted' }, ['备份目录：' + m.backup]) : E('span'),
                    m.error ? E('p', { 'class':'tdge-fail' }, [String(m.error)]) : E('span')
                ])),
                section('隔离测试 · 5533 / 5535', [
                    E('p', { 'class':'tdge-muted' }, ['独立测试不会接管 53；正式 DIRECT、国外 DNS 出口及绕过设备仍需实机验收。']),
                    E('div', { 'class':'tdge-actions' }, [
                        button('环境检查', function() { launch('check', false); }, busy || prodBusy, false),
                        button('开始测试', function() { launch('test', false); }, busy || prodBusy, true)
                    ]),
                    items(c.blockers,'没有环境阻断报告（请先检查）。'),
                    t.passed !== undefined ? E('p', { 'class':t.passed?'tdge-positive':'tdge-fail' }, [t.passed?'隔离测试通过':'隔离测试失败']) : E('p', { 'class':'tdge-muted' }, ['尚未测试。']),
                    E('div', { 'class':'tdge-tests' }, testRows),
                    t.error ? E('p', { 'class':'tdge-fail' }, [String(t.error)]) : E('span')
                ])
            );
        }
        refresh(data);
        poll.add(function() { return getStatus().then(refresh).catch(function() {}); }, 3);
        return E('div', {}, [E('h2', {}, ['TGEEK DNS Engine']), style, body]);
    }
});

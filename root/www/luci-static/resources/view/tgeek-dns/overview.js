'use strict';
'require view';
'require rpc';
'require ui';
'require poll';

var getStatus = rpc.declare({ object: 'tgeek-dns', method: 'status', expect: { '': {} } });
var startJob = rpc.declare({ object: 'tgeek-dns', method: 'start', params: [ 'action', 'confirm' ], expect: { '': {} } });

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
              rolled_back:'已回滚', rollback_failed:'回滚不完整', no_changes:'无须清理' })[s] || s || '未执行';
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
            var blocked = Array.isArray(plan.blockers) && plan.blockers.length > 0;
            var canApply = !!plan.plan_id && !blocked && !plan.no_changes && !busy;
            var canRollback = m.state === 'committed' && !busy;
            function launch(action, confirm) {
                if (self.starting) return;
                self.starting = true;
                return startJob(action, confirm === true).then(function(r) {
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
                button('扫描旧补丁', function() { launch('scan', false); }, busy, true),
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
                        E('div', { 'class':'tdge-tile' }, [E('small', {}, ['运行模式']), E('h4', {}, ['隔离预览'])]),
                        E('div', { 'class':'tdge-tile' }, [E('small', {}, ['生产接管']), E('h4', {}, ['未启用'])]),
                        E('div', { 'class':'tdge-tile' }, [E('small', {}, ['后台任务']), E('h4', {}, [statusLabel(j.state)])])
                    ]),
                    E('p', { 'class': 'tdge-muted' }, [ j.message || '安装后不会自动改变现有 DNS。' ])
                ]),
                section('旧补丁迁移', [ actions ].concat(planContent).concat([
                    E('p', {}, ['迁移结果：' + statusLabel(m.state)]),
                    m.backup ? E('p', { 'class':'tdge-muted' }, ['备份目录：' + m.backup]) : E('span'),
                    m.error ? E('p', { 'class':'tdge-fail' }, [String(m.error)]) : E('span')
                ])),
                section('隔离测试 · 5533 / 5535', [
                    E('p', { 'class':'tdge-muted' }, ['独立测试不会接管 53；正式 DIRECT、国外 DNS 出口及绕过设备仍需实机验收。']),
                    E('div', { 'class':'tdge-actions' }, [
                        button('环境检查', function() { launch('check', false); }, busy, false),
                        button('开始测试', function() { launch('test', false); }, busy, true)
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

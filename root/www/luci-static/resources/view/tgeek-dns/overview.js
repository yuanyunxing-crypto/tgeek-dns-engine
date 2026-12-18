'use strict';
'require view';
'require rpc';
'require ui';
'require poll';

var readStatus = rpc.declare({object:'tgeek-dns',method:'status',expect:{'':{}}});
var startJob = rpc.declare({object:'tgeek-dns',method:'start',params:['action','confirm','group','settings'],expect:{'':{}}});
function div(cls, children){return E('div',{'class':cls},children);}
function btn(label,fn,primary){return E('button',{'type':'button','class':'btn cbi-button '+(primary?'cbi-button-action':'cbi-button-neutral'),'click':fn},[label]);}
function card(title,children){return div('td22-card',[E('h3',{},[title])].concat(children));}
function lines(rows){return Array.isArray(rows)&&rows.length?E('ul',{},rows.map(function(x){return E('li',{},[String(x)]);})):E('span');}
function kv(k,v){return div('td22-kv',[E('span',{},[k]),E('strong',{},[String(v)])]);}
function field(label,node,help){return div('td22-field',[E('label',{},[label]),node,help?E('small',{},[help]):E('span')]);}
function statusName(s){return {inactive:'未配置',applying:'应用中',trial:'试运行',committed:'联合运行',rolled_back:'已恢复',rolling_back:'恢复中',rollback_failed:'恢复不完整',running:'运行中',success:'成功',failed:'失败',interrupted:'中断'}[s]||s||'未执行';}

return view.extend({
    handleSaveApply:null,handleSave:null,handleReset:null,
    load:function(){return readStatus();},
    render:function(initial){
        var data=initial||{}, self=this, pending=false, dynamic=div('td22-dynamic',[]), jobbar=div('td22-job',[]);
        var buttons={}, inputs={}, groups=[], page="entry";
        var style=E('style',{},['.td22-wrap{display:grid;gap:12px}.td22-card{border:1px solid var(--border-color,#d5d9e0);border-radius:9px;padding:15px;min-width:0}.td22-card h3{margin:0 0 12px;font-size:16px}.td22-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px}.td22-actions{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0}.td22-kv{display:flex;justify-content:space-between;gap:10px;align-items:center;padding:6px 0;border-bottom:1px solid var(--border-color,#d5d9e0);overflow-wrap:anywhere}.td22-field{display:grid;gap:6px;align-content:start}.td22-field small{opacity:.76}.td22-field textarea{width:100%;min-height:100px;resize:vertical;box-sizing:border-box}.td22-field select,.td22-field input[type=number]{max-width:100%}.td22-good{color:#16834a;font-weight:600}.td22-bad{color:#bd3434;font-weight:600}.td22-warn{color:#bd741c}.td22-job{padding:5px 0}.td22-dynamic{display:grid;gap:12px}']);
        function msg(t){ui.addNotification(null,E('p',{},[t]));}
        function launch(action,confirm,payload,source){
            if(pending)return;
            pending=true;refresh(data);
            return startJob(action,!!confirm,source||'',payload?JSON.stringify(payload):'').then(function(r){
                if(!r.ok)msg(r.message||'无法启动任务');
            }).catch(function(){msg('RPC 请求失败');}).finally(function(){pending=false;return readStatus().then(refresh);});
        }
        function ask(action,title,description,payload,source){
            ui.showModal(title,[E('p',{},[description]),E('p',{'class':'td22-warn'},['请使用局域网 IP 或现场控制台。操作期间不要调整网络配置。']),div('td22-actions',[btn('取消',ui.hideModal,false),btn('确认',function(){ui.hideModal();launch(action,true,payload,source);},true)])]);
        }
        function act(id,label,fn,primary){var b=btn(label,fn,primary);buttons[id]=b;return b;}
        function checkBox(){return E('input',{'type':'checkbox'});}
        function ta(){return E('textarea',{'class':'cbi-input-textarea','rows':5,'spellcheck':'false'});}
        inputs.group=E('select',{'class':'cbi-input-select'});
        inputs.cache=E('input',{'class':'cbi-input-text','type':'number','min':1000,'max':100000});
        function select(options){return E('select',{'class':'cbi-input-select'},options.map(function(x){return E('option',{value:x[0]},[x[1]]);}));}
        inputs.run_mode=select([["linked","Nikki Fake-IP 联动"],["standalone","MosDNS 独立"]]);inputs.standalone_foreign=checkBox();inputs.direct_mode=select([["cdn","CDN 兼容（未知 DIRECT 国内解析）"],["protected","隐私优先（未知 DIRECT 受保护解析）"]]);inputs.cdn_domains=ta();
        inputs.domestic_dns=select([['both','阿里云 + 腾讯云'],['ali','仅阿里云'],['tencent','仅腾讯云']]);
        inputs.foreign_dns=select([['both','Cloudflare + Google'],['cloudflare','仅 Cloudflare'],['google','仅 Google']]);
        inputs.concurrency=select([['1','1'],['2','2']]);
        ['ttl_min','ttl_max'].forEach(function(k){inputs[k]=E('input',{'type':'number','min':0,'max':86400,'class':'cbi-input-text'});});
        inputs.apple_optimization=checkBox();inputs.prefer_ipv4=checkBox();inputs.log_level=select([['inherit','继承原版'],['error','错误'],['warn','警告'],['info','信息'],['debug','调试']]);
        inputs.persist=checkBox();inputs.awa=checkBox();inputs.youtube=checkBox();inputs.download_mode=select([["auto","自动（预设源直连失败则代理）"],["direct","仅直连"],["proxy","仅预设源 Nikki 7890"]]);inputs.auto=checkBox();inputs.subscriptions=ta();
        ['allow','block','domestic','foreign'].forEach(function(k){inputs[k]=ta();});
        function groupOptions(names,value){
            var list=Array.isArray(names)?names.slice():[];
            if(value&&list.indexOf(value)<0)list.unshift(value);
            if(!list.length)list=['🚀 默认代理'];
            if(JSON.stringify(list)!==JSON.stringify(groups)){
                groups=list;inputs.group.replaceChildren.apply(inputs.group,list.map(function(n){return E('option',{'value':n},[n]);}));
            }
            if(list.indexOf(value)>=0)inputs.group.value=value;
        }
        function fill(){
            var s=(data.integration||{}).settings||{}, p=data.integration_plan||{};
            groupOptions(p.groups,s.group||'🚀 默认代理');inputs.cache.value=s.cache_size||16000;
            inputs.run_mode.value=s.run_mode||"linked";inputs.standalone_foreign.checked=!!s.standalone_foreign;inputs.direct_mode.value=s.direct_mode||"cdn";inputs.cdn_domains.value=(s.cdn_domains||[]).join("\n");
            inputs.domestic_dns.value=s.domestic_dns||'both';inputs.foreign_dns.value=s.foreign_dns||'both';inputs.concurrency.value=String(s.concurrency||2);
            inputs.ttl_min.value=s.ttl_min||0;inputs.ttl_max.value=s.ttl_max||0;
            inputs.apple_optimization.checked=s.apple_optimization!==false;inputs.prefer_ipv4.checked=!!s.prefer_ipv4;inputs.log_level.value=s.log_level||'inherit';
            inputs.persist.checked=!!s.persistent_cache;inputs.awa.checked=!!s.awa;inputs.youtube.checked=!!s.youtube;inputs.download_mode.value=s.download_mode||"auto";inputs.auto.checked=!!s.auto_update;
            inputs.subscriptions.value=(s.subscriptions||[]).join('\n');
            ['allow','block','domestic','foreign'].forEach(function(k){inputs[k].value=((s.rules||{})[k]||[]).join('\n');});
        }
        function collect(){
            var s={run_mode:inputs.run_mode.value,standalone_foreign:inputs.standalone_foreign.checked,direct_mode:inputs.direct_mode.value,cdn_domains:inputs.cdn_domains.value.split(/\r?\n/).map(function(x){return x.trim();}).filter(Boolean),apple_optimization:inputs.apple_optimization.checked,prefer_ipv4:inputs.prefer_ipv4.checked,log_level:inputs.log_level.value,domestic_dns:inputs.domestic_dns.value,foreign_dns:inputs.foreign_dns.value,concurrency:Number(inputs.concurrency.value),ttl_min:Number(inputs.ttl_min.value),ttl_max:Number(inputs.ttl_max.value),group:inputs.group.value||"🚀 默认代理",cache_size:Number(inputs.cache.value),persistent_cache:inputs.persist.checked,
                awa:inputs.awa.checked,youtube:inputs.youtube.checked,download_mode:inputs.download_mode.value,auto_update:inputs.auto.checked,subscriptions:inputs.subscriptions.value.split(/\r?\n/).map(function(x){return x.trim();}).filter(Boolean),rules:{}};
            ['allow','block','domestic','foreign'].forEach(function(k){s.rules[k]=inputs[k].value.split(/\r?\n/).map(function(x){return x.trim();}).filter(Boolean);});
            return s;
        }
        function refresh(next){
            data=next||{};var s=data.integration||{}, p=data.integration_plan||{}, m=data.migration||{}, scan=data.plan||{}, j=data.job||{}, sync=s.sync||{}, ads=s.ad_update||{}, met=s.metrics||{};
            var busy=pending||j.state==='running', active=['trial','committed','applying','rolling_back','rollback_failed'].indexOf(s.state)>=0;
            if (p.version!==data.version) p={}; // Never reuse a plan from a previous release.
            var blocked=(p.blockers||[]).length>0, ready=!!p.plan_id&&!blocked&&!active&&!s.old_production_active;
            // Status polls do not recreate editable controls or lose pending form changes.
            groupOptions(p.groups,inputs.group.value||(s.settings||{}).group||'🚀 默认代理');
            jobbar.replaceChildren(E('p',{},['后台任务：'+statusName(j.state)+' · '+(j.message||'就绪')]));
            var report=data.integration_result||{}, diag=data.diagnostic||{};
            if(diag.version!==data.version)diag={};
            var audit=data.audit||{}, restore=data.restore_check||{};
            if(audit.version!==data.version)audit={};
            if(restore.version!==data.version||restore.backup!==s.backup)restore={};
            if(report.ok===false)jobbar.appendChild(E('p',{'class':'td22-bad'},[report.message||'操作未通过']));
            dynamic.replaceChildren(
                card('联合运行状态',[
                    div('td22-grid',[kv('版本',data.version||'—'),kv('原版 MosDNS',s.native_mosdns||'未知'),kv('配置状态',statusName(s.state)),kv('代理组',s.group||'—'),kv('国内缓存命中累计',met.cache_hits==null?'待采集':met.cache_hits),kv('国内缓存命中率',met.hit_rate==null?'暂无':met.hit_rate+'%'),kv('国内解析路径',met.domestic_queries==null?'待采集':met.domestic_queries),kv('国外转发路径',met.foreign_queries==null?'待采集':met.foreign_queries),kv('DIRECT 回流请求',met.direct_queries==null?'待采集':met.direct_queries)]),
                    E('small',{},['统计为本次 MosDNS 进程累计；DIRECT 回流与国内解析可能重叠，含自检及缓存请求，不等于真实 WAN 包数。']),
                    E('p',{'class':sync.ok?'td22-good':'td22-warn'},[sync.ok&&s.run_mode==='standalone'?'MosDNS 独立运行，不依赖 Nikki':sync.ok?'Nikki MAC 分类已核验，共 '+sync.mac_count+' 个设备；'+(sync.families||[]).join(' / '):(sync.reason||'分类未启用')]),
                    s.backup?E('p',{},['备份：'+s.backup]):E('span'),
                    s.trial_until?E('p',{'class':'td22-warn'},['确认截止：'+new Date(s.trial_until*1000).toLocaleString()]):E('span'),
                    s.last_failure?E('p',{},['上一轮失败原因：'+s.last_failure]):E('span'),
                    s.failure_log?E('p',{},['回退前启动日志：'+s.failure_log]):E('span'),
                    s.error?E('p',{'class':'td22-bad'},[s.error]):E('span'),lines(s.rollback_errors),
                    act('legacy','恢复 V2.1 旧接管',function(){ask('legacy-stop','恢复旧版','仅用于旧版未回退事务，正常升级无需执行。');},false)
                ]),
                card('部署联合配置 · 53 / 5533 / 5335 / 1053 / 5354',[
                    E('p',{},['MosDNS 保持原版进程；Nikki 控制设备和流量；只管理 DNS 参数与受限的 MAC DNS 分类规则。']),
                    div('td22-actions',[
                        act('check','联合配置预检',function(){launch('native-check',false);},true),
                        act('apply','应用并试运行（5 分钟）',function(){ask('native-apply','应用联合配置','会备份 DNS 参数（包括原 TUN DNS 劫持列表），按预检通过 Nikki 原生覆盖和仅含显式空 DNS 劫持列表的 Mixin 消除标准继承劫持（备份原文件），不关闭 TUN；安装严格防泄露规则并短暂重启原版服务。受保护接口的外部 DNS 会被阻断；分类失效时两类设备 DNS 暂停。未确认尝试恢复。');},true),
                        act('confirm','确认试运行',function(){ask('native-confirm','确认试运行','先实测代理与绕过设备的国内、国外、广告过滤、内网名称和 IPv6。');},true),
                        act('stop','安全恢复',function(){ask('native-stop','恢复原生配置','只恢复 TGEEK 修改的 DNS 字段，保留 Nikki 设备名单与流量规则。');},false)
                    ]),
                    E('p',{'class':blocked?'td22-bad':p.plan_id?'td22-good':''},[blocked?'预检阻断':p.plan_id?'预检通过':'请先进行预检']),
                    p.proxy_verification?E('p',{'class':p.proxy_verification.ok?'td22-good':'td22-bad'},[(p.proxy_verification.message||'')+' '+(p.proxy_verification.chain||[]).map(function(c){return c.name+' ('+c.type+')';}).join(' → ')]):E('span'),
                    p.tun_dns_plan?E('p',{},[p.tun_dns_plan.message]):E('span'),
                    p.geo_export?E('p',{},['原生 GeoSite 自定义导出标签：'+((p.geo_export.tags||[]).join('、')||'无需追加')+'；已核验规则依赖 '+(p.geo_export.count||0)+' 个。']):E('span'),
                    lines((p.bootstrap||[]).map(function(x){return '加密引导 '+x.endpoint+'：'+(x.ok?'TLS/DoH 通过':x.reason); })),lines(p.blockers),lines(p.warnings)
                ]),
                card('严格 DNS 防泄露',[
                    kv('保护状态',s.active?(s.guard&&s.guard.intact?(s.run_mode==='standalone'?'独立模式 · 内部端口保护':s.guard.ready?'规则已启用 · 分类就绪':'分类失效 · 国外受限，国内 / 本地保留'):'异常 · 无法核验规则'):'未启用'),
                    kv('受保护接口',(s.guard&&s.guard.scope||[]).join(' / ')||'—'),
                    E('p',{},['拦截受保护接口的外部 TCP/UDP 53、DoT/DoQ 853、直接访问内部 DNS 端口及 Google/Cloudflare 常见固定 DoH 地址 443；阻止路由器直接连接配置中的国外 DoH 地址 443。联动模式租约失效时，新请求仍可解析国内及本地域名，国外 1053 被隔离。独立模式仅保护内部端口，不接管 Nikki。']),
                    E('p',{'class':'td22-warn'},['仅保护已核验的 Nikki LAN 接口；不保证识别应用自带 DoH、VPN 或旁路网关。变更设备分类有同步窗口，切换接口须先恢复再部署。实际 WAN 出口仍需测试。'])
                ]),
                card('DNS 路径自检',[
                    E('p',{},['独立于接管操作；只读取配置并发送标准 DNS 测试请求，不重启服务、不修改设备名单。']),
                    div('td22-actions',[act('diagnose','开始 DNS 路径检测',function(){launch('native-diagnose',false);},true)]),
                    diag.timestamp?kv('最近检测',new Date(diag.timestamp*1000).toLocaleString()):E('span'),
                    (diag.checks||[]).length?div('td22-grid',diag.checks.map(function(r){
                        var label={pass:'通过',fail:'异常',unknown:'待验证'}[r.state]||'待验证';
                        return div('td22-field',[kv(r.label,label),E('p',{'class':r.state==='pass'?'td22-good':r.state==='fail'?'td22-bad':'td22-warn'},[r.detail])]);
                    })):E('p',{},['尚未执行检测']),
                    E('p',{'class':'td22-warn'},['Fake-IP、端口答复和配置正确均不能证明零泄露。真实终端与 WAN 出口待单独核验。'])
                ]),
                card('实际 WAN DNS 出口观察',[
                    E('p',{},['点击后在 25 秒内于代理设备和绕过设备分别访问网站、执行 DNS 泄露检测。仅采集主路由表默认接口出站 DNS 端口和已知 DoH IP 的包计数；不保存查询名和原始包。需要 tcpdump。']),
                    div('td22-actions',[act('audit','开始 25 秒 WAN 观察',function(){launch('native-audit',false);},true)]),
                    audit.timestamp?kv('最近观察',new Date(audit.timestamp*1000).toLocaleString()):E('span'),
                    E('p',{'class':audit.state==='anomaly'?'td22-bad':'td22-warn'},[audit.message||'尚未观察']),
                    (audit.rows||[]).length?div('td22-grid',audit.rows.map(function(r){return div('td22-field',[E('strong',{},[r.interface+' · '+(r.limited?'采样受限':r.state)]),
                        lines(Object.keys(r.counts||{}).map(function(f){var c=r.counts[f];return 'IPv'+f+'：明文53 '+c.plain53+' / 853 '+c.encrypted853+' / 国内DoH '+c.domestic443+' / 国外DoH '+c.foreign443;}))]);})):E('span'),
                    E('small',{},[audit.scope||'不能识别任意应用 DoH、VPN 或多 WAN 策略路由；未见异常不代表零泄露。'])
                ]),
                card('配置冲突与恢复检查',[
                    E('p',{},['只检查备份摘要、已管理字段和文件，不修改配置、不暂停 DNS。若存在冲突，先现场核对，不强制覆盖。']),
                    div('td22-actions',[act('restorecheck','检查恢复条件',function(){launch('native-restore-check',false);},false)]),
                    restore.timestamp?E('p',{'class':restore.safe?'td22-good':'td22-warn'},[(restore.safe?'当前检查允许安全恢复':'恢复存在阻断')+' · '+new Date(restore.timestamp*1000).toLocaleString()]):E('span'),
                    lines(restore.conflicts)
                ]),
                card('广告规则运行与更新',[
                    kv('原版广告过滤',(s.native_options||{}).adblock?'启用':'关闭'),kv('TGEEK Apple 优化',(s.settings||{}).apple_optimization?'启用 · Ali DoH':'关闭'),kv('原版 Apple 开关 (保留)',(s.native_options||{}).apple?'启用':'关闭'),kv('广告拦截次数',met.ad_hits==null?'暂无统计':met.ad_hits),kv('广告命中率',met.ad_hit_rate==null?'暂无统计':met.ad_hit_rate+'%'),kv('原生广告命中',(met.ad_hits_by_slot||{}).native==null?'暂无统计':met.ad_hits_by_slot.native),kv('未归属旧规则命中',(met.ad_hits_by_slot||{}).aggregate==null?'暂无统计':met.ad_hits_by_slot.aggregate),E('small',{},['计数自 MosDNS 本次启动，按首个命中来源统计；重启清零。']),kv('补充订阅有效规则',ads.count==null?'未更新':ads.count),kv('最近成功更新',ads.updated?new Date(ads.updated*1000).toLocaleString():'未执行'),
                    ads.last_failure?E('p',{},['上一轮失败原因：'+s.last_failure]):E('span'),
                    ads.error?E('p',{'class':'td22-bad'},[ads.error]):E('span'),
                    div('td22-actions',[act('update','立即更新广告规则',function(){ask('native-update','更新广告订阅','使用已保存的订阅配置，校验并备份旧规则；活动状态会短暂重启原版 MosDNS。');},true),E('span',{},['单源回退请在下方对应订阅操作'])])
                ]),
                card('独立订阅状态',[(s.ad_sources||[]).length?div('td22-grid',s.ad_sources.map(function(src){var last=(ads.sources||[]).filter(function(x){return x.id===src.id;})[0]||{};var slot=Object.keys(s.ad_slot_mapping||{}).filter(function(k){return s.ad_slot_mapping[k]===src.id;})[0];var hits=(met.ad_hits_by_slot||{})[slot];return div('td22-field',[E('strong',{},[src.id==='awa'?'秋风 AWAvenue':src.id==='youtube'?'YouTube 专项':src.id]),E('small',{},[src.url]),kv('状态',src.enabled?'启用':'停用'),kv('规则数量',src.count||0),kv('本次运行命中',hits==null?'暂无统计':hits),kv('最后更新',src.updated?new Date(src.updated*1000).toLocaleString():'未更新'),kv('最近结果',last.last?(last.last.ok?'成功':last.last.error||'失败'):'未执行'),div('td22-actions',[E('button',{'class':'btn cbi-button','type':'button','disabled':busy||!src.enabled||(active&&s.state!=='committed')?'disabled':null,'click':function(){ask('native-update','独立更新','仅更新该订阅，失败保留旧规则。',null,src.id);}},['下载 / 更新']),E('button',{'class':'btn cbi-button','type':'button','disabled':busy||!src.enabled||!src.history||(active&&s.state!=='committed')?'disabled':null,'click':function(){ask('native-ads-rollback','独立回退','仅回退该来源。',null,src.id);}},['回退'])])]);})):E('p',{},['暂无订阅'])]),
                card('旧补丁迁移',[
                    kv('迁移状态',statusName(m.state)),lines(scan.blockers),lines(scan.actions),
                    div('td22-actions',[act('scan','扫描旧补丁',function(){launch('scan',false);},false),act('migrate','确认迁移',function(){ask('apply','清理旧补丁','先备份，仅恢复已核验的旧补丁；可能短暂重启服务。');},true),act('mback','回退旧迁移',function(){ask('rollback','恢复旧迁移','仅在确实需要恢复旧补丁时执行。');},false)])
                ])
            );
            function disable(id,on){if(buttons[id])buttons[id].disabled=!!on;}
            disable('legacy',busy||!s.old_production_active);buttons.legacy.style.display=s.old_production_active?'':'none';
            disable('audit',busy||['applying','rolling_back','trial'].indexOf(s.state)>=0);disable('restorecheck',busy||!active||['applying','rolling_back'].indexOf(s.state)>=0);
            disable('diagnose',busy||['applying','rolling_back'].indexOf(s.state)>=0);
            disable('check',busy||active||s.old_production_active);
            disable('apply',busy||!ready);disable('confirm',busy||s.state!=='trial');disable('stop',busy||!active);
            disable('update',busy||(active&&s.state!=='committed'));disable('adback',busy||(active&&s.state!=='committed'));
            disable('scan',busy||active||s.old_production_active);disable('migrate',busy||active||s.old_production_active||!scan.plan_id||(scan.blockers||[]).length||scan.no_changes);
            disable('mback',busy||active||s.old_production_active||m.state!=='committed');
            disable('save',busy||(active&&s.state!=='committed')||s.old_production_active);
            ['group','cache','persist','domestic_dns','foreign_dns','concurrency','ttl_min','ttl_max','prefer_ipv4','log_level','apple_optimization','run_mode','standalone_foreign','direct_mode'].forEach(function(k){inputs[k].disabled=active;});
            showPage();
        }
        var configuration=card('DNS 独立运行与可选联动',[
            div('td22-grid',[field('运行模式',inputs.run_mode,'独立模式不修改或重启 Nikki；切换前先安全恢复。'),field('授权独立国外 DoH 直连',inputs.standalone_foreign,'仅独立模式有效；默认关闭，开启不能隐藏真实 DNS 出口。'),field('DIRECT 二次解析策略',inputs.direct_mode,'CDN 模式未知 DIRECT 国内解析；隐私模式未知 DIRECT 经真实记录保护路径。强制国外域名始终优先。')]),
            div('td22-grid',[field('国外 DNS 代理组',inputs.group,'只配置 DNS 出口，不修改网站流量代理组。'),field('国内缓存容量',inputs.cache),field('持久缓存',inputs.persist,'使用独立的国内缓存文件，不混用旧 Fake-IP 缓存。')]),
            div('td22-grid',[field('国内 / DIRECT DNS',inputs.domestic_dns,'固定地址连接，验证 TLS。'),field('国外 DNS',inputs.foreign_dns,'联动模式通过 Nikki；独立模式仅在授权后使用直连 DoH。'),field('国内上游并发',inputs.concurrency,'单上游模式实际并发为 1。'),field('国内最小 TTL（秒）',inputs.ttl_min,'0 不限制；提高 TTL 可能影响 CDN 更新。'),field('国内最大 TTL（秒）',inputs.ttl_max,'0 不限制；DDNS、国外及内网不改写。'),field('Apple 优化',inputs.apple_optimization,'独立 TGEEK 开关，Apple 核心域名仅用阿里云 DoH；变更需先安全恢复。'),field('国内优先 IPv4',inputs.prefer_ipv4,'默认关闭。开启可能抑制双栈 AAAA，IPv6 自检结果受影响。'),field('MosDNS 日志级别',inputs.log_level,'信息/调试可能记录域名等信息，非排障不建议开启。')]),
            E('p',{},['引导 DNS：阿里云固定 IP HTTPS（223.5.5.5 / 223.6.6.6），部署前验证 TLS 和标准 DoH，无明文回退。国内缓存默认 16000；IPv6 默认保留。']),
            E('p',{'class':'td22-warn'},['原版 MosDNS 仍使用自定义配置模式，原生预设界面会隐藏部分控件。DNS / 高级参数请在安全恢复后修改、保存、重新预检和部署。'])
        ]);
        var rules=card('特殊网站规则',[
            E('p',{},['每行一个域名，支持 domain:example.com 和 full:www.example.com。广告放行与解析方向分开；黑名单优先；国外解析仅对已同步的代理设备生效。原有 MosDNS 黑白灰名单及启用的原生广告规则继续读取。']),
            div('td22-grid',[field('广告放行白名单',inputs.allow),field('自定义黑名单',inputs.block),field('强制国内 DNS',inputs.domestic),field('指定国外 DNS',inputs.foreign),field('国内 CDN / 全球服务域名（已验证）',inputs.cdn_domains,'每行域名；只添加确认需要国内 CDN 的业务域名，不自动强制整个品牌。')])
        ]);
        var sources=card('广告订阅及更新配置',[
            field('AWAvenue 秋风',inputs.awa,'官方 MosDNS v5 规则；原生 GeoSite 广告规则继续保留。'),
            field('YouTube 专项（实验）',inputs.youtube,'默认关闭，仅精确域名；可能影响正常播放，不能保证过滤视频广告。'),
            field('HTTPS 自定义订阅（最多五个）',inputs.subscriptions,'支持 MosDNS、Hosts、有限 AdGuard / Clash 域名规则；不支持正则和复杂语法。'),
            field('订阅下载方式',inputs.download_mode,'代理下载仅允许两个固定预设源，仍验证 TLS；自定义来源仅固定公网 IP 直连。'),
            field('每日自动更新（04:30 后）',inputs.auto,'仅已确认联合运行时调度。保存订阅变更后点击立即更新，失败保留旧版有效规则。'),
            div('td22-actions',[act('save','保存配置',function(){ask('native-settings','保存配置','规则修改会在已确认联合运行时短暂重启原版 MosDNS；订阅源变更需执行更新。',collect());},true),btn('重新读取已保存配置',fill,false)])
        ]);
        var tabDefs=[['entry','DNS 入口管理'],['split','DNS 智能分流'],['guard','DNS 防泄露'],['monitor','DNS 实时检测'],['audit','恢复与审计']];
        var tabs=div('td22-actions',tabDefs.map(function(t){return btn(t[1],function(){page=t[0];showPage();},false);}));
        
        function showPage(){var map=['entry','entry','guard','monitor','monitor','audit','split','split','audit'];Array.from(dynamic.children).forEach(function(x,i){x.style.display=map[i]===page?'':'none';});[configuration,rules,sources].forEach(function(x){x.style.display=page==='split'?'':'none';});Array.from(tabs.children).forEach(function(x,i){x.classList.toggle('cbi-button-action',tabDefs[i][0]===page);x.setAttribute('aria-pressed',String(tabDefs[i][0]===page));});}
        fill();refresh(data);
        var root=div('td22-wrap',[style,E('h2',{},['TGEEK DNS Engine · V3 开发预览']),tabs,jobbar,dynamic,configuration,rules,sources]);
        poll.add(function(){return readStatus().then(refresh);},5);
        return root;
    }
});

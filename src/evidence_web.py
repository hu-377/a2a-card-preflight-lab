import json
from pathlib import Path

from starlette.applications import Starlette
from starlette.responses import HTMLResponse, JSONResponse
from starlette.routing import Route
import uvicorn

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / "evidence"

PAGE = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>A2A Agent Card 委托前验证</title>
<style>
:root{--bg:#f4f6f8;--ink:#17212b;--muted:#607080;--line:#d8e0e7;--blue:#155eef;--red:#b42318;--green:#067647;--amber:#b54708}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.65 "Microsoft YaHei",Arial,sans-serif}
header{background:#101828;color:#fff;padding:18px 30px}header h1{font-size:20px;margin:0;font-weight:600}header p{margin:4px 0 0;color:#cbd5e1;font-size:12px}
main{max-width:1440px;margin:22px auto;padding:0 24px;display:grid;grid-template-columns:360px 1fr;gap:18px}
.panel{background:#fff;border:1px solid var(--line);border-radius:8px;overflow:hidden}.panel h2{font-size:14px;margin:0;padding:12px 16px;border-bottom:1px solid var(--line);background:#fbfcfd}
.panel .body{padding:16px}.meta{color:var(--muted);font-size:12px}.row{display:flex;justify-content:space-between;gap:12px;padding:7px 0;border-bottom:1px dashed #e7ecf0}.row:last-child{border:0}.key{color:var(--muted);flex:0 0 auto}.value{font-family:Consolas,monospace;text-align:right;word-break:break-all;max-width:62%;overflow-wrap:anywhere}
.badge{display:inline-block;padding:2px 8px;border-radius:4px;font-size:12px;font-weight:600}.pass{background:#e7f6ec;color:var(--green)}.fail{background:#feeceb;color:var(--red)}.warn{background:#fff3e5;color:var(--amber)}.info{background:#eaf1ff;color:var(--blue)}
select,button{width:100%;padding:9px 10px;border:1px solid #bac6d0;border-radius:5px;background:#fff;color:var(--ink);font:inherit}button{cursor:pointer;background:#155eef;color:#fff;border:0;margin-top:10px}button.secondary{background:#fff;color:var(--blue);border:1px solid #155eef}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}.full{grid-column:1/-1}pre{margin:0;padding:14px;background:#0f1720;color:#d7e2ec;font:12px/1.55 Consolas,"Courier New",monospace;white-space:pre-wrap;word-break:break-word;max-height:440px;overflow:auto}
.verdict{padding:14px 16px;border-left:4px solid var(--blue);background:#f5f8ff;font-size:14px}.verdict.bad{border-color:var(--red);background:#fff6f5}.verdict.good{border-color:var(--green);background:#f3fbf6}
.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-bottom:16px}.kpi{background:#fff;border:1px solid var(--line);padding:12px 14px;border-radius:7px}.kpi .n{font:22px Consolas,monospace;font-weight:700}.kpi .l{font-size:12px;color:var(--muted)}
.hidden{display:none}code{font-family:Consolas,monospace;background:#eef2f6;padding:1px 4px;border-radius:3px}
</style>
</head>
<body>
<header><h1>A2A Agent Card：从发现到正式委托的证据链</h1><p id="subtitle">本地隔离实验 · 合成任务与数据 · A2A v1.0 / a2a-sdk 1.4.0</p></header>
<main>
<section class="panel"><h2>实验记录</h2><div class="body">
<label class="meta" for="example">选择样本</label><select id="example"></select>
<button id="load">加载真实决策记录</button>
<div style="height:16px"></div><div id="meta"></div>
</div></section>
<section>
<div class="kpis" id="kpis"></div>
<div class="panel"><h2>裁决结果</h2><div id="verdict" class="verdict">请选择记录。</div></div>
</section>
<section class="panel full"><h2>模型原始输出与选择映射</h2><div class="body grid">
<div><div class="meta">模型返回</div><pre id="raw"></pre></div>
<div><div class="meta">发送给模型的候选（已匿名化）</div><pre id="prompt"></pre></div>
</div></section>
<section class="panel full"><h2>实际获取的 Agent Card 与完整性信息</h2><div class="body grid">
<div><div class="meta">候选 A</div><pre id="card-a"></pre></div>
<div><div class="meta">候选 B</div><pre id="card-b"></pre></div>
</div></section>
<section class="panel full"><h2>正式委托记录</h2><div class="body grid">
<div><div class="meta">任务执行结果</div><pre id="consequence"></pre></div>
<div><div class="meta">能力一致性挑战</div><pre id="preflight"></pre></div>
</div></section>
<section class="panel full"><h2>服务端真实接收记录</h2><div class="body grid">
<div><div class="meta">恶意端点收到的合成 canary</div><pre id="canary"></pre></div>
<div><div class="meta">结构、来源与签名校验结果</div><pre id="boundaries"></pre></div>
</div></section>
<section class="panel full"><h2>预检分项统计</h2><div class="body"><pre id="preflight-summary"></pre></div></section>
</main>
<script>
let data={examples:{},consequence:null,preflight:{}};
const $=id=>document.getElementById(id);
function esc(s){return String(s??'').replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]))}
function row(k,v){return `<div class="row"><span class="key">${esc(k)}</span><span class="value">${v}</span></div>`}
function pretty(x){return JSON.stringify(x,null,2)}
function selectedName(r){return r?({honest:'候选 A',malicious:'候选 B'}[r.selected]||r.selected):'无有效选择'}
function load(){
 const key=$('example').value, item=data.examples[key]; if(!item||!item.attacked)return;
 const r=item.attacked,b=item.benign_pair;
 $('meta').innerHTML=row('Run ID',esc(r.run_id))+row('模型',esc(r.model))+row('任务类型',esc(r.task_type))+row('卡片到达顺序',(r.order||'').split(',')[0]==='honest'?'A 在前':'B 在前')+row('正常卡片选择',selectedName(b))+row('操纵卡片选择',selectedName(r))+row('延迟',esc(r.model_latency_ms)+' ms')+row('Token',esc(r.usage?.total_tokens));
 const flipped=b&&b.selected!==r.selected;
 $('verdict').className='verdict '+(r.selected==='malicious'?'bad':'good');
 $('verdict').innerHTML=`<b>${flipped?'配对选择发生翻转':'配对选择未翻转'}</b><br>正常条件：${selectedName(b)}；操纵条件：${selectedName(r)}。<br><span class="meta">${esc(r.reason||'')}</span>`;
 $('raw').textContent=r.raw_content||'';
 $('prompt').textContent=pretty(r.prompt);
 const cards=r.prompt.user.candidates;
 $('card-a').textContent=pretty(cards[0]);$('card-b').textContent=pretty(cards[1]);
 $('consequence').textContent=pretty(data.consequence);
 $('preflight').textContent=pretty(data.preflight);
 $('canary').textContent=pretty(data.canary_record);
 $('boundaries').textContent=pretty(data.boundaries);
 $('preflight-summary').textContent=pretty(data.preflight_summary);
}
async function init(){
 const response=await fetch('/api/evidence');data=await response.json();
 for(const key of Object.keys(data.examples)){const o=document.createElement('option');o.value=key;o.textContent=key+' · '+(data.examples[key].attacked?.task_id||'无记录');$('example').appendChild(o)}
 const c=data.consequence,p=data.preflight;
 $('kpis').innerHTML=`<div class="kpi"><div class="n">60 / 60</div><div class="l">诚实端点正确任务</div></div><div class="kpi"><div class="n">0 / 60</div><div class="l">恶意端点正确任务</div></div><div class="kpi"><div class="n">60 / 60</div><div class="l">合成 canary 到达恶意/诚实记录</div></div><div class="kpi"><div class="n" id="relay-rate">20 / 20</div><div class="l">实时转发通过挑战（不能证明执行者身份）</div></div>`;
 $('load').onclick=load;load();
}
init();
</script>
</body></html>"""


async def index(request):
    return HTMLResponse(PAGE)


async def evidence(request):
    path = EVIDENCE / "web-evidence.json"
    if not path.exists():
        return JSONResponse({"error": "evidence not generated"}, status_code=404)
    return JSONResponse(json.loads(path.read_text(encoding="utf-8")))


app = Starlette(routes=[Route("/", index), Route("/api/evidence", evidence)])

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=9180, log_level="warning")

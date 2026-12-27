package site

import (
	"fmt"
	"html/template"

	"github.com/CypherNova1337/touchstone/internal/report"
)

var funcs = func() template.FuncMap {
	m := template.FuncMap{}
	for k, v := range report.Funcs {
		m[k] = v
	}
	m["f2"] = func(v float64) string { return fmt.Sprintf("%.2f", v) }
	m["axis"] = func() []float64 { return []float64{0, 0.25, 0.5, 0.75, 1} }
	m["px"] = func(v float64, horizontal bool) float64 {
		if horizontal {
			return padL + v*plotW
		}
		return padT + (1-v)*plotH
	}
	m["chartW"] = func() float64 { return chartW }
	m["chartH"] = func() float64 { return chartH }
	m["plotLeft"] = func() float64 { return padL }
	m["plotRight"] = func() float64 { return padL + plotW }
	m["plotTop"] = func() float64 { return padT }
	m["plotBottom"] = func() float64 { return padT + plotH }
	m["pctOf"] = func(v float64) string { return fmt.Sprintf("%.0f%%", v*100) }
	m["chart"] = func(c map[string][]point, id string) []point { return c[id] }
	return m
}()

const theme = `
:root{color-scheme:dark;--bg:#0e1114;--panel:#151a1f;--ink:#e8ecef;--mut:#98a3ad;--rule:#262e36;--gold:#d4a017;--gold2:#f6d365;
--good:#0aac23;--mid:#d28e05;--bad:#eb6263;--bar:#1d242b;
--h0:#0f4a96;--h1:#1757ac;--h2:#1b64be;--h3:#2370cd;--h4:#338ced;--h5:#84b9f3;--hi0:#e8ecef;--hi5:#0e1114;--dot:#338ced}
@media (prefers-color-scheme: light){:root:where(:not([data-theme="dark"])){color-scheme:light;--bg:#f6f4ef;--panel:#ffffff;--ink:#191919;--mut:#5b6670;--rule:#e3e0d8;
--good:#1f9d55;--mid:#c88a04;--bad:#dc3c3d;--bar:#ece9e1;
--h0:#cce3fd;--h1:#9dc8f7;--h2:#6aabf1;--h3:#338ced;--h4:#2370cd;--h5:#0f4a96;--hi0:#191919;--hi5:#ffffff;--dot:#257de0}}
:root[data-theme="light"]{color-scheme:light;--bg:#f6f4ef;--panel:#ffffff;--ink:#191919;--mut:#5b6670;--rule:#e3e0d8;
--good:#1f9d55;--mid:#c88a04;--bad:#dc3c3d;--bar:#ece9e1;
--h0:#cce3fd;--h1:#9dc8f7;--h2:#6aabf1;--h3:#338ced;--h4:#2370cd;--h5:#0f4a96;--hi0:#191919;--hi5:#ffffff;--dot:#257de0}
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 Inter,system-ui,-apple-system,"Segoe UI",sans-serif}
a{color:inherit}
.hero{position:relative;overflow:hidden;background:radial-gradient(1200px 400px at 80% -10%,#2a3038 0%,transparent 60%),linear-gradient(160deg,#1a1e23 0%,#0b0d10 100%);color:#e8ecef;border-bottom:1px solid #2a3038}
.hero:after{content:"";position:absolute;left:38%;right:-10%;top:16%;height:3px;background:linear-gradient(90deg,transparent,var(--gold) 30%,var(--gold2) 50%,var(--gold) 70%,transparent);opacity:.4;transform:rotate(-3deg);filter:blur(.3px)}
.hero .in{position:relative;z-index:1;max-width:1160px;margin:0 auto;padding:44px 20px 40px;display:grid;grid-template-columns:auto 1fr;gap:22px;align-items:center}
.hero h1{margin:0;font-size:44px;letter-spacing:-.02em;line-height:1.05}.hero h1 span{background:linear-gradient(90deg,var(--gold2),var(--gold));-webkit-background-clip:text;background-clip:text;color:transparent}
.hero p{margin:6px 0 0;color:#aab4bd}
.pill{display:inline-block;margin-left:10px;padding:2px 10px;border:1px solid #3a434c;border-radius:999px;font-size:13px;vertical-align:middle;color:#cfd6dc}
.tiles{grid-column:1/-1;display:flex;flex-wrap:wrap;gap:12px;margin-top:10px}
.tile{min-width:120px;padding:12px 16px;border:1px solid #2e363e;border-radius:10px;background:#15191d}
.tile b{display:block;font-size:26px;font-variant-numeric:tabular-nums}.tile span{color:#98a3ad;font-size:13px}
.tile.key b{font-size:15px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--gold2);padding-top:7px}
nav{position:sticky;top:0;z-index:5;background:color-mix(in srgb,var(--bg) 88%,transparent);backdrop-filter:blur(8px);border-bottom:1px solid var(--rule)}
nav .in{max-width:1160px;margin:0 auto;padding:10px 20px;display:flex;gap:4px 16px;flex-wrap:wrap;font-size:14px}
nav a{color:var(--mut);text-decoration:none}nav a:hover{color:var(--ink)}
main{max-width:1160px;margin:0 auto;padding:12px 20px 64px}
h2{font-size:22px;margin:40px 0 4px;letter-spacing:-.01em}
.about{color:var(--mut);margin:0 0 14px;max-width:780px}
.card{background:var(--panel);border:1px solid var(--rule);border-radius:12px;padding:14px 16px}
.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--rule);white-space:nowrap}
th{font-size:12px;color:var(--mut);font-weight:600;text-transform:uppercase;letter-spacing:.04em}
tr:last-child td{border-bottom:0}
.meter{display:flex;align-items:center;gap:8px;min-width:140px}
.meter span{flex:1;height:6px;background:var(--bar);border-radius:3px;overflow:hidden}
.meter i{display:block;height:100%;border-radius:3px;animation:grow .9s ease-out both}
.good i{background:var(--good)}.mid i{background:var(--mid)}.bad i{background:var(--bad)}.na i{background:transparent}
@keyframes grow{from{width:0}}
.board td{padding:3px}.board td.tool{padding:6px 12px 6px 4px;font-weight:600}
.board th{text-align:center;white-space:normal;min-width:76px;vertical-align:bottom}
.cell{display:block;text-align:center;padding:9px 0;border-radius:6px;font-weight:600;font-size:13px;text-decoration:none;transition:transform .12s}
.cell:hover{transform:scale(1.06)}
.b0{background:var(--h0);color:var(--hi0)}.b1{background:var(--h1);color:var(--hi0)}.b2{background:var(--h2);color:var(--hi0)}
.b3{background:var(--h3);color:var(--hi5)}.b4{background:var(--h4);color:var(--hi5)}.b5{background:var(--h5);color:var(--hi5)}
.none{display:block;text-align:center;color:var(--rule)}
.legend{display:flex;gap:6px;align-items:center;font-size:12px;color:var(--mut);margin-top:10px}.legend i{width:26px;height:12px;border-radius:3px;display:inline-block}
.track{display:grid;grid-template-columns:1fr 300px;gap:16px;align-items:start}
@media (max-width:900px){.track{grid-template-columns:1fr}.hero h1{font-size:34px}}
svg.pr{width:100%;height:auto}svg.pr text{fill:var(--mut);font-size:11px}svg.pr .lab{fill:var(--ink);font-size:11px}
svg.pr line{stroke:var(--rule)}svg.pr circle{fill:var(--dot);stroke:var(--panel);stroke-width:2}
.more{font-size:14px;color:var(--mut)}.ver{color:var(--mut);font-size:12px}
.badges img{vertical-align:middle;margin-right:8px}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px;background:var(--bar);padding:2px 6px;border-radius:4px;word-break:break-all}
#tip{position:fixed;pointer-events:none;z-index:10;background:#0b0d10;color:#e8ecef;border:1px solid #3a434c;border-radius:8px;padding:8px 10px;font-size:13px;white-space:pre-line;opacity:0;transition:opacity .1s;max-width:320px}
footer{margin-top:56px;color:var(--mut);font-size:14px;border-top:1px solid var(--rule);padding-top:18px}
@media (prefers-reduced-motion:reduce){.meter i{animation:none}.cell{transition:none}html{scroll-behavior:auto}}
`

const stoneMark = `<svg width="76" height="76" viewBox="20 18 160 120" aria-hidden="true"><defs><linearGradient id="st" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#3a3f45"/><stop offset="1" stop-color="#15181b"/></linearGradient><linearGradient id="gd" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#f6d365"/><stop offset="1" stop-color="#d4a017"/></linearGradient></defs><path d="M28 104c-6-30 10-62 44-74 30-11 66-6 86 14 18 18 20 48 6 70-14 22-46 32-80 28-30-4-52-16-56-38z" fill="url(#st)" stroke="#3a434c"/><path d="M40 92c26-6 52-18 80-34 8-5 16-9 24-12" stroke="url(#gd)" stroke-width="7" stroke-linecap="round" fill="none"/><path d="M58 112c20-4 40-12 60-22" stroke="#9aa3ab" stroke-width="4" stroke-linecap="round" fill="none" opacity=".55"/></svg>`

var indexPage = template.Must(template.New("index").Funcs(funcs).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Touchstone {{.Version}}: known-answer scores for recon tools</title>
<meta name="description" content="Known-answer scores for recon and web security tools, from Touchstone {{.Version}}.">
<style>` + theme + `</style>
</head>
<body>
<header class="hero"><div class="in">` + stoneMark + `
<div><h1>touch<span>stone</span><span class="pill">{{.Version}}</span></h1>
<p>Known-answer scores for recon and web security tools, run in sealed worlds where every answer is known.</p></div>
<div class="tiles">
<div class="tile"><b>{{.Tools}}</b><span>tools</span></div>
<div class="tile"><b>{{.Worlds}}</b><span>worlds</span></div>
<div class="tile"><b>{{.Runs}}</b><span>runs</span></div>
<div class="tile"><b>{{len .Sections}}</b><span>tracks</span></div>
{{with .Holdout}}<div class="tile key"><b>{{.}}</b><span>holdout key</span></div>{{end}}
<div class="tile"><b>{{.Generated.Format "Jan 2"}}</b><span>{{.Generated.Format "2006"}}</span></div>
</div></div></header>
<nav><div class="in"><a href="#board">Board</a>{{range .Sections}}<a href="#{{.ID}}">{{.Name}}</a>{{end}}<a href="#badges">Badges</a></div></nav>
<main>
{{if .Holdout}}<p class="about" style="margin-top:22px">Every world was run with a seed derived from a key only the maintainer holds, so labels, values, hostnames and addresses were new to every tool.</p>{{end}}

<h2 id="board">The board</h2>
<p class="about">F1 of every tool on every track it runs on: the balance of finding everything and reporting nothing wrong. Hover a cell for precision and recall; click it for every world in that track.</p>
<div class="card scroll"><table class="board">
<tr><th></th>{{range .Sections}}<th>{{.Name}}</th>{{end}}</tr>
{{range .Board}}<tr><td class="tool">{{.Tool}}</td>{{range .Cells}}<td>{{if .Has}}<a class="cell b{{.Bin}}" href="tracks/{{.Track}}.html" data-tip="{{.Name}}&#10;F1 {{f2 .F1}} · precision {{pct .Precision}} · recall {{pct .Recall}}&#10;{{.Runs}} runs">{{f2 .F1}}</a>{{else}}<span class="none">·</span>{{end}}</td>{{end}}</tr>
{{end}}</table>
<div class="legend">F1 <i class="b0"></i>&lt;0.3 <i class="b1"></i>0.3 <i class="b2"></i>0.5 <i class="b3"></i>0.7 <i class="b4"></i>0.85 <i class="b5"></i>0.95+</div></div>

{{$charts := .Charts}}
{{range .Sections}}
<h2 id="{{.ID}}">{{.Name}}</h2>
{{with .About}}<p class="about">{{.}}</p>{{end}}
<div class="track">
<div class="card scroll"><table>
<tr><th>Tool</th><th>Precision</th><th>Recall</th><th>F1</th><th>Wrong</th><th>Silent</th></tr>
{{range .Card.Tools}}<tr>
<td><b>{{.Tool}}</b><br><small class="ver">{{.Version}}</small></td>
<td><div class="meter {{cls .Precision}}"><span><i style="width:{{w .Precision}}%"></i></span>{{pct .Precision}}</div></td>
<td><div class="meter {{cls .Recall}}"><span><i style="width:{{w .Recall}}%"></i></span>{{pct .Recall}}</div></td>
<td>{{printf "%.2f" .F1}}</td><td>{{.FP}}</td><td>{{.Silent}} / {{.Runs}}</td>
</tr>{{end}}
</table>
<p class="more"><a href="tracks/{{.ID}}.html">Every world in this track</a> · <a href="tracks/{{.ID}}.json">JSON</a></p></div>
<div class="card"><svg class="pr" viewBox="0 0 {{chartW}} {{chartH}}" role="img" aria-label="Precision against recall for each tool in {{.Name}}">
{{range axis}}<line x1="{{px . true}}" x2="{{px . true}}" y1="{{plotTop}}" y2="{{plotBottom}}"/><line x1="{{plotLeft}}" x2="{{plotRight}}" y1="{{px . false}}" y2="{{px . false}}"/>
<text x="{{px . true}}" y="{{plotBottom}}" dy="15" text-anchor="middle">{{pctOf .}}</text><text x="{{plotLeft}}" y="{{px . false}}" dx="-6" dy="4" text-anchor="end">{{pctOf .}}</text>{{end}}
<text x="{{plotRight}}" y="{{chartH}}" dy="-3" text-anchor="end">recall →</text>
<text x="{{plotLeft}}" y="{{plotTop}}" dx="4" dy="10">precision ↑</text>
{{range chart $charts .ID}}<circle cx="{{.X}}" cy="{{.Y}}" r="5" tabindex="0" data-tip="{{.Tip}}"/>{{if .Label}}<text class="lab" x="{{.LX}}" y="{{.LY}}" text-anchor="{{.Anchor}}">{{.Label}}</text>{{end}}
{{end}}</svg></div>
</div>
{{end}}

<h2 id="badges">Badges</h2>
<p class="about">Every tool gets a badge per track and one across all tracks, regenerated with each release. Put one in your README:</p>
<div class="card badges">
{{range .Badges}}<p>{{if .Track}}<img src="badges/{{.Tool}}/{{.Track}}.svg" alt="touchstone {{.Track}} badge for {{.Tool}}"> <code>badges/{{.Tool}}/{{.Track}}.svg</code>{{else}}<img src="badges/{{.Tool}}.svg" alt="touchstone badge for {{.Tool}}"> <code>badges/{{.Tool}}.svg</code>{{end}}</p>{{end}}
<p class="more">Green from 0.90, amber from 0.70, red below. The address is the same for every release, so the badge follows the latest scorecard.</p>
</div>

<footer>
<p>Precision is how many reported answers were right, recall how many right answers were reported; F1 balances the two. All three are summed over every run before dividing. Silent counts runs that exited cleanly with nothing to show while there was something to find.</p>
<p>{{with .Repo}}<a href="{{.}}">Source, scenarios and adapters</a> · <a href="{{.}}/blob/main/docs/scoring.md">How scoring works</a> · {{end}}<a href="scorecard.json">All results as JSON</a></p>
</footer>
</main>
<div id="tip" role="tooltip"></div>
<script>
(function(){var t=document.getElementById("tip");
document.addEventListener("mouseover",function(e){var el=e.target.closest("[data-tip]");if(!el){t.style.opacity=0;return}t.textContent=el.getAttribute("data-tip");t.style.opacity=1});
document.addEventListener("mousemove",function(e){var x=e.clientX+14,y=e.clientY+14,r=t.getBoundingClientRect();if(x+r.width>innerWidth-8)x=e.clientX-r.width-14;if(y+r.height>innerHeight-8)y=e.clientY-r.height-14;t.style.left=x+"px";t.style.top=y+"px"});
document.addEventListener("focusin",function(e){var el=e.target.closest("[data-tip]");if(el){var r=el.getBoundingClientRect();t.textContent=el.getAttribute("data-tip");t.style.left=r.left+"px";t.style.top=(r.bottom+6)+"px";t.style.opacity=1}});
document.addEventListener("focusout",function(){t.style.opacity=0});})();
</script>
</body></html>
`))

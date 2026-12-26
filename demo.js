/* Demo only. The console asks a local engine for its data. A web page has no engine behind it, so the same requests are
   answered here from what the real engine wrote when the demo was built (build_demo.py). What a person can start on a page
   is played: the stages and words are the tool's own, the results are what the tool made from made-up evidence.
   Nothing is contacted, nothing is asked for that belongs in no web page, and nothing leaves this tab. */
(()=>{
  const real=window.fetch.bind(window), D=window.DEMO, C=D.collector, files={};
  const data=name=>files[name]||(files[name]=real("data/"+name+".json").then(r=>{ if(!r.ok) throw new Error("not here"); return r.json(); }).catch(e=>{ delete files[name]; throw e; }));
  const answer=(d,status)=>new Response(JSON.stringify(d),{status:status||200,headers:{"Content-Type":"application/json"}});
  const no=text=>{ throw Object.assign(new Error(text),{status:409}); };
  const now=()=>new Date().toISOString().slice(0,19)+"Z", ME="Demo analyst";
  const FOLDERS="There is no folder behind a web page. On your own computer, the tool lists your folders and drives here.";

  // ---- what takes longer than a click ----
  const jobs=[]; let changed=0;
  function work(title,result,seconds){
    const busy=jobs.find(j=>job(j).state==="running"); if(busy) no(`${busy.title} is still running. One at a time.`);
    const j={id:"work-"+(jobs.length+1),title,result,began:Date.now(),took:seconds||1.2,at:now(),stopped:0}; jobs.unshift(j); return job(j);
  }
  function job(j){
    const s=(Date.now()-j.began)/1000, state=j.stopped?"stopped":s<j.took?"running":"done";
    if(state==="done"&&!j.told){ j.told=1; if(j.then) j.then(); }
    return {id:j.id,title:j.title,state,step:state==="running"?"Played from the demo's files":"",detail:j.stopped?"Stopped. Nothing was changed.":"",result:state==="done"?j.result:{},by:ME,at:j.at,stopping:false,seconds:Math.floor(j.stopped?(j.stopped-j.began)/1000:Math.min(s,j.took))};
  }

  // ---- the Collect button ----
  let runs=[]; try{ runs=JSON.parse(sessionStorage.getItem("afa-demo-runs")||"[]"); }catch(e){}
  const keep=()=>{ try{ sessionStorage.setItem("afa-demo-runs",JSON.stringify(runs)); }catch(e){} };
  const OPEN=["starting","account","running"], full=h=>h+"."+C.domain;
  function run(r){
    const t=(Date.now()-r.began)/1000, live=2+(r.ask?2.5:0), end=live+r.length, cut=r.stop?(r.stop-r.began)/1000:0, over=cut?cut+2:end, s=Math.min(t,over);
    const lines=[[live,`AFA triage collector v${C.version}  profile=${r.profile}  case=${C.case_id}  window=${r.days}d  max per event ID=${r.events}  ${r.raw?"raw logs on":"raw logs off"}`],
      ...r.hosts.map((h,i)=>[live+1.5+i/4,`  ${full(h)}: clock offset vs this workstation ${C.clock[h][0]}s (+/- ${C.clock[h][1]}s)`]),
      [live+2.5,`collecting from ${r.hosts.length} host(s), up to 16 at a time ...`],
      ...(cut?r.hosts.map(h=>[cut+1.5,`WARNING:   ${full(h)}: given up, it was stopped by the operator`]):r.hosts.flatMap((h,i)=>[[end-3+i/2,`collected ${full(h)}`],[end-2.8+i/2,`  package: C:\\Cases\\collections\\${r.id}\\${C.case_id}_${full(h)}_20260502-140500`]]))];
    const state=t<2?"starting":t<live?"account":t<over?"running":cut?"failed":"done", why=h=>`${full(h)}: given up, it was stopped by the operator`;
    return {id:r.id,image:[],hosts:r.hosts.map(h=>({host:h,computer:full(h),case_id:C.case_id,state:state==="done"?"done":state==="failed"?"failed":state,detail:state==="failed"?why(h):"",left:[]})),stopping:!!cut&&OPEN.includes(state),can_stop:true,
      host:r.hosts[0],computer:full(r.hosts[0]),local:false,state,detail:state==="failed"?r.hosts.map(why).join("; "):"",seconds:Math.floor(s),lines:lines.filter(l=>s>=l[0]).map(l=>l[1]).slice(-6),folder:"C:\\Cases\\collections\\"+r.id,
      started_at:new Date(r.began).toISOString(),memory_seconds:{map:120,none:0}[r.check]===undefined?420:{map:120,none:0}[r.check],case_id:C.case_id};
  }
  async function collect(at,q,post){
    if(at.length===1&&post){
      const busy=runs.find(r=>OPEN.includes(run(r).state)); if(busy) no(`A collection from ${busy.hosts[0]} is still running. One at a time.`);
      const o=post.options||{}, r={id:"console-demo-"+(runs.length+1),hosts:[post.host,...(post.others||[])],check:post.check,ask:post.ask_account!==false,began:Date.now(),length:{none:6,map:8,read:13,read_not_lsass:12}[post.check],
        days:o.days||7,events:o.max_events||2000,profile:o.profile||"quick",raw:!o.no_raw_logs};
      runs.push(r); keep(); return run(r);
    }
    if(at.length===1){
      const host=new URLSearchParams(q).get("host"), busy=runs.find(r=>OPEN.includes(run(r).state));
      return {token:"demo",why_not:"",target:full(host),here:false,limits:C.limits,running:busy?run(busy):null,
        finished:runs.filter(r=>r.hosts.includes(host)&&run(r).state==="done").reverse().map(r=>({id:r.id,started_at:new Date(r.began).toISOString(),folder:"C:\\Cases\\collections\\"+r.id}))};
    }
    const r=runs.find(x=>x.id===at[1]); if(!r) throw Object.assign(new Error("That run is not in this tab any more. Press the button again."),{status:404});
    if(at[2]==="stop"){ if(OPEN.includes(run(r).state)&&!r.stop){ r.stop=Date.now(); keep(); } return run(r); }
    if(at.length===2) return run(r);
    const d=await data(`run-${at[3]}-${r.check}`); return {...d,run:{...d.run,id:r.id}};
  }

  // ---- reviews: the rules of afa/casebook.py, kept in this tab ----
  async function review(b){
    const s=await data("findings"), g=s.register, f=g.items.find(x=>x.id===b.finding); if(!f) no("no such finding: "+b.finding);
    const why=(b.reason||"").trim().replace(/\s+/g," ");
    if((b.decision!=="confirmed"||f.level==="lead")&&!why) no("say why (--reason): it stands in the report beside the finding");
    f.review={decision:b.decision,by:ME,at:now(),reason:why}; f.status=`${D.decisions[b.decision]} by ${ME}`; f.set_aside=b.decision==="dismissed"; g.signed={}; changed++;
    const live=g.items.filter(x=>!x.set_aside);
    Object.assign(g,{findings:live.filter(x=>x.level==="finding").length,leads:live.filter(x=>x.level==="lead").length,set_aside:g.items.length-live.length,to_review:g.items.filter(x=>!x.review.decision||x.stale||x.review.decision==="open").length});
    return f.review;
  }
  async function sign(b){
    const g=(await data("findings")).register; if(b.understood!==true) no("Read what a sign-off means, and say that you did.");
    if(g.to_review) no(`${g.to_review} finding(s) or lead(s) still wait for a review.`);
    g.signed={by:ME,at:now(),reason:(b.note||"").trim()}; changed++; return g.signed;
  }
  async function ask(b){                                   // a request to the customer: the rules of afa/engagement.py
    const s=await data("requests"), text=k=>String(b[k]||"").trim(); let r=s.items.find(x=>x.id===text("id"));
    if(text("id")){
      if(!r) no("no such request: "+text("id"));
      if(text("action")==="unavailable"&&!text("note")) no("say why it cannot be had: the report names it as a gap");
      r.state=text("action"); if(r.state==="asked") Object.assign(r,{asked_of:text("to"),asked_at:now(),due:text("due")});
    }else{
      if(!text("what")) no("say what is asked for");
      r={id:"R-"+String(s.items.length+1).padStart(2,"0"),what:text("what"),why:text("why"),runbook:text("runbook"),key:"",state:"open",asked_of:"",asked_at:"",due:"",files:[],history:[],overdue:false}; s.items.push(r);
    }
    r.history.push({at:now(),action:r.state,by:ME,to:text("to"),due:text("due"),note:text("note")});
    r.overdue=r.state==="asked"&&!!r.due&&r.due<now().slice(0,10); r.state_text=D.states[r.state]+(r.overdue?", overdue":""); changed++;
    Object.assign(s,{count:s.items.length,waiting:s.items.filter(x=>["open","asked","part"].includes(x.state)).length,overdue:s.items.filter(x=>x.overdue).length});
    return r;
  }

  // ---- results as files: made by the tool when the demo was built ----
  const written=[];
  const there=(m,name)=>written.some(f=>f.name===name)||m.list.files.some(f=>f.name===name);
  async function write(b){
    const m=await data("results"), key=b.id==="page"?"page|"+b.page:b.id.startsWith("host-")?b.id+"|"+b.host:b.id, r=m.of[key];
    if(!r) no("The demo has no such file.");
    if((b.indicators||"").trim()) no("The demo's files were made with what the analysis found. Your own indicators need the tool.");
    const old=r.files.map(f=>f.name).filter(n=>there(m,n)); if(old.length&&!b.replace) return work(D.titles[b.id]||"Writing",{exists:old},.4);
    const said=[...r.said]; if((b.zone||"").trim()) said.push("In this demo the times stay in UTC."); if(changed) said.push("This file was made before you changed anything here, so your changes are not in it.");
    const s=work(D.titles[b.id]||"Writing",{...r,said},1.4); jobs[0].then=()=>r.files.forEach(f=>{ const i=written.findIndex(w=>w.name===f.name); if(i>=0) written.splice(i,1); written.unshift({name:f.name,from:"",size:m.files[f.name],at:Date.now()/1000}); });
    return s;
  }
  // the tool shows a written file through its engine. Here it lies beside the page.
  const link=a=>{ const n=new URLSearchParams(a.getAttribute("href").split("?")[1]).get("name"); a.setAttribute("href","files/"+n.split("/").map(encodeURIComponent).join("/")); if(/\.docx$/.test(n)) a.setAttribute("download",n.split("/").pop()); };
  new MutationObserver(()=>document.querySelectorAll('a[href^="/api/results/file"]').forEach(link)).observe(document.documentElement,{childList:true,subtree:true});

  // ---- Investigate, and Hunt the enterprise: the steps that the tool's own loop went through over the made-up servers, played (make_investigation.py) ----
  let autos=[]; try{ autos=JSON.parse(sessionStorage.getItem("afa-demo-autos")||"[]"); }catch(e){}
  const keepAutos=()=>{ try{ sessionStorage.setItem("afa-demo-autos",JSON.stringify(autos)); }catch(e){} };
  async function auto(r){
    const all=(await data("investigate"))[r.kind].filter((s,i,l)=>!i||s.state!=="starting"), gone=(Date.now()-r.began)/1000, steps=[{...all[0],state:"starting",sec:1.5},...(r.ask?[{...all[0],state:"account",sec:3}]:[]),...all.slice(1,-1).filter(s=>r.kind==="servers"?s.state==="running":s.now.step!=="scope"&&s.now.step!=="done").map(s=>({...s,sec:s.now.step!=="servers"||s.servers.rows.length<7?3:.8})),{...all[all.length-1],sec:0}];
    const at=t=>{ let x=0; for(const s of steps){ if(!s.sec||t<x+s.sec) return s; x+=s.sec; } return steps[steps.length-1]; };
    const cut=r.stop?(r.stop-r.began)/1000:0, over=cut&&gone>cut+2, s={...at(cut||gone)}, end=steps.reduce((a,x)=>a+x.sec,0); delete s.sec;
    if(over&&s.servers) s.servers={...s.servers,rows:s.servers.rows.map(x=>["waiting","running"].includes(x.state)?{...x,state:"left",why:"the run was stopped before it"}:x)};
    if(over) Object.assign(s,{state:"done",stopped:"the operator stopped it",detail:"the operator stopped it",now:{...s.now,step:"done",hosts:[]}});
    const done=s.state==="done";
    return {...s,id:r.id,seconds:Math.floor(over?cut+2:Math.min(gone,end)),started_at:new Date(r.began).toISOString(),stopping:!!r.stop&&!done,can_open:done&&!over&&r.kind!=="hunt",can_open_hunt:done&&!over&&r.kind==="hunt"};
  }
  async function autoPress(at,b){
    if(at.length===1){
      if(b.kind==="collect"&&b.first==="host"&&!(b.host||"").trim()) no("Name at least one machine.");
      if(b.kind==="servers"&&!["linux","macos","esxi","vcenter"].some(k=>(b[k]||"").trim())) no("Name at least one Linux server, Mac, ESXi host or vCenter Server.");
      if(b.kind!=="servers"&&!(b.domain||"").trim()&&!(b.scope||"").trim()&&!(b.kind==="collect"&&b.first==="host"&&b.list_is_scope)) no("Say which machines are in scope: the domain, or names, addresses, networks or OUs. Nothing outside it is ever contacted.");
      if(!(b.by||"").trim()) no("Say who you are: the name stands in the packages, in the evidence register and in the report.");
      for(const r of autos) if((await auto(r)).state!=="done") no("One is still running. One at a time.");
      const r={id:`${b.kind}-demo-${autos.length+1}`,kind:b.kind,ask:b.kind!=="servers"&&b.ask_account!==false,began:Date.now()}; autos.push(r); keepAutos(); return auto(r);
    }
    const r=autos.find(x=>x.id===at[1]); if(!r) no("That run is not in this tab any more.");
    if(at[2]==="stop"){ if(!r.stop){ r.stop=Date.now(); keepAutos(); } return auto(r); }
    if(!b.hunt) return work("Putting the case together",{kind:"engagement",case_id:C.case_id,added:0},2.5);
    try{ sessionStorage.setItem("afa-demo-eight","1"); }catch(e){} return work("Opening the light packages",{kind:"case",case_id:"HUNT-2026-007",added:0},1.5);
  }

  // ---- the Hunt page: three servers are too few to compare, so the tool's own sample of eight can be shown there ----
  let eight=false, fromEight=false; try{ eight=sessionStorage.getItem("afa-demo-eight")==="1"; }catch(e){}
  window.demoEight=on=>{ eight=on; try{ sessionStorage.setItem("afa-demo-eight",on?"1":""); }catch(e){} show("c_hunt"); };
  const hunting=()=>eight?`<b>Practice set.</b> Eight made-up Windows servers, eight Linux servers and six Macs, HUNT-2026-007, each compared with its own kind by the real tool. They are no part of the case in this demo. <a href="#c_hunt" onclick="event.preventDefault();demoEight(false)">Back to the case's own machines</a>`
    :`The machines of this case are too few to compare. The tool also ships with 22 made-up machines to practice on: Windows servers, Linux servers and Macs. <span class="acts"><button class="btn" onclick="demoEight(true)">Show a hunt over 22 machines</button></span>`;

  const FIXED={"scope":"The plan and the reports of this demo were worked out from these answers when it was built, so they stay as they are. In the tool, a changed answer changes the plan.",
    "known-good":"The block list of this demo was worked out when it was built, so this list stays empty. In the tool, a change is used at once.",
    "targets":"The demo has the list that the tool worked out from the case. Looking for your own indicators needs the tool.",
    "folder":FOLDERS,"kits":FOLDERS,"kits/list":FOLDERS,"kits/take":FOLDERS,"new":FOLDERS,"engage":FOLDERS,"evidence":FOLDERS,"evidence/look":FOLDERS,"evidence/record":FOLDERS,"answerer":"No model runs behind a web page. The fixed rules answer here."};
  async function press(name,b){
    if(name==="review") return review(b);
    if(name==="sign-off") return sign(b);
    if(name==="requests") return ask(b);
    if(name==="results") return write(b);
    if(name==="person") return {name:ME};
    if(name==="forget") return {recent:[]};
    if(name==="verify"){ if(b.image) no(FOLDERS); return work("Hashing every package again",(await data("work")).verify,1.5); }
    if(name==="register/check") return work("Checking the evidence register",(await data("work")).register,1.5);
    if(name==="sweep"){ const saved=(await data("hunt8")).sweeps[(b.indicators||"").trim()];
      if(saved&&!b.from_analysis){ fromEight=true; return work("Sweeping every host",saved,1.5); }
      fromEight=false; const said=document.querySelector("#demo-above"); if(said) said.remove();
      if((b.indicators||"").trim()||b.from_analysis===false) no("The demo searches for what the analysis found. Leave the list empty and the box ticked. Your own indicators need the tool, because the search runs over the evidence itself.");
      return work("Sweeping every host",(await data("work")).sweep,2); }
    if(name==="open"){ if(b.path!==D.sample) no("This demo holds one made-up case. On your own computer, the tool opens any folder, .zip or engagement from here."); return work("Opening the sample case",{kind:"case",case_id:C.case_id},1.2); }
    if(FIXED[name]) no(FIXED[name]);
    no("The demo cannot do this. The tool can.");
  }
  async function look(name,q){
    const p=new URLSearchParams(q);
    if(name==="console") return {token:"demo",allowed:true,mode:"case",places:D.places,recent:[],sample:D.sample};
    if(name==="investigate"){ const s=(await data("investigate")).page, live=[]; for(const r of [...autos].reverse()) live.push(await auto(r)); return {...s,token:"demo",runs:live,person:ME}; }
    if(name.startsWith("investigate/")){ const r=autos.find(x=>x.id===decodeURIComponent(name.slice(12))); if(!r) throw new Error("unknown run"); return auto(r); }
    if(name==="hunt") return (eight?(await data("hunt8")).hunts:await data("hunt"))[p.get("host")||""];
    if(name==="stack") return (await data("stack"))[`${p.get("host")||""}|${p.get("kind")||""}`];
    if(name==="pages") return data("pages");
    if(name.startsWith("pages/")) return (await data("pages")).text[name.slice(6)];
    if(name==="results"){ const m=await data("results"); return {...m.list,files:[...written,...m.list.files.filter(f=>!written.some(w=>w.name===f.name))]}; }
    if(name==="engagement"){ const s=await data("engagement"), r=await data("requests"); return {...s,waiting:r.waiting,overdue:r.overdue,requests:r.count}; }
    if(name==="runs") return {work:jobs.map(j=>{ const {result,...x}=job(j); return x; }),collections:[...runs].reverse().map(run),earlier:[],folder:"C:\\Cases\\collections",allowed:true};
    if(name.startsWith("host/")) return data("host-"+decodeURIComponent(name.slice(5)));
    return data(name);
  }

  window.fetch=async(u,o)=>{
    const p=typeof u==="string"?u:u.url; if(!p.startsWith("/api/")) return real(u,o);
    const [name,q]=p.slice(5).split("?"), post=o&&o.method==="POST"?JSON.parse(o.body||"{}"):null, at=name.split("/").map(decodeURIComponent);
    try{
      if(name==="ask"){ const saved=await data("ask"); return answer({by:"the fixed rules",...askEngine(post.question||"",post.host||"",saved)}); }
      if(at[0]==="investigate"&&post) return answer(await autoPress(at,post));
      if(at[0]==="collect") return answer(await collect(at,q,post));
      if(at[0]==="work"){ const j=jobs.find(x=>x.id===at[1]); if(!j) return answer({detail:"unknown work"},404); if(at[2]==="stop"&&job(j).state==="running") j.stopped=Date.now(); return answer(job(j)); }
      return answer(post?await press(name,post):await look(name,q));
    }catch(e){ return answer({detail:e.message},e.status||404); }
  };
  window.demoGo=(e,v)=>{ e.preventDefault(); if(typeof CAMP!=="undefined"&&CAMP) campaignHome(v); };
  window.demoHost=(e,h,v)=>{ e.preventDefault(); if(typeof CAMP!=="undefined"&&CAMP) openHost(h,v); };

  /* Say on the page itself what is simulated. Called after the console's own script. */
  window.demoWords=()=>{
    const note=(t,id)=>`<p class="demo-note"${id?` id="${id}"`:""}>${t}</p>`;
    const says={starting:"<b>Simulated.</b> The real console now opens the collector in a window of its own.",
      account:"<b>Simulated.</b> Here Windows opens its own sign-in window and asks for an administrator of these hosts. The console never sees the password. This demo asks for nothing.",
      running:"<b>Simulated.</b> This is the real collector's output, played faster than it runs. A real run took about three minutes on our test machine. Nothing is contacted."};
    const above={s_inv:"<b>Simulated.</b> A web page contacts no machine. Press <b>Start the investigation</b>, and the demo plays what the tool's own loop did with a Linux server, a Mac, an ESXi host and three Windows servers, all made up, beginning with WEB-01. Its lists, reasons and numbers are the loop's own. What you type here changes nothing.",
      s_coll:"<b>Simulated.</b> A web page contacts no machine. Press <b>Collect them</b>, and the demo plays what the tool's own loop did when it was asked for DB-02, DC-01, a server that does not answer and one outside the scope. What you type here changes nothing.",
      s_srv:"<b>Simulated.</b> A web page contacts no server. Press <b>Collect them</b>, and the demo plays what the tool did when it was asked for the made-up Linux server APP-01, one that does not answer, the Mac MAC-01, the ESXi host ESX-01 and the vCenter Server VC-01. Its lists and reasons are the tool's own. What you type here changes nothing. The tool has collected from real Linux systems and from GitHub's Macs. It has not met a real ESXi host or vCenter Server yet.",
      s_wide:"<b>Simulated.</b> A web page contacts no machine. Press <b>Start the hunt</b>, and the demo plays what the tool's own loop did with eight made-up Windows servers, eight Linux servers and six Macs. They are no part of the case in this demo. What you type here changes nothing.",
      s_start:"This demo holds one made-up case. What you see here is how the tool opens a case on your own computer.",
      e_home:"An engagement is the job you do for one customer, from the first call to the signed report. This section keeps the paperwork of that job. The Case section below it holds the technical findings.",
      s_add:"The register, its hashes and its check are real, for made-up files. Adding more needs the tool, because a web page has no folders.",
      e_usb:"How a Windows computer, a Mac or a Linux server is collected that cannot be reached over the network. Writing a drive needs the tool, because a web page has no drives.",
      s_results:"Every file below was written by the real tool from the made-up case. Press <b>Write it</b>, then open the file.",
      e_scope:"The answers are made up. The first plan rests on them.",
      e_requests:"A made-up customer. You can change the requests: it stays in this browser tab.",
      c_findings:"You can review findings here: it stays in this browser tab. The advice and the block list keep to the reviews that the demo came with.",
      c_checks:"Twelve made-up machines, read by the real tool."};
    const view=window.autoView;
    says.ssh="<b>Simulated.</b> On your own computer a window opens here, in which ssh and sudo ask for their passwords. AFA never sees them. This demo asks for nothing.";
    window.autoView=r=>{ const h=view(r), t=r.state==="running"&&(r.kind==="servers"||r.now.step==="servers")?says.ssh:r.state==="account"?says.account:r.state==="starting"?says.starting:""; return t?h.replace(/(<\/span><\/b>)<p>[^<]*<\/p>/,(m,a)=>a+note(t)):h; };
    const draw=window.drawRun, wire=window.wireCollect, page=window.show;
    window.drawRun=function(){ draw(); const p=document.querySelector("#cm-say .runbox:not(.bad)>p"); if(p&&RUN&&!RUN.over&&says[RUN.state]) p.outerHTML=note(says[RUN.state]); };
    window.wireCollect=async function(){
      await wire(); const go=document.querySelector("#cm-go");
      if(go&&!document.querySelector("#cm-demo")) go.insertAdjacentHTML("afterend",note("<b>Simulated.</b> There is no host behind a web page, so the demo plays a run from start to finish and opens the result. The evidence is made up. What it means was worked out by the real engine. The days, times and limits under More choices do not change the result here.","cm-demo"));
    };
    window.show=function(v,...a){
      if(v==="c_hunt") above.c_hunt=hunting();
      if(v==="c_sweep"){ if(SWEEPFOR||fromEight) above.c_sweep="<b>Practice set.</b> This search ran over the made-up machines of the Hunt page, not over the case in this demo."; else delete above.c_sweep; }
      const r=page.call(this,v,...a), box=document.querySelector("#main .shown span"), head=document.querySelector("#main header.vhead");
      if(box&&!box.dataset.demo){ box.dataset.demo=1; box.insertAdjacentHTML("afterbegin","<b>Simulated second collection.</b> "); }
      if(head&&above[v]&&!document.querySelector("#demo-above")) head.insertAdjacentHTML("afterend",note(above[v],"demo-above"));
      if(v==="c_hunt"&&eight) data("hunt8").then(d=>{ const pick=document.querySelector("#hunt-host"); if(pick) pick.innerHTML=`<option value="">Every host</option>`+d.hosts.map(h=>`<option>${h}</option>`).join(""); });
      return r;
    };
  };
})();

/* Written by build_demo.py from the tool's afa/providers.py. Do not edit. */
window.askEngine=(()=>{
const T=x=>x==null||x===false||x===""||x===0?false:Array.isArray(x)?x.length>0||x.index!==undefined:x instanceof RegExp?true:typeof x==="object"?Object.keys(x).length>0:true;
const IN=(a,b)=>typeof b==="string"?b.includes(a):Array.isArray(b)?b.includes(a):b!=null&&Object.prototype.hasOwnProperty.call(b,a);
const OR=(...f)=>{let v;for(const g of f){v=g();if(T(v))return v}return v}, AND=(...f)=>{let v;for(const g of f){v=g();if(!T(v))return v}return v};
const ESC=s=>s.replace(/[.*+?^${}()|[\]\\\/-]/g,"\\$&"), RX=(p,f)=>typeof p==="string"?new RegExp(p,f||""):p;
const SEARCH=(p,s,f)=>RX(p,f).exec(s), FINDALL=(p,s)=>[...s.matchAll(new RegExp(RX(p).source,RX(p).flags.replace("g","")+"g"))].map(m=>m.length>1?m[1]:m[0]);
const ADD=(a,b)=>Array.isArray(a)?a.concat(b):a+b, SORT=(a,k,r)=>(Array.isArray(a)?[...a]:Object.keys(a)).sort((x,y)=>{const i=k(x),j=k(y),c=i<j?-1:i>j?1:0;return r?-c:c});
const STRIP=s=>s.trim(), LEN=x=>typeof x==="object"&&!Array.isArray(x)?Object.keys(x).length:x.length;
const FILE_RE=new RegExp("\\b[\\w.-]+\\.(?:exe|dll|ps1|bat|dit)\\b","i");
const HASH_RE=new RegExp("\\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\\b","");
const IP_RE=new RegExp("\\b\\d{1,3}(?:\\.\\d{1,3}){3}\\b","");
const _ATTACK=["mitre", "att&ck", "technique", "ttp", "tactic", "kill chain"];
const _BLOCK=new RegExp("\\bblock[ -]?lists?\\b|\\b(?:what|which|should|can|could|must)\\b.{0,40}\\b(?:we|i|soc|they|to)\\b.{0,12}(?<!script )\\bblock\\b(?! (?:by|on|logging)\\b)|\\b(?:should|must|can|to) be blocked\\b|\\b(?:indicators?|address\\w*|ips?|domains?|hash\\w*|iocs?)\\b.{0,20}\\bto block\\b","");
const _CLOCK=["clock", "skew", "time offset", "drift", "time zone", "timezone", "ntp", "in sync", "out of sync", "time source"];
const _CONTAIN=new RegExp("\\bcontainment\\b|\\b(?:we|to|i|you|be) contain(?:ed)?(?: (?:it|this|the (?:incident|attack\\w*|breach|intrusion|ransomware)|this \\w+))? ?(?:\\?|$|now\\b|first\\b)|\\b(?:to|we|how)\\b.{0,12}\\b(?:evict|eradicate)\\b|\\bget (?:him|them|the attackers?) out\\b|\\bwhat (?:should|do|must) we do(?: (?:now|next|first|about (?:it|this)))* ?(?:\\?|$)","");
const _COVERAGE=["coverage", "how far back", "reach back", "far enough", "complete back", "window", "capped", "busy host", "enough events", "collected that far"];
const _ENTRY=["entry", "patient zero", "first host", "first compromised", "initial access", "get in", "got in", "began", "start"];
const _HUNT=new RegExp("\\bbeacon|\\b(?:steady|regular|fixed|even) (?:interval|rhythm|schedule)|\\bcall\\w* home\\b|\\bphon\\w* home\\b|\\bwithout (?:an? |any )?(?:indicators?|iocs?|intel)\\b|\\banomaly detection\\b|\\banomalies\\b|\\b(?:unusual|abnormal|odd) (?:amount|traffic|transfer|volume|commands?|timing|behaviou?r)|\\bcommands? (?:seen|run|ran|used) (?:only )?once\\b|\\bmany hosts (?:in|within) (?:an|one) hour\\b|\\bstands? out\\b.{0,30}\\b(?:history|peers|timing|traffic|numbers)","");
const _LATERAL=["lateral", "pivot", "move", "moved", "movement", "spread", "path", "hop", "logon", "logged on", "log on", "logged in", "log in", "brute", "spray", "failed", "propagat", "jump", "get from", "got from", "reach", "connected", "psexec", "winrm", "remoting", "rdp", "remote desktop", "smb", "wmi", "method", "explicit credential", "credentials", "4648", "lead"];
const _LSA=["security package", "authentication package", "notification package", "password filter", "lsa package", "loaded into lsass", "load into lsass", "runasppl", "lsa protection"];
const _MEMORY=["live memory", "memory analysis", "memory tier", "memory resident", "memory-resident", "executable memory", "private memory", "handle to lsass", "handles to lsass", "loaded modules", "mapped file"];
const _ODD=["unusual", "uncommon", "outlier", "stack", "odd one out", "only on one", "only one host", "one host has", "different"];
const _OVERVIEW=["root cause", "summary", "summar", "overview", "what happened", "campaign", "scope", "how bad"];
const _RARE=["rare", "frequency", "stacking", "least common", "outlier hunt"];
const _SHARED=["shared", "share", "in common", "common", "link", "tie", "tied", "related", "same c2", "same hash", "connected"];
const _STACKED=["service", "driver", "task", "autorun", "process", "program", "software"];
const _SWEEP=["sweep", "hunt", "hunt the fleet", "fleet", "everywhere else", "anywhere else", "where else do the indicators", "spread the indicators", "which hosts have the indicators", "run the indicators", "corroborat", "correlat"];
const _SYSMON=["sysmon", "inject", "injection", "remote thread", "hollow", "sideload", "side-load", "side load", "dll load", "image load", "unsigned dll", "unsigned module", "lsass access", "process access", "process tampering"];
const _TARGETS=new RegExp("\\b(?:hosts?|machines?|computers?|servers?|systems?)\\b(?!.{0,40}\\b(?:attacker|intruder|they|he|she)\\b).{0,40}\\b(?:collect(?:ed)?|check(?:ed)?|triaged?|look(?:ed)? at|investigated?|examined?)\\b.{0,20}\\bnext\\b|\\bnext\\b.{0,20}\\b(?:hosts?|machines?|computers?|servers?|systems?)\\b.{0,30}\\b(?:collect|check|triage)|\\b(?:hosts?|machines?|computers?|servers?|systems?)\\b(?!.{0,40}\\b(?:logs?|events?|sysmon|memory|srum|prefetch|journal|registry)\\b).{0,40}(?:\\bwithout a package|(?:\\bnot|\\bnever|n't)(?: yet)?(?: been)?(?: yet)? collected|\\b(?:have|has) no package|\\bneeds? (?:to be collected|collecting)|\\bmissing from (?:the|this) case)|\\bcollect(?:ion)? targets?\\b|\\bwhat (?:should|do) (?:i|we) collect next","");
const _TIMELINE=["timeline", "sequence", "chronolog", "order of events", "when did", "what time"];
const _VOLATILE=new RegExp("\\bhidden (?:process|thread|driver)|\\brootkits?\\b|\\bloaded drivers?\\b|\\bdrivers? (?:is|are|was|were) loaded\\b|\\breboot\\b.{0,40}\\b(?:erase|lose|lost|gone|destroy)|\\b(?:erase|lose|lost|gone)\\b.{0,40}\\breboot|\\bvolatile\\b|\\brunning\\b.{0,40}\\b(?:without|no longer has|deleted)\\b.{0,20}\\b(?:file|disk)|\\bnamed pipes?\\b.{0,20}\\bopen|\\bopen (?:named )?pipes?\\b|\\budp (?:ports?|endpoints?)\\b|\\b(?:arp|neighbou?rs?) (?:table|cache|list)\\b|\\bopen (?:shared )?files? on (?:the|a|this) shares?","");
const _CHANGED=["process memory", "hollow", "code changed", "changed code", "code was changed", "changed in memory", "patched in memory", "replaced in memory", "module stomp", "inline hook", "api hook", "hooked function", "apis hooked", "reflective dll", "reflectively"];
const _DUMP_Q=new RegExp("\\blsass\\b.{0,60}\\b(?:dump\\w*|read|opened|stolen|protected)\\b|\\b(?:dump\\w*|read|open\\w*|protected)\\b.{0,60}\\blsass\\b|\\bcredentials?\\b.{0,30}\\b(?:dump\\w*|stolen|theft|harvest\\w*)\\b|\\b(?:dump\\w*|stole|steal\\w*)\\b.{0,30}\\b(?:credentials?|passwords?)\\b|\\baccounts?\\b.{0,30}\\bat risk\\b|\\bpasswords?\\b.{0,30}\\breset\\b","");
function _asks_changed(ql){return OR(()=>_CHANGED.flatMap(w=>[IN(w,ql)]).some(T),()=>T(SEARCH("\\bfunctions?\\b[^.?]{0,60}\\b(?:hooked|patched)\\b|\\b(?:hooked|patched)\\b[^.?]{0,60}\\bfunctions?\\b",ql)),()=>T(AND(()=>SEARCH("\\bmemory\\b|\\bloaded\\b|\\bin (?:a|any|which|the) process",ql),()=>SEARCH("\\b(?:code|modules?|dlls?|librar\\w+)\\b",ql),()=>SEARCH("\\b(?:overwritten|replaced|patched|changed|modified|differs?|match(?:es)?)\\b",ql))));
}
function _asks_dumped(ql){return AND(()=>T(SEARCH(_DUMP_Q,ql)),()=>!IN("handle",ql),()=>!IN("access",ql));
}
function _has(text,words){return words.flatMap(w=>[SEARCH((""+"(?<![a-z0-9])"+ESC(STRIP(w))),text)]).some(T);
}
const _sysmon={present:ev=>ev.sysmon};const _address=v=>v!=null&&/^\d{1,3}(\.\d{1,3}){3}$/.test(v)&&v.split('.').every(o=>String(+o)===o&&+o<256);
const HOST={_plan(q,ev){var ql=q.toLowerCase().replaceAll("-"," ");
var ip=SEARCH(IP_RE,q);
if(T(AND(()=>ip,()=>OR(()=>IN("evidence",ql),()=>IN("indicator",ql),()=>IN("connect",ql),()=>IN("ip",ql),()=>IN("c2",ql))))){return [["find_indicator",({["value"]:(ip[0]??null)})]];
}
var fm=SEARCH(FILE_RE,q);
if(T(AND(()=>fm,()=>SEARCH("\\b(?:ran|run|execute|executed)\\b",ql)))){return [["execution_evidence",({["program"]:(fm[0]??null)})],["find_indicator",({["value"]:(fm[0]??null)})]];
}
if(T(AND(()=>fm,()=>OR(()=>IN("evidence",ql),()=>IN("indicator",ql),()=>IN("file",ql),()=>IN("ran",ql))))){return [["find_indicator",({["value"]:(fm[0]??null)})]];
}
if(T(["mitre","att&ck","technique","ttp","tactic","kill chain"].flatMap(w=>[IN(w,ql)]).some(T))){return [["map_attack",({})]];
}
if(T(["denied","locked source","locked file","could not be read","not collected","sources were","each source","which sources","refused"].flatMap(w=>[IN(w,ql)]).some(T))){return [["collection_sources",({})]];
}
if(T(["volatility","malfind","ldrmodules","netscan"].flatMap(w=>[IN(w,ql)]).some(T))){return [["memory_analysis",({})]];
}
if(T(OR(()=>["change journal","usn journal","usnjrnl","velociraptor","file system journal"].flatMap(w=>[IN(w,ql)]).some(T),()=>AND(()=>ev.journal,()=>SEARCH("\\b(?:deleted|removed|renamed)\\b",ql),()=>SEARCH("\\b(?:files?|programs?|tools?|malware|exe|binary|binaries)\\b|^what was",ql),()=>!T(SEARCH("\\b(?:shadow|snapshots?|accounts?|users?|logs?|history|tasks?|services?|keys?)\\b",ql)))))){return [["file_journal",({})]];
}
if(T(_has(ql,_LSA))){return [["lsa_packages",({})]];
}
if(T(_asks_dumped(ql))){return [["lsass_dump",({})]];
}
if(T(SEARCH(_VOLATILE,ql))){return [["volatile_state",({})]];
}
if(T(SEARCH(_HUNT,ql))){return [["hunt_host",({})]];
}
if(T(AND(()=>_asks_changed(ql),()=>OR(()=>ev.process_memory,()=>!T(ev.sysmon))))){return ADD([["process_memory",({})]],(T(AND(()=>IN("hollow",ql),()=>ev.sysmon))?[["process_injection",({})]]:[]));
}
var given=ADD(ADD((T((ev.memory["files"]??null))?[["memory_analysis",({})]]:[]),(T(ev.live_memory)?[["live_memory",({})]]:[])),(T(AND(()=>ev.process_memory,()=>!IN("live",ql)))?[["process_memory",({})]]:[]));
if(T(OR(()=>_MEMORY.flatMap(w=>[IN(w,ql)]).some(T),()=>AND(()=>given,()=>SEARCH("\\bmemory\\b",ql))))){return OR(()=>given,()=>[["live_memory",({})]]);
}
var prog=(T(fm)?(fm[0]??null):"");
if(T(["srum","bytes sent","bytes per program","traffic per program","how much data","sent by each program","network usage"].flatMap(w=>[IN(w,ql)]).some(T))){return [["srum_usage",(T(prog)?({["program"]:prog}):({}))]];
}
if(T(AND(()=>IN("amcache",ql),()=>!IN("shimcache",ql)))){return ADD([["amcache_entries",(T(prog)?({["contains"]:prog}):({}))]],(T(AND(()=>ev.shimcache,()=>!T(ev.amcache)))?[["shimcache_entries",({})]]:[]));
}
if(T(OR(()=>["did it run","did they run","proof of execution","execution evidence","evidence of execution","present or run","was executed","actually run"].flatMap(w=>[IN(w,ql)]).some(T),()=>AND(()=>prog,()=>SEARCH("\\b(?:did|was|has)\\b.*\\b(?:run|ran|execute|executed)\\b",ql))))){return [["execution_evidence",(T(prog)?({["program"]:prog}):({}))]];
}
var rm=SEARCH("(?:eventrecordid|record(?:\\s+(?:id|number))?)\\s*#?\\s*(\\d+)|#(\\d{2,})",ql);
if(T(AND(()=>rm,()=>["record","source","where","came from","reproduce","original","#"].flatMap(w=>[IN(w,ql)]).some(T)))){return [["event_source",({["record_id"]:parseInt(OR(()=>(rm[1]??null),()=>(rm[2]??null)),10)})]];
}
if(T(["kerberoast","kerberos","service ticket","tgt","4768","4769","4771","4776","ntlm validation","pre auth","preauth","rc4","password spray","domain controller auth"].flatMap(w=>[IN(w,ql)]).some(T))){return ADD((T(IN("roast",ql))?[["privilege_escalation",({})]]:[]),[["dc_authentication",({})]]);
}
if(T(AND(()=>["encrypt","ransom","locked files"].flatMap(w=>[IN(w,ql)]).some(T),()=>!T(["encryption type","rc4"].flatMap(w=>[IN(w,ql)]).some(T))))){return [["encryption_activity",({})]];
}
if(T(["exfil","staging","staged","data left","data leave","stolen data","data theft","steal data","rclone config","upload"].flatMap(w=>[IN(w,ql)]).some(T))){return [["staging_exfiltration",({})],["srum_usage",({})]];
}
if(T(["toolkit","attacker tool","hacking tool","what tools","which tools","dual use","adfind","ip scanner","anydesk","megasync","winscp","7 zip","winrar"].flatMap(w=>[IN(w,ql)]).some(T))){return [["attacker_toolkit",({})]];
}
if(T(["privilege escalation","escalate","ntds","domain database"].flatMap(w=>[IN(w,ql)]).some(T))){return [["privilege_escalation",({})]];
}
if(T(["dcsync","dc sync"].flatMap(w=>[IN(w,ql)]).some(T))){return [["privilege_escalation",({})],["directory_changes",({})]];
}
if(T(["dcsync","dc sync","replication right","4662","5136","group policy","gpo","directory change","ad object","active directory change"].flatMap(w=>[IN(w,ql)]).some(T))){return [["directory_changes",({})]];
}
if(T(["domain admins","privileged group","group membership","added to group","admin group","4728","4756","4738","4724","password reset"].flatMap(w=>[IN(w,ql)]).some(T))){return [["group_changes",({})]];
}
if(T(["antivirus","av detect","defender detect","detected by defender","quarantin","threat name","1116","1117","real time protection","exclusion"].flatMap(w=>[IN(w,ql)]).some(T))){return [["defender_detections",({})]];
}
if(T(["inbound rdp","rdp into","remote desktop into","rdp session","rdp logon","1149","remote desktop session","terminal services"].flatMap(w=>[IN(w,ql)]).some(T))){return [["inbound_rdp",({})]];
}
if(T(["file share","network share","share access","5140","5145","files accessed","files touched","smb share"].flatMap(w=>[IN(w,ql)]).some(T))){return [["share_access",({})]];
}
if(T(["powershell engine","engine start","hostapplication","host application","windows powershell log","event 400"].flatMap(w=>[IN(w,ql)]).some(T))){return [["powershell_engine",({})]];
}
if(T(["inject","injection","remote thread","createremotethread","process hollow","hollowing","herpaderp","lsass access","lsass read","handle to lsass","process access"].flatMap(w=>[IN(w,ql)]).some(T))){return [["process_injection",({})]];
}
if(T(["sideload","side-load","side load","dll load","image load","loaded dll","search order","unsigned dll","unsigned module","driver load"].flatMap(w=>[IN(w,ql)]).some(T))){return [["image_loads",({})]];
}
if(T(["dns query","dns queries","domain lookup","query name","resolved domain"].flatMap(w=>[IN(w,ql)]).some(T))){if(T(_sysmon.present(ev))){return [["dns_queries",({})]];
}
}
if(T(IN("sysmon",ql))){return [["sysmon_events",({})]];
}
if(T(["local account","domain account","local or domain","t1078","auth package","authentication package","logon session","who logged on","remote logon","logon type"].flatMap(w=>[IN(w,ql)]).some(T))){return [["logon_sessions",({})]];
}
if(T(["coverage","how far back","reach back","window","complete back","capped","busy host","enough events","far enough","2000"].flatMap(w=>[IN(w,ql)]).some(T))){return [["collection_coverage",({})]];
}
if(T(["wmi","subscription","event consumer","event filter","consumerbinding"].flatMap(w=>[IN(w,ql)]).some(T))){return [["wmi_persistence",({})]];
}
if(T(["process tree","process chain","parent process","spawn","what spawned"].flatMap(w=>[IN(w,ql)]).some(T))){return [["process_tree",({})]];
}
if(T(["scheduled task","schtask","scheduled"].flatMap(w=>[IN(w,ql)]).some(T))){return [["scheduled_tasks",({})]];
}
if(T(["explicit credential","4648","runas","lateral","credentials used","used credentials","pivot","other machine","other host"].flatMap(w=>[IN(w,ql)]).some(T))){return [["explicit_credentials",({})]];
}
if(T(OR(()=>["new service","7045","4697","psexec","psexesvc","remote execution"].flatMap(w=>[IN(w,ql)]).some(T),()=>AND(()=>IN("install",ql),()=>IN("service",ql))))){return [["service_installs",({})]];
}
if(T(["account","new user","user creat"].flatMap(w=>[IN(w,ql)]).some(T))){return [["account_changes",({})]];
}
if(T(["persist","autorun","run key","startup","stay","reboot","service"].flatMap(w=>[IN(w,ql)]).some(T))){return [["list_autoruns",({})]];
}
if(T(["usb","removable","thumb","external device","exfil"].flatMap(w=>[IN(w,ql)]).some(T))){return [["usb_history",({})]];
}
if(T(["lolbin","lolbas","living off the land","living-off-the-land","signed binary","certutil","mshta","regsvr32","bitsadmin","squiblydoo"].flatMap(w=>[IN(w,ql)]).some(T))){return [["detect_lolbins",({})]];
}
if(T(["decode","deobfuscat","obfuscat","encoded command","encodedcommand","base64","intent","what does this command","fileless"].flatMap(w=>[IN(w,ql)]).some(T))){return [["analyze_command_intent",({})]];
}
if(T(["lineage","anomalous parent","unusual parent","spawned a shell","office spawned","macro","parent child","parent-child"].flatMap(w=>[IN(w,ql)]).some(T))){return [["detect_lineage_anomalies",({})]];
}
if(T(["timestomp","time stomp","backdat","timestamp manip","si vs fn","altered timestamp"].flatMap(w=>[IN(w,ql)]).some(T))){return [["detect_timestomping",({})]];
}
if(T(["deleted file","deleted record","deleted dropper","deleted mft","recover deleted"].flatMap(w=>[IN(w,ql)]).some(T))){if(T(ev.filesystem)){return [["filesystem_timeline",({})]];
}
}
if(T(["vss","shadow copy","shadow cop","usn","wevtutil","defender","cover","anti forensic","antiforensic","clear","wipe","tamper","track"].flatMap(w=>[IN(w,ql)]).some(T))){return [["detect_antiforensics",({})]];
}
if(T(["scriptblock","script block","4104","decoded","powershell command"].flatMap(w=>[IN(w,ql)]).some(T))){return [["powershell_activity",({})]];
}
if(T(["prefetch","run count","how many times","times executed"].flatMap(w=>[IN(w,ql)]).some(T))){if(T(ev.prefetch)){return [["prefetch_execution",({})]];
}
}
if(T(["shimcache","appcompat","amcache present"].flatMap(w=>[IN(w,ql)]).some(T))){if(T(ev.shimcache)){return [["shimcache_entries",({})]];
}
}
if(T(["mft","file system","filesystem","first write","first written","dropped","when was","written to disk","file timeline"].flatMap(w=>[IN(w,ql)]).some(T))){if(T(ev.filesystem)){return [["filesystem_timeline",({})]];
}
}
if(T(["browser","download","chrome","edge","firefox","drive by","drive-by","url visited","downloaded"].flatMap(w=>[IN(w,ql)]).some(T))){if(T(ev.browser)){return [["browser_history",({})]];
}
}
if(T(["amcache","shimcache","program execution","what ran","programs"].flatMap(w=>[IN(w,ql)]).some(T))){if(T(ev.shimcache)){return [["shimcache_entries",({})]];
}
if(T(ev.programs)){return [["program_execution",({})]];
}
}
if(T(["c2","command and control","beacon","outbound","network","connect","external"].flatMap(w=>[IN(w,ql)]).some(T))){if(T(ev.network)){return [["network_connections",({["external_only"]:true})]];
}
return [["search_events",({["contains"]:"203.0.113"})]];
}
if(T(["timeline","sequence","order","what happened","chronolog"].flatMap(w=>[IN(w,ql)]).some(T))){return [["timeline",({})]];
}
if(T(["process","executed","powershell","malware","suspicious","ran"].flatMap(w=>[IN(w,ql)]).some(T))){if(T(AND(()=>!T(ev.events.flatMap(e=>[((e["event_id"]??null)===4688)]).some(T)),()=>ev.processes))){return [["running_processes",({})]];
}
return [["search_events",({["event_id"]:4688})]];
}
return [["list_autoruns",({})],["search_events",({["event_id"]:4688})],["detect_antiforensics",({})]];
}
};
const CASE={_indicator(q,case_){for(const rx of [IP_RE,HASH_RE,FILE_RE]){var m=SEARCH(rx,q);
if(T(m)){return (m[0]??null);
}
}
var ql=q.toLowerCase();
var accounts=case_.campaign["hosts"].flatMap(h=>(h["accounts"]??[]).flatMap(a=>[a]));
for(const a of SORT(accounts,LEN,true)){if(T(SEARCH((""+"(?<![\\w$\\\\])"+ESC(a)+"(?![\\w$])"),ql))){return a;
}
}
return null;
}
,_host(q,case_){var ql=q.toLowerCase();
for(const h of SORT(case_.evidence,LEN,true)){if(T(SEARCH((""+"(?<![\\w-])"+ESC(h.toLowerCase())+"(?![\\w-])"),ql))){return h;
}
}
return null;
}
,_plan(q,case_){var ql=q.toLowerCase();
var host=CASE._host(q,case_);
var rm=SEARCH("(?:eventrecordid|record(?:\\s+(?:id|number))?)\\s*#?\\s*(\\d+)|#(\\d{2,})",ql);
if(T(rm)){var args=({["record_id"]:parseInt(OR(()=>(rm[1]??null),()=>(rm[2]??null)),10)});
if(T(host)){args["host"]=host;
}
return [["case_event_source",args]];
}
var ind=CASE._indicator(q,case_);
var lateral=_has(ql,_LATERAL);
if(T(SEARCH("\\bdhcp\\b|\\bleases?\\b|\\bdns (?:server|debug)|\\basked (?:the )?dns\\b",ql))){var held=Object.values(case_.evidence).flatMap(ev=>(OR(()=>ev.dhcp,()=>({}))["rows"]??[]).flatMap(r=>T(r["name"])?[String(r["name"]).toLowerCase().split(".")[0]]:[]));
var said=SEARCH("(?<![\\w.-])(?:[a-z0-9_-]{1,63}\\.){1,8}[a-z]{2,24}(?![\\w-])",ql);
var what=(T(AND(()=>ind,()=>_address(ind)))?({["address"]:ind}):(T(said)?({["name"]:(said[0]??null)}):(FINDALL("[\\w-]{2,63}",ql).flatMap(w=>T(IN(w,held))?[({["name"]:w})]:[])[0]??({}))));
if(T(what)){return ADD([["case_name_records",what]],(T(ind)?[["case_find_indicator",({["value"]:ind})]]:[]));
}
}
if(T(ind)){var plan=[["case_find_indicator",({["value"]:ind})]];
return (T(lateral)?ADD(plan,[["case_lateral_movement",({})]]):plan);
}
if(T(OR(()=>_has(ql,_RARE),()=>AND(()=>_has(ql,_ODD),()=>_has(ql,_STACKED),()=>!T(lateral),()=>!T(_has(ql,ADD(ADD(ADD(_SYSMON,_ATTACK),_CLOCK),_COVERAGE))))))){var kinds=["service","driver","task","autorun","process"].flatMap(k=>T(IN(k,ql))?[k]:[]);
var args=(T((LEN(kinds)===1))?({["kind"]:kinds[0]}):({}));
return [["case_rare_items",({...args,...(T(host)?({["host"]:host}):({}))})]];
}
if(T(SEARCH(_BLOCK,ql))){return [["case_blocklist",({})]];
}
if(T(SEARCH(_CONTAIN,ql))){return [["case_containment",({})]];
}
if(T(SEARCH(_TARGETS,ql))){return [["case_targets",({})]];
}
if(T(_has(ql,_SWEEP))){return [["case_auto_sweep",({})]];
}
if(T(_has(ql,["which host first","host first","work on first","look at first","rank","priorit","work order","start with","most serious","worst"]))){return [["case_host_ranking",({})]];
}
if(T(OR(()=>SEARCH("\\bvpn",ql),()=>AND(()=>SEARCH("anyconnect|globalprotect|fortigate|sonicwall|netscaler|netextender",ql),()=>SEARCH("log(ged|s|in|on)?\\b|session|came in|come in|connect",ql))))){return [["case_vpn",({})]];
}
var machines=AND(()=>SEARCH("virtual machines?\\b|\\bvms?\\b",ql),()=>SEARCH("\\bstopped\\b|\\bshut\\b|\\bpower(?:ed)?[ -]?(?:off|down)|\\bremoved\\b|\\bdeleted\\b",ql),()=>!T(host));
if(T(OR(()=>AND(()=>SEARCH("\\bv-?center\\b|\\bvcsa\\b",ql),()=>!T(SEARCH("v-?center|vcsa",OR(()=>host,()=>"").toLowerCase()))),()=>AND(()=>(case_.campaign["vcenter"]??null),()=>machines)))){return ADD([["case_vcenter",({})]],(T(AND(()=>machines,()=>(case_.campaign["esxi"]??null)))?[["case_esxi",({})]]:[]));
}
if(T(OR(()=>SEARCH("\\besxi?\\b|hypervisor|vsphere|\\bsnapshots? (?:were |was )?(?:removed|deleted)|remov\\w+ (?:the )?snapshots",ql),()=>AND(()=>(case_.campaign["esxi"]??null),()=>SEARCH("virtual machines?\\b|\\bvms?\\b",ql),()=>SEARCH("stopp|shut|power|snapshot|encrypt|datastore|kill",ql))))){return [["case_esxi",({})]];
}
if(T(OR(()=>SEARCH("\\blinux\\b|\\bmac(?:s|os|books?)?\\b(?! addr)|\\buac (?:collection|archive)",ql),()=>AND(()=>(case_.campaign["linux"]??null),()=>SEARCH("\\bsudo\\b|\\bcron(?:tab|jobs?)?\\b|\\bsystemd\\b|\\bbash\\b|\\bauthorized.keys\\b",ql))))){return [["case_linux",({})]];
}
if(T(_asks_dumped(ql))){return [["case_lsass",({})]];
}
if(T(SEARCH(_VOLATILE,ql))){return [["case_volatile",({})]];
}
if(T(SEARCH(_HUNT,ql))){return [["case_hunt",(T(host)?({["host"]:host}):({}))]];
}
if(T(AND(()=>_asks_changed(ql),()=>Object.values(case_.evidence).flatMap(e=>[e.process_memory]).some(T)))){return [["case_process_memory",({})]];
}
if(T(_has(ql,_MEMORY))){return [["case_live_memory",({})]];
}
if(T(_has(ql,_CLOCK))){return [["case_clocks",({})]];
}
if(T(_has(ql,_COVERAGE))){return [["case_coverage",({})]];
}
if(T(_has(ql,_SYSMON))){return [["case_sysmon",({})]];
}
if(T(_has(ql,_ATTACK))){return [["case_attack",({})]];
}
if(T(lateral)){var plan=[["case_lateral_movement",({})]];
return (T(IN("connected",ql))?ADD(plan,[["case_shared_indicators",({})]]):plan);
}
if(T(_has(ql,_SHARED))){return [["case_shared_indicators",({})]];
}
if(T(_has(ql,_ENTRY))){return [["case_overview",({})]];
}
if(T(_has(ql,_TIMELINE))){return [["case_timeline",(T(host)?({["host"]:host}):({}))]];
}
if(T(host)){return [["case_host_findings",({["host"]:host})]];
}
if(T(_has(ql,_OVERVIEW))){return [["case_overview",({})]];
}
return [["case_overview",({})],["case_lateral_movement",({})],["case_shared_indicators",({})]];
}
};
const EV={"DB-02": {"journal": true, "sysmon": true, "process_memory": false, "live_memory": false, "shimcache": true, "amcache": true, "filesystem": false, "prefetch": true, "browser": false, "programs": true, "network": true, "processes": true, "memory": {"files": false}, "events": [{"event_id": 4624}, {"event_id": 4648}, {"event_id": 4688}, {"event_id": 4697}, {"event_id": 7045}]}, "DC-01": {"journal": true, "sysmon": false, "process_memory": false, "live_memory": false, "shimcache": true, "amcache": false, "filesystem": false, "prefetch": true, "browser": false, "programs": true, "network": true, "processes": true, "memory": {"files": false}, "events": [{"event_id": 4624}, {"event_id": 4662}, {"event_id": 4688}, {"event_id": 4720}, {"event_id": 4728}, {"event_id": 4768}, {"event_id": 4769}]}, "WEB-01": {"journal": true, "sysmon": true, "process_memory": true, "live_memory": true, "shimcache": true, "amcache": true, "filesystem": true, "prefetch": true, "browser": true, "programs": true, "network": true, "processes": true, "memory": {"files": false}, "events": [{"event_id": 1102}, {"event_id": 4104}, {"event_id": 4648}, {"event_id": 4688}, {"event_id": 4698}, {"event_id": 4720}, {"event_id": 7045}]}},THE_CASE={"evidence": {"DB-02": {"dhcp": {}, "process_memory": false}, "DC-01": {"dhcp": {}, "process_memory": false}, "WEB-01": {"dhcp": {}, "process_memory": true}}, "campaign": {"hosts": [{"accounts": ["svc_backup"]}, {"accounts": ["svc_backup", "svc_backup2"]}, {"accounts": ["jdoe", "svc_backup"]}], "esxi": true, "vcenter": true, "linux": true}};

function askEngine(question,host,BANK){
  const plan=host?HOST._plan(question,EV[host]):CASE._plan(question,THE_CASE), scope=host||"";
  const said=plan.map(([name,args])=>{
    const at=BANK.fixed[scope+"|"+name+"|"+JSON.stringify(args,Object.keys(args).sort())];
    if(at!==undefined) return BANK.texts[at];
    const v=BANK.open[scope+"|"+name]; if(!v) return null;
    if(v.name_by){ v.arg="address" in args?"address":"name"; v.by=v[v.arg+"_by"]; }
    const val=String(args[v.arg]), rest=JSON.stringify(Object.fromEntries(Object.entries(args).filter(([k])=>k!==v.arg)));
    const set=v.by[rest]; if(!set) return null;
    return BANK.texts[set.known[val.toLowerCase()]??set.other].replaceAll("\u0001",val);
  });
  if(said.includes(null)) throw new Error("no saved result for "+JSON.stringify(plan));
  return {text:said.join(" "),grounded:true,tool_calls:plan.map(([name,args])=>({name,args}))};
}
return askEngine;})();

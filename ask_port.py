"""Carry the tool's own question rules into the page.

The tool's offline Ask has two steps: rules read the question and pick tools (`_plan` in afa/providers.py), then a sentence is
composed from what those tools return. A static page can do the first step if the rules are in JavaScript, and look the second
one up. So the rules are not rewritten by hand here: `rules_js` translates the tool's own Python source, and `check` asks the
real engine and the page's code the same thousands of questions and stops the build at the first difference.
"""
import ast, inspect, json, random, re, subprocess, textwrap

HELPERS = r"""
const T=x=>x==null||x===false||x===""||x===0?false:Array.isArray(x)?x.length>0||x.index!==undefined:x instanceof RegExp?true:typeof x==="object"?Object.keys(x).length>0:true;
const IN=(a,b)=>typeof b==="string"?b.includes(a):Array.isArray(b)?b.includes(a):b!=null&&Object.prototype.hasOwnProperty.call(b,a);
const OR=(...f)=>{let v;for(const g of f){v=g();if(T(v))return v}return v}, AND=(...f)=>{let v;for(const g of f){v=g();if(!T(v))return v}return v};
const ESC=s=>s.replace(/[.*+?^${}()|[\]\\\/-]/g,"\\$&"), RX=(p,f)=>typeof p==="string"?new RegExp(p,f||""):p;
const SEARCH=(p,s,f)=>RX(p,f).exec(s), FINDALL=(p,s)=>[...s.matchAll(new RegExp(RX(p).source,RX(p).flags.replace("g","")+"g"))].map(m=>m.length>1?m[1]:m[0]);
const ADD=(a,b)=>Array.isArray(a)?a.concat(b):a+b, SORT=(a,k,r)=>(Array.isArray(a)?[...a]:Object.keys(a)).sort((x,y)=>{const i=k(x),j=k(y),c=i<j?-1:i>j?1:0;return r?-c:c});
const STRIP=s=>s.trim(), LEN=x=>typeof x==="object"&&!Array.isArray(x)?Object.keys(x).length:x.length;
"""

RESERVED = {"case", "var", "new", "function", "switch", "default", "const", "let", "this", "typeof", "void", "delete", "do", "enum", "export", "extends", "super", "throw", "catch"}

class JS(ast.NodeVisitor):
    def __init__(self): self.names = set()
    def bad(self, n): raise SystemExit(f"ask_port.py cannot translate this rule yet (line {getattr(n, 'lineno', '?')}): {ast.unparse(n)[:200]}")
    def e(self, n):
        f = getattr(self, "e_" + type(n).__name__, None)
        return f(n) if f else self.bad(n)
    def e_Constant(self, n): return "null" if n.value is None else json.dumps(n.value)
    def e_Name(self, n): self.names.add(n.id); return self.safe(n.id)
    def safe(self, x): return x + "_" if x in RESERVED else x
    def e_Attribute(self, n): return f"{self.e(n.value)}.{n.attr}"
    def e_Tuple(self, n): return "[" + ",".join(map(self.e, n.elts)) + "]"
    e_List = e_Tuple
    def e_Dict(self, n): return "({" + ",".join(f"...{self.e(v)}" if k is None else f"[{self.e(k)}]:{self.e(v)}" for k, v in zip(n.keys, n.values)) + "})"
    def e_BoolOp(self, n): return ("AND" if isinstance(n.op, ast.And) else "OR") + "(" + ",".join(f"()=>{self.e(v)}" for v in n.values) + ")"
    def e_UnaryOp(self, n): return f"!T({self.e(n.operand)})" if isinstance(n.op, ast.Not) else self.bad(n)
    def e_IfExp(self, n): return f"(T({self.e(n.test)})?{self.e(n.body)}:{self.e(n.orelse)})"
    def e_BinOp(self, n): return f"ADD({self.e(n.left)},{self.e(n.right)})" if isinstance(n.op, ast.Add) else self.bad(n)
    def e_Subscript(self, n): return f"{self.e(n.value)}[{self.e(n.slice)}]"
    def e_JoinedStr(self, n): return "(" + "+".join(['""'] + [self.e(v) if isinstance(v, ast.Constant) else self.e(v.value) for v in n.values]) + ")"
    def e_Compare(self, n):
        if len(n.ops) != 1: return self.bad(n)
        a, b, op = self.e(n.left), self.e(n.comparators[0]), type(n.ops[0]).__name__
        two = {"Eq": "===", "NotEq": "!==", "Gt": ">", "Lt": "<", "GtE": ">=", "LtE": "<=", "Is": "===", "IsNot": "!=="}
        return f"IN({a},{b})" if op == "In" else f"!IN({a},{b})" if op == "NotIn" else f"({a}{two[op]}{b})"
    def comp(self, n):
        out = f"[{self.e(n.elt)}]"
        for g in reversed(n.generators):
            tests = "&&".join(f"T({self.e(i)})" for i in g.ifs)
            out = f"{self.e(g.iter)}.flatMap({self.e(g.target)}=>{tests + '?' if tests else ''}{out}{':[]' if tests else ''})"
        return out
    e_GeneratorExp = e_ListComp = e_SetComp = comp
    def e_Lambda(self, n): return f"({','.join(a.arg for a in n.args.args)})=>{self.e(n.body)}"
    def e_Call(self, n):
        a, kw = [self.e(x) for x in n.args], {k.arg: self.e(k.value) for k in n.keywords}
        if isinstance(n.func, ast.Name):
            f = n.func.id
            if f == "any": return f"{a[0]}.some(T)"
            if f == "bool": return f"T({a[0]})"
            if f == "int": return f"parseInt({a[0]},10)"
            if f == "str": return f"String({a[0]})"
            if f == "len": return f"LEN({a[0]})"
            if f == "next": return f"({a[0]}[0]??{a[1]})"
            if f == "sorted": return f"SORT({a[0]},{'LEN' if kw.get('key') == 'len' else kw.get('key', 'x=>x')},{kw.get('reverse', 'false')})"
            return f"{self.e(n.func)}({','.join(a)})"
        o, m = n.func.value, n.func.attr
        if isinstance(o, ast.Name) and o.id == "re":
            flag = {"re.I": '"i"'}.get(ast.unparse(n.args[2])) if len(n.args) > 2 else None
            if m == "search": return f"SEARCH({a[0]},{a[1]}{',' + flag if flag else ''})"
            if m == "findall": return f"FINDALL({a[0]},{a[1]})"
            if m == "escape": return f"ESC({a[0]})"
            return self.bad(n)
        s = self.e(o)
        simple = {"lower": f"{s}.toLowerCase()", "strip": f"STRIP({s})", "values": f"Object.values({s})", "items": f"Object.entries({s})"}
        if m in simple: return simple[m]
        if m == "group": return f"({s}[{a[0]}]??null)"
        if m == "search": return f"SEARCH({s},{a[0]})"
        if m == "replace": return f"{s}.replaceAll({a[0]},{a[1]})"
        if m == "split": return f"{s}.split({a[0]})"
        if m == "get": return f"({s}[{a[0]}]??{a[1] if len(a) > 1 else 'null'})"
        if isinstance(o, ast.Name) and o.id == "self": return f"self.{m}({','.join(a)})"
        return f"{s}.{m}({','.join(a)})"
    def body(self, stmts): return "".join(map(self.s, stmts))
    def s(self, n):
        if isinstance(n, (ast.ImportFrom, ast.Pass)): return ""
        if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant): return ""
        if isinstance(n, ast.Return): return f"return {self.e(n.value) if n.value else 'null'};\n"
        if isinstance(n, ast.If): return f"if(T({self.e(n.test)})){{{self.body(n.body)}}}" + (f"else{{{self.body(n.orelse)}}}" if n.orelse else "") + "\n"
        if isinstance(n, ast.For): return f"for(const {self.e(n.target)} of {self.e(n.iter)}){{{self.body(n.body)}}}\n"
        if isinstance(n, ast.Assign) and len(n.targets) == 1:
            t = n.targets[0]
            return f"{'' if isinstance(t, ast.Subscript) else 'var '}{self.e(t)}={self.e(n.value)};\n"
        return self.bad(n)
    def fn(self, f, head):
        node = ast.parse(textwrap.dedent(inspect.getsource(f))).body[0]
        args = [self.safe(a.arg) for a in node.args.args if a.arg != "self"]
        return f"{head}({','.join(args)}){{{self.body(node.body)}}}\n"

def rules_js(P, ev_facts, case_facts, sysmon_on):
    """The rules of afa/providers.py as JavaScript. Names they use are carried over by value."""
    j = JS()
    host = "const HOST={" + j.fn(P.OfflinePlanner._plan, "_plan") + "};\n"
    case = "const CASE={" + ",".join(j.fn(getattr(P.CaseOfflinePlanner, n), n) for n in ("_indicator", "_host", "_plan")) + "};\n"
    host, case = host.replace("self.", "HOST."), case.replace("self.", "CASE.")
    funcs, consts, done = [], [], {"_sysmon", "_address", "re", "ev", "case"}
    while j.names - done:
        for name in sorted(j.names - done):
            done.add(name)
            v = getattr(P, name, None)
            if v is None: continue
            if inspect.isfunction(v): funcs.append(j.fn(v, f"function {name}"))
            elif isinstance(v, re.Pattern):
                src = v.pattern.replace("/", r"\/") if "/" in v.pattern else v.pattern
                consts.append(f"const {name}=new RegExp({json.dumps(v.pattern, ensure_ascii=True)},{json.dumps('i' if v.flags & re.I else '')});\n")
            elif isinstance(v, (tuple, list, str)): consts.append(f"const {name}={json.dumps(v)};\n")
            else: raise SystemExit(f"ask_port.py: unknown kind of rule data {name}")
    return (HELPERS + "".join(consts) + "".join(funcs) + "const _sysmon={present:ev=>ev.sysmon};const _address=v=>v!=null&&/^\\d{1,3}(\\.\\d{1,3}){3}$/.test(v)&&v.split('.').every(o=>String(+o)===o&&+o<256);\n"
            + host + case + f"const EV={json.dumps(ev_facts)},THE_CASE={json.dumps(case_facts)};\n")

LOOKUP = r"""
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
"""

def substrings(value, rx):
    return {value[a:b] for a in range(len(value)) for b in range(a + 5, len(value) + 1) if rx.fullmatch(value[a:b])}

def bank(P, case):
    """Every sentence the tools can give: once for tools that take nothing, and for tools that take a value, once for each value
    in the evidence and once for a value that is not in it."""
    from afa.case_tools import case_dispatch
    from afa.models import ToolCall
    from afa.tools import dispatch
    texts, index, fixed, openq = [], {}, {}, {}
    def keep(t):
        if t not in index: index[t] = len(texts); texts.append(t)
        return index[t]
    raw = {h: "\n".join(p.read_text(encoding="utf-8-sig", errors="replace") for p in sorted(__import__("pathlib").Path(case.packages[h]).rglob("*.json"))) for h in case.evidence}
    everything = "\n".join(raw.values()) + json.dumps(case.campaign, default=str) + json.dumps([vars(e) for e in case.evidence.values()], default=str)
    ips, files, hashes = ({m.group(0) for m in rx.finditer(everything.replace("\\\\", "\\"))} for rx in (P.IP_RE, P.FILE_RE, P.HASH_RE))
    ips = set().union(*(substrings(x, re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")) for x in ips))
    files = set().union(*(substrings(x, re.compile(r"[\w][\w.-]*\.(?:exe|dll|ps1|bat|dit)", re.I)) for x in files))
    records = {m for m in re.findall(r"\b\d{2,9}\b", everything)}
    accounts = {a for h in case.campaign["hosts"] for a in h.get("accounts", [])}
    src = inspect.getsource(P.OfflinePlanner._plan) + inspect.getsource(P.CaseOfflinePlanner._plan)
    def one(host, name, args):
        ev = case.evidence[host] if host else None
        c = ToolCall(name=name, args=args, result=dispatch(name, args, ev) if host else case_dispatch(name, args, case))
        return P.OfflinePlanner()._compose("", [c]) if host else P.CaseOfflinePlanner._compose([c])
    def fix(host, name, args): fixed[f"{host}|{name}|{json.dumps(args, sort_keys=True, separators=(',', ':'))}"] = keep(one(host, name, args))
    def values(host, name, arg, vals, unknown, rest={}, number=False):
        def shaped(v):
            if number: return one(host, name, {**rest, arg: int(v)}).replace(str(int(v)), "\x01") if v == unknown else one(host, name, {**rest, arg: int(v)})
            odd = next((w for k in range(1, 6) for w in ("".join(c.upper() if (i // k) % 2 else c.lower() for i, c in enumerate(v)), "".join(c.lower() if (i // k) % 2 else c.upper() for i, c in enumerate(v))) if w not in everything and w != v), v)
            a, b = one(host, name, {**rest, arg: v}), one(host, name, {**rest, arg: odd})
            if v == v.swapcase(): return a.replace(v, "\x01") if v == unknown else a
            out = b.replace(odd, "\x01")
            if out.replace("\x01", v) != a: raise SystemExit(f"{name}: the answer for {v!r} depends on its letter case")
            return out
        other = shaped(unknown)
        known = {str(int(v)) if number else v.lower(): keep(t) for v in sorted(vals) for t in [shaped(v)] if t != other and t.replace("\x01", v) != other.replace("\x01", v)}
        openq.setdefault(f"{host}|{name}", {"arg": arg, "by": {}})["by"][json.dumps(rest, separators=(",", ":"))] = {"known": known, "other": keep(other)}
    names = sorted(set(re.findall(r'\("(\w+)", \{', src)))
    host_tools = [n for n in names if not n.startswith("case_")]
    for h in case.evidence:
        for n in host_tools:
            if n in ("find_indicator", "event_source"): continue
            fix(h, n, {})
        fix(h, "network_connections", {"external_only": True}); fix(h, "search_events", {"event_id": 4688}); fix(h, "search_events", {"contains": "203.0.113"})
        values(h, "find_indicator", "value", ips | files, "Qzxqzx-none.exe")
        for n, a in (("execution_evidence", "program"), ("srum_usage", "program"), ("amcache_entries", "contains")):
            values(h, n, a, files, "Qzxqzx-none.exe")
        values(h, "event_source", "record_id", records, "987654321", number=True)
    for n in (n for n in names if n.startswith("case_")):
        if n in ("case_find_indicator", "case_event_source", "case_name_records", "case_host_findings"): continue
        fix("", n, {})
    for k in ("service", "driver", "task", "autorun", "process"):
        fix("", "case_rare_items", {"kind": k})
        for h in case.evidence: fix("", "case_rare_items", {"kind": k, "host": h})
    for h in case.evidence:
        for n in ("case_rare_items", "case_hunt", "case_timeline", "case_host_findings"): fix("", n, {"host": h})
        values("", "case_event_source", "record_id", records, "987654321", {"host": h}, number=True)
    values("", "case_event_source", "record_id", records, "987654321", number=True)
    values("", "case_find_indicator", "value", ips | files | hashes | accounts, "Qzxqzx-none.exe")
    values("", "case_name_records", "address", {x for x in ips if all(str(int(o)) == o and int(o) < 256 for o in x.split("."))}, "240.9.9.9"); a = openq["|case_name_records"]
    del openq["|case_name_records"]; values("", "case_name_records", "name", set(), "qzxqzx.example")
    openq["|case_name_records"]["name_by"] = openq["|case_name_records"]["by"]; openq["|case_name_records"]["address_by"] = a["by"]
    known = {"ips": sorted(ips), "files": sorted(files), "hashes": sorted(hashes), "records": sorted(records), "accounts": sorted(accounts)}
    return {"texts": texts, "fixed": fixed, "open": openq}, known

def questions(P, known, hosts, tests):
    """Real questions, every keyword the rules know, and random mixes of them."""
    src = inspect.getsource(P)
    said = set()
    for t in tests: said |= set(re.findall(r'"([A-Z][^"\\{}\n]{8,140}[?.])"', t.read_text(encoding="utf-8")))
    keys = sorted({k for k in re.findall(r'"([a-z0-9][a-z0-9 .&-]{2,40})"', src)})
    r = random.Random(7)
    pick = lambda xs: r.choice(xs)
    vals = known["ips"] + known["files"] + known["hashes"] + known["accounts"] + ["198.18.0.9", "evil.exe", "Nothing.PS1", "a" * 32]
    out = sorted(said) + [f"{k}?" for k in keys] + [f"What about {k} on {h}?" for k in keys[::3] for h in hosts]
    forms = ["Is there evidence of {v}?", "did {v} run?", "Where else does {v} appear?", "What did {v} connect to on {h}?", "how much data did {v} send", "amcache {v}", "Who had the DHCP lease for {v}?",
             "record {n}", "Where did record {n} on {h} come from?", "#{n}", "{k} {k2} {v}", "{k} and {k2}", "did they {k} the {k2} on {h}", "Which {k} was {k2} in memory?", "{h} {k}", "what is {v}", "file {v}"]
    for _ in range(9000):
        q = pick(forms).format(v=pick(vals), h=pick(hosts), n=pick(known["records"] + ["777777"]), k=pick(keys), k2=pick(keys))
        out.append(pick([q, q, q.upper(), q.lower(), q.capitalize()]))
    return list(dict.fromkeys(out)) + ["", "what's the weather", "who won the super bowl?", "Did they steal any passwords?", "how did they persist"]

def check(js, bank_, api, qs, hosts):
    prog = js + "const fs=require('fs');const {b,q}=JSON.parse(fs.readFileSync(0,'utf8'));process.stdout.write(JSON.stringify(q.map(([x,h])=>{try{return askEngine(x,h,b)}catch(e){return {error:String(e)}}})));"
    r = random.Random(3)
    pairs = [(q, "") for q in qs] + [(q, r.choice(hosts)) for q in qs]
    import tempfile, os
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as f: f.write(prog)
    done = subprocess.run(["node", f.name], input=json.dumps({"b": bank_, "q": pairs}), capture_output=True, text=True, encoding="utf-8")
    os.unlink(f.name)
    if done.returncode: raise SystemExit("Ask check: " + done.stderr[-1500:])
    wrong = []
    for (q, h), got in zip(pairs, json.loads(done.stdout)):
        want = api(q, h)
        if got != want: wrong.append((q, h, got, want))
    return len(pairs), wrong

# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Инвентарь маршрутов api.py разбором AST: маршрут, строка, проверки роли в теле ветки."""
import ast
import re
from pathlib import Path
SRC=Path(__file__).resolve().parents[1]/"padam"/"api.py"
text=SRC.read_text(encoding="utf-8"); L=text.splitlines(); tree=ast.parse(text)
def consts(name):
    s=set()
    for n in tree.body:
        if isinstance(n,ast.Assign) and getattr(n.targets[0],'id','')==name: s|=set(ast.literal_eval(n.value))
        if isinstance(n,ast.AugAssign) and getattr(n.target,'id','')==name: s|=set(ast.literal_eval(n.value))
    return s
OG,OP=consts("OWNER_GET"),consts("OWNER_POST")
def paths(test):
    out=[]
    for c in ast.walk(test):
        if isinstance(c,ast.Compare) and ast.unparse(c.left) in("self.path","путь.path") and isinstance(c.ops[0],(ast.Eq,ast.In)):
            v=c.comparators[0]
            if isinstance(v,ast.Constant): out.append((v.value,"=="))
            elif isinstance(v,(ast.Tuple,ast.Set,ast.List)): out+=[(e.value,"==") for e in v.elts]
        if isinstance(c,ast.Call) and ast.unparse(c.func) in("self.path.startswith","путь.path.startswith"):
            a=c.args[0]
            if isinstance(a,ast.Constant): out.append((a.value,"prefix"))
    return out
def inventory():
    res=[]
    cls=[n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=="Handler"][0]
    for fn in cls.body:
        if not isinstance(fn,ast.FunctionDef) or fn.name not in("_handle_get","_handle_post"): continue
        meth="GET" if fn.name=="_handle_get" else "POST"
        auth=[n.lineno for n in ast.walk(fn) if isinstance(n,ast.If) and "_authorized" in ast.unparse(n.test)][0]
        def visit(stmts,top=True):
            for n in stmts:
                if isinstance(n,ast.Try): visit(n.body)
                elif isinstance(n,ast.With): visit(n.body)
                elif isinstance(n,ast.If):
                    ps=paths(n.test)
                    if not ps: continue
                    body=n.body; seg="\n".join(ast.unparse(b) for b in body)
                    g=[]
                    for b in body:
                        for c in ast.walk(b):
                            if isinstance(c,ast.Call):
                                f=ast.unparse(c.func)
                                if f.startswith("roles.") and ("require" in f or "check" in f): g.append((c.lineno,f[6:]))
                            if isinstance(c,ast.If) and re.search(r"is_owner|actor\.role",ast.unparse(c.test)): g.append((c.lineno,"if "+ast.unparse(c.test)[:70]))
                    first=body[0]
                    uncond=any(isinstance(b,ast.Expr) and "roles.require_owner" in ast.unparse(b) for b in body)
                    for p,k in ps:
                        o=OG if meth=="GET" else OP
                        base=p.split("?")[0].rstrip("/") or "/"
                        inlist=base in o or any(base.startswith(r+"/") for r in o)
                        res.append(dict(method=meth,path=p,kind=k,line=n.lineno,pre_auth=n.lineno<auth,uncond=uncond,guards=sorted(set(g)),actor="actor=actor" in seg or "actor" in seg,inlist=inlist,end=n.body[-1].end_lineno))
        visit(fn.body)
    return res

"""Offline evidence review for a single local analyst."""
import csv, io, json, os, re, sqlite3
import xml.etree.ElementTree as ET
from contextlib import contextmanager, closing
from pathlib import Path
from datetime import datetime, timezone
from ipaddress import ip_address
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, Field
from typing import Literal

ROOT = Path(__file__).parent
app = FastAPI(title="Surface Ledger")
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
Risk = Literal["Low", "Medium", "High", "Critical"]


@app.middleware("http")
async def local(request: Request, call_next):
    if request.method != "GET":
        if request.headers.get("x-ledger") != "1" or request.headers.get("sec-fetch-site","same-origin") not in ("same-origin","none"):
            return JSONResponse({"detail":"Local requests only"},403)
        if not request.headers.get("content-length","").isdigit() or int(request.headers["content-length"]) > 3000000:
            return JSONResponse({"detail":"Max 3 MB per request"},413)
    response = await call_next(request)
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cache-Control"] = "no-store"
    return response


@contextmanager
def database():
    url = os.getenv("ASM_DATABASE_URL")
    if url:
        import psycopg
        db = psycopg.connect(url)
    else:
        db = sqlite3.connect(os.getenv("ASM_FILE", str(ROOT/"inventory.db")), timeout=10)
    with closing(db), db:
        if not url:
            db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS ledger (id INTEGER PRIMARY KEY, payload TEXT NOT NULL)")
        db.execute("""INSERT INTO ledger VALUES(1,'{"assets":{},"history":[]}') ON CONFLICT(id) DO NOTHING""")
        state = json.loads(db.execute("SELECT payload FROM ledger WHERE id=1" + (" FOR UPDATE" if url else "")).fetchone()[0])
        before = json.dumps(state)
        yield state
        after = json.dumps(state)
        if after != before:
            db.execute("UPDATE ledger SET payload=" + ("%s" if url else "?") + " WHERE id=1",(after,))


def require(condition, message):
    if not condition:
        raise HTTPException(422,message)


def host(value):
    name = value.strip().lower().removesuffix(".")
    try:
        return str(ip_address(name))
    except ValueError:
        require(len(name)<=253 and "." in name and not name.replace(".","").isdigit() and
                all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in name.split(".")), "Invalid asset name or IP")
        return name


def rows(data, header):
    try:
        reader = csv.reader(io.StringIO(data.lstrip("\ufeff")),strict=True)
        require(next(reader,None)==header.split(","),"Expected CSV header " + header)
        for row in reader:
            if row:
                require(len(row)==len(header.split(",")) and all(0<len(v.strip())<=512 for v in row),"Check CSV line "+str(reader.line_num))
                yield [v.strip() for v in row]
    except csv.Error:
        raise HTTPException(422,"Invalid CSV")


class Scope(BaseModel):
    assets: str
    approval: str = Field(min_length=3,max_length=150)
    verified: bool


class Snapshot(BaseModel):
    label: str = Field(min_length=1,max_length=80)
    dns: str = ""
    xml: str = ""


class Assignment(BaseModel):
    asset: str
    owner: str = Field(min_length=1,max_length=80)
    risk: Risk


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@app.get("/")
def index():
    return FileResponse(ROOT/"index.html")


@app.get("/api/state")
def state():
    with database() as s:
        return s


@app.post("/api/scope")
def approve(body: Scope):
    require(body.verified and len(body.approval.strip())>=3,"Verify written authorization and enter its reference")
    with database() as s:
        count = 0
        for asset,owner,risk in rows(body.assets,"asset,owner,risk"):
            key = host(asset)
            require(key not in s["assets"],"Already approved: "+key)
            require(risk in ("Low","Medium","High","Critical") and len(owner)<=80,"Invalid owner or risk")
            s["assets"][key] = dict(owner=owner,risk=risk,approval=body.approval,created=now())
            count += 1
        require(count,"No assets supplied")
        return {"added":count}


@app.post("/api/assign")
def assign(body: Assignment):
    with database() as s:
        require(body.asset in s["assets"] and body.owner.strip(),"Check asset and owner")
        s["assets"][body.asset].update(owner=body.owner.strip(),risk=body.risk)
    return {"saved":True}


def evidence(body, assets):
    result = {}
    def add(asset, key, value):
        asset = host(asset)
        require(asset in assets,"Outside approved inventory: "+asset)
        item = result.setdefault(asset,{})
        require(key not in item or item[key]==value,"Conflicting service metadata")
        item[key] = value

    if body.dns.strip():
        for name,kind,value in rows(body.dns,"asset,type,value"):
            kind = kind.upper()
            require(kind in "A AAAA NS CNAME MX TXT SOA CAA SRV PTR".split(),"Unsupported record type")
            if kind in ("A","AAAA"):
                try:
                    address = ip_address(value)
                except ValueError:
                    raise HTTPException(422,"Invalid DNS address")
                require(address.version==(4 if kind=="A" else 6),"Wrong IP version")
                value = str(address)
            add(name,"DNS "+kind+" "+value,"")
    if body.xml.strip():
        raw = body.xml.strip().replace("<!DOCTYPE nmaprun>","")
        require("<!DOCTYPE" not in raw and "<!ENTITY" not in raw,"Custom DTDs forbidden")
        try:
            root = ET.fromstring(raw)
        except (ET.ParseError,ValueError,LookupError):
            raise HTTPException(422,"Invalid XML")
        require(root.tag=="nmaprun" and root.findall("host"),"Expected Nmap hosts")
        for node in root.findall("host"):
            ips = [a.get("addr","") for a in node.findall("address") if a.get("addrtype") in ("ipv4","ipv6")]
            require(len(ips)==1,"Expected one IP per host")
            try:
                ip = str(ip_address(ips[0]))
            except ValueError:
                raise HTTPException(422,"Invalid report IP")
            require(ip in assets,"Unapproved report IP: "+ip)
            for p in node.findall("ports/port"):
                if p.find("state") is None or p.find("state").get("state")!="open":
                    continue
                proto,num = p.get("protocol"),p.get("portid","")
                require(proto in ("tcp","udp","sctp") and re.fullmatch("[0-9]{1,5}",num) and 0<int(num)<=65535,"Invalid service")
                svc = p.find("service")
                meta = {} if svc is None else svc.attrib
                add(ip,proto+"/"+str(int(num))," ".join(meta.get(k,"") for k in ("name","product","version")).strip() or "unknown")
    require(result,"No DNS or open service evidence. Empty snapshots are blocked.")
    return result


def compare(old,new):
    changes = []
    def log(asset,event,detail):
        changes.append(dict(asset=asset,event=event,detail=detail,reviewed=None))
    for asset in sorted(old.keys() | new.keys()):
        a,b = old.get(asset,{}),new.get(asset,{})
        if not a:
            log(asset,"Newly observed asset","First seen since previous snapshot")
        if not b:
            log(asset,"Asset absent","Check report coverage")
        for key in sorted(a.keys() | b.keys()):
            if key not in a:
                log(asset,"DNS added" if key.startswith("DNS ") else "New open port",key+" "+b[key])
            elif key not in b and b:
                log(asset,"No longer observed",key+" "+a[key])
            elif key in b and a[key]!=b[key]:
                log(asset,"Service changed",key+" "+a[key]+" -> "+b[key])
    return changes


@app.post("/api/snapshots")
def snapshot(body: Snapshot):
    with database() as s:
        history = s["history"]
        require(body.label.strip() and all(x["label"]!=body.label.strip() for x in history),"Use a unique snapshot label")
        data = evidence(body,s["assets"])
        changes = compare(history[-1]["data"],data) if history else []
        history.append(dict(label=body.label.strip(),time=now(),data=data,changes=changes))
        return {"changes":len(changes)}


@app.post("/api/review/{number}/{index}")
def review(number:int,index:int):
    with database() as s:
        require(0<=number<len(s["history"]) and 0<=index<len(s["history"][number]["changes"]),"Unknown review")
        change = s["history"][number]["changes"][index]
        change["reviewed"] = change["reviewed"] or now()
    return {"saved":True}


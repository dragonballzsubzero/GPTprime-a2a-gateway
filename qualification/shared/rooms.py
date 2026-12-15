"""Short-lived, pull-based allocation. The server accepts only scores for the fixed public workload."""
from dataclasses import dataclass
import hashlib
import hmac
import secrets
import threading
import time
import statistics

import fabric as f

LEASE = 8.0
TTL = 600
MAX_CLIENTS = 8


@dataclass
class Claim:
    owner: str
    token: str
    until: float


def key():
    return secrets.token_hex(24)


def digest(value):
    if not isinstance(value,str) or len(value)!=48:
        raise PermissionError("invalid key")
    return hashlib.sha256(value.encode()).digest()


class Room:
    def __init__(self, reference, admin, join, clock=time.monotonic):
        self.ref=reference
        self.clock=clock
        self.admin=digest(admin)
        self.join=digest(join)
        self.created=clock()
        self.expires=self.created+TTL
        self.state="waiting"
        self.mode=None
        self.started=None
        self.elapsed=None
        self.result=None
        self.output=None
        self.hedged=0
        self.retired=0
        self.observations=[]
        self.expired=0
        self.rejects=0
        self.peak=0
        self.lock=threading.RLock()
        self.leases={}
        self.scores={}
        self.peers={}
        self.failed=set()
        self.contributions={}
        self.out=[]
        self.share=False

    def authorize(self,token,admin=False):
        d=digest(token)
        if not hmac.compare_digest(d,self.admin) and (admin or not hmac.compare_digest(d,self.join)):
            raise PermissionError()
        self.renew()

    def renew(self):
        now=self.clock()
        if now>=self.expires:
            self.state="expired"
            raise TimeoutError()
        for num,lease in list(self.leases.items()):
            if now>=lease.until:
                self.leases.pop(num)
                self.expired+=1
                self.failed.add(num)

    def add(self,worker,kind):
        if kind not in ("CPU","WebGPU","Software GPU","Service CPU"):
            raise ValueError("unknown engine")
        if worker in self.peers or self.state not in ("waiting","running"):
            raise ValueError("registration")
        if len(self.peers)>=MAX_CLIENTS and kind!="Service CPU":
            raise BlockingIOError()
        self.peers[worker]=dict(name="Service" if kind=="Service CPU" else "Worker "+str(1+len(self.peers)),
                                kind=kind,tiles=0)

    def start(self,mode,share):
        self.renew()
        if self.state!="waiting" or mode not in ("direct","recover") or type(share)!=bool:
            raise ValueError("invalid start")
        if not self.peers:
            raise ValueError("need a browser")
        self.mode,self.share=mode,share
        self.state="running"
        self.started=self.clock()
        if mode=="recover":
            self.out=f.assigned(0)
        if share:
            self.add("server","Service CPU")

    def take(self,worker):
        self.renew()
        if worker not in self.peers:
            raise PermissionError()
        if self.state!="running":
            return None
        if any(v.owner==worker for v in self.leases.values()):
            raise BlockingIOError("one active lease per worker")
        options=[]
        spare=[]
        # Race one spare only when all regular work is assigned. Bound the
        # trigger using measured round trips, never a single stalled worker.
        delay=min(2.0,max(0.5,3*statistics.median(self.observations[-16:]))) if self.observations else 2.0
        for stripe in range(f.STRIPES):
            channels=range(stripe*f.N,(stripe+1)*f.N)
            used=sum(n in self.scores or n in self.leases for n in channels)
            if used>=f.K:
                waiting=[n for n in channels if n in self.leases]
                if used==f.K and waiting and self.mode=="direct":
                    oldest=min(self.leases[n].until-LEASE for n in waiting)
                    if self.clock()-oldest>=delay:
                        for n in channels:
                            if n not in self.scores and n not in self.leases and n not in self.failed:
                                spare.append((oldest,n))
                continue
            mine=sum(self.contributions.get(n)==worker for n in channels)
            for n in channels:
                if n in self.scores or n in self.leases or n in self.out:
                    continue
                # Spread a worker across stripes. A parity tile is preferable to a timed-out tile.
                options.append(((n in self.failed,mine,used,n%f.N==f.K,n),n))
        if options:
            n=min(options)[1]
        elif spare:
            n=min(spare)[1]
            self.hedged+=1
        else:
            return None
        ticket=key()
        self.leases[n]=Claim(worker,ticket,self.clock()+LEASE)
        self.peak=max(self.peak,len(self.leases))
        return {"number":n,"ticket":ticket}

    def submit(self,worker,number,ticket,values):
        self.renew()
        if type(number)!=int or not isinstance(ticket,str):
            raise ValueError()
        claim=self.leases.get(number)
        if (self.state!="running" or claim is None or claim.owner!=worker
                or not secrets.compare_digest(claim.token,ticket)):
            raise PermissionError("stale or foreign submission")
        del self.leases[number]
        try:
            f.validate(self.ref,number,values)
        except (ValueError,OverflowError,TypeError):
            self.failed.add(number)
            self.rejects+=1
            raise ValueError("invalid score") from None
        self.observations.append(max(0,self.clock()-(claim.until-LEASE)))
        self.scores[number]=list(values)
        base=number//f.N*f.N
        if sum(n in self.scores for n in range(base,base+f.N))==f.K:
            # Never count an original and its later substitute twice.
            for other in range(base,base+f.N):
                if self.leases.pop(other,None) is not None:
                    self.retired+=1
        self.contributions[number]=worker
        self.peers[worker]["tiles"]+=1
        if len(self.scores)==f.STRIPES*f.K:
            try:
                self.result,self.output=f.decode(self.scores,self.ref)
            except ValueError:
                self.state="failed"
                raise
            self.elapsed=round((self.clock()-self.started)*1000)
            self.state="verified"

    def status(self):
        self.renew()
        return dict(state=self.state,mode=self.mode,workers=list(self.peers.values()),
                    count=len(self.scores),total=f.STRIPES*f.K,
                    peak_leases=self.peak,rejected=self.rejects,expired=self.expired,
                    hedged=self.hedged,retired=self.retired,
                    result=self.result,elapsed_ms=self.elapsed,
                    remaining_s=max(0,int(self.expires-self.clock())),
                    parity=sum(n%f.N==f.K for n in self.scores))

    def report(self):
        if self.state!="verified":
            raise ValueError("unfinished")
        return dict(self.status(),version="1.12",source=f.SHA,revision=f.REV,
                    seed=0,rows=f.ROWS,columns=f.WIDTH,vectors=f.BATCH,withheld=self.out,
                    contributions={str(k):self.peers[v]["name"] for k,v in self.contributions.items()},
                    scores=self.output)

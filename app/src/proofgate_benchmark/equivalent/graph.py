"""Native Relate adapter over the same fixture, intervals, decisions and unique receipts."""

from contextlib import contextmanager
import relate
from .model import GROUPS, KINDS, OPEN_END, accepted, amount, binding, lane

ROUTE = ":REQUIRES|ATTESTED_BY|DERIVED_FROM|SUPPLIED_BY*1..4"
IMPACT = f"MATCH (s:Source {{id:$source}})<-[{ROUTE}]-(a:Action) RETURN a.num AS num"
EVALUATE = (
    f"MATCH (v:Version)-[:REVISION_OF]->(s:SourceSOURCE)<-[{ROUTE}]-(a:Action) "
    "WHERE v.start<=$cut AND v.stop>$cut RETURN a.num AS a,a.amount AS price,v.id AS v,v.valid AS valid"
)
TRACE = (
    f"MATCH p=(a:Action {{num:$action}})-[{ROUTE}]->(s:Source) "
    "MATCH (v:Version)-[:REVISION_OF]->(s) WHERE v.start<=$cut AND v.stop>$cut "
    "RETURN [n IN nodes(p) | n.id] AS ids,[r IN relationships(p) | type(r)] AS kinds,"
    "v.id AS v,v.valid AS valid,a.amount AS price"
)


class Graph:
    def __init__(self, path):
        self.db = relate.connect(str(path))

    def close(self):
        self.db.close()

    def query(self, text, **bindings):
        return self.db.execute(text, bindings).data()

    @contextmanager
    def tx(self):
        self.db.autocommit = False
        try:
            yield
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise
        finally:
            self.db.autocommit = True

    def seed(self, count):
        for label, prop in (
            ("Entry", "id"),
            ("Source", "id"),
            ("Action", "num"),
            ("Version", "id"),
            ("Policy", "id"),
            ("Grant", "actor"),
            ("Effect", "action"),
            ("Receipt", "action"),
            ("Receipt", "key"),
            ("Receipt", "id"),
            ("Attempt", "n"),
        ):
            self.query(f"CREATE CONSTRAINT uq_{label}_{prop} FOR (n:{label}) REQUIRE n.{prop} IS UNIQUE")
        self.query("CREATE RANGE INDEX review_history FOR (n:Review) ON (n.action,n.cut,n.mode)")
        with self.tx():
            for group in range(GROUPS):
                nodes = lane(group)
                for node, kind in nodes:
                    self.query(f"CREATE (:Entry:{kind} {{id:$id}})", id=node)
                for (origin, _), (target, _), kind in zip(nodes, nodes[1:], KINDS):
                    self.query(
                        f"MATCH (a:Entry {{id:$a}}),(b:Entry {{id:$b}}) CREATE (a)-[:{kind}]->(b)",
                        a=origin,
                        b=target,
                    )
                self.query(
                    "MATCH (s:Source {id:$source}) CREATE (:Version {id:$id,start:1,stop:$end,"
                    "valid:true})-[:REVISION_OF]->(s)",
                    source=nodes[-1][0],
                    id=f"v-{group}-1",
                    end=OPEN_END,
                )
                for start in range(group, count, 4096):
                    batch = [
                        {"id": str(i), "num": i, "price": amount(i), "binding": binding(i)}
                        for i in range(start, min(start + 4096, count), GROUPS)
                    ]
                    self.query(
                        "MATCH (h:Entry {id:$head}) UNWIND $rows AS x "
                        "CREATE (:Action {id:x.id,num:x.num,amount:x.price,binding:x.binding})-[:REQUIRES]->(h)",
                        head=nodes[0][0],
                        rows=batch,
                    )
            self.query("CREATE (:Policy {id:'p1',start:1,stop:$end,threshold:650})", end=OPEN_END)
            self.query("CREATE (:Grant {actor:'operator',op:'EXECUTE',scope:'fixture'})")

    def inventory(self):
        return self.query("MATCH (n) RETURN count(n) AS n")[0]["n"]

    def change(self, cut):
        with self.tx():
            self.query(
                "MATCH (v:Version {id:$prior})-[:REVISION_OF]->(s:Source) WHERE v.stop=$end SET v.stop=$cut "
                "CREATE (next:Version {id:$id,start:$cut,stop:$end,valid:$valid})-[:REVISION_OF]->(s),"
                "(next)-[:SUPERSEDES]->(v)",
                prior=f"v-0-{cut - 1}",
                id=f"v-0-{cut}",
                cut=cut,
                end=OPEN_END,
                valid=cut == 3,
            )
            if cut == 3:
                self.query(
                    "MATCH (p:Policy {id:'p1'}) SET p.stop=3 "
                    "CREATE (:Policy {id:'p2',start:3,stop:$end,threshold:500})-[:SUPERSEDES]->(p)",
                    end=OPEN_END,
                )

    def impact(self):
        return [row["num"] for row in self.query(IMPACT, source="source-0")]

    def current_cut(self):
        return max(
            self.query(f"MATCH (n:{label}) RETURN max(n.start) AS cut")[0]["cut"]
            for label in ("Version", "Policy")
        )

    def replacements(self):
        return [
            (r["id"], r["prior"])
            for r in self.query("MATCH (v)-[:SUPERSEDES]->(p) RETURN v.id AS id,p.id AS prior ORDER BY id")
        ]

    def policy(self, cut):
        (row,) = self.query(
            "MATCH (p:Policy) WHERE p.start<=$cut AND p.stop>$cut RETURN p.id AS id,p.threshold AS threshold",
            cut=cut,
        )
        return row["id"], row["threshold"]

    def evaluate(self, cut, full):
        _, threshold = self.policy(cut)
        query = EVALUATE.replace("SOURCE", "" if full else " {id:$source}")
        return [
            (r["a"], r["v"], accepted(r["price"], r["valid"], threshold))
            for r in self.query(query, source="source-0", cut=cut)
        ]

    def trace(self, action, cut):
        (row,) = self.query(TRACE, action=action, cut=cut)
        policy, threshold = self.policy(cut)
        return {
            "action": action,
            "cut": cut,
            "path": row["ids"],
            "kinds": row["kinds"],
            "version": row["v"],
            "policy": policy,
            "allow": accepted(row["price"], row["valid"], threshold),
        }

    def reviews(self, rows):
        self.query(
            "UNWIND $rows AS r CREATE (:Review {action:r.action,cut:r.cut,mode:r.mode,"
            "version:r.version,allow:r.allow})",
            rows=rows,
        )

    def read_reviews(self, action):
        rows = self.query(
            "MATCH (r:Review {action:$action}) RETURN r.cut AS cut,r.mode AS mode,"
            "r.version AS version,r.allow AS allowed ORDER BY cut,mode",
            action=action,
        )
        return [(r["cut"], r["mode"], r["version"], r["allowed"]) for r in rows]

    def grant(self, actor):
        return bool(
            self.query(
                "MATCH (g:Grant {actor:$actor,op:'EXECUTE',scope:'fixture'}) RETURN g.actor AS actor",
                actor=actor,
            )
        )

    def stored_binding(self, action):
        return self.query("MATCH (a:Action {num:$action}) RETURN a.binding AS binding", action=action)[0][
            "binding"
        ]

    def prior(self, action, key):
        rows = self.query(
            "MATCH (r:Receipt) WHERE r.action=$action OR r.key=$key "
            "RETURN r.action AS a,r.key AS k,r.id AS id",
            action=action,
            key=key,
        )
        return [(r["a"], r["k"], r["id"]) for r in rows]

    def audit(self, n, action, cut, actor, reason, trace):
        self.query(
            "CREATE (:Attempt {n:$n,action:$action,cut:$cut,actor:$actor,reason:$reason,"
            "version:$version,policy:$policy})",
            n=n,
            action=action,
            cut=cut,
            actor=actor,
            reason=reason,
            version=trace["version"],
            policy=trace["policy"],
        )

    def effect(self, action, key, receipt, offered):
        self.query(
            "CREATE (:Receipt {action:$a,key:$k,id:$id})-[:CONFIRMS]->(:Effect {action:$a,binding:$binding})",
            a=action,
            k=key,
            id=receipt,
            binding=offered,
        )

    def ledger(self):
        return [
            [tuple(row.values()) for row in self.query(q)]
            for q in (
                "MATCH (e:Effect) RETURN e.action AS a,e.binding AS b ORDER BY a",
                "MATCH (r:Receipt)-[:CONFIRMS]->(e:Effect) RETURN r.action AS a,r.key AS k,r.id AS id ORDER BY a",
                "MATCH (r:Attempt) RETURN r.n AS n,r.action AS a,r.cut AS cut,r.actor AS actor,r.reason AS reason,"
                "r.version AS v,r.policy AS p ORDER BY n",
            )
        ]

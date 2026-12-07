"""Indexed SQLite adjacency, version intervals and a transactional fictional receipt ledger."""

import sqlite3
from contextlib import contextmanager
from .model import GROUPS, KINDS, OPEN_END, accepted, amount, binding, lane

ALLOWED_EDGES = "'REQUIRES','ATTESTED_BY','DERIVED_FROM','SUPPLIED_BY'"
# Use a reverse covering index and keep recursion bounded to the same four hops as Cypher.
IMPACT = f"""WITH RECURSIVE upstream(id,n) AS (
  VALUES(:source,0) UNION ALL
  SELECT e.origin,u.n+1 FROM upstream u JOIN edge e ON e.target=u.id
  WHERE e.kind IN ({ALLOWED_EDGES}) AND u.n<4
) SELECT a.num FROM upstream u JOIN action a ON a.id=u.id"""

ALL = f"""WITH RECURSIVE upstream(source,id,n) AS (
 SELECT id,id,0 FROM source WHERE (:full OR id=:source)
 UNION ALL SELECT u.source,e.origin,u.n+1 FROM upstream u JOIN edge e ON e.target=u.id
 WHERE e.kind IN ({ALLOWED_EDGES}) AND u.n<4
) SELECT a.num,a.amount,v.id,v.valid FROM upstream u JOIN action a ON a.id=u.id
 JOIN version v ON v.source=u.source AND v.start<=:cut AND v.stop>:cut"""

TRACE = f"""WITH RECURSIVE path(id,ids,kinds,n) AS (
 VALUES(:action,:action,'',0) UNION ALL
 SELECT e.target,p.ids||'/'||e.target,p.kinds||'/'||e.kind,p.n+1
 FROM path p JOIN edge e ON e.origin=p.id WHERE e.kind IN ({ALLOWED_EDGES}) AND p.n<4
) SELECT p.ids,p.kinds,v.id,v.valid FROM path p JOIN version v ON v.source=p.id
 WHERE v.start<=:cut AND v.stop>:cut"""


class Sql:
    def __init__(self, path):
        self.db = sqlite3.connect(path, isolation_level=None)
        assert self.db.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA synchronous=FULL")
        assert self.db.execute("PRAGMA synchronous").fetchone() == (2,)

    def close(self):
        self.db.close()

    @contextmanager
    def tx(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def seed(self, count):
        self.db.executescript("""
          CREATE TABLE source(id TEXT PRIMARY KEY) WITHOUT ROWID;
          CREATE TABLE route(id TEXT PRIMARY KEY,kind TEXT) WITHOUT ROWID;
          CREATE TABLE action(id TEXT PRIMARY KEY,num INTEGER UNIQUE,amount INTEGER,binding TEXT) WITHOUT ROWID;
          CREATE TABLE edge(origin TEXT,target TEXT,kind TEXT,PRIMARY KEY(origin,kind,target)) WITHOUT ROWID;
          CREATE INDEX incoming ON edge(target,kind,origin);
          CREATE TABLE version(id TEXT PRIMARY KEY,source TEXT REFERENCES source(id),start INT,stop INT,
                               valid INT,prior TEXT REFERENCES version(id));
          CREATE INDEX versions ON version(source,start,stop);
          CREATE TABLE policy(id TEXT PRIMARY KEY,start INT,stop INT,threshold INT,prior TEXT REFERENCES policy(id));
          CREATE INDEX policies ON policy(start,stop);
          CREATE TABLE grant_(actor TEXT PRIMARY KEY,op TEXT,scope TEXT);
          CREATE TABLE review(action INT,cut INT,mode TEXT,version TEXT,allow INT);
          CREATE INDEX history ON review(action,cut,mode);
          CREATE TABLE attempt(n INTEGER PRIMARY KEY,action INT,cut INT,actor TEXT,reason TEXT,version TEXT,policy TEXT);
          CREATE TABLE effect(action INT PRIMARY KEY,binding TEXT);
          CREATE TABLE receipt(action INT PRIMARY KEY REFERENCES effect(action),key TEXT UNIQUE,id TEXT UNIQUE);
        """)
        with self.tx():
            for g in range(GROUPS):
                nodes = lane(g)
                for node, kind in nodes[:-1]:
                    self.db.execute("INSERT INTO route VALUES(?,?)", (node, kind))
                self.db.execute("INSERT INTO source VALUES(?)", (nodes[-1][0],))
                self.db.executemany(
                    "INSERT INTO edge VALUES(?,?,?)",
                    [(src[0], dst[0], k) for src, dst, k in zip(nodes, nodes[1:], KINDS)],
                )
                self.db.execute(
                    "INSERT INTO version VALUES(?,?,?,?,?,?)",
                    (f"v-{g}-1", nodes[-1][0], 1, OPEN_END, 1, None),
                )
            self.db.executemany(
                "INSERT INTO action VALUES(?,?,?,?)",
                ((str(i), i, amount(i), binding(i)) for i in range(count)),
            )
            self.db.executemany(
                "INSERT INTO edge VALUES(?,?,?)",
                ((str(i), lane(i % GROUPS)[0][0], "REQUIRES") for i in range(count)),
            )
            self.db.execute("INSERT INTO policy VALUES('p1',1,?,650,NULL)", (OPEN_END,))
            self.db.execute("INSERT INTO grant_ VALUES('operator','EXECUTE','fixture')")
        self.db.execute("ANALYZE")

    def inventory(self):
        return sum(
            self.db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
            for table in ("source", "route", "action", "version", "policy", "grant_")
        )

    def change(self, cut):
        with self.tx():
            prior = f"v-0-{cut - 1}"
            self.db.execute("UPDATE version SET stop=? WHERE id=? AND stop=?", (cut, prior, OPEN_END))
            self.db.execute(
                "INSERT INTO version VALUES(?,?,?,?,?,?)",
                (f"v-0-{cut}", "source-0", cut, OPEN_END, cut == 3, prior),
            )
            if cut == 3:
                self.db.execute("UPDATE policy SET stop=3 WHERE id='p1'")
                self.db.execute("INSERT INTO policy VALUES('p2',3,?,500,'p1')", (OPEN_END,))

    def impact(self):
        return [r[0] for r in self.db.execute(IMPACT, {"source": "source-0"})]

    def current_cut(self):
        return self.db.execute(
            "SELECT MAX(cut) FROM (SELECT MAX(start) AS cut FROM version UNION ALL SELECT MAX(start) FROM policy)"
        ).fetchone()[0]

    def replacements(self):
        return sorted(
            (ident, prior)
            for name in ("policy", "version")
            for ident, prior in self.db.execute(f"SELECT id,prior FROM {name} WHERE prior IS NOT NULL")
        )

    def policy(self, cut):
        (row,) = self.db.execute(
            "SELECT id,threshold FROM policy WHERE start<=? AND stop>?", (cut, cut)
        ).fetchall()
        return row

    def evaluate(self, cut, full):
        _, threshold = self.policy(cut)
        # Separate plans allow SQLite to seek the single affected source.
        query = ALL.replace("(:full OR id=:source)", "1" if full else "id=:source")
        return [
            (a, v, accepted(price, valid, threshold))
            for a, price, v, valid in self.db.execute(query, {"source": "source-0", "cut": cut})
        ]

    def trace(self, action, cut):
        ((ids, kinds, version, valid),) = self.db.execute(TRACE, {"action": str(action), "cut": cut})
        policy, threshold = self.policy(cut)
        (price,) = self.db.execute("SELECT amount FROM action WHERE num=?", (action,)).fetchone()
        return {
            "action": action,
            "cut": cut,
            "path": ids.split("/"),
            "kinds": kinds.split("/")[1:],
            "version": version,
            "policy": policy,
            "allow": accepted(price, valid, threshold),
        }

    def reviews(self, rows):
        self.db.executemany("INSERT INTO review VALUES(:action,:cut,:mode,:version,:allow)", rows)

    def read_reviews(self, action):
        return self.db.execute(
            "SELECT cut,mode,version,allow FROM review WHERE action=? ORDER BY cut,mode", (action,)
        ).fetchall()

    def grant(self, actor):
        return bool(
            self.db.execute(
                "SELECT 1 FROM grant_ WHERE actor=? AND op='EXECUTE' AND scope='fixture'", (actor,)
            ).fetchone()
        )

    def stored_binding(self, action):
        return self.db.execute("SELECT binding FROM action WHERE num=?", (action,)).fetchone()[0]

    def prior(self, action, key):
        return self.db.execute(
            "SELECT action,key,id FROM receipt WHERE action=? OR key=?", (action, key)
        ).fetchall()

    def audit(self, n, action, cut, actor, reason, trace):
        self.db.execute(
            "INSERT INTO attempt VALUES(?,?,?,?,?,?,?)",
            (n, action, cut, actor, reason, trace["version"], trace["policy"]),
        )

    def effect(self, action, key, receipt, offered):
        self.db.execute("INSERT INTO effect VALUES(?,?)", (action, offered))
        self.db.execute("INSERT INTO receipt VALUES(?,?,?)", (action, key, receipt))

    def ledger(self):
        return [
            list(self.db.execute(q))
            for q in (
                "SELECT action,binding FROM effect ORDER BY action",
                "SELECT action,key,id FROM receipt ORDER BY action",
                "SELECT n,action,cut,actor,reason,version,policy FROM attempt ORDER BY n",
            )
        ]

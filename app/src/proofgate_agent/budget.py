"""Crash-safe counter of synthetic reservations across local sessions."""

from contextlib import contextmanager
import fcntl
import os
import sqlite3
import stat


class BudgetError(ValueError):
    @property
    def code(self):
        return str(self)


_SCHEMA = '''
CREATE TABLE IF NOT EXISTS pilot (id INTEGER PRIMARY KEY CHECK (id = 1), plan TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY, state TEXT NOT NULL CHECK (state IN ('ACTIVE', 'FINISHED', 'INTERRUPTED'))
);
CREATE UNIQUE INDEX IF NOT EXISTS one_active_run ON runs(state) WHERE state = 'ACTIVE';
CREATE TABLE IF NOT EXISTS reservations (
    run_id TEXT NOT NULL REFERENCES runs(run_id), generation INTEGER NOT NULL CHECK (generation > 0),
    microusd INTEGER NOT NULL CHECK (microusd > 0), PRIMARY KEY (run_id, generation)
);
'''


class OfflineBudget:
    def __init__(self, connection, plan):
        self._db = connection
        self._plan = plan

    def snapshot(self):
        runs, interrupted = self._db.execute(
            "SELECT count(*), coalesce(sum(state = 'INTERRUPTED'), 0) FROM runs",
        ).fetchone()
        generations, reserved = self._db.execute(
            'SELECT count(*), coalesce(sum(microusd), 0) FROM reservations',
        ).fetchone()
        return {'runs': runs, 'generations': generations, 'interrupted_runs': interrupted,
                'reserved_microusd': reserved}

    def require_capacity(self):
        if self.snapshot()['runs'] >= self._plan.max_runs:
            raise BudgetError('PILOT_RUN_LIMIT')

    def begin(self, run_id):
        self.require_capacity()
        try:
            with self._db:
                self._db.execute("INSERT INTO runs VALUES (?, 'ACTIVE')", (run_id,))
        except sqlite3.IntegrityError as error:
            raise BudgetError('RUN_ALREADY_ADMITTED') from error

    def reserve_generation(self, run_id):
        row = self._db.execute('SELECT state FROM runs WHERE run_id = ?', (run_id,)).fetchone()
        if row != ('ACTIVE',):
            raise BudgetError('RUN_NOT_ACTIVE')
        (used,) = self._db.execute('SELECT count(*) FROM reservations WHERE run_id = ?', (run_id,)).fetchone()
        if used >= self._plan.max_generations:
            raise BudgetError('GENERATION_LIMIT')
        totals = self.snapshot()
        reserve = self._plan.reserve_microusd
        if (totals['generations'] >= self._plan.max_total_generations
                or totals['reserved_microusd'] + reserve > self._plan.cap_microusd):
            raise BudgetError('PILOT_RESERVATION_LIMIT')
        with self._db:
            self._db.execute('INSERT INTO reservations VALUES (?, ?, ?)', (run_id, used + 1, reserve))
        return used + 1

    def finish(self, run_id):
        with self._db:
            cursor = self._db.execute("UPDATE runs SET state = 'FINISHED' WHERE run_id = ? AND state = 'ACTIVE'",
                                      (run_id,))
            if cursor.rowcount != 1:
                raise BudgetError('RUN_NOT_ACTIVE')


def _private_file(path):
    descriptor = os.open(path, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CREAT | os.O_RDWR, 0o600)
    info = os.fstat(descriptor)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        os.close(descriptor)
        raise BudgetError('PILOT_STORAGE_UNSAFE')
    return descriptor


@contextmanager
def _locked(path):
    descriptor = _private_file(path)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise BudgetError('PILOT_BUSY') from error
        yield
    finally:
        os.close(descriptor)


def _setup(db, plan):
    db.execute('PRAGMA synchronous = FULL')
    db.execute('PRAGMA foreign_keys = ON')
    db.executescript(_SCHEMA)
    with db:
        db.execute('INSERT OR IGNORE INTO pilot VALUES (1, ?)', (plan.digest,))
        if db.execute('SELECT plan FROM pilot').fetchone() != (plan.digest,):
            raise BudgetError('PILOT_PLAN_MISMATCH')
        db.execute("UPDATE runs SET state = 'INTERRUPTED' WHERE state = 'ACTIVE'")


@contextmanager
def open_budget(root, plan):
    with _locked(root / '.pg17-offline.lock'):
        path = root / 'pg17-offline-budget.sqlite3'
        os.close(_private_file(path))
        connection = sqlite3.connect(path)
        try:
            _setup(connection, plan)
            yield OfflineBudget(connection, plan)
        finally:
            connection.close()

"""Verifica el comparador, no el producto. Solo usa copias temporales y mutaciones de control."""
import csv
from pathlib import Path
from tempfile import TemporaryDirectory
from subprocess import run
from sys import executable
root=Path(__file__).resolve().parent
with (root/'objetivo_116.csv').open() as f:
    rows=list(csv.DictReader(f))
with TemporaryDirectory() as temp:
    a=Path(temp)/'a.csv'
    b=Path(temp)/'b.csv'
    def save(f,records):
        with f.open('w',newline='') as h:
            w=csv.DictWriter(h,fieldnames=rows[0].keys())
            w.writeheader()
            w.writerows(records)
    save(a,rows)
    def check(rs,code):
        save(b,rs)
        result=run([executable,'-B',str(root/'verificar_116.py'),str(a),str(b)],capture_output=True)
        if result.returncode!=code:
            raise RuntimeError(result.stdout+result.stderr)
    check(rows[::-1],0)
    check(rows[1:],1)
    check(rows+rows[:1],2)
    for i,k,val in [(8,'active_causes','CERTIFICATE_REVOKED'),(52,'state','VALIDATED'),(105,'effects','1'),(115,'amount_cents','38001'),(105,'receipts','1'),(8,'revoked_source','')]:
        edit=[dict(r) for r in rows]
        edit[i][k]=val
        check(edit,1)
    print('9/9 controles del comparador. No acredita corridas del producto.')

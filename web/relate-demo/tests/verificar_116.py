"""Oráculo privado de QA. Compara dos observaciones independientes contra 116 expectativas."""
import argparse
import csv
import sys
from pathlib import Path
from comparar import read, FIELDS

BASE = Path(__file__).resolve().parent

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('python_csv',type=Path)
    p.add_argument('wasm_csv',type=Path)
    a = p.parse_args()
    ref = BASE/'objetivo_116.csv'
    inputs = [ref, a.python_csv, a.wasm_csv]
    if any(x.samefile(y) for i,x in enumerate(inputs) for y in inputs[i+1:]):
        raise ValueError('Usá tres archivos distintos')
    expected, python, wasm = map(read, inputs)
    base = read(BASE/'esperado.csv')
    if len(expected)!=116 or len(base)!=52 or any(expected.get(k)!=v for k,v in base.items()):
        raise ValueError('Oráculo incompleto o divergente de R2')
    groups = {'R2':52,'U':48,'R':16}
    errors=0
    for name, actual in [('Python',python),('WASM',wasm)]:
        ok={g:0 for g in groups}
        for k in sorted(set(actual)|set(expected)):
            if k not in expected or k not in actual:
                print(name,k,'sobrante' if k in actual else 'ausente')
                errors+=1
                continue
            diff=[f for f in FIELDS if expected[k][f]!=actual[k][f]]
            if diff:
                print(name,k,'campos diferentes',','.join(diff))
                errors+=1
            else:
                ok['R2' if k in base else 'U' if k[0].startswith('U') else 'R']+=1
        print(name, ' | '.join(f'{g} {ok[g]}/{size}' for g,size in groups.items()))
    print('Diferencias totales',errors)
    return int(bool(errors))

if __name__=='__main__':
    try:
        sys.exit(main())
    except (OSError,csv.Error,ValueError) as err:
        print(err,file=sys.stderr)
        sys.exit(2)

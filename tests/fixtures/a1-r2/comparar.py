"""Compara la matriz normalizada. No ejecuta ProofGate ni verifica el origen de los datos."""
import argparse
import csv
import sys
from pathlib import Path

FIELDS = "sequence step event order_id amount_cents state active_causes revoked_source effects receipts".split()
KEY = ("sequence", "step", "order_id")

def read(path):
    data = {}
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream, strict=True)
        columns = reader.fieldnames or []
        if set(columns) != set(FIELDS) or len(columns) != len(FIELDS):
            raise ValueError(f"{path.name} requiere exactamente {', '.join(FIELDS)}")
        for row in reader:
            if None in row or None in row.values():
                raise ValueError(f"{path.name} contiene una fila irregular en {reader.line_num}")
            key = tuple(row[k] for k in KEY)
            if key in data:
                raise ValueError(f"{path.name} contiene una clave duplicada {key}")
            causes = row["active_causes"]
            row["active_causes"] = "|".join(sorted(causes.split("|"))) if causes else ""
            data[key] = row
    return data

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("observado", type=Path)
    args = parser.parse_args()
    ref = Path(__file__).resolve().with_name("esperado.csv")
    if args.observado.samefile(ref):
        raise ValueError("Usá el archivo observado de la corrida como entrada")
    expected = read(ref)
    actual = read(args.observado)
    if len(expected) != 52 or len({k[:2] for k in expected}) != 13:
        raise ValueError("La matriz de referencia está incompleta")
    errors = 0
    for key in sorted(expected.keys() | actual.keys()):
        if key not in expected or key not in actual:
            print(key, "sobrante" if key in actual else "ausente")
            errors += 1
            continue
        differences = [name for name in FIELDS if actual[key][name] != expected[key][name]]
        if differences:
            errors += 1
            print(key, ", ".join(f"{name} esperado={expected[key][name]!r} observado={actual[key][name]!r}" for name in differences))
    print(f"Esperadas {len(expected)} | Observadas {len(actual)} | Claves con diferencias {errors}")
    return int(errors != 0)

if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, csv.Error) as error:
        print(f"Entrada inválida. {error}", file=sys.stderr)
        sys.exit(2)

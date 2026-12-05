"""Build a self-contained, interactive dashboard from the clinic's anonymous CSV."""
import argparse
import csv
import json
from collections import Counter
from datetime import date
from pathlib import Path

TEMPLATE = Path(__file__).with_name("dashboard.template.html")


def load_rows(path):
    counts = Counter()
    with Path(path).open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if not {"vaccination_date", "species", "vaccine"} <= set(reader.fieldnames or ()):
            raise ValueError("Нужны столбцы vaccination_date, species, vaccine")
        for line, item in enumerate(reader, 2):
            try:
                month = date.fromisoformat(item["vaccination_date"]).isoformat()[:7]
                species, vaccine = (item[key].strip() for key in ("species", "vaccine"))
                count = int((item.get("dose_count") or item.get("count") or "1").strip())
                if not species or not vaccine or count < 1:
                    raise ValueError("пустая категория или недопустимое количество")
            except (ValueError, AttributeError) as exc:
                raise ValueError(f"Строка {line}: {exc}") from exc
            counts[month, species, vaccine] += count
    if not counts:
        raise ValueError("CSV не содержит записей")
    return [[*key, count] for key, count in sorted(counts.items())]


def build(source, target):
    rows = load_rows(source)
    payload = json.dumps(rows, ensure_ascii=False).replace("<", r"\u003c")
    html = TEMPLATE.read_text(encoding="utf-8")
    Path(target).write_text(html.replace("__DATA_JSON__", payload, 1), encoding="utf-8")
    return sum(row[3] for row in rows)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("source")
    cli.add_argument("target")
    opts = cli.parse_args()
    print(f"Учтено вакцинаций: {build(opts.source, opts.target)}")

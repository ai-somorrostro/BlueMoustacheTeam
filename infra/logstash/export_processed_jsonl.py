#!/usr/bin/env python3
"""Export processed Parquet datasets to JSONL for Logstash's file input."""

import argparse
from pathlib import Path

import polars as pl


CPE_COMPONENTS = pl.Struct(
    [
        pl.Field("fabricante", pl.String),
        pl.Field("producto", pl.String),
        pl.Field("version_producto", pl.String),
    ]
)


def parse_cpe_23(criteria):
    """Split a formatted CPE 2.3 name, honoring backslash-escaped separators."""
    if criteria is None:
        return {"fabricante": None, "producto": None, "version_producto": None}
    if not isinstance(criteria, str):
        raise TypeError("CPE criteria must be a string or null")

    fields = []
    current = []
    escaped = False
    for character in criteria:
        if escaped:
            current.append(character)
            escaped = False
        elif character == "\\":
            escaped = True
        elif character == ":":
            fields.append("".join(current))
            current.clear()
        else:
            current.append(character)
    if escaped:
        raise ValueError(f"Trailing escape in CPE criteria: {criteria!r}")
    fields.append("".join(current))

    if len(fields) != 13 or fields[:2] != ["cpe", "2.3"]:
        raise ValueError(f"Expected a formatted CPE 2.3 name, got: {criteria!r}")

    return {
        "fabricante": fields[3],
        "producto": fields[4],
        "version_producto": fields[5],
    }


def _sink_jsonl(frame, destination):
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".tmp")
    frame.sink_ndjson(temporary, maintain_order=True, engine="streaming")
    temporary.replace(destination)


def export_processed_jsonl(processed_dir, output_dir):
    processed_dir = Path(processed_dir)
    output_dir = Path(output_dir)
    sources = {
        "cves": processed_dir / "cves.parquet",
        "cve_cpe": processed_dir / "cve_cpe.parquet",
    }
    for name, source in sources.items():
        if not source.is_file():
            raise FileNotFoundError(f"Missing processed dataset {name}: {source}")

    _sink_jsonl(
        pl.scan_parquet(sources["cves"]),
        output_dir / "cves.jsonl",
    )
    cpe = (
        pl.scan_parquet(sources["cve_cpe"])
        .with_columns(
            pl.col("criteria")
            .map_elements(
                parse_cpe_23,
                return_dtype=CPE_COMPONENTS,
                skip_nulls=False,
            )
            .alias("_cpe_components")
        )
        .unnest("_cpe_components")
    )
    _sink_jsonl(cpe, output_dir / "cve_cpe.jsonl")
    return output_dir / "cves.jsonl", output_dir / "cve_cpe.jsonl"


def main():
    parser = argparse.ArgumentParser(
        description="Export cves.parquet and cve_cpe.parquet to Logstash JSONL"
    )
    parser.add_argument(
        "--processed-dir",
        type=Path,
        default=Path("data/processed"),
        help="Directory containing the processed Parquet files",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("data/logstash-import"),
        help="Output directory (ignored by Git through data/)",
    )
    args = parser.parse_args()

    for output in export_processed_jsonl(args.processed_dir, args.output_dir):
        print(f"Exported {output}")


if __name__ == "__main__":
    main()

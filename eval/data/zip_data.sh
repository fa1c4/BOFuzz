#!/usr/bin/env bash
# Pack / unpack the evaluation CSV data in eval/data/.
#
#   --zip    pack all *.csv in this directory into data.zip
#            (removes the old data.zip first)
#   --unzip  extract data.zip into this directory (overwrites existing files)
#
# The CSV files themselves are gitignored; data.zip is the versioned copy.
set -euo pipefail

cd "$(dirname "$(readlink -f "$0")")"

usage() {
    echo "Usage: $0 [--zip|--unzip]" >&2
    exit 1
}

[ $# -eq 1 ] || usage

case "$1" in
    --zip)
        shopt -s nullglob
        csvs=(*.csv)
        if [ ${#csvs[@]} -eq 0 ]; then
            echo "error: no csv files found in $(pwd)" >&2
            exit 1
        fi
        rm -f data.zip
        zip -9 data.zip "${csvs[@]}"
        echo "packed ${#csvs[@]} csv file(s) into $(pwd)/data.zip"
        ;;
    --unzip)
        if [ ! -f data.zip ]; then
            echo "error: data.zip not found in $(pwd)" >&2
            exit 1
        fi
        unzip -o data.zip
        echo "extracted data.zip into $(pwd)"
        ;;
    *)
        usage
        ;;
esac

#!/usr/bin/env bash
# Fetch the REAL datasets CYCLOPS trains/evaluates its DGA model on.
# Sources are public. Re-run to refresh.
set -e
cd "$(dirname "$0")"
echo "downloading DGA dataset (chrmor/DGA_domains_dataset, ~20MB, 25 real families + Alexa legit)..."
curl -sSL --max-time 120 "https://raw.githubusercontent.com/chrmor/DGA_domains_dataset/master/dga_domains_full.csv" -o dga_domains_full.csv
echo "downloading OpenDNS top-10k benign domains..."
curl -sSL --max-time 60 "https://raw.githubusercontent.com/opendns/public-domain-lists/master/opendns-top-domains.txt" -o opendns-top-domains.txt
echo "downloading Tranco top million (tranco-list.eu, ~10 MB zip, names only)..."
curl -sSL --max-time 120 "https://tranco-list.eu/top-1m.csv.zip" -o tranco.zip
python3 -c "import zipfile; open('tranco-top-1m.csv','wb').write(zipfile.ZipFile('tranco.zip').read('top-1m.csv'))"
rm -f tranco.zip
echo "done: $(wc -l < dga_domains_full.csv) DGA rows, $(wc -l < opendns-top-domains.txt) benign"

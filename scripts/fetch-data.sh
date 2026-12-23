#!/bin/sh
# Downloads the public data the evaluation uses into data/. Nothing here is ours.
set -e
mkdir -p data && cd data
# UCI SMS Spam Collection (Almeida & Hidalgo, CC BY 4.0)
curl -sL -o sms.zip "https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip" && unzip -o -q sms.zip SMSSpamCollection && rm sms.zip
# Tranco top sites list, first 5,000 entries
curl -sL -o tranco.zip "https://tranco-list.eu/top-1m.csv.zip" && unzip -p tranco.zip | head -5000 > tranco_top5000.csv && rm tranco.zip
# OpenPhish community feed, live (changes every few hours)
curl -sL -o openphish.txt "https://openphish.com/feed.txt"
# Mishra & Soni SMS phishing dataset (Mendeley Data, doi:10.17632/f45bkkt8pr.1, CC BY 4.0).
# Mendeley blocks scripted downloads: get Dataset_5971.csv from the DOI page and put it in data/.
[ -f Dataset_5971.csv ] || echo "note: download Dataset_5971.csv from https://doi.org/10.17632/f45bkkt8pr.1 into data/"
ls -l

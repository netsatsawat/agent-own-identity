# make check runs offline and free, with no Docker: it counts results/raw/ again and checks the committed
# results against that count. make image and make run need Docker. Nothing here calls a paid API.
SHELL := /bin/bash
.PHONY: check image run

check:
	python3 --version
	python3 -m unittest discover -s tests -v

image:
	docker build -t agent-own-identity:1 docker

run: image
	set -o pipefail; bash src/run_all.sh | tee results/run_all.log
	python3 src/analyze.py > results/analysis.txt

PYTHON := $(shell if [ -x .venv/bin/python ]; then echo .venv/bin/python; elif [ -x .venv/Scripts/python.exe ]; then echo .venv/Scripts/python.exe; else echo python3; fi)
PYTHONPATH_ENV := PYTHONPATH=src
PYTHONPATH_BENCH := PYTHONPATH=src:.

.PHONY: run demo test coverage eval benchmark benchmark-stress stream-demo docker-build docker-run clean

run:
	$(PYTHONPATH_ENV) $(PYTHON) -m sentinel audit \
		--input data/sample_calls.jsonl \
		--policy policies/financial_voice_v1.json \
		--output out/sample_audit_report.json

demo:
	$(PYTHONPATH_ENV) $(PYTHON) -m sentinel demo --host 127.0.0.1 --port 8765

test:
	$(PYTHONPATH_ENV) $(PYTHON) -m pytest

coverage:
	$(PYTHONPATH_ENV) $(PYTHON) -m pytest --cov=sentinel --cov-branch --cov-report=term-missing

eval:
	$(PYTHONPATH_ENV) $(PYTHON) -c "import json; from sentinel.evaluation import run_evaluation; print(json.dumps({'eval_72': run_evaluation('data/eval_corpus.jsonl','data/eval_labels.json','policies/financial_voice_v1.json')['overall'], 'challenge_36': run_evaluation('data/challenge_corpus.jsonl','data/challenge_labels.json','policies/financial_voice_v1.json')['overall']}, indent=2))"

benchmark:
	$(PYTHONPATH_BENCH) $(PYTHON) benchmarks/run_benchmarks.py \
		--sizes 1000 10000 \
		--reps 3 \
		--workers 1 2 4 \
		--include-threads \
		--stream-out \
		--output out/benchmark_1k_10k.json

benchmark-stress:
	$(PYTHONPATH_BENCH) $(PYTHON) benchmarks/run_benchmarks.py \
		--sizes 100000 1000000 \
		--reps 1 \
		--workers 4 \
		--chunk-size 1000 \
		--stream-out \
		--output out/benchmark_stress.json

stream-demo:
	$(PYTHONPATH_ENV) $(PYTHON) -m sentinel stream \
		--input data/sample_calls.jsonl \
		--policy policies/financial_voice_v1.json \
		--output -

docker-build:
	docker build -t sentinel:latest .

docker-run:
	docker run --rm sentinel:latest

clean:
	rm -rf out/ .pytest_cache/ .hypothesis/ .coverage htmlcov/

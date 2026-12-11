PYTHON ?= python3

.PHONY: lint graph vectors verify audit check determinism-check

lint:
	$(PYTHON) tools/speclint.py

graph:
	$(PYTHON) tools/speclint.py --emit-graph

vectors:
	$(PYTHON) tools/generate_vectors.py

verify:
	$(PYTHON) tools/generate_vectors.py --check
	$(PYTHON) tools/curator_verifier.py
	$(PYTHON) tools/curator_verifier.py --class core-store
	$(PYTHON) tools/curator_verifier.py --class core-launch
	$(PYTHON) tools/curator_verifier.py --self-test-delegation

audit:
	$(PYTHON) tools/curator_verifier.py --class core-store
	$(PYTHON) tools/curator_verifier.py --class core-launch
	$(PYTHON) tools/curator_verifier.py --self-test-delegation
	$(PYTHON) tools/mutation_audit.py
	$(PYTHON) tools/verify_rc1_gate.py --self-test
	$(PYTHON) tools/differential_gate.py --self-test

check:
	$(PYTHON) tools/speclint.py --check-graph
	$(PYTHON) tools/generate_vectors.py --check
	$(PYTHON) tools/curator_verifier.py
	$(PYTHON) tools/curator_verifier.py --class core-store
	$(PYTHON) tools/curator_verifier.py --class core-launch
	$(PYTHON) tools/curator_verifier.py --self-test-delegation
	$(PYTHON) tools/mutation_audit.py
	$(PYTHON) tools/verify_rc1_gate.py --self-test
	$(PYTHON) tools/differential_gate.py --self-test

determinism-check:
	rm -rf .temp-det-1 .temp-det-42
	mkdir -p .temp-det-1/vectors .temp-det-42/vectors
	PYTHONHASHSEED=1 $(PYTHON) tools/generate_vectors.py
	PYTHONHASHSEED=1 $(PYTHON) tools/speclint.py --emit-graph
	cp vectors/*.json .temp-det-1/vectors/
	cp conformance/spec-graph.json .temp-det-1/spec-graph.json
	PYTHONHASHSEED=1 $(PYTHON) tools/curator_verifier.py --emit-ndjson > .temp-det-1/ndjson-all.txt
	PYTHONHASHSEED=1 $(PYTHON) tools/curator_verifier.py --class core-store --emit-ndjson > .temp-det-1/ndjson-core-store.txt
	PYTHONHASHSEED=1 $(PYTHON) tools/curator_verifier.py --class core-launch --emit-ndjson > .temp-det-1/ndjson-core-launch.txt
	PYTHONHASHSEED=42 $(PYTHON) tools/generate_vectors.py
	PYTHONHASHSEED=42 $(PYTHON) tools/speclint.py --emit-graph
	cp vectors/*.json .temp-det-42/vectors/
	cp conformance/spec-graph.json .temp-det-42/spec-graph.json
	PYTHONHASHSEED=42 $(PYTHON) tools/curator_verifier.py --emit-ndjson > .temp-det-42/ndjson-all.txt
	PYTHONHASHSEED=42 $(PYTHON) tools/curator_verifier.py --class core-store --emit-ndjson > .temp-det-42/ndjson-core-store.txt
	PYTHONHASHSEED=42 $(PYTHON) tools/curator_verifier.py --class core-launch --emit-ndjson > .temp-det-42/ndjson-core-launch.txt
	diff -ru .temp-det-1/vectors .temp-det-42/vectors
	diff -u .temp-det-1/spec-graph.json .temp-det-42/spec-graph.json
	diff -u .temp-det-1/ndjson-all.txt .temp-det-42/ndjson-all.txt
	diff -u .temp-det-1/ndjson-core-store.txt .temp-det-42/ndjson-core-store.txt
	diff -u .temp-det-1/ndjson-core-launch.txt .temp-det-42/ndjson-core-launch.txt
	rm -rf .temp-det-1 .temp-det-42

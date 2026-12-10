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
	PYTHONHASHSEED=1 $(PYTHON) tools/generate_vectors.py
	PYTHONHASHSEED=1 $(PYTHON) tools/speclint.py --emit-graph
	PYTHONHASHSEED=1 $(PYTHON) tools/curator_verifier.py --emit-ndjson > .temp-ndjson-1.txt
	cp conformance/spec-graph.json .temp-graph-1.json
	PYTHONHASHSEED=42 $(PYTHON) tools/generate_vectors.py
	PYTHONHASHSEED=42 $(PYTHON) tools/speclint.py --emit-graph
	PYTHONHASHSEED=42 $(PYTHON) tools/curator_verifier.py --emit-ndjson > .temp-ndjson-42.txt
	diff -u .temp-graph-1.json conformance/spec-graph.json
	diff -u .temp-ndjson-1.txt .temp-ndjson-42.txt
	rm -f .temp-graph-1.json .temp-ndjson-1.txt .temp-ndjson-42.txt

# Thin wrapper. Every target is one Python command that also works without make.
PYTHON ?= python

.PHONY: demo test scan branches readme check

demo:
	$(PYTHON) demo.py

test:
	$(PYTHON) -m pytest

scan:
	$(PYTHON) scripts/scan_compare.py

branches:
	$(PYTHON) scripts/check_fix_branches.py

readme:
	$(PYTHON) scripts/build_readme.py

check:
	$(PYTHON) demo.py --check
	$(PYTHON) scripts/scan_compare.py --check
	$(PYTHON) scripts/check_fix_branches.py --check
	$(PYTHON) scripts/build_readme.py --check

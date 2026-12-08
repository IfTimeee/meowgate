PYTHON ?= python3
VERSION := 1.3.0
DIST := dist
PKG := meowgate-$(VERSION)

.PHONY: all build test lint vet dist linux clean

all: lint test build

# This is a Python project: there is no compilation step. `build` just checks the
# syntax and drops an executable copy of the single-file program into dist/.
build:
	$(PYTHON) -m py_compile meowgate.py
	mkdir -p $(DIST)
	cp meowgate.py $(DIST)/meowgate
	chmod 0755 $(DIST)/meowgate
	@echo "built $(DIST)/meowgate (Python script, no native binary)"

test:
	$(PYTHON) -m unittest discover -s tests -v

# Static checks: no third-party imports, everything compiles.
lint:
	$(PYTHON) scripts/check_stdlib.py
	$(PYTHON) -m compileall -q meowgate.py tests scripts
	@echo "lint OK"

# Kept as an alias: older docs used `make vet`.
vet: lint

# Deployment tarball: source, tests, deploy files and docs. Excludes local
# config, its .bak copies and __pycache__.
dist: lint test
	rm -rf $(DIST)/$(PKG)
	mkdir -p $(DIST)/$(PKG)
	cp -a meowgate.py README.md CHANGELOG.md LICENSE SECURITY.md CONTRIBUTING.md Makefile .gitignore $(DIST)/$(PKG)/
	cp -a deploy scripts docs tests $(DIST)/$(PKG)/
	rm -f $(DIST)/$(PKG)/meowgate.json $(DIST)/$(PKG)/*.bak
	find $(DIST)/$(PKG) -type d -name __pycache__ -prune -exec rm -rf {} +
	find $(DIST)/$(PKG) -name '*.pyc' -delete
	cd $(DIST) && tar -czf meowgate-$(VERSION).tar.gz $(PKG)
	@echo "built $(DIST)/meowgate-$(VERSION).tar.gz"

# Alias: `make linux` produces the same tarball (runs on any Linux with Python 3.9+).
linux: dist

clean:
	rm -rf $(DIST)
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -f tests/*.pyc meowgate.pyc
